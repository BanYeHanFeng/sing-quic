package udpx

import (
	"context"
	"encoding/binary"
	"sync"
	"time"

	"github.com/sagernet/sing-quic/udpx/engine"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

const (
	channelTombstoneCapacity = 1024
	channelTombstoneTTL      = time.Minute
)

type tombstoneEntry struct {
	expires time.Time
	seq     uint64
}

type channelTombstones struct {
	entries map[uint32]tombstoneEntry
	seq     uint64
}

func (t *channelTombstones) bury(id uint32, now time.Time) {
	if t.entries == nil {
		t.entries = make(map[uint32]tombstoneEntry)
	}
	if _, loaded := t.entries[id]; !loaded && len(t.entries) >= channelTombstoneCapacity {
		t.prune(now)
		if len(t.entries) >= channelTombstoneCapacity {
			t.evictOldest()
		}
	}
	t.seq++
	t.entries[id] = tombstoneEntry{expires: now.Add(channelTombstoneTTL), seq: t.seq}
}

func (t *channelTombstones) contains(id uint32, now time.Time) bool {
	entry, loaded := t.entries[id]
	if !loaded {
		return false
	}
	if !now.Before(entry.expires) {
		delete(t.entries, id)
		return false
	}
	return true
}

func (t *channelTombstones) prune(now time.Time) {
	for id, entry := range t.entries {
		if !now.Before(entry.expires) {
			delete(t.entries, id)
		}
	}
}

func (t *channelTombstones) evictOldest() {
	var oldestID uint32
	var oldestSeq uint64
	first := true
	for id, entry := range t.entries {
		if first || entry.seq < oldestSeq {
			oldestID, oldestSeq, first = id, entry.seq, false
		}
	}
	if !first {
		delete(t.entries, oldestID)
	}
}

type session struct {
	conn        *engine.Conn
	logger      logger.Logger
	label       func() string
	mu          sync.Mutex
	channels    map[uint32]*channelConn
	tombstones  channelTombstones
	nextChannel uint32
	newChannel  func(channel uint32, message udpMessage)
	closeErr    error
	done        chan struct{}
	closeOnce   sync.Once
	onClosed    func(*session)
}

func newSession(conn *engine.Conn, sessionLogger logger.Logger, label func() string, onClosed func(*session), newChannel func(channel uint32, message udpMessage)) *session {
	return &session{
		conn:       conn,
		logger:     sessionLogger,
		label:      label,
		channels:   make(map[uint32]*channelConn),
		done:       make(chan struct{}),
		onClosed:   onClosed,
		newChannel: newChannel,
	}
}

func (s *session) OnDatagram(conn *engine.Conn, data []byte) {
	if len(data) < 4 {
		_ = conn.CloseWithError(E.Cause(engine.ErrProtocolError, E.New("datagram of ", len(data), " bytes has no channel")))
		return
	}
	channel := binary.BigEndian.Uint32(data)
	command, destination, payload, err := parseMessage(data[4:])
	if err != nil {
		_ = conn.CloseWithError(E.Cause(engine.ErrProtocolError, E.Cause(err, "handle message")))
		return
	}
	switch command {
	case commandPacket:
		s.dispatch(channel, udpMessage{destination: destination, data: payload})
	case commandDissociate:
		s.dissociate(channel)
	}
}

func (s *session) OnStream(conn *engine.Conn, stream *engine.Stream) {
	_ = stream.Close()
}

func (s *session) OnClose(conn *engine.Conn, cause error) {
	if engine.IsNormalClose(cause) {
		s.logger.Debug("udpx session ", s.label(), " closed: ", cause)
	} else {
		s.logger.Error("udpx session ", s.label(), " failed: ", cause)
	}
	s.close(cause)
	if s.onClosed != nil {
		s.onClosed(s)
	}
}

func (s *session) channel(id uint32) *channelConn {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.channels[id]
}

func (s *session) addChannel(conn *channelConn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.done:
		return false
	default:
	}
	if s.tombstones.contains(conn.channel, time.Now()) {
		return false
	}
	if _, loaded := s.channels[conn.channel]; loaded {
		return false
	}
	s.channels[conn.channel] = conn
	return true
}

func (s *session) buried(id uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tombstones.contains(id, time.Now())
}

func (s *session) buryChannel(id uint32) {
	if s.newChannel == nil {
		return
	}
	s.tombstones.bury(id, time.Now())
}

func (s *session) openChannel(ctx context.Context) (*channelConn, error) {
	s.mu.Lock()
	select {
	case <-s.done:
		err := s.closeErr
		s.mu.Unlock()
		return nil, E.Errors(err, E.New("session closed"))
	default:
	}
	id := s.nextChannel
	s.nextChannel++
	conn := newChannelConn(ctx, s, id)
	s.channels[id] = conn
	s.mu.Unlock()
	traceChannel(s.conn, channelEvent{Channel: id, Action: "opened"})
	return conn, nil
}

func (s *session) dispatch(id uint32, message udpMessage) {
	conn := s.channel(id)
	if conn != nil {
		conn.input(message)
		return
	}
	if s.newChannel != nil {
		s.newChannel(id, message)
		return
	}
	traceChannel(s.conn, channelEvent{
		Channel:     id,
		Action:      "dropped",
		Destination: message.destination.String(),
		Length:      len(message.data),
		Reason:      "unknown_channel",
	})
}

func (s *session) dissociate(id uint32) {
	s.mu.Lock()
	conn, loaded := s.channels[id]
	delete(s.channels, id)
	s.buryChannel(id)
	s.mu.Unlock()
	if loaded {
		traceChannel(s.conn, channelEvent{Channel: id, Action: "closed", Reason: "dissociate"})
		conn.closeWithError(E.New("remote closed"))
	}
}

func (s *session) closeCause() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closeErr
}

func (s *session) live() bool {
	select {
	case <-s.done:
		return false
	default:
		return true
	}
}

func (s *session) closeWithError(err error) {
	s.close(err)
	_ = s.conn.CloseWithError(err)
}

func (s *session) close(err error) {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closeErr = err
		close(s.done)
		channels := s.channels
		s.channels = make(map[uint32]*channelConn)
		s.mu.Unlock()
		for _, conn := range channels {
			conn.closeWithError(err)
		}
	})
}
