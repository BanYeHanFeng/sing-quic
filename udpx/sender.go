package udpx

import (
	"encoding/binary"
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing-quic/udpx/internal/congestion"
)

const (
	maxProbeBackoff = 5

	maxProbeSilence = 5 * time.Second
)

const frameBufferSize = maxPacketSize

var frameBufferPool = sync.Pool{
	New: func() any {
		buffer := make([]byte, frameBufferSize)
		return &buffer
	},
}

type outFrame struct {
	payload []byte

	buffer *[]byte

	stream *Stream

	message *datagramMessage
}

func (f *outFrame) release() {
	if f.buffer == nil {
		return
	}
	buffer := (*f.buffer)[:frameBufferSize]
	frameBufferPool.Put(&buffer)
	f.buffer = nil
}

func releaseFrames(frames []outFrame) {
	for index := range frames {
		frames[index].release()
	}
}

func newStreamFrame(stream *Stream, offset uint64, fin bool, data []byte) outFrame {
	buffer := frameBufferPool.Get().(*[]byte)
	payload := appendStreamHeader((*buffer)[:0], stream.id, offset, fin, len(data))
	payload = append(payload, data...)
	return outFrame{
		payload: payload,
		buffer:  buffer,
		stream:  stream,
	}
}

type sender struct {
	mu sync.Mutex

	conn *Conn

	probe      []outFrame
	retransmit []outFrame
	fresh      []outFrame

	inFlight inFlight
	batch    batch

	sendUsed uint64

	rtt rttEstimator
	cc  congestion.Controller

	ccMode string

	sendPacket uint64
	probes     int
	probeSince time.Time
	lastSentAt time.Time

	reorderShift   uint8
	reorderShiftAt time.Time
	spurious       []uint64

	idleAt      time.Time
	keepAliveAt time.Time

	mtu             mtuState
	datagramMessage uint32
}

func (s *sender) init(conn *Conn, mtu int) {
	s.conn = conn
	remembered, rememberedValid := s.loadMTU(conn.RemoteAddr())
	s.mtu.init(mtu, conn.config.MTU, conn.RemoteAddr(), remembered, rememberedValid)
	s.batch = newBatch()
	s.cc = newCongestionController()
	s.cc.SetMinRTTProvider(&s.rtt)
}

func (s *sender) resetPath(remote net.Addr) {
	for _, packet := range s.inFlight.clear() {
		for _, frame := range packet.takeFrames() {
			if frame.message == nil && frameSpecs[frame.payload[0]&frameTypeMask].retransmittable {
				s.retransmit = append(s.retransmit, frame)
			} else {
				frame.release()
			}
		}
	}
	for _, queue := range [][]outFrame{s.probe, s.retransmit, s.fresh} {
		for _, frame := range queue {
			if frame.message != nil {
				frame.message.next = 0
			}
		}
	}
	s.probes = 0
	s.probeSince = time.Time{}
	s.reorderShift = 0
	s.reorderShiftAt = time.Time{}
	s.spurious = nil
	previousMTU := s.mtu
	s.mtu = mtuState{}
	if sameHost(s.conn.path.current.Load().remote, remote) {
		s.mtu.inherit(previousMTU, s.conn.config.MTU, remote)
	} else {
		s.mtu.init(initialMTU(s.conn.config.MTU), s.conn.config.MTU, remote, 0, false)
	}
	s.rtt = rttEstimator{}
	s.conn.smoothedRTT.Store(0)
	s.cc = newCongestionController()
	s.cc.SetMinRTTProvider(&s.rtt)
	s.lastSentAt = time.Time{}
	s.keepAliveAt = time.Time{}
	s.conn.path.lastHeard.Store(int64(time.Since(s.conn.path.epoch)))
}

func (s *sender) payloadSize() int {
	return s.mtu.size - headerLen - tagLen
}

func (s *sender) queue(frame outFrame) {
	if s.conn.ctx.Err() != nil {
		frame.release()
		return
	}
	s.fresh = append(s.fresh, frame)
}

func (s *sender) requeueFrames(frames []outFrame) {
	for index := range frames {
		frame := frames[index]
		switch {
		case frame.message != nil:
			requeueMessage(frame.message, &s.retransmit)
		case frameSpecs[frame.payload[0]&frameTypeMask].retransmittable:
			s.retransmit = append(s.retransmit, frame)
		default:
			frame.release()
		}
	}
}

func (s *sender) discard() {
	releaseFrames(s.probe)
	s.probe = nil
	releaseFrames(s.retransmit)
	s.retransmit = nil
	releaseFrames(s.fresh)
	s.fresh = nil
	for _, packet := range s.inFlight.clear() {
		releaseFrames(packet.takeFrames())
	}
}

func (s *sender) queued() bool {
	return len(s.probe) > 0 || len(s.retransmit) > 0 || len(s.fresh) > 0
}

func (s *sender) pending() bool {
	if len(s.probe) > 0 || len(s.retransmit) > 0 {
		return true
	}
	return len(s.fresh) > 0 && s.cc.CanSend(s.inFlight.bytes)
}

func (s *sender) runTimers(now time.Time) error {
	c := s.conn
	activeStreams := c.activeStreams()
	s.idleAt = c.heardAt().Add(c.config.IdleTimeout)
	if !now.Before(s.idleAt) {
		if activeStreams == 0 {
			return ErrIdleTimeout
		}
		c.path.lastHeard.Store(int64(now.Sub(c.path.epoch)))
		s.idleAt = now.Add(c.config.IdleTimeout)
	}
	s.cc.OnTimePassed(now)
	if c.tracer.enabled {
		s.recordCongestionState(s.cc.State().Mode)
	}
	if s.mtu.active && !now.Before(s.mtu.deadline) {
		candidate, packetNumber := s.mtu.candidate, s.mtu.packet
		s.mtu.active = false
		s.dropProbe(packetNumber)
		c.tracer.record("udpx:mtu_probe", traceMTUProbe{Candidate: candidate})
		if c.silent(now) {
			c.logDebug("mtu probe of ", candidate, " unanswered on a silent path, mtu stays ", s.mtu.size)
		} else {
			s.mtu.dropValue(candidate)
			c.logDebug("mtu probe of ", candidate, " unanswered, mtu stays ", s.mtu.size)
		}
	}
	keepAlive := c.config.KeepAlivePeriod
	if keepAlive <= 0 && activeStreams > 0 {
		keepAlive = c.config.IdleTimeout / 2
	}
	if keepAlive > 0 {
		if s.keepAliveAt.IsZero() {
			s.keepAliveAt = now.Add(keepAlive)
		} else if !now.Before(s.keepAliveAt) {
			if s.inFlight.len() == 0 && !s.queued() {
				s.queue(outFrame{payload: appendPingFrame(nil)})
			}
			s.keepAliveAt = now.Add(keepAlive)
		}
	} else {
		s.keepAliveAt = time.Time{}
	}
	if s.inFlight.len() > 0 && !now.Before(s.ptoDeadline()) {
		if cause := s.probeOldest(now); cause != nil {
			return cause
		}
	}
	return nil
}

func (s *sender) dropProbe(packetNumber uint64) {
	for _, packet := range s.inFlight.packets {
		if packet.packetNumber != packetNumber {
			continue
		}
		s.inFlight.remove(packet)
		releaseFrames(packet.takeFrames())
		return
	}
}

func (s *sender) probeOldest(now time.Time) error {
	oldest := s.inFlight.oldest()
	if oldest == nil {
		return nil
	}
	s.probes++
	if s.probes == 1 {
		s.probeSince = now
	}
	if silence := s.probeSilence(); now.Sub(s.probeSince) >= silence {
		s.conn.logDebug("probe #", s.probes, " (oldest pn=", oldest.packetNumber, ") unanswered for ", silence)
		return ErrProbeTimeout
	}
	s.conn.tracer.record("recovery:packet_lost", tracePacketLost{
		Header:  tracePacketHeader{PacketType: "1RTT", PacketNumber: oldest.packetNumber},
		Trigger: "pto_expired",
	})
	s.inFlight.remove(oldest)
	for _, frame := range oldest.takeFrames() {
		if frameSpecs[frame.payload[0]&frameTypeMask].retransmittable {
			s.probe = append(s.probe, frame)
		} else {
			frame.release()
		}
	}
	if len(s.probe) == 0 {
		s.probe = append(s.probe, outFrame{payload: appendPingFrame(nil)})
	}
	return nil
}

func (s *sender) probeSilence() time.Duration {
	return max(3*s.rtt.pto(), min(s.conn.config.IdleTimeout/3, maxProbeSilence))
}

func (s *sender) ptoDeadline() time.Time {
	if s.inFlight.len() == 0 {
		return time.Time{}
	}
	base := s.lastSentAt
	if base.IsZero() {
		base = s.inFlight.oldest().sentAt
	}
	deadline := base.Add(s.rtt.pto() << min(s.probes, maxProbeBackoff))
	if s.probes > 0 {
		limit := s.probeSince.Add(s.probeSilence())
		if limit.Before(deadline) {
			deadline = limit
		}
	}
	return deadline
}

func (s *sender) ackRangeLifetime() time.Duration {
	return max(3*s.rtt.pto(), lossDelay(s.rtt))
}

func (s *sender) nextDeadline(now time.Time) time.Time {
	deadline := s.idleAt
	consider := func(at time.Time) {
		if at.IsZero() {
			return
		}
		if deadline.IsZero() || at.Before(deadline) {
			deadline = at
		}
	}
	consider(s.conn.ackDeadline())
	consider(s.keepAliveAt)
	consider(s.cc.NextDeadline())
	if s.mtu.active {
		consider(s.mtu.deadline)
	}
	if s.inFlight.len() > 0 {
		consider(s.ptoDeadline())
	}
	if s.pending() {
		if wait := s.cc.PacingWait(now); wait > 0 {
			consider(now.Add(wait))
		} else {
			consider(now)
		}
	}
	if s.probeReady() {
		consider(now)
	}
	return deadline
}

func (s *sender) stepDown() bool {
	next, loaded := s.mtu.nextBelow(s.mtu.size)
	if !loaded {
		return false
	}
	s.mtu.size = next
	s.rememberMTU()
	return true
}

func (s *sender) loadMTU(remote net.Addr) (int, bool) {
	if s.conn.deps.MTUCache == nil {
		return 0, false
	}
	return s.conn.deps.MTUCache.load(remote)
}

func (s *sender) rememberMTU() {
	if cache := s.conn.deps.MTUCache; cache != nil {
		cache.store(s.conn.path.current.Load().remote, s.mtu.size)
	}
}

func (s *sender) splitHead(queue *[]outFrame, maxPayload int) outFrame {
	head := (*queue)[0]
	offset := binary.BigEndian.Uint64(head.payload[7:])
	fin := head.payload[0]&frameFlagFin != 0
	data := head.payload[streamHeaderLen:]
	firstLen := maxPayload - streamHeaderLen
	first := newStreamFrame(head.stream, offset, false, data[:firstLen])
	second := newStreamFrame(head.stream, offset+uint64(firstLen), fin, data[firstLen:])
	head.release()
	(*queue)[0] = second
	return first
}
