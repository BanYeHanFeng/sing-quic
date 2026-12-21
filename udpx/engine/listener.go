package engine

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-quic/udpx/handshake"
	"github.com/sagernet/sing-quic/udpx/udpio"
	"github.com/sagernet/sing-quic/udpx/wire"
	E "github.com/sagernet/sing/common/exceptions"
)

const maxRejectedHandshakes = 1024

type ListenerStats struct {
	Handshake  handshake.ServerStats
	Malformed  uint64
	UnknownCID uint64
}

type Listener struct {
	socket          net.PacketConn
	io              udpio.Conn
	server          *handshake.Server
	config          Config
	deps            Dependencies
	ctx             context.Context
	cancel          context.CancelCauseFunc
	closeOnce       sync.Once
	mu              sync.Mutex
	conns           map[wire.CID]*Conn
	rejected        map[wire.CID]time.Time
	closed          bool
	readDone        chan struct{}
	statsMalformed  atomic.Uint64
	statsUnknownCID atomic.Uint64
}

type streamCloseReporter interface {
	SetStreamCloseHandler(handler func(remote net.Addr, cause error))
}

func findStreamCloseReporter(socket net.PacketConn) streamCloseReporter {
	for socket != nil {
		if reporter, loaded := socket.(streamCloseReporter); loaded {
			return reporter
		}
		wrapped, loaded := socket.(interface{ Upstream() any })
		if !loaded {
			return nil
		}
		socket, _ = wrapped.Upstream().(net.PacketConn)
	}
	return nil
}

func Listen(socket net.PacketConn, verifier handshake.Verifier, config Config, deps Dependencies) (*Listener, error) {
	if socket == nil {
		return nil, E.New("missing socket")
	}
	if deps.NewHandler == nil {
		return nil, E.New("missing NewHandler")
	}
	config = config.withDefaults()
	deps = deps.withDefaults()
	if verifier == nil {
		verifier = handshake.NewMemoryVerifier()
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	listener := &Listener{
		socket:   socket,
		io:       udpio.New(socket),
		server:   handshake.NewServer(handshake.ServerOptions{Verifier: verifier, Features: handshake.SupportedFeatures()}),
		config:   config,
		deps:     deps,
		ctx:      ctx,
		cancel:   cancel,
		conns:    make(map[wire.CID]*Conn),
		rejected: make(map[wire.CID]time.Time),
		readDone: make(chan struct{}),
	}
	go listener.readLoop()
	if reporter := findStreamCloseReporter(socket); reporter != nil {
		reporter.SetStreamCloseHandler(listener.handleStreamClosed)
	}
	return listener, nil
}

func (l *Listener) Context() context.Context {
	return l.ctx
}

func (l *Listener) LocalAddr() net.Addr {
	return l.socket.LocalAddr()
}

func (l *Listener) HandshakeStats() handshake.ServerStats {
	return l.server.Stats()
}

func (l *Listener) Stats() ListenerStats {
	return ListenerStats{
		Handshake:  l.server.Stats(),
		Malformed:  l.statsMalformed.Load(),
		UnknownCID: l.statsUnknownCID.Load(),
	}
}

func (l *Listener) Close() error {
	l.shutdown(net.ErrClosed)
	return nil
}

func (l *Listener) shutdown(cause error) {
	l.closeOnce.Do(func() {
		l.cancel(cause)
		_ = l.socket.SetReadDeadline(time.Now())
		l.mu.Lock()
		l.closed = true
		conns := make([]*Conn, 0, len(l.conns))
		for _, conn := range l.conns {
			conns = append(conns, conn)
		}
		l.conns = make(map[wire.CID]*Conn)
		l.mu.Unlock()
		for _, conn := range conns {
			conn.abortWithCause(cause)
		}
	})
}

type inboundRoute struct {
	conn  *Conn
	batch *inboundBatch
}

func (l *Listener) readLoop() {
	defer close(l.readDone)
	routes := make([]inboundRoute, 0, 4)
	for {
		packet, err := l.io.ReadPacket()
		if err != nil {
			l.releaseRoutes(routes)
			if l.ctx.Err() != nil {
				return
			}
			if isClosed(err) {
				l.shutdown(net.ErrClosed)
				return
			}
			continue
		}
		arrival := time.Now()
		packet.ForEach(func(datagram []byte) {
			l.dispatch(&routes, datagram, packet.Addr, arrival)
		})
		packet.Release()
		for _, route := range routes {
			if len(route.batch.packets) == 0 {
				releaseInboundBatch(route.batch)
				continue
			}
			route.conn.deliverInboundBatch(route.batch)
		}
		clear(routes)
		routes = routes[:0]
	}
}

func (l *Listener) releaseRoutes(routes []inboundRoute) {
	for _, route := range routes {
		for index := range route.batch.packets {
			route.conn.releaseRecvBuffer(route.batch.packets[index].buffer)
		}
		releaseInboundBatch(route.batch)
	}
}

func (l *Listener) dispatch(routes *[]inboundRoute, datagram []byte, source net.Addr, arrival time.Time) {
	if len(datagram) == 0 {
		l.statsMalformed.Add(1)
		return
	}
	if datagram[0]&0x80 != 0 {
		hello := make([]byte, len(datagram))
		copy(hello, datagram)
		l.handleHello(hello, source)
		return
	}
	header, headerLen, err := wire.ParseShortHeader(datagram)
	if err != nil {
		l.statsMalformed.Add(1)
		return
	}
	l.mu.Lock()
	conn := l.conns[header.CID]
	l.mu.Unlock()
	if conn == nil {
		l.statsUnknownCID.Add(1)
		return
	}
	buffer := conn.acquireRecvBuffer(len(datagram))
	raw := buffer.data
	copy(raw, datagram)
	l.routePacket(routes, conn, inboundPacket{
		raw:        raw,
		buffer:     buffer,
		header:     header,
		headerLen:  headerLen,
		source:     source,
		generation: initialPathGeneration,
		arrival:    arrival,
	})
}

func (l *Listener) routePacket(routes *[]inboundRoute, conn *Conn, packet inboundPacket) {
	for index := range *routes {
		if (*routes)[index].conn != conn {
			continue
		}
		batch := (*routes)[index].batch
		if len(batch.packets) >= inboundBatchPackets {
			conn.deliverInboundBatch(batch)
			batch = acquireInboundBatch()
			(*routes)[index].batch = batch
		}
		batch.packets = append(batch.packets, packet)
		return
	}
	batch := acquireInboundBatch()
	batch.packets = append(batch.packets, packet)
	*routes = append(*routes, inboundRoute{conn: conn, batch: batch})
}

func (l *Listener) handleHello(hello []byte, source net.Addr) {
	var clientID wire.CID
	if header, _, parseErr := wire.ParseLongHeader(hello); parseErr == nil {
		clientID = header.CID
	}
	serverHandshake, cached, err := l.server.Accept(hello)
	if err != nil {
		l.deps.Logger.Debug("udpx: handshake from ", source, " failed: ", err)
		return
	}
	if serverHandshake == nil {
		if len(cached) > 0 {
			l.mu.Lock()
			rejected := l.isRejectedLocked(clientID, time.Now())
			l.mu.Unlock()
			if rejected {
				return
			}
			if _, writeErr := l.io.WritePackets([]udpio.Packet{{Data: cached, Addr: source}}); writeErr != nil && l.ctx.Err() == nil {
				l.deps.Logger.Debug("udpx: resend server hello to ", source, " failed: ", writeErr)
			}
		}
		return
	}
	go l.completeHandshake(serverHandshake, source, clientID)
}

func (l *Listener) completeHandshake(serverHandshake *handshake.ServerHandshake, source net.Addr, clientID wire.CID) {
	if l.ctx.Err() != nil {
		serverHandshake.Close()
		return
	}
	response, result, err := serverHandshake.Respond()
	if err != nil {
		l.deps.Logger.Debug("udpx: handshake from ", source, " failed: ", err)
		return
	}
	if l.ctx.Err() != nil {
		return
	}
	conn := newConn(l.socket, l.io, result, source, l.config, l.deps, false, false)
	conn.onClose = func() {
		l.remove(conn.localID)
	}
	handler := l.deps.NewHandler(conn)
	if handler == nil {
		rejected := E.New("the handler rejected the connection")
		conn.cancel(rejected)
		l.mu.Lock()
		l.rejectLocked(clientID, time.Now())
		l.mu.Unlock()
		l.deps.Logger.Debug("udpx: handler refused connection from ", source)
		return
	}
	conn.handler = handler
	if !l.add(conn) {
		conn.cancel(net.ErrClosed)
		return
	}
	l.mu.Lock()
	delete(l.rejected, clientID)
	l.mu.Unlock()
	if l.ctx.Err() != nil {
		conn.abortWithCause(net.ErrClosed)
		conn.start()
		return
	}
	if _, err = l.io.WritePackets([]udpio.Packet{{Data: response, Addr: source}}); err != nil {
		l.deps.Logger.Debug("udpx: write server hello to ", source, " failed: ", err)
		conn.abortWithCause(err)
		conn.start()
		return
	}
	conn.start()
}

func (l *Listener) add(conn *Conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return false
	}
	select {
	case <-l.ctx.Done():
		return false
	default:
	}
	if _, loaded := l.conns[conn.localID]; loaded {
		return false
	}
	l.conns[conn.localID] = conn
	return true
}

func (l *Listener) remove(connID wire.CID) {
	l.mu.Lock()
	delete(l.conns, connID)
	l.mu.Unlock()
}

func (l *Listener) pruneRejectedLocked(now time.Time) {
	for id, expires := range l.rejected {
		if !now.Before(expires) {
			delete(l.rejected, id)
		}
	}
}

func (l *Listener) isRejectedLocked(clientID wire.CID, now time.Time) bool {
	expires, loaded := l.rejected[clientID]
	if !loaded {
		return false
	}
	if !now.Before(expires) {
		delete(l.rejected, clientID)
		return false
	}
	return true
}

func (l *Listener) rejectLocked(clientID wire.CID, now time.Time) {
	l.pruneRejectedLocked(now)
	for len(l.rejected) >= maxRejectedHandshakes {
		var oldestID wire.CID
		var oldestExpires time.Time
		first := true
		for id, expires := range l.rejected {
			if first || expires.Before(oldestExpires) {
				oldestID, oldestExpires, first = id, expires, false
			}
		}
		delete(l.rejected, oldestID)
	}
	l.rejected[clientID] = now.Add(handshake.DefaultResponseTTL)
}

func (l *Listener) handleStreamClosed(remote net.Addr, cause error) {
	l.mu.Lock()
	var conns []*Conn
	for id, conn := range l.conns {
		if !sameAddr(conn.RemoteAddr(), remote) {
			continue
		}
		delete(l.conns, id)
		conns = append(conns, conn)
	}
	l.mu.Unlock()
	for _, conn := range conns {
		conn.abortWithCause(cause)
	}
}
