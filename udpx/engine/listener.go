package engine

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-quic/udpx/handshake"
	"github.com/sagernet/sing-quic/udpx/internal/trace"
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
	recvSocket      net.PacketConn
	sendSocket      net.PacketConn
	recvIO          udpio.Conn
	sendIO          udpio.Conn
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
	readers         sync.WaitGroup
	statsMalformed  atomic.Uint64
	statsUnknownCID atomic.Uint64
	tracer          *trace.Recorder
	detachTracer    func()
}

// Listen accepts sessions arriving on recvSocket and answers over sendSocket.
// When sendSocket is nil the receive socket is used for both directions.
func Listen(recvSocket net.PacketConn, sendSocket net.PacketConn, verifier handshake.Verifier, config Config, deps Dependencies) (*Listener, error) {
	if recvSocket == nil {
		recvSocket = sendSocket
	}
	if sendSocket == nil {
		sendSocket = recvSocket
	}
	if recvSocket == nil {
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
	recvIO := udpio.New(recvSocket)
	sendIO := recvIO
	if !sameSocket(recvSocket, sendSocket) {
		sendIO = udpio.New(sendSocket)
	}
	listener := &Listener{
		recvSocket: recvSocket,
		sendSocket: sendSocket,
		recvIO:     recvIO,
		sendIO:     sendIO,
		server:     handshake.NewServer(handshake.ServerOptions{Verifier: verifier, Features: handshake.SupportedFeatures()}),
		config:     config,
		deps:       deps,
		ctx:        ctx,
		cancel:     cancel,
		conns:      make(map[wire.CID]*Conn),
		rejected:   make(map[wire.CID]time.Time),
		readDone:   make(chan struct{}),
	}
	listener.tracer = trace.New(deps.Trace, "server", "listener", deps.Logger)
	if listener.tracer != nil {
		detachRecv := attachListenerTracer(recvSocket, listener.tracer)
		detachSend := func() {}
		if !sameSocket(recvSocket, sendSocket) {
			detachSend = attachListenerTracer(sendSocket, listener.tracer)
		}
		listener.detachTracer = func() {
			detachRecv()
			detachSend()
		}
		localAddress := ""
		if addr := recvSocket.LocalAddr(); addr != nil {
			localAddress = addr.String()
		}
		listener.tracer.Record("udpx:listener_started", trace.ListenerStarted{LocalAddress: localAddress})
	}
	listener.startReadLoop(recvSocket, recvIO, sameSocket(recvSocket, sendSocket))
	if !sameSocket(recvSocket, sendSocket) {
		listener.startReadLoop(sendSocket, sendIO, true)
	}
	go func() {
		listener.readers.Wait()
		close(listener.readDone)
	}()
	return listener, nil
}

func (l *Listener) Context() context.Context {
	return l.ctx
}

func (l *Listener) LocalAddr() net.Addr {
	return l.recvSocket.LocalAddr()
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
		_ = l.recvSocket.SetReadDeadline(time.Now())
		if !sameSocket(l.recvSocket, l.sendSocket) {
			_ = l.sendSocket.SetReadDeadline(time.Now())
		}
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
		if l.tracer != nil {
			l.tracer.Record("udpx:listener_closed", nil)
			if l.detachTracer != nil {
				l.detachTracer()
				l.detachTracer = nil
			}
			l.tracer.Close()
		}
	})
}

type inboundRoute struct {
	conn  *Conn
	batch *inboundBatch
}

func (l *Listener) startReadLoop(socket net.PacketConn, io udpio.Conn, handshakeTransport bool) {
	l.readers.Add(1)
	go l.readLoop(io, handshakeTransport)
}

// readLoop serves one receive endpoint. handshakeTransport marks the socket the
// server sends from: only there can a client hello arrive, because that is the
// socket whose peer address the connection replies to.
func (l *Listener) readLoop(io udpio.Conn, handshakeTransport bool) {
	defer l.readers.Done()
	routes := make([]inboundRoute, 0, 4)
	for {
		packet, err := io.ReadPacket()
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
			l.dispatch(&routes, datagram, packet.Addr, arrival, io, handshakeTransport)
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

func traceSource(source net.Addr) string {
	if source == nil {
		return ""
	}
	return source.String()
}

func (l *Listener) dispatch(routes *[]inboundRoute, datagram []byte, source net.Addr, arrival time.Time, sourceIO udpio.Conn, handshakeTransport bool) {
	if len(datagram) == 0 {
		l.statsMalformed.Add(1)
		if l.tracer != nil {
			l.tracer.Record("transport:packet_dropped", trace.PacketDropped{Source: traceSource(source), Trigger: "malformed"})
		}
		return
	}
	if datagram[0]&0x80 != 0 {
		if !handshakeTransport {
			if l.tracer != nil {
				l.tracer.Record("transport:packet_dropped", trace.PacketDropped{Source: traceSource(source), Length: len(datagram), Trigger: "wrong_transport"})
			}
			return
		}
		hello := make([]byte, len(datagram))
		copy(hello, datagram)
		l.handleHello(hello, source)
		return
	}
	header, headerLen, err := wire.ParseShortHeader(datagram)
	if err != nil {
		l.statsMalformed.Add(1)
		if l.tracer != nil {
			l.tracer.Record("transport:packet_dropped", trace.PacketDropped{Source: traceSource(source), Length: len(datagram), Trigger: "malformed"})
		}
		return
	}
	l.mu.Lock()
	conn := l.conns[header.CID]
	l.mu.Unlock()
	if conn == nil {
		l.statsUnknownCID.Add(1)
		if l.tracer != nil {
			l.tracer.Record("transport:packet_dropped", trace.PacketDropped{Source: traceSource(source), Length: len(datagram), Trigger: "unknown_cid"})
		}
		l.sendSessionReset(header.CID, source, sourceIO)
		return
	}
	buffer := conn.acquireRecvBuffer(len(datagram))
	raw := buffer.data
	copy(raw, datagram)
	l.routePacket(routes, conn, inboundPacket{
		raw:          raw,
		buffer:       buffer,
		header:       header,
		headerLen:    headerLen,
		source:       source,
		generation:   initialPathGeneration,
		arrival:      arrival,
		updateRemote: handshakeTransport,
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

// sendSessionReset tells the sender of an unknown connection ID that its
// session is gone, so it re-handshakes after one round trip instead of waiting
// for its probe timeout. The reply is stateless and smaller than any packet
// that can trigger it.
func (l *Listener) sendSessionReset(cid wire.CID, source net.Addr, sourceIO udpio.Conn) {
	packet, err := wire.AppendSessionReset(nil, cid)
	if err != nil {
		return
	}
	if _, err = sourceIO.WritePackets([]udpio.Packet{{Data: packet, Addr: source}}); err != nil {
		if l.ctx.Err() == nil {
			l.deps.Logger.Debug("udpx: send session reset to ", source, " failed: ", err)
			l.tracer.Record("udpx:failure", trace.FailureEvent{Operation: "session_reset", Target: source.String(), Reason: err.Error()})
		}
		return
	}
	l.tracer.Record("udpx:session_reset_sent", trace.SessionResetSent{Source: source.String(), ID: cidHex(cid)})
}

func (l *Listener) handleHello(hello []byte, source net.Addr) {
	header, _, parseErr := wire.ParseLongHeader(hello)
	if parseErr == nil && header.Type == wire.HandshakeSessionReset {
		return
	}
	var clientID wire.CID
	if parseErr == nil {
		clientID = header.CID
	}
	serverHandshake, cached, err := l.server.Accept(hello)
	if err != nil {
		l.deps.Logger.Debug("udpx: handshake from ", source, " failed: ", err)
		l.tracer.Record("udpx:handshake_failed", trace.HandshakeFailed{Source: source.String(), Reason: err.Error()})
		return
	}
	if serverHandshake == nil {
		if len(cached) > 0 {
			l.mu.Lock()
			rejected := l.isRejectedLocked(clientID, time.Now())
			l.mu.Unlock()
			if rejected {
				l.tracer.Record("transport:packet_dropped", trace.PacketDropped{Source: source.String(), Length: len(hello), Trigger: "handshake_rejected"})
				return
			}
			if _, writeErr := l.sendIO.WritePackets([]udpio.Packet{{Data: cached, Addr: source}}); writeErr != nil {
				if l.ctx.Err() == nil {
					l.deps.Logger.Debug("udpx: resend server hello to ", source, " failed: ", writeErr)
					l.tracer.Record("udpx:failure", trace.FailureEvent{Operation: "hello_resend", Target: source.String(), Reason: writeErr.Error()})
				}
			} else {
				l.tracer.Record("udpx:handshake_retry", trace.HandshakeEvent{Source: source.String()})
			}
		}
		return
	}
	l.tracer.Record("udpx:handshake_received", trace.HandshakeEvent{Source: source.String()})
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
		l.tracer.Record("udpx:handshake_failed", trace.HandshakeFailed{Source: source.String(), Reason: err.Error()})
		return
	}
	if l.ctx.Err() != nil {
		return
	}
	path := &Path{
		Send:       pathEndpoint{socket: l.sendSocket, io: l.sendIO},
		Recv:       pathEndpoint{socket: l.recvSocket, io: l.recvIO},
		Remote:     source,
		Generation: initialPathGeneration,
		Split:      !sameSocket(l.sendSocket, l.recvSocket),
	}
	conn := newConn(path, result, l.config, l.deps, false, nil)
	l.tracer.Record("udpx:handshake_completed", trace.HandshakeEvent{
		Source:  source.String(),
		LocalID: cidHex(conn.localID),
		PeerID:  cidHex(conn.peerID),
	})
	conn.onClose = func() {
		l.remove(conn.localID)
	}
	handler := l.deps.NewHandler(conn)
	if handler == nil {
		rejected := E.New("the handler rejected the connection")
		l.tracer.Record("udpx:handshake_failed", trace.HandshakeFailed{Source: source.String(), Reason: rejected.Error()})
		conn.cancel(rejected)
		l.mu.Lock()
		l.rejectLocked(clientID, time.Now())
		l.mu.Unlock()
		l.deps.Logger.Debug("udpx: handler refused connection from ", source)
		return
	}
	conn.handler = handler
	if !l.add(conn) {
		l.tracer.Record("udpx:handshake_failed", trace.HandshakeFailed{Source: source.String(), Reason: "listener closed"})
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
	if _, err = l.sendIO.WritePackets([]udpio.Packet{{Data: response, Addr: source}}); err != nil {
		l.deps.Logger.Debug("udpx: write server hello to ", source, " failed: ", err)
		l.tracer.Record("udpx:failure", trace.FailureEvent{Operation: "server_hello", Target: source.String(), Reason: err.Error()})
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
