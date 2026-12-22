//go:build linux

package faketcp

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sagernet/sing-quic/udpx/udpio"
	E "github.com/sagernet/sing/common/exceptions"
)

type clientState uint8

const (
	clientStateInit clientState = iota
	clientStateHandshaking
	clientStateEstablished
	clientStateFailed
	clientStateClosed
)

type clientConn struct {
	socket           *rawSocket
	local            netip.AddrPort
	remote           netip.AddrPort
	remoteAddr       *net.UDPAddr
	localAddr        *net.UDPAddr
	queue            *packetQueue
	handshakeTimeout time.Duration
	ctx              context.Context
	ignoreReset      atomic.Bool
	synKey           []byte
	pathMTU          int
	maxPayload       int
	mss              uint16
	mu               sync.Mutex
	sendMu           sync.Mutex
	state            clientState
	localISN         uint32
	sndNext          uint32
	sequence         sequenceState
	window           tcpWindow
	handshakeErr     error
	handshakeDone    chan struct{}
	handshakeEnded   bool
	handshakeBy      time.Time
	sendSegments     []segmentSpec
	closeOnce        sync.Once
	tracer           atomic.Pointer[tracerRef]
}

func (c *clientConn) SetTracer(tracer udpio.Tracer) {
	if tracer == nil {
		c.tracer.Store(nil)
		return
	}
	c.tracer.Store(&tracerRef{tracer: tracer})
}

func (c *clientConn) tracerLoad() udpio.Tracer {
	ref := c.tracer.Load()
	if ref == nil {
		return nil
	}
	return ref.tracer
}

func Dial(ctx context.Context, options ClientOptions) (net.PacketConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	server := options.Server
	serverAddr := server.Addr().Unmap()
	if !server.IsValid() || server.Port() == 0 || !(serverAddr.Is4() || serverAddr.Is6()) {
		return nil, ErrUnsupported
	}
	server = netip.AddrPortFrom(serverAddr, server.Port())
	localAddr := options.Local.Unmap()
	if !localAddr.IsValid() || localAddr.IsUnspecified() {
		route, err := discoverLocalAddress(ctx, server)
		if err != nil {
			return nil, err
		}
		localAddr = route.Local.Addr().Unmap()
		if options.BindInterface == "" {
			options.BindInterface = route.BindInterface
		}
		if options.RoutingMark == 0 {
			options.RoutingMark = route.RoutingMark
		}
		if options.PathMTU == 0 {
			options.PathMTU = route.PathMTU
		}
	}
	if !localAddr.Is4() && !localAddr.Is6() {
		return nil, ErrUnsupported
	}
	if localAddr.Is4() != serverAddr.Is4() {
		return nil, E.New("faketcp: local address ", localAddr, " does not match server ", serverAddr)
	}
	pathMTU := options.PathMTU
	if pathMTU == 0 {
		pathMTU = queryPathMTU(localAddr, serverAddr, options.BindInterface, options.RoutingMark)
	}
	pathMTU = clampPathMTU(serverAddr, pathMTU)
	mss := uint16(segmentMSS(serverAddr, pathMTU))
	maxPayload := segmentPayloadLimitOf(serverAddr, pathMTU, true)
	sourcePort, err := allocateSourcePort(options.SourcePortMin, options.SourcePortMax)
	if err != nil {
		return nil, err
	}
	cleanup := func(cause error) (net.PacketConn, error) {
		releaseSourcePort(sourcePort)
		return nil, cause
	}
	local := netip.AddrPortFrom(localAddr, sourcePort)
	filter := bpfFilter{
		ipv6:    serverAddr.Is6(),
		srcIP:   serverAddr,
		dstIP:   localAddr,
		srcPort: server.Port(),
		dstPort: sourcePort,
	}
	socket, err := newRawSocket(localAddr, options.BindInterface, options.RoutingMark, filter, rawBatchSize)
	if err != nil {
		return cleanup(err)
	}
	conn := &clientConn{
		socket:           socket,
		local:            local,
		remote:           server,
		remoteAddr:       HostUDPAddr(server),
		localAddr:        HostUDPAddr(local),
		queue:            newPacketQueue(clientQueueLimit),
		handshakeTimeout: resolveHandshakeTimeout(options.HandshakeTimeout),
		ctx:              ctx,
		synKey:           append([]byte(nil), options.SynKey...),
		pathMTU:          pathMTU,
		maxPayload:       maxPayload,
		mss:              mss,
		handshakeDone:    make(chan struct{}),
		sendSegments:     make([]segmentSpec, 0, 32),
	}
	socket.start(func(data []byte, owner *rawBuffer, _ uint32, _ time.Time) bool {
		return conn.handleRawPacket(data, owner, 0)
	})
	return conn, nil
}

func (c *clientConn) initialISN() uint32 {
	if len(c.synKey) > 0 {
		return NewSynToken(c.synKey, time.Now(), uint16(randomUint32()))
	}
	return randomUint32()
}

// Establish performs the TCP handshake of a fake TCP connection without
// sending payload, so a receive-only connection is usable by its peer.
func Establish(conn net.PacketConn) error {
	for range 8 {
		if conn == nil {
			return nil
		}
		if client, loaded := conn.(*clientConn); loaded {
			return client.ensureEstablished()
		}
		provider, loaded := conn.(interface{ Upstream() any })
		if !loaded {
			return nil
		}
		next, loaded := provider.Upstream().(net.PacketConn)
		if !loaded {
			return nil
		}
		conn = next
	}
	return nil
}

func (c *clientConn) ensureEstablished() error {
	c.mu.Lock()
	switch c.state {
	case clientStateEstablished:
		c.mu.Unlock()
		return nil
	case clientStateFailed, clientStateClosed:
		err := c.handshakeErr
		if err == nil {
			err = net.ErrClosed
		}
		c.mu.Unlock()
		return err
	case clientStateHandshaking:
		done := c.handshakeDone
		deadline := c.handshakeBy
		c.mu.Unlock()
		return c.waitHandshake(done, deadline)
	case clientStateInit:
		c.state = clientStateHandshaking
		c.localISN = c.initialISN()
		c.sndNext = c.localISN + 1
		c.window = newTCPWindow(linuxStackProfile, c.localISN, c.mss)
		deadline := time.Now().Add(c.handshakeTimeout)
		if contextDeadline, loaded := c.ctx.Deadline(); loaded && contextDeadline.Before(deadline) {
			deadline = contextDeadline
		}
		c.handshakeBy = deadline
		recordState(c.tracerLoad(), "handshaking", "", traceEvent{
			Local:      c.local.String(),
			Remote:     c.remote.String(),
			ISN:        c.localISN,
			MSS:        c.mss,
			PathMTU:    c.pathMTU,
			MaxPayload: c.maxPayload,
		})
		done := c.handshakeDone
		c.mu.Unlock()
		go c.handshakeLoop(done, deadline)
		return c.waitHandshake(done, deadline)
	}
	c.mu.Unlock()
	return net.ErrClosed
}

func (c *clientConn) waitHandshake(done chan struct{}, deadline time.Time) error {
	timer := time.NewTimer(max(time.Until(deadline), 0))
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		c.failHandshake(E.New("faketcp: handshake timeout"))
		<-done
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state == clientStateEstablished {
		return nil
	}
	if c.handshakeErr != nil {
		return c.handshakeErr
	}
	return net.ErrClosed
}

func (c *clientConn) handshakeLoop(done chan struct{}, deadline time.Time) {
	sendSyn := func() error {
		c.mu.Lock()
		if c.state != clientStateHandshaking {
			c.mu.Unlock()
			return nil
		}
		segment := c.nextSegmentLocked(tcpFlagSYN, c.localISN, 0, nil, clientSynOptions(c.mss, currentTimestamp()))
		c.mu.Unlock()
		sent, err := c.socket.sendFrames([]segmentSpec{segment})
		if err != nil {
			return err
		}
		if sent != 1 {
			return E.New("faketcp: send SYN failed")
		}
		recordSegment(c.tracerLoad(), "faketcp:segment_sent", &segment)
		return nil
	}
	if err := sendSyn(); err != nil {
		recordSendFailure(c.tracerLoad(), "syn", err)
		c.failHandshake(wrapSendError(err, "send SYN"))
		return
	}
	timer := time.NewTimer(handshakeRetransmitInterval)
	defer timer.Stop()
	for {
		select {
		case <-done:
			return
		case <-c.ctx.Done():
			c.failHandshake(context.Cause(c.ctx))
			return
		case <-timer.C:
			if !time.Now().Before(deadline) {
				c.failHandshake(E.New("faketcp: handshake timeout"))
				return
			}
			if err := sendSyn(); err != nil {
				recordSendFailure(c.tracerLoad(), "syn", err)
				c.failHandshake(wrapSendError(err, "send SYN"))
				return
			}
			timer.Reset(handshakeRetransmitInterval)
		}
	}
}

func (c *clientConn) nextSegmentLocked(flags uint8, seq, ack uint32, payload, options []byte) segmentSpec {
	return segmentSpec{
		src:     c.local,
		dst:     c.remote,
		seq:     seq,
		ack:     ack,
		flags:   flags,
		header:  c.window.nextHeader(flags, false, options),
		payload: payload,
	}
}

func (c *clientConn) sendControlLocked(seq, ack uint32, flags uint8, payload []byte) error {
	var segments [1]segmentSpec
	segments[0] = c.nextSegmentLocked(flags, seq, ack, payload, nil)
	sent, err := c.socket.sendFrames(segments[:])
	if err != nil {
		recordSendFailure(c.tracerLoad(), "control", err)
		return err
	}
	if sent != 1 {
		err = E.New("faketcp: segment was not sent")
		recordSendFailure(c.tracerLoad(), "control", err)
		return err
	}
	recordSegment(c.tracerLoad(), "faketcp:segment_sent", &segments[0])
	return nil
}

func (c *clientConn) handlePacket(packet []byte) {
	c.handleRawPacket(packet, nil, 0)
}

func (c *clientConn) handleRawPacket(data []byte, owner *rawBuffer, _ uint32) bool {
	tracer := c.tracerLoad()
	seg, ok := parseSegment(data)
	if !ok {
		recordMalformed(tracer, len(data))
		return false
	}
	if !sameAddrPort(seg.src, c.remote) || !sameAddrPort(seg.dst, c.local) {
		recordDrop(tracer, &seg, "address_mismatch")
		return false
	}
	if tracer != nil {
		tracer.Record("faketcp:segment_received", eventOfSegment(&seg))
	}
	c.mu.Lock()
	if seg.flags&tcpFlagRST != 0 {
		if c.ignoreReset.Load() {
			recordDrop(tracer, &seg, "reset_ignored")
		} else {
			c.handleResetLocked(seg, tracer)
		}
		c.mu.Unlock()
		return false
	}
	switch c.state {
	case clientStateFailed, clientStateClosed:
		c.mu.Unlock()
		recordDrop(tracer, &seg, "closed")
		return false
	case clientStateInit, clientStateHandshaking:
		if seg.flags&tcpFlagSYN == 0 || seg.flags&tcpFlagACK == 0 || seg.ack != c.localISN+1 {
			c.mu.Unlock()
			recordDrop(tracer, &seg, "unexpected_handshake")
			return false
		}
		c.window.negotiate(parseSynOptions(seg.options))
		c.sequence.next = seg.seq + 1
		c.state = clientStateEstablished
		c.endHandshakeLocked(nil)
		recordState(tracer, "established", "", traceEvent{Local: c.local.String(), Remote: c.remote.String()})
		if err := c.sendControlLocked(c.sndNext, c.sequence.next, tcpFlagACK, nil); err != nil {
			c.failStateLocked(wrapSendError(err, "send ACK"))
		}
		c.mu.Unlock()
		return false
	case clientStateEstablished:
		if seg.flags&tcpFlagSYN != 0 {
			if c.window.inReceiveWindow(seg.seq, c.sequence.next) {
				_ = c.sendControlLocked(c.sndNext, c.sequence.next, tcpFlagACK, nil)
			} else {
				recordDrop(tracer, &seg, "syn_out_of_window")
			}
			c.mu.Unlock()
			return false
		}
		c.window.observeTimestamp(seg)
		var payload []byte
		if len(seg.payload) > 0 {
			c.sequence.advance(seg.seq, len(seg.payload))
			c.window.arrived(len(seg.payload))
			if owner != nil {
				payload = seg.payload
			} else {
				payload = append([]byte(nil), seg.payload...)
			}
		}
		fin := seg.flags&tcpFlagFIN != 0
		if fin {
			c.sequence.advance(seg.seq, 1)
		}
		c.mu.Unlock()
		retained := false
		if payload != nil {
			if c.queue.push(receivedPacket{data: payload, owner: owner, addr: c.remoteAddr}) {
				retained = owner != nil
			} else {
				recordDrop(tracer, &seg, "queue_full")
			}
		}
		if fin {
			c.failPath(wrapClosed("peer closed"))
		}
		return retained
	}
	c.mu.Unlock()
	return false
}

func (c *clientConn) handleResetLocked(seg segment, tracer udpio.Tracer) {
	switch c.state {
	case clientStateHandshaking:
		if seg.flags&tcpFlagACK != 0 && seg.ack == c.localISN+1 {
			c.failStateLocked(wrapClosed("connection reset"))
		} else {
			recordDrop(tracer, &seg, "reset_handshake_mismatch")
		}
	case clientStateEstablished:
		switch c.window.checkReset(seg.seq, c.sequence.next) {
		case resetExact:
			c.failStateLocked(wrapClosed("connection reset"))
		case resetChallenge:
			_ = c.sendControlLocked(c.sndNext, c.sequence.next, tcpFlagACK, nil)
		case resetDrop:
			recordDrop(tracer, &seg, "reset_out_of_window")
		}
	}
}

func (c *clientConn) endHandshakeLocked(err error) {
	if err != nil && c.handshakeErr == nil {
		c.handshakeErr = err
	}
	if !c.handshakeEnded {
		c.handshakeEnded = true
		close(c.handshakeDone)
	}
}

func (c *clientConn) failStateLocked(err error) {
	if c.state == clientStateFailed || c.state == clientStateClosed {
		return
	}
	c.state = clientStateFailed
	c.endHandshakeLocked(err)
	c.queue.setError(err)
	recordState(c.tracerLoad(), "failed", err.Error(), traceEvent{Local: c.local.String(), Remote: c.remote.String()})
}

func (c *clientConn) failHandshake(err error) {
	c.mu.Lock()
	if c.state == clientStateInit || c.state == clientStateHandshaking {
		c.failStateLocked(err)
	}
	c.mu.Unlock()
}

func (c *clientConn) failPath(err error) {
	c.mu.Lock()
	if c.state == clientStateEstablished || c.state == clientStateInit || c.state == clientStateHandshaking {
		c.failStateLocked(err)
	}
	c.mu.Unlock()
}

func wrapClosed(reason string) error {
	return E.Cause(udpio.ErrStreamClosed, "faketcp: ", reason)
}

func wrapSendError(err error, operation string) error {
	return E.Cause(err, "faketcp: ", operation)
}

func (c *clientConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) > c.maxPayload {
		return 0, E.Cause(syscall.EMSGSIZE, "faketcp: payload of ", len(p), " bytes exceeds ", c.maxPayload)
	}
	if err := c.ensureEstablished(); err != nil {
		return 0, err
	}
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	c.mu.Lock()
	if c.state != clientStateEstablished {
		err := c.handshakeErr
		if err == nil {
			err = net.ErrClosed
		}
		c.mu.Unlock()
		return 0, err
	}
	flags := tcpFlagACK
	if len(p) > 0 {
		flags |= tcpFlagPSH
	}
	segments := c.sendSegments[:0]
	segments = append(segments, c.nextSegmentLocked(flags, c.sndNext, c.sequence.next, p, nil))
	c.mu.Unlock()
	sent, err := c.socket.sendFrames(segments)
	c.sendSegments = segments[:0]
	if sent > 0 {
		c.mu.Lock()
		c.sndNext += uint32(len(p))
		c.mu.Unlock()
	}
	if sent > 0 {
		recordSegment(c.tracerLoad(), "faketcp:segment_sent", &segments[0])
	}
	if err != nil {
		recordSendFailure(c.tracerLoad(), "write", err)
		return 0, err
	}
	if sent != 1 {
		err = E.New("faketcp: segment was not sent")
		recordSendFailure(c.tracerLoad(), "write", err)
		return 0, err
	}
	return len(p), nil
}

func (c *clientConn) WritePackets(packets []udpio.Packet) (int, error) {
	if len(packets) == 0 {
		return 0, nil
	}
	written := 0
	for written < len(packets) {
		pending := packets[written:]
		valid := 0
		var sizeErr error
		for valid < len(pending) {
			if len(pending[valid].Data) > c.maxPayload {
				sizeErr = E.Cause(syscall.EMSGSIZE, "faketcp: payload of ", len(pending[valid].Data), " bytes exceeds ", c.maxPayload)
				break
			}
			valid++
		}
		if valid == 0 {
			return written, sizeErr
		}
		if err := c.ensureEstablished(); err != nil {
			return written, err
		}
		c.sendMu.Lock()
		c.mu.Lock()
		if c.state != clientStateEstablished {
			err := c.handshakeErr
			if err == nil {
				err = net.ErrClosed
			}
			c.mu.Unlock()
			c.sendMu.Unlock()
			return written, err
		}
		segments := c.sendSegments[:0]
		nextSeq := c.sndNext
		ack := c.sequence.next
		for index := range valid {
			data := pending[index].Data
			flags := tcpFlagACK
			if len(data) > 0 {
				flags |= tcpFlagPSH
			}
			segments = append(segments, c.nextSegmentLocked(flags, nextSeq, ack, data, nil))
			nextSeq += uint32(len(data))
		}
		c.sendSegments = segments[:0]
		c.mu.Unlock()
		sent, sendErr := c.socket.sendFrames(segments)
		if sent > 0 {
			sentBytes := uint32(0)
			for index := range min(sent, len(segments)) {
				sentBytes += uint32(len(segments[index].payload))
				recordSegment(c.tracerLoad(), "faketcp:segment_sent", &segments[index])
			}
			c.mu.Lock()
			c.sndNext += sentBytes
			c.mu.Unlock()
		}
		c.sendMu.Unlock()
		written += sent
		if sendErr != nil {
			recordSendFailure(c.tracerLoad(), "write", sendErr)
			return written, sendErr
		}
		if sent != valid {
			sendErr = E.New("faketcp: sent ", sent, " of ", valid, " segments")
			recordSendFailure(c.tracerLoad(), "write", sendErr)
			return written, sendErr
		}
		if sizeErr != nil {
			return written, sizeErr
		}
	}
	return written, nil
}

func (c *clientConn) ReadFrom(p []byte) (int, net.Addr, error) {
	return c.queue.read(p)
}

func (c *clientConn) ReadPacket() (udpio.Packet, error) {
	return c.queue.readPacket()
}

func (c *clientConn) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		established := c.state == clientStateEstablished
		var fin segmentSpec
		if established {
			seq := c.sndNext
			ack := c.sequence.next
			c.sndNext++
			fin = c.nextSegmentLocked(tcpFlagFIN|tcpFlagACK, seq, ack, nil, nil)
		}
		c.state = clientStateClosed
		c.endHandshakeLocked(net.ErrClosed)
		recordState(c.tracerLoad(), "closed", "", traceEvent{Local: c.local.String(), Remote: c.remote.String()})
		c.mu.Unlock()
		if established {
			c.sendMu.Lock()
			if _, sendErr := c.socket.sendFrames([]segmentSpec{fin}); sendErr == nil {
				recordSegment(c.tracerLoad(), "faketcp:segment_sent", &fin)
			} else {
				recordSendFailure(c.tracerLoad(), "fin", sendErr)
			}
			c.sendMu.Unlock()
		}
		c.queue.setError(net.ErrClosed)
		c.socket.close()
		releaseSourcePort(c.local.Port())
	})
	return nil
}

func (c *clientConn) LocalAddr() net.Addr {
	return c.localAddr
}

func (c *clientConn) RemoteAddr() net.Addr {
	return c.remoteAddr
}

func (c *clientConn) SetDeadline(deadline time.Time) error {
	return c.queue.setDeadline(deadline)
}

func (c *clientConn) SetReadDeadline(deadline time.Time) error {
	return c.queue.setDeadline(deadline)
}

func (c *clientConn) SetWriteDeadline(time.Time) error {
	return nil
}

func (c *clientConn) SyscallConn() (syscall.RawConn, error) {
	return c.socket.syscallConn(), nil
}

func (c *clientConn) MaxPayload(net.Addr) int {
	return c.maxPayload
}

var (
	_ udpio.Conn           = (*clientConn)(nil)
	_ udpio.PayloadLimiter = (*clientConn)(nil)
)
