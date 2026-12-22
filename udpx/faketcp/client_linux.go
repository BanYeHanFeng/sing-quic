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
	maxPayload       atomic.Int64
	mss              uint16
	mu               sync.Mutex
	sendMu           sync.Mutex
	state            clientState
	localISN         uint32
	sndNext          uint32
	recv             recvTracker
	send             sendTracker
	window           tcpWindow
	timer            *time.Timer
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
		mss:              mss,
		handshakeDone:    make(chan struct{}),
		sendSegments:     make([]segmentSpec, 0, 32),
	}
	conn.maxPayload.Store(int64(maxPayload))
	socket.start(func(data []byte, owner *rawBuffer, _ uint32, _ time.Time) bool {
		return conn.handleRawPacket(data, owner, 0)
	}, func(err error) {
		conn.failPath(wrapSendError(err, "receive"))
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
		c.recv.reset(0)
		c.send.reset(c.sndNext)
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
			MaxPayload: int(c.maxPayload.Load()),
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
	interval := synRetransmitFirst
	timer := time.NewTimer(interval)
	defer timer.Stop()
	retries := 0
	for {
		select {
		case <-done:
			return
		case <-c.ctx.Done():
			c.failHandshake(context.Cause(c.ctx))
			return
		case <-timer.C:
			if !time.Now().Before(deadline) || retries >= synRetransmitCount {
				c.failHandshake(E.New("faketcp: handshake timeout"))
				return
			}
			retries++
			if err := sendSyn(); err != nil {
				recordSendFailure(c.tracerLoad(), "syn", err)
				c.failHandshake(wrapSendError(err, "send SYN"))
				return
			}
			interval = min(interval*2, synRetransmitMax)
			timer.Reset(interval)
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
		header:  c.window.nextHeader(flags, options),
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
		offer := parseSynOptions(seg.options)
		c.window.negotiate(offer)
		c.recv.reset(seg.seq + 1)
		c.send.reset(c.sndNext)
		c.maxPayload.Store(int64(payloadLimitFor(c.remote.Addr(), c.pathMTU, offer.mss, offer.ts)))
		c.state = clientStateEstablished
		c.endHandshakeLocked(nil)
		recordState(tracer, "established", "", traceEvent{Local: c.local.String(), Remote: c.remote.String()})
		if err := c.sendControlLocked(c.sndNext, c.recv.next, tcpFlagACK, nil); err != nil {
			c.failStateLocked(wrapSendError(err, "send ACK"))
		}
		c.mu.Unlock()
		return false
	case clientStateEstablished:
		if seg.flags&tcpFlagSYN != 0 {
			if c.window.inReceiveWindow(seg.seq, c.recv.next) {
				_ = c.sendAckLocked()
			} else {
				recordDrop(tracer, &seg, "syn_out_of_window")
			}
			c.mu.Unlock()
			return false
		}
		c.window.observeTimestamp(seg)
		now := time.Now()
		fin := seg.flags&tcpFlagFIN != 0
		if seg.flags&tcpFlagACK != 0 && c.send.ack(seg.ack, now) {
			if segment, loaded := c.send.fastRetransmit(now); loaded {
				c.retransmitLocked(segment, now)
			}
		}
		var payload []byte
		if len(seg.payload) > 0 {
			c.window.arrived(len(seg.payload))
			if owner != nil {
				payload = seg.payload
			} else {
				payload = append([]byte(nil), seg.payload...)
			}
		}
		immediateAck := c.recv.accept(seg.seq, len(seg.payload), fin) || fin
		if immediateAck {
			if err := c.sendAckLocked(); err != nil {
				c.failStateLocked(wrapSendError(err, "send ACK"))
			}
		} else if len(seg.payload) > 0 && c.recv.ackAt.IsZero() {
			c.recv.ackAt = now.Add(delayedAckTimeout)
		}
		c.armTimerLocked()
		c.mu.Unlock()
		retained := false
		if payload != nil {
			retained = c.queue.pushPayload(payload, owner, c.remoteAddr, tracer, &seg)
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
		switch c.window.checkReset(seg.seq, c.recv.next) {
		case resetExact:
			c.failStateLocked(wrapClosed("connection reset"))
		case resetChallenge:
			_ = c.sendAckLocked()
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
	if c.timer != nil {
		c.timer.Stop()
	}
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
	maxPayload := int(c.maxPayload.Load())
	if len(p) > maxPayload-frameHeaderLen {
		return 0, E.Cause(syscall.EMSGSIZE, "faketcp: payload of ", len(p), " bytes exceeds ", maxPayload-frameHeaderLen)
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
	seq := c.sndNext
	frame := appendFrame(make([]byte, 0, frameHeaderLen+len(p)), p)
	segments := c.sendSegments[:0]
	segments = append(segments, c.nextSegmentLocked(flags, seq, c.recv.next, frame, nil))
	c.mu.Unlock()
	sent, err := c.socket.sendFrames(segments)
	c.sendSegments = segments[:0]
	if sent > 0 {
		c.mu.Lock()
		c.sndNext += uint32(len(frame))
		c.send.record(seq, flags, frame, uint32(len(frame)), time.Now())
		c.armTimerLocked()
		c.mu.Unlock()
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
		maxPayload := int(c.maxPayload.Load())
		valid := 0
		var sizeErr error
		for valid < len(pending) {
			if len(pending[valid].Data) > maxPayload-frameHeaderLen {
				sizeErr = E.Cause(syscall.EMSGSIZE, "faketcp: payload of ", len(pending[valid].Data), " bytes exceeds ", maxPayload-frameHeaderLen)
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
		arenaSize := 0
		for index := range valid {
			arenaSize += frameHeaderLen + len(pending[index].Data)
		}
		arena := make([]byte, 0, arenaSize)
		segments := c.sendSegments[:0]
		nextSeq := c.sndNext
		ack := c.recv.next
		for index := range valid {
			start := len(arena)
			arena = appendFrame(arena, pending[index].Data)
			flags := tcpFlagACK
			if index == valid-1 && len(pending[index].Data) > 0 {
				flags |= tcpFlagPSH
			}
			segments = append(segments, c.nextSegmentLocked(flags, nextSeq, ack, arena[start:], nil))
			nextSeq += uint32(frameHeaderLen + len(pending[index].Data))
		}
		c.sendSegments = segments[:0]
		c.mu.Unlock()
		sent, sendErr := c.socket.sendFrames(segments)
		if sent > 0 {
			now := time.Now()
			sentBytes := uint32(0)
			c.mu.Lock()
			for index := range min(sent, len(segments)) {
				segment := &segments[index]
				sentBytes += uint32(len(segment.payload))
				c.send.record(segment.seq, segment.flags, segment.payload, uint32(len(segment.payload)), now)
			}
			c.sndNext += sentBytes
			c.armTimerLocked()
			c.mu.Unlock()
			for index := range min(sent, len(segments)) {
				recordSegment(c.tracerLoad(), "faketcp:segment_sent", &segments[index])
			}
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
			ack := c.recv.next
			c.sndNext++
			fin = c.nextSegmentLocked(tcpFlagFIN|tcpFlagACK, seq, ack, nil, nil)
		}
		if c.timer != nil {
			c.timer.Stop()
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
	return max(0, int(c.maxPayload.Load())-frameHeaderLen)
}

func (c *clientConn) sendAckLocked() error {
	c.recv.pending = 0
	c.recv.ackAt = time.Time{}
	return c.sendControlLocked(c.sndNext, c.recv.next, tcpFlagACK, nil)
}

func (c *clientConn) armTimerLocked() {
	if c.socket == nil || c.state != clientStateEstablished {
		return
	}
	deadline := c.recv.ackAt
	if sendDeadline := c.send.deadline(); !sendDeadline.IsZero() && (deadline.IsZero() || sendDeadline.Before(deadline)) {
		deadline = sendDeadline
	}
	if deadline.IsZero() {
		if c.timer != nil {
			c.timer.Stop()
		}
		return
	}
	wait := time.Until(deadline)
	if wait < 0 {
		wait = 0
	}
	if c.timer == nil {
		c.timer = time.AfterFunc(wait, c.onTimer)
	} else {
		c.timer.Reset(wait)
	}
}

func (c *clientConn) retransmitLocked(segment unackedSegment, now time.Time) {
	spec := c.nextSegmentLocked(segment.flags, segment.seq, c.recv.next, segment.payload, nil)
	sent, err := c.socket.sendFrames([]segmentSpec{spec})
	if err != nil {
		recordSendFailure(c.tracerLoad(), "retransmit", err)
		c.failStateLocked(wrapSendError(err, "retransmit"))
		return
	}
	if sent != 1 {
		err = E.New("faketcp: segment was not sent")
		recordSendFailure(c.tracerLoad(), "retransmit", err)
		c.failStateLocked(wrapSendError(err, "retransmit"))
		return
	}
	recordSegment(c.tracerLoad(), "faketcp:segment_retransmitted", &spec)
}

func (c *clientConn) onTimer() {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != clientStateEstablished {
		return
	}
	if !c.recv.ackAt.IsZero() && !now.Before(c.recv.ackAt) {
		if err := c.sendAckLocked(); err != nil {
			c.failStateLocked(wrapSendError(err, "send ACK"))
			return
		}
	}
	for {
		segment, loaded, abandoned := c.send.due(now)
		if abandoned {
			continue
		}
		if !loaded {
			break
		}
		c.retransmitLocked(segment, now)
		if c.state != clientStateEstablished {
			return
		}
		break
	}
	c.armTimerLocked()
}

var (
	_ udpio.Conn           = (*clientConn)(nil)
	_ udpio.PayloadLimiter = (*clientConn)(nil)
)
