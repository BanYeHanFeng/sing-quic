//go:build linux

package faketcp

import (
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sagernet/sing-quic/udpx/udpio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

type streamKey struct {
	addr netip.Addr
	port uint16
}

type serverStream struct {
	key          streamKey
	remote       netip.AddrPort
	remoteAddr   *net.UDPAddr
	localIP      netip.Addr
	maxPayload   int
	mss          uint16
	offer        synOffer
	sendMu       sync.Mutex
	sendSegments []segmentSpec
	localISN     uint32
	sndNext      uint32
	recv         recvTracker
	send         sendTracker
	window       tcpWindow
	timer        *time.Timer
	peerISN      uint32
	established  bool
	closed       bool
	createdAt    time.Time
	lastSeen     time.Time
}

type synBucket struct {
	tokens float64
	last   time.Time
}

type Listener struct {
	socket4       *rawSocket
	socket6       *rawSocket
	port          uint16
	localAddr     *net.UDPAddr
	logger        logger.Logger
	queue         *packetQueue
	mu            sync.Mutex
	closed        bool
	ignoreReset   atomic.Bool
	admit         func(isn uint32, from netip.AddrPort) bool
	pathMTU       int
	listenAddr    netip.Addr
	bindInterface string
	routingMark   uint32
	mtuMu         sync.Mutex
	mtuCache      map[netip.Addr]int
	streams       map[streamKey]*serverStream
	halfOpen      map[streamKey]*serverStream
	synRates      map[netip.Addr]*synBucket
	closeOnce     sync.Once
	closeCh       chan struct{}
	tracers       map[streamKey]udpio.Tracer
	listenerTrace atomic.Pointer[tracerRef]
	traceStarted  bool
}

func (l *Listener) SetListenerTracer(tracer udpio.Tracer) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if tracer == nil {
		l.listenerTrace.Store(nil)
		return
	}
	l.listenerTrace.Store(&tracerRef{tracer: tracer})
	if !l.traceStarted {
		l.traceStarted = true
		address := ""
		if l.localAddr != nil {
			address = l.localAddr.String()
		}
		tracer.Record("faketcp:listener_started", traceEvent{
			Address: address,
			Port:    l.port,
			PathMTU: l.pathMTU,
		})
	}
}

func (l *Listener) SetRemoteTracer(remote net.Addr, tracer udpio.Tracer) {
	addrPort, loaded := AddrPortFromUDPAddr(remote)
	if !loaded {
		return
	}
	key := streamKey{addr: addrPort.Addr().Unmap().WithZone(""), port: addrPort.Port()}
	l.mu.Lock()
	if tracer == nil {
		delete(l.tracers, key)
	} else {
		l.tracers[key] = tracer
	}
	l.mu.Unlock()
}

func (l *Listener) listenerTracer() udpio.Tracer {
	ref := l.listenerTrace.Load()
	if ref == nil {
		return nil
	}
	return ref.tracer
}

func (l *Listener) tracerForLocked(key streamKey) udpio.Tracer {
	if tracer, loaded := l.tracers[key]; loaded && tracer != nil {
		return tracer
	}
	return l.listenerTracer()
}

func Listen(options ListenOptions) (net.PacketConn, error) {
	if options.Port == 0 {
		return nil, E.New("faketcp: missing listen port")
	}
	log := newLogger(options.Logger)
	listenAddr := options.ListenAddr.Unmap()
	specific := listenAddr.IsValid() && !listenAddr.IsUnspecified()
	var families []bool
	dualStack := false
	switch {
	case specific:
		families = []bool{listenAddr.Is6()}
	case listenAddr.Is4():
		families = []bool{false}
	default:
		families = []bool{false, true}
		dualStack = true
	}
	specificListenAddr := netip.Addr{}
	if specific {
		specificListenAddr = listenAddr
	}
	listener := &Listener{
		port:          options.Port,
		logger:        log,
		queue:         newPacketQueue(listenerQueueLimit),
		admit:         options.Admit,
		pathMTU:       options.PathMTU,
		listenAddr:    specificListenAddr,
		bindInterface: options.BindInterface,
		routingMark:   options.RoutingMark,
		mtuCache:      make(map[netip.Addr]int),
		streams:       make(map[streamKey]*serverStream),
		halfOpen:      make(map[streamKey]*serverStream),
		synRates:      make(map[netip.Addr]*synBucket),
		closeCh:       make(chan struct{}),
		tracers:       make(map[streamKey]udpio.Tracer),
	}
	var firstErr error
	for _, ipv6 := range families {
		bindAddr := netip.Addr{}
		filter := bpfFilter{ipv6: ipv6, dstPort: options.Port}
		if specific {
			bindAddr = listenAddr
			filter.dstIP = listenAddr
		}
		socket, err := newRawSocket(bindAddr, options.BindInterface, options.RoutingMark, filter, rawBatchSize)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			if !dualStack {
				return nil, err
			}
			log.Debug("faketcp: open raw socket for family ipv6=", ipv6, ": ", err)
			continue
		}
		if ipv6 {
			listener.socket6 = socket
		} else {
			listener.socket4 = socket
		}
	}
	if listener.socket4 == nil && listener.socket6 == nil {
		return nil, firstErr
	}
	listener.localAddr = listener.buildLocalAddr(listenAddr)
	for _, socket := range []*rawSocket{listener.socket4, listener.socket6} {
		if socket != nil {
			socket.start(func(data []byte, owner *rawBuffer, arrivalIndex uint32, now time.Time) bool {
				return listener.handleRawPacket(data, owner, arrivalIndex, now)
			}, listener.handleSocketError)
		}
	}
	go listener.sweepLoop()
	return listener, nil
}

func (l *Listener) buildLocalAddr(listenAddr netip.Addr) *net.UDPAddr {
	if listenAddr.IsValid() && !listenAddr.IsUnspecified() {
		return &net.UDPAddr{IP: listenAddr.AsSlice(), Port: int(l.port)}
	}
	if l.socket4 != nil && l.socket6 == nil {
		return &net.UDPAddr{IP: net.IPv4zero.To4(), Port: int(l.port)}
	}
	if listenAddr.Is4() {
		return &net.UDPAddr{IP: net.IPv4zero.To4(), Port: int(l.port)}
	}
	return &net.UDPAddr{IP: net.IPv6zero, Port: int(l.port)}
}

func (l *Listener) pathMTUFor(addr netip.Addr) int {
	if l.pathMTU > 0 {
		return clampPathMTU(addr, l.pathMTU)
	}
	key := addr.Unmap().WithZone("")
	l.mtuMu.Lock()
	if pathMTU, loaded := l.mtuCache[key]; loaded {
		l.mtuMu.Unlock()
		return pathMTU
	}
	l.mtuMu.Unlock()
	pathMTU := clampPathMTU(addr, queryPathMTU(l.listenAddr, addr, l.bindInterface, l.routingMark))
	l.mtuMu.Lock()
	if len(l.mtuCache) >= 1024 {
		clear(l.mtuCache)
	}
	l.mtuCache[key] = pathMTU
	l.mtuMu.Unlock()
	return pathMTU
}

func (l *Listener) MaxPayload(remote net.Addr) int {
	addrPort, loaded := AddrPortFromUDPAddr(remote)
	if !loaded {
		return maxSegmentPayloadFor(netip.IPv4Unspecified()) - frameHeaderLen
	}
	key := streamKey{addr: addrPort.Addr().Unmap().WithZone(""), port: addrPort.Port()}
	l.mu.Lock()
	stream, found := l.streams[key]
	if !found {
		stream, found = l.halfOpen[key]
	}
	l.mu.Unlock()
	if found && stream.maxPayload > 0 {
		return max(0, stream.maxPayload-frameHeaderLen)
	}
	return segmentPayloadLimit(addrPort.Addr(), l.pathMTUFor(addrPort.Addr())) - frameHeaderLen
}

func (l *Listener) handleSocketError(err error) {
	l.logger.Debug("faketcp: raw socket read failed: ", err)
	l.queue.setError(err)
	go l.Close()
}

func (l *Listener) sweepLoop() {
	ticker := time.NewTicker(sweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-l.closeCh:
			return
		case now := <-ticker.C:
			l.sweep(now)
		}
	}
}

func (l *Listener) sweep(now time.Time) {
	l.mu.Lock()
	for key, stream := range l.halfOpen {
		if now.Sub(stream.createdAt) >= streamHandshakeTimeout {
			stream.closed = true
			l.stopStreamTimerLocked(stream)
			delete(l.halfOpen, key)
			recordStreamEvent(l.tracerForLocked(key), "faketcp:stream_closed", stream, "half_open", "handshake_timeout")
			delete(l.tracers, key)
		}
	}
	for key, stream := range l.streams {
		if now.Sub(stream.lastSeen) >= streamIdleTimeout {
			stream.closed = true
			l.stopStreamTimerLocked(stream)
			l.sendFinLocked(stream)
			delete(l.streams, key)
			recordStreamEvent(l.tracerForLocked(key), "faketcp:stream_closed", stream, "established", "idle_timeout")
		}
	}
	for addr, bucket := range l.synRates {
		if now.Sub(bucket.last) > time.Minute {
			delete(l.synRates, addr)
		}
	}
	l.mu.Unlock()
}

func (l *Listener) allowSynLocked(addr netip.Addr, now time.Time) bool {
	bucket, loaded := l.synRates[addr]
	if !loaded {
		if len(l.synRates) >= 65536 {
			return false
		}
		bucket = &synBucket{tokens: synBurstSize, last: now}
		l.synRates[addr] = bucket
	}
	elapsed := now.Sub(bucket.last).Seconds()
	if elapsed > 0 {
		bucket.tokens = min(float64(synBurstSize), bucket.tokens+elapsed*synRatePerSecond)
		bucket.last = now
	}
	if bucket.tokens < 1 {
		return false
	}
	bucket.tokens--
	return true
}

func (l *Listener) handleRawPacket(data []byte, owner *rawBuffer, arrivalIndex uint32, now time.Time) bool {
	seg, ok := parseSegment(data)
	if !ok {
		recordMalformed(l.listenerTracer(), len(data))
		return false
	}
	if seg.dst.Port() != l.port {
		recordDrop(l.listenerTracer(), &seg, "wrong_port")
		return false
	}
	if arrivalIndex != 0 && seg.src.Addr().IsLinkLocalUnicast() {
		seg.src = netip.AddrPortFrom(
			seg.src.Addr().WithZone(strconv.FormatUint(uint64(arrivalIndex), 10)),
			seg.src.Port(),
		)
	}
	l.mu.Lock()
	retained := l.handleSegmentLocked(seg, owner, now)
	l.mu.Unlock()
	return retained
}

func (l *Listener) handleSegmentLocked(seg segment, owner *rawBuffer, now time.Time) bool {
	if l.closed {
		recordDrop(l.listenerTracer(), &seg, "closed")
		return false
	}
	key := streamKey{addr: seg.src.Addr().Unmap().WithZone(""), port: seg.src.Port()}
	tracer := l.tracerForLocked(key)
	if tracer != nil {
		tracer.Record("faketcp:segment_received", eventOfSegment(&seg))
	}
	if seg.flags&tcpFlagSYN != 0 && seg.flags&tcpFlagACK == 0 {
		l.handleSynLocked(key, seg, now, tracer)
		return false
	}
	stream, loaded := l.streams[key]
	if !loaded {
		stream, loaded = l.halfOpen[key]
		if !loaded {
			recordDrop(tracer, &seg, "unknown_stream")
			return false
		}
	}
	if seg.flags&tcpFlagRST != 0 {
		if l.ignoreReset.Load() {
			recordDrop(tracer, &seg, "reset_ignored")
		} else {
			l.handleResetLocked(key, stream, seg, tracer)
		}
		return false
	}
	stream.lastSeen = now
	stream.window.observeTimestamp(seg)
	if !stream.established {
		if seg.flags&tcpFlagACK == 0 || seg.ack != stream.localISN+1 {
			recordDrop(tracer, &seg, "handshake_ack_mismatch")
			return false
		}
		delete(l.halfOpen, key)
		l.streams[key] = stream
		stream.established = true
		recordStreamEvent(tracer, "faketcp:stream_established", stream, "established", "")
	}
	if seg.flags&tcpFlagACK != 0 && stream.send.ack(seg.ack, now) {
		if segment, loaded := stream.send.fastRetransmit(now); loaded {
			l.retransmitLocked(stream, segment)
		}
	}
	hasData := len(seg.payload) > 0
	if hasData {
		stream.window.arrived(len(seg.payload))
	}
	fin := seg.flags&tcpFlagFIN != 0
	immediateAck := stream.recv.accept(seg.seq, len(seg.payload), fin) || fin
	retained := false
	if hasData {
		retained = l.queue.pushPayload(seg.payload, owner, stream.remoteAddr, tracer, &seg)
	}
	if immediateAck {
		if err := l.sendAckLocked(stream); err != nil {
			recordSendFailure(tracer, "ack", err)
		}
	} else if hasData && stream.recv.ackAt.IsZero() {
		stream.recv.ackAt = now.Add(delayedAckTimeout)
	}
	if fin {
		stream.closed = true
		delete(l.streams, key)
		delete(l.halfOpen, key)
		recordStreamEvent(tracer, "faketcp:stream_closed", stream, "established", "fin")
		l.stopStreamTimerLocked(stream)
		return retained
	}
	l.armStreamTimerLocked(stream)
	return retained
}

func (l *Listener) handleResetLocked(key streamKey, stream *serverStream, seg segment, tracer udpio.Tracer) {
	if !stream.established {
		if seg.seq != stream.recv.next {
			recordDrop(tracer, &seg, "reset_handshake_mismatch")
			return
		}
		stream.closed = true
		l.stopStreamTimerLocked(stream)
		delete(l.streams, key)
		delete(l.halfOpen, key)
		recordStreamEvent(tracer, "faketcp:stream_closed", stream, "half_open", "reset")
		return
	}
	switch stream.window.checkReset(seg.seq, stream.recv.next) {
	case resetExact:
		stream.closed = true
		l.stopStreamTimerLocked(stream)
		delete(l.streams, key)
		delete(l.halfOpen, key)
		recordStreamEvent(tracer, "faketcp:stream_closed", stream, "established", "reset")
	case resetChallenge:
		l.sendChallengeAckLocked(stream)
	case resetDrop:
		recordDrop(tracer, &seg, "reset_out_of_window")
	}
}

func (l *Listener) handleSynLocked(key streamKey, seg segment, now time.Time, tracer udpio.Tracer) {
	stream, loaded := l.streams[key]
	if !loaded {
		stream, loaded = l.halfOpen[key]
	}
	if loaded {
		if stream.established {
			if stream.window.inReceiveWindow(seg.seq, stream.recv.next) {
				l.sendChallengeAckLocked(stream)
			} else {
				recordDrop(tracer, &seg, "syn_out_of_window")
			}
			return
		}
		if seg.seq+1 == stream.peerISN {
			stream.lastSeen = now
			l.sendSynAckLocked(stream)
		} else {
			recordDrop(tracer, &seg, "syn_isn_mismatch")
		}
		return
	}
	if l.admit != nil && !l.admit(seg.seq, seg.src) {
		recordDrop(tracer, &seg, "syn_not_admitted")
		return
	}
	if !l.allowSynLocked(seg.src.Addr().Unmap().WithZone(""), now) {
		recordDrop(tracer, &seg, "syn_rate_limited")
		return
	}
	if len(l.halfOpen) >= maxHalfOpenStreams {
		recordDrop(tracer, &seg, "half_open_limit")
		return
	}
	if len(l.halfOpen)+len(l.streams) >= maxConcurrentStreams {
		recordDrop(tracer, &seg, "stream_limit")
		return
	}
	remote := netip.AddrPortFrom(seg.src.Addr().Unmap(), seg.src.Port())
	offer := parseSynOptions(seg.options)
	localISN := randomUint32()
	pathMTU := l.pathMTUFor(remote.Addr())
	mss := uint16(segmentMSS(remote.Addr(), pathMTU))
	window := newTCPWindow(linuxStackProfile, localISN, mss)
	window.negotiate(offer)
	maxPayload := payloadLimitFor(remote.Addr(), pathMTU, offer.mss, offer.ts)
	stream = &serverStream{
		key:        key,
		remote:     remote,
		remoteAddr: HostUDPAddr(remote),
		localIP:    seg.dst.Addr().Unmap().WithZone(""),
		maxPayload: maxPayload,
		mss:        mss,
		offer:      offer,
		localISN:   localISN,
		peerISN:    seg.seq + 1,
		window:     window,
		createdAt:  now,
		lastSeen:   now,
	}
	stream.sndNext = stream.localISN + 1
	stream.recv.reset(seg.seq + 1)
	stream.send.reset(stream.sndNext)
	l.halfOpen[key] = stream
	recordStreamEvent(tracer, "faketcp:stream_created", stream, "half_open", "")
	l.sendSynAckLocked(stream)
}

func (l *Listener) socketFor(addr netip.Addr) *rawSocket {
	if addr.Unmap().Is4() {
		return l.socket4
	}
	return l.socket6
}

func (l *Listener) sendSegmentLocked(stream *serverStream, seq, ack uint32, flags uint8, options []byte, payload []byte) error {
	socket := l.socketFor(stream.remote.Addr())
	if socket == nil {
		return E.New("faketcp: no raw socket for ", stream.remote.Addr())
	}
	var segments [1]segmentSpec
	segments[0] = segmentSpec{
		src:     netip.AddrPortFrom(stream.localIP, l.port),
		dst:     stream.remote,
		seq:     seq,
		ack:     ack,
		flags:   flags,
		header:  stream.window.nextHeader(flags, options),
		payload: payload,
	}
	sent, err := socket.sendFrames(segments[:])
	if err != nil {
		recordSendFailure(l.tracerForLocked(stream.key), "control", err)
		return err
	}
	if sent != 1 {
		err = E.New("faketcp: segment was not sent")
		recordSendFailure(l.tracerForLocked(stream.key), "control", err)
		return err
	}
	recordSegment(l.tracerForLocked(stream.key), "faketcp:segment_sent", &segments[0])
	return nil
}

func (l *Listener) sendFinLocked(stream *serverStream) {
	_ = l.sendSegmentLocked(stream, stream.sndNext, stream.recv.next, tcpFlagFIN|tcpFlagACK, nil, nil)
}

func (l *Listener) sendSynAckLocked(stream *serverStream) {
	err := l.sendSegmentLocked(stream, stream.localISN, stream.peerISN, tcpFlagSYN|tcpFlagACK, serverSynOptions(stream.mss, stream.offer, currentTimestamp()), nil)
	if err != nil {
		l.logger.Debug("faketcp: send SYN-ACK to ", stream.remote, ": ", err)
		stream.closed = true
		delete(l.halfOpen, stream.key)
		recordStreamEvent(l.tracerForLocked(stream.key), "faketcp:stream_closed", stream, "half_open", "send_syn_ack_failed")
	}
}

func (l *Listener) sendChallengeAckLocked(stream *serverStream) {
	if err := l.sendAckLocked(stream); err != nil {
		l.logger.Debug("faketcp: send challenge ACK to ", stream.remote, ": ", err)
	}
}

func (l *Listener) WriteTo(p []byte, addr net.Addr) (int, error) {
	remote, ok := AddrPortFromUDPAddr(addr)
	if !ok {
		return 0, E.New("faketcp: unsupported address ", addr)
	}
	packets := [1]udpio.Packet{{Data: p, Addr: addr}}
	written, err := l.writeBatch(remote, packets[:])
	if err != nil {
		return 0, err
	}
	if written != 1 {
		return 0, E.New("faketcp: segment was not sent")
	}
	return len(p), nil
}

func (l *Listener) WritePackets(packets []udpio.Packet) (int, error) {
	written := 0
	for start := 0; start < len(packets); {
		remote, ok := AddrPortFromUDPAddr(packets[start].Addr)
		if !ok {
			return written, E.New("faketcp: unsupported address ", packets[start].Addr)
		}
		end := start + 1
		for end < len(packets) {
			next, valid := AddrPortFromUDPAddr(packets[end].Addr)
			if !valid || !sameAddrPort(next, remote) {
				break
			}
			end++
		}
		count, err := l.writeBatch(remote, packets[start:end])
		written += count
		if err != nil {
			return written, err
		}
		start = end
	}
	return written, nil
}

func (l *Listener) writeBatch(remote netip.AddrPort, packets []udpio.Packet) (int, error) {
	key := streamKey{addr: remote.Addr().Unmap().WithZone(""), port: remote.Port()}
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return 0, net.ErrClosed
	}
	stream, loaded := l.streams[key]
	if !loaded {
		l.mu.Unlock()
		return 0, E.Cause(udpio.ErrStreamClosed, "faketcp: no stream for ", remote)
	}
	maxPayload := stream.maxPayload
	l.mu.Unlock()
	valid := 0
	var sizeErr error
	for valid < len(packets) {
		if len(packets[valid].Data) > maxPayload-frameHeaderLen {
			sizeErr = E.Cause(syscall.EMSGSIZE, "faketcp: payload of ", len(packets[valid].Data), " bytes exceeds ", maxPayload-frameHeaderLen)
			break
		}
		valid++
	}
	if valid == 0 {
		return 0, sizeErr
	}
	socket := l.socketFor(remote.Addr())
	if socket == nil {
		return 0, E.New("faketcp: no raw socket for ", remote.Addr())
	}
	stream.sendMu.Lock()
	defer stream.sendMu.Unlock()
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return 0, net.ErrClosed
	}
	if stream.closed {
		l.mu.Unlock()
		return 0, E.Cause(udpio.ErrStreamClosed, "faketcp: stream closed for ", remote)
	}
	tracer := l.tracerForLocked(key)
	arenaSize := 0
	for index := range valid {
		arenaSize += frameHeaderLen + len(packets[index].Data)
	}
	arena := make([]byte, 0, arenaSize)
	segments := stream.sendSegments[:0]
	src := netip.AddrPortFrom(stream.localIP, l.port)
	nextSeq := stream.sndNext
	ack := stream.recv.next
	for index := range valid {
		start := len(arena)
		arena = appendFrame(arena, packets[index].Data)
		flags := tcpFlagACK
		if index == valid-1 && len(packets[index].Data) > 0 {
			flags |= tcpFlagPSH
		}
		segments = append(segments, segmentSpec{
			src:     src,
			dst:     remote,
			seq:     nextSeq,
			ack:     ack,
			flags:   flags,
			header:  stream.window.nextHeader(flags, nil),
			payload: arena[start:],
		})
		nextSeq += uint32(frameHeaderLen + len(packets[index].Data))
	}
	stream.lastSeen = time.Now()
	stream.sendSegments = segments[:0]
	l.mu.Unlock()
	sent, err := socket.sendFrames(segments)
	if sent > 0 {
		now := time.Now()
		sentBytes := uint32(0)
		l.mu.Lock()
		for index := range min(sent, len(segments)) {
			sentBytes += uint32(len(segments[index].payload))
			if !l.closed && !stream.closed {
				segment := &segments[index]
				stream.send.record(segment.seq, segment.flags, segment.payload, uint32(len(segment.payload)), now)
			}
		}
		if !l.closed {
			stream.sndNext += sentBytes
			l.armStreamTimerLocked(stream)
		}
		l.mu.Unlock()
		for index := range min(sent, len(segments)) {
			recordSegment(tracer, "faketcp:segment_sent", &segments[index])
		}
	}
	if err != nil {
		recordSendFailure(tracer, "write", err)
		return sent, err
	}
	if sent != valid {
		err = E.New("faketcp: sent ", sent, " of ", valid, " segments")
		recordSendFailure(tracer, "write", err)
		return sent, err
	}
	if sizeErr != nil {
		return sent, sizeErr
	}
	return sent, nil
}

func (l *Listener) sendAckLocked(stream *serverStream) error {
	stream.recv.pending = 0
	stream.recv.ackAt = time.Time{}
	return l.sendSegmentLocked(stream, stream.sndNext, stream.recv.next, tcpFlagACK, nil, nil)
}

func (l *Listener) stopStreamTimerLocked(stream *serverStream) {
	if stream.timer != nil {
		stream.timer.Stop()
	}
}

func (l *Listener) armStreamTimerLocked(stream *serverStream) {
	deadline := stream.recv.ackAt
	if sendDeadline := stream.send.deadline(); !sendDeadline.IsZero() && (deadline.IsZero() || sendDeadline.Before(deadline)) {
		deadline = sendDeadline
	}
	if deadline.IsZero() {
		l.stopStreamTimerLocked(stream)
		return
	}
	wait := time.Until(deadline)
	if wait < 0 {
		wait = 0
	}
	if stream.timer == nil {
		key := stream.key
		stream.timer = time.AfterFunc(wait, func() { l.streamTimer(key) })
	} else {
		stream.timer.Reset(wait)
	}
}

func (l *Listener) streamTimer(key streamKey) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	stream, loaded := l.streams[key]
	if !loaded || stream.closed {
		return
	}
	if !stream.recv.ackAt.IsZero() && !now.Before(stream.recv.ackAt) {
		if err := l.sendAckLocked(stream); err != nil {
			recordSendFailure(l.tracerForLocked(key), "ack", err)
		}
	}
	for {
		segment, loaded, abandoned := stream.send.due(now)
		if abandoned {
			continue
		}
		if !loaded {
			break
		}
		l.retransmitLocked(stream, segment)
		break
	}
	l.armStreamTimerLocked(stream)
}

func (l *Listener) retransmitLocked(stream *serverStream, segment unackedSegment) {
	socket := l.socketFor(stream.remote.Addr())
	if socket == nil {
		recordSendFailure(l.tracerForLocked(stream.key), "retransmit", E.New("faketcp: no raw socket for ", stream.remote.Addr()))
		return
	}
	spec := segmentSpec{
		src:     netip.AddrPortFrom(stream.localIP, l.port),
		dst:     stream.remote,
		seq:     segment.seq,
		ack:     stream.recv.next,
		flags:   segment.flags,
		header:  stream.window.nextHeader(segment.flags, nil),
		payload: segment.payload,
	}
	sent, err := socket.sendFrames([]segmentSpec{spec})
	if err != nil {
		recordSendFailure(l.tracerForLocked(stream.key), "retransmit", err)
		return
	}
	if sent != 1 {
		recordSendFailure(l.tracerForLocked(stream.key), "retransmit", E.New("faketcp: segment was not sent"))
		return
	}
	recordSegment(l.tracerForLocked(stream.key), "faketcp:segment_retransmitted", &spec)
}

func (l *Listener) ReadFrom(p []byte) (int, net.Addr, error) {
	return l.queue.read(p)
}

func (l *Listener) ReadPacket() (udpio.Packet, error) {
	return l.queue.readPacket()
}

func (l *Listener) Close() error {
	l.closeOnce.Do(func() {
		l.mu.Lock()
		l.closed = true
		for _, stream := range l.streams {
			stream.closed = true
			l.stopStreamTimerLocked(stream)
		}
		for _, stream := range l.halfOpen {
			stream.closed = true
			l.stopStreamTimerLocked(stream)
		}
		l.streams = make(map[streamKey]*serverStream)
		l.halfOpen = make(map[streamKey]*serverStream)
		l.tracers = make(map[streamKey]udpio.Tracer)
		address := ""
		if l.localAddr != nil {
			address = l.localAddr.String()
		}
		if tracer := l.listenerTracer(); tracer != nil {
			tracer.Record("faketcp:listener_closed", traceEvent{Address: address, Port: l.port})
		}
		l.mu.Unlock()
		close(l.closeCh)
		l.queue.setError(net.ErrClosed)
		if l.socket4 != nil {
			l.socket4.close()
		}
		if l.socket6 != nil {
			l.socket6.close()
		}
	})
	return nil
}

func (l *Listener) LocalAddr() net.Addr {
	return l.localAddr
}

func (l *Listener) SetDeadline(deadline time.Time) error {
	return l.queue.setDeadline(deadline)
}

func (l *Listener) SetReadDeadline(deadline time.Time) error {
	return l.queue.setDeadline(deadline)
}

func (l *Listener) SetWriteDeadline(time.Time) error {
	return nil
}

func (l *Listener) SyscallConn() (syscall.RawConn, error) {
	if l.socket6 != nil && l.socket4 == nil {
		return l.socket6.syscallConn(), nil
	}
	if l.socket4 != nil {
		return l.socket4.syscallConn(), nil
	}
	return nil, net.ErrClosed
}

var (
	_ udpio.Conn           = (*Listener)(nil)
	_ udpio.PayloadLimiter = (*Listener)(nil)
)
