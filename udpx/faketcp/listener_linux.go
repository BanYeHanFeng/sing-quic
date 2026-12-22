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
	sequence     sequenceState
	window       tcpWindow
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
			})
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
		return maxSegmentPayloadFor(netip.IPv4Unspecified())
	}
	return segmentPayloadLimit(addrPort.Addr(), l.pathMTUFor(addrPort.Addr()))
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
			delete(l.halfOpen, key)
		}
	}
	for key, stream := range l.streams {
		if now.Sub(stream.lastSeen) >= streamIdleTimeout {
			stream.closed = true
			l.sendFinLocked(stream)
			delete(l.streams, key)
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
		return false
	}
	if seg.dst.Port() != l.port {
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
		return false
	}
	key := streamKey{addr: seg.src.Addr().Unmap().WithZone(""), port: seg.src.Port()}
	if seg.flags&tcpFlagSYN != 0 && seg.flags&tcpFlagACK == 0 {
		l.handleSynLocked(key, seg, now)
		return false
	}
	stream, loaded := l.streams[key]
	if !loaded {
		stream, loaded = l.halfOpen[key]
		if !loaded {
			return false
		}
	}
	if seg.flags&tcpFlagRST != 0 {
		if !l.ignoreReset.Load() {
			l.handleResetLocked(key, stream, seg)
		}
		return false
	}
	stream.lastSeen = now
	if !stream.established {
		if seg.flags&tcpFlagACK == 0 || seg.ack != stream.localISN+1 {
			return false
		}
		delete(l.halfOpen, key)
		l.streams[key] = stream
		stream.established = true
	}
	retained := false
	if len(seg.payload) > 0 {
		stream.sequence.advance(seg.seq, len(seg.payload))
		stream.window.arrived(len(seg.payload))
		payload := seg.payload
		if owner == nil {
			payload = append([]byte(nil), seg.payload...)
		}
		if l.queue.push(receivedPacket{data: payload, owner: owner, addr: stream.remoteAddr}) {
			retained = owner != nil
		}
	}
	if seg.flags&tcpFlagFIN != 0 {
		stream.sequence.advance(seg.seq, 1)
		stream.closed = true
		delete(l.streams, key)
		delete(l.halfOpen, key)
	}
	return retained
}

func (l *Listener) handleResetLocked(key streamKey, stream *serverStream, seg segment) {
	if !stream.established {
		if seg.seq != stream.sequence.next {
			return
		}
		stream.closed = true
		delete(l.streams, key)
		delete(l.halfOpen, key)
		return
	}
	switch stream.window.checkReset(seg.seq, stream.sequence.next) {
	case resetExact:
		stream.closed = true
		delete(l.streams, key)
		delete(l.halfOpen, key)
	case resetChallenge:
		l.sendChallengeAckLocked(stream)
	}
}

func (l *Listener) handleSynLocked(key streamKey, seg segment, now time.Time) {
	stream, loaded := l.streams[key]
	if !loaded {
		stream, loaded = l.halfOpen[key]
	}
	if loaded {
		if stream.established {
			if stream.window.inReceiveWindow(seg.seq, stream.sequence.next) {
				l.sendChallengeAckLocked(stream)
			}
			return
		}
		if seg.seq+1 == stream.peerISN {
			stream.lastSeen = now
			l.sendSynAckLocked(stream)
		}
		return
	}
	if l.admit != nil && !l.admit(seg.seq, seg.src) {
		return
	}
	if !l.allowSynLocked(seg.src.Addr().Unmap().WithZone(""), now) {
		return
	}
	if len(l.halfOpen) >= maxHalfOpenStreams || len(l.halfOpen)+len(l.streams) >= maxConcurrentStreams {
		return
	}
	remote := netip.AddrPortFrom(seg.src.Addr().Unmap(), seg.src.Port())
	offer := parseSynOptions(seg.options)
	localISN := randomUint32()
	window := newTCPWindow(serverStackProfile, localISN)
	window.negotiate(offer)
	maxPayload := segmentPayloadLimit(remote.Addr(), l.pathMTUFor(remote.Addr()))
	stream = &serverStream{
		key:        key,
		remote:     remote,
		remoteAddr: HostUDPAddr(remote),
		localIP:    seg.dst.Addr().Unmap().WithZone(""),
		maxPayload: maxPayload,
		mss:        uint16(maxPayload),
		offer:      offer,
		localISN:   localISN,
		peerISN:    seg.seq + 1,
		window:     window,
		createdAt:  now,
		lastSeen:   now,
	}
	stream.sndNext = stream.localISN + 1
	stream.sequence.next = seg.seq + 1
	l.halfOpen[key] = stream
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
		header:  stream.window.nextHeader(flags, true, options),
		payload: payload,
	}
	sent, err := socket.sendFrames(segments[:])
	if err != nil {
		return err
	}
	if sent != 1 {
		return E.New("faketcp: segment was not sent")
	}
	return nil
}

func (l *Listener) sendFinLocked(stream *serverStream) {
	_ = l.sendSegmentLocked(stream, stream.sndNext, stream.sequence.next, tcpFlagFIN|tcpFlagACK, nil, nil)
}

func (l *Listener) sendSynAckLocked(stream *serverStream) {
	err := l.sendSegmentLocked(stream, stream.localISN, stream.peerISN, tcpFlagSYN|tcpFlagACK, serverSynOptions(stream.mss, stream.offer), nil)
	if err != nil {
		l.logger.Debug("faketcp: send SYN-ACK to ", stream.remote, ": ", err)
		stream.closed = true
		delete(l.halfOpen, stream.key)
	}
}

func (l *Listener) sendChallengeAckLocked(stream *serverStream) {
	if err := l.sendSegmentLocked(stream, stream.sndNext, stream.sequence.next, tcpFlagACK, nil, nil); err != nil {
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
		if len(packets[valid].Data) > maxPayload {
			sizeErr = E.Cause(syscall.EMSGSIZE, "faketcp: payload of ", len(packets[valid].Data), " bytes exceeds ", maxPayload)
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
	segments := stream.sendSegments[:0]
	src := netip.AddrPortFrom(stream.localIP, l.port)
	nextSeq := stream.sndNext
	ack := stream.sequence.next
	for index := range valid {
		data := packets[index].Data
		flags := tcpFlagACK
		if len(data) > 0 {
			flags |= tcpFlagPSH
		}
		segments = append(segments, segmentSpec{
			src:     src,
			dst:     remote,
			seq:     nextSeq,
			ack:     ack,
			flags:   flags,
			header:  stream.window.nextHeader(flags, true, nil),
			payload: data,
		})
		nextSeq += uint32(len(data))
	}
	stream.lastSeen = time.Now()
	stream.sendSegments = segments[:0]
	l.mu.Unlock()
	sent, err := socket.sendFrames(segments)
	if sent > 0 {
		sentBytes := uint32(0)
		for index := range min(sent, len(segments)) {
			sentBytes += uint32(len(segments[index].payload))
		}
		l.mu.Lock()
		if !l.closed {
			stream.sndNext += sentBytes
		}
		l.mu.Unlock()
	}
	if err != nil {
		return sent, err
	}
	if sent != valid {
		return sent, E.New("faketcp: sent ", sent, " of ", valid, " segments")
	}
	if sizeErr != nil {
		return sent, sizeErr
	}
	return sent, nil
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
		}
		for _, stream := range l.halfOpen {
			stream.closed = true
		}
		l.streams = make(map[streamKey]*serverStream)
		l.halfOpen = make(map[streamKey]*serverStream)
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
