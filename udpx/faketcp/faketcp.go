// Package faketcp carries udpx datagrams inside IPv4/IPv6 TCP segments so that
// intermediate networks see a TCP (IP protocol 6) flow.
//
// It intentionally implements no TCP reliability: datagrams are never
// retransmitted, reordered or reassembled, and out-of-order payloads are
// delivered directly to the caller. Loss recovery stays in udpx.
//
// Only the Linux raw socket transport is supported; other platforms return
// ErrUnsupported.
package faketcp

import (
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing-quic/udpx/udpio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

var ErrUnsupported = E.New("faketcp: only supported on Linux")

const (
	defaultHandshakeTimeout = 10 * time.Second
	clientQueueLimit        = 1024
	listenerQueueLimit      = 2048
	streamIdleTimeout       = 10 * time.Minute
	maxConcurrentStreams    = 4096
	maxHalfOpenStreams      = 1024
	sweepInterval           = 30 * time.Second
	streamHandshakeTimeout  = 10 * time.Second
	synRatePerSecond        = 10
	synBurstSize            = 20
)

type Route struct {
	Local         netip.AddrPort
	Server        netip.AddrPort
	BindInterface string
	RoutingMark   uint32
	PathMTU       int
}

type ClientOptions struct {
	Server           netip.AddrPort
	Local            netip.Addr
	BindInterface    string
	RoutingMark      uint32
	SourcePortMin    uint16
	SourcePortMax    uint16
	PathMTU          int
	SynKey           []byte
	HandshakeTimeout time.Duration
	Logger           logger.Logger
}

type ListenOptions struct {
	ListenAddr    netip.Addr
	Port          uint16
	BindInterface string
	RoutingMark   uint32
	PathMTU       int
	Admit         func(isn uint32, from netip.AddrPort) bool
	Logger        logger.Logger
}

func randomUint32() uint32 {
	var buffer [4]byte
	_, _ = rand.Read(buffer[:])
	return binary.BigEndian.Uint32(buffer[:])
}

func resolveHandshakeTimeout(configured time.Duration) time.Duration {
	if configured <= 0 {
		return defaultHandshakeTimeout
	}
	return configured
}

func clampPathMTU(addr netip.Addr, pathMTU int) int {
	return udpio.ClampPathMTUForAddr(addr, pathMTU)
}

func segmentMSS(addr netip.Addr, pathMTU int) int {
	pathMTU = clampPathMTU(addr, pathMTU)
	headerLen := ipv4HeaderLen
	if !addr.Unmap().Is4() {
		headerLen = ipv6HeaderLen
	}
	mss := pathMTU - headerLen - tcpHeaderLen
	if mss < 0 {
		return 0
	}
	return mss
}

func segmentPayloadLimit(addr netip.Addr, pathMTU int) int {
	return segmentPayloadLimitOf(addr, pathMTU, true)
}

func segmentPayloadLimitOf(addr netip.Addr, pathMTU int, timestamp bool) int {
	limit := segmentMSS(addr, pathMTU)
	if timestamp {
		limit -= tcpTimestampOptionLen
	}
	if limit < 0 {
		return 0
	}
	return limit
}

func maxSegmentPayloadFor(addr netip.Addr) int {
	return segmentPayloadLimit(addr, udpio.StandardPathMTU)
}

type receivedPacket struct {
	data  []byte
	owner *rawBuffer
	addr  *net.UDPAddr
}

type packetQueue struct {
	mu       sync.Mutex
	packets  []receivedPacket
	head     int
	limit    int
	err      error
	deadline time.Time
	changed  chan struct{}
}

func newPacketQueue(limit int) *packetQueue {
	return &packetQueue{
		limit:   limit,
		changed: make(chan struct{}, 1),
	}
}

func (q *packetQueue) pendingLocked() int {
	return len(q.packets) - q.head
}

func (q *packetQueue) signalLocked() {
	select {
	case q.changed <- struct{}{}:
	default:
	}
}

func (q *packetQueue) push(packet receivedPacket) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.err != nil || q.pendingLocked() >= q.limit {
		return false
	}
	q.packets = append(q.packets, packet)
	q.signalLocked()
	return true
}

func (q *packetQueue) setError(err error) {
	q.mu.Lock()
	if q.err == nil {
		q.err = err
		q.signalLocked()
	}
	q.mu.Unlock()
}

func (q *packetQueue) setDeadline(deadline time.Time) error {
	q.mu.Lock()
	q.deadline = deadline
	q.signalLocked()
	q.mu.Unlock()
	return nil
}

func (q *packetQueue) pop() (receivedPacket, error) {
	for {
		q.mu.Lock()
		if q.pendingLocked() > 0 {
			packet := q.packets[q.head]
			q.packets[q.head] = receivedPacket{}
			q.head++
			if q.head == len(q.packets) {
				q.head = 0
				q.packets = q.packets[:0]
			}
			q.mu.Unlock()
			return packet, nil
		}
		if q.err != nil {
			err := q.err
			q.mu.Unlock()
			return receivedPacket{}, err
		}
		deadline := q.deadline
		q.mu.Unlock()
		if !deadline.IsZero() {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return receivedPacket{}, os.ErrDeadlineExceeded
			}
			timer := time.NewTimer(remaining)
			select {
			case <-q.changed:
				timer.Stop()
			case <-timer.C:
				return receivedPacket{}, os.ErrDeadlineExceeded
			}
		} else {
			<-q.changed
		}
	}
}

// pushPayload delivers the datagrams carried by one TCP segment payload.
// Normally that is a single framed datagram; when the kernel coalesced
// several segments into a GRO packet the payload holds several, which are
// unpacked into separate datagrams here.
func (q *packetQueue) pushPayload(payload []byte, owner *rawBuffer, addr *net.UDPAddr, tracer udpio.Tracer, seg *segment) bool {
	frames, framed := splitFrames(payload)
	if !framed {
		if q.push(receivedPacket{data: payload, owner: owner, addr: addr}) {
			return owner != nil
		}
		recordDrop(tracer, seg, "queue_full")
		return false
	}
	if len(frames) == 1 {
		if q.push(receivedPacket{data: frames[0], owner: owner, addr: addr}) {
			return owner != nil
		}
		recordDrop(tracer, seg, "queue_full")
		return false
	}
	for _, frame := range frames {
		if !q.push(receivedPacket{data: append([]byte(nil), frame...), addr: addr}) {
			recordDrop(tracer, seg, "queue_full")
			return false
		}
	}
	return false
}

func (q *packetQueue) read(buffer []byte) (int, net.Addr, error) {
	packet, err := q.pop()
	if err != nil {
		return 0, nil, err
	}
	length := copy(buffer, packet.data)
	if packet.owner != nil {
		packet.owner.Release()
	}
	return length, packet.addr, nil
}

func (q *packetQueue) readPacket() (udpio.Packet, error) {
	packet, err := q.pop()
	if err != nil {
		return udpio.Packet{}, err
	}
	result := udpio.Packet{Data: packet.data, Addr: packet.addr, Segments: 1}
	if packet.owner != nil {
		result.Owner = packet.owner
	}
	return result, nil
}

type sourcePortAllocator struct {
	mu   sync.Mutex
	used map[uint16]struct{}
	next uint16
}

var sourcePorts = &sourcePortAllocator{used: make(map[uint16]struct{})}

func resolveSourcePortRange(minPort, maxPort uint16) (uint16, uint16) {
	if minPort == 0 && maxPort == 0 {
		return DefaultSourcePortRange()
	}
	return minPort, maxPort
}

func allocateSourcePort(minPort, maxPort uint16) (uint16, error) {
	minPort, maxPort = resolveSourcePortRange(minPort, maxPort)
	if minPort == 0 || maxPort == 0 || minPort > maxPort {
		return 0, E.New("faketcp: invalid source port range ", minPort, "-", maxPort)
	}
	sourcePorts.mu.Lock()
	defer sourcePorts.mu.Unlock()
	if sourcePorts.next < minPort || sourcePorts.next > maxPort {
		sourcePorts.next = minPort
	}
	count := int(maxPort-minPort) + 1
	for range count {
		port := sourcePorts.next
		if sourcePorts.next == maxPort {
			sourcePorts.next = minPort
		} else {
			sourcePorts.next++
		}
		if _, loaded := sourcePorts.used[port]; loaded {
			continue
		}
		sourcePorts.used[port] = struct{}{}
		return port, nil
	}
	return 0, E.New("faketcp: no free source port in ", minPort, "-", maxPort)
}

func releaseSourcePort(port uint16) {
	sourcePorts.mu.Lock()
	delete(sourcePorts.used, port)
	sourcePorts.mu.Unlock()
}

func HostUDPAddr(addr netip.AddrPort) *net.UDPAddr {
	address := addr.Addr().Unmap()
	return &net.UDPAddr{
		IP:   address.AsSlice(),
		Port: int(addr.Port()),
		Zone: address.Zone(),
	}
}

func AddrPortFromUDPAddr(addr net.Addr) (netip.AddrPort, bool) {
	udpAddr, isUDP := addr.(*net.UDPAddr)
	if !isUDP {
		return netip.AddrPort{}, false
	}
	address, ok := netip.AddrFromSlice(udpAddr.IP)
	if !ok {
		return netip.AddrPort{}, false
	}
	address = address.Unmap()
	if udpAddr.Zone != "" && address.Is6() {
		address = address.WithZone(udpAddr.Zone)
	}
	if udpAddr.Port < 0 || udpAddr.Port > 65535 {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(address, uint16(udpAddr.Port)), true
}

func sameAddrPort(a, b netip.AddrPort) bool {
	if a.Port() != b.Port() {
		return false
	}
	return a.Addr().WithZone("") == b.Addr().WithZone("")
}
