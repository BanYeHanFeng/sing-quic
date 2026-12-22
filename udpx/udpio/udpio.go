package udpio

import (
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	writeStallTimeout = 2 * time.Second
	maxReceiveSize    = 64 * 1024
)

var ErrStreamClosed = E.New("udpx: peer closed the stream")

type Releaser interface {
	Release()
}

type Tracer interface {
	Record(name string, data any)
}

type Packet struct {
	Data        []byte
	Addr        net.Addr
	Segments    int
	SegmentSize int
	Owner       Releaser
}

func (p *Packet) Release() {
	if p.Owner != nil {
		p.Owner.Release()
		p.Owner = nil
	}
	p.Data = nil
}

func (p Packet) ForEach(fn func(datagram []byte)) {
	remaining := p.Data
	if p.Segments <= 1 || p.SegmentSize <= 0 {
		fn(remaining)
		return
	}
	for range p.Segments {
		if len(remaining) == 0 {
			return
		}
		length := min(p.SegmentSize, len(remaining))
		fn(remaining[:length])
		remaining = remaining[length:]
	}
}

type Conn interface {
	ReadPacket() (Packet, error)
	WritePackets(packets []Packet) (written int, err error)
}

func New(conn net.PacketConn) Conn {
	if conn == nil {
		return nil
	}
	if direct, loaded := directConn(conn); loaded {
		return direct
	}
	if !disablesPacketBatching(conn) {
		if batched := newBatched(conn); batched != nil {
			return batched
		}
	}
	return newPlain(conn)
}

type packetBatchingMarker interface {
	DisablePacketBatching() bool
}

type upstreamProvider interface {
	Upstream() any
}

func directConn(conn net.PacketConn) (Conn, bool) {
	for range 8 {
		if direct, loaded := conn.(Conn); loaded {
			return direct, true
		}
		provider, loaded := conn.(upstreamProvider)
		if !loaded {
			return nil, false
		}
		next, loaded := provider.Upstream().(net.PacketConn)
		if !loaded {
			return nil, false
		}
		conn = next
	}
	return nil, false
}

func disablesPacketBatching(conn net.PacketConn) bool {
	for range 8 {
		if marker, loaded := conn.(packetBatchingMarker); loaded && marker.DisablePacketBatching() {
			return true
		}
		provider, loaded := conn.(upstreamProvider)
		if !loaded {
			return false
		}
		next, loaded := provider.Upstream().(net.PacketConn)
		if !loaded {
			return false
		}
		conn = next
	}
	return false
}

type plainConn struct {
	net.PacketConn
	buffer []byte
}

func (c *plainConn) MaxPayload(remote net.Addr) int {
	return maxPayloadOf(c.PacketConn, remote)
}

func newPlain(conn net.PacketConn) *plainConn {
	return &plainConn{
		PacketConn: conn,
		buffer:     make([]byte, maxReceiveSize),
	}
}

func (c *plainConn) ReadPacket() (Packet, error) {
	n, addr, err := c.ReadFrom(c.buffer)
	if err != nil {
		return Packet{}, err
	}
	return Packet{Data: c.buffer[:n], Addr: addr, Segments: 1}, nil
}

func (c *plainConn) WritePackets(packets []Packet) (int, error) {
	if len(packets) == 0 {
		return 0, nil
	}
	_ = c.SetWriteDeadline(time.Now().Add(writeStallTimeout))
	defer func() { _ = c.SetWriteDeadline(time.Time{}) }()
	for index := range packets {
		packet := &packets[index]
		_, err := c.WriteTo(packet.Data, packet.Addr)
		if err != nil {
			return index, wrapStall(err)
		}
	}
	return len(packets), nil
}

func wrapStall(err error) error {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return fmt.Errorf("udpio: write stalled: %w", err)
	}
	return err
}
