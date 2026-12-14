package udpio

import (
	"errors"
	"fmt"
	"net"
	"os"
	"time"
)

const writeStallTimeout = 2 * time.Second

type Packet struct {
	Data []byte

	Addr net.Addr

	Segments int

	SegmentSize int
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
	ReadPacket(buffer []byte) (Packet, error)

	WritePackets(packets []Packet) (written int, err error)
}

func New(conn net.PacketConn) Conn {
	if conn == nil {
		return nil
	}
	batched := newBatched(conn)
	if batched != nil {
		return batched
	}
	return &plainConn{PacketConn: conn}
}

type plainConn struct {
	net.PacketConn
}

func (c *plainConn) ReadPacket(buffer []byte) (Packet, error) {
	n, addr, err := c.ReadFrom(buffer)
	if err != nil {
		return Packet{}, err
	}
	return Packet{Data: buffer[:n], Addr: addr, Segments: 1}, nil
}

func (c *plainConn) WritePackets(packets []Packet) (int, error) {
	if len(packets) == 0 {
		return 0, nil
	}
	_ = c.SetWriteDeadline(time.Now().Add(writeStallTimeout))
	defer func() { _ = c.SetWriteDeadline(time.Time{}) }()
	for index, packet := range packets {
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
