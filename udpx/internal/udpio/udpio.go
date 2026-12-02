package udpio

import (
	"errors"
	"fmt"
	"net"
	"os"
	"time"
)

// writeStallTimeout 是单次写批次的兜底超时。
//
// socket 不可写（接口消失、设备队列排空失败）时 raw.Write 会一直等在可写事件上，
// 没有这个上限发送循环就再也回不来，连接既发不出包也走不到超时收尾。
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

// Conn 批量收发 UDP 包：ReadPacket 一次读入一个缓冲，GRO 合并出来的多个数据报用 Packet.ForEach 拆开。
type Conn interface {
	ReadPacket(buffer []byte) (Packet, error)

	// WritePackets 顺序写出整批包，返回出错前已经写出的包数。
	WritePackets(packets []Packet) (written int, err error)

	Offload() (gso, gro bool)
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
	for index, packet := range packets {
		_ = c.SetWriteDeadline(time.Now().Add(writeStallTimeout))
		_, err := c.WriteTo(packet.Data, packet.Addr)
		if err != nil {
			return index, wrapStall(err)
		}
	}
	return len(packets), nil
}

func (c *plainConn) Offload() (bool, bool) { return false, false }

func wrapStall(err error) error {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return fmt.Errorf("udpio: write stalled: %w", err)
	}
	return err
}
