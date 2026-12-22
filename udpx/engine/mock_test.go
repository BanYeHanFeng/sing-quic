package engine

import (
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-quic/udpx/udpio"
)

type mockPacketConn struct {
	localAddr  net.Addr
	remoteAddr net.Addr
	maxPayload int
	mu         sync.Mutex
	writeFn    func(packets []udpio.Packet) (int, error)
	writes     [][]byte
	readCh     chan []byte
	readErrors chan error
	closedCh   chan struct{}
	closeOnce  sync.Once
	writeCalls atomic.Uint64
}

func newMockPacketConn(localAddr, remoteAddr net.Addr) *mockPacketConn {
	return &mockPacketConn{
		localAddr:  localAddr,
		remoteAddr: remoteAddr,
		readCh:     make(chan []byte, 16),
		readErrors: make(chan error, 4),
		closedCh:   make(chan struct{}),
	}
}

func (m *mockPacketConn) MaxPayload(net.Addr) int {
	return m.maxPayload
}

func (m *mockPacketConn) ReadPacket() (udpio.Packet, error) {
	select {
	case <-m.closedCh:
		return udpio.Packet{}, net.ErrClosed
	case err := <-m.readErrors:
		if err == nil {
			return udpio.Packet{}, net.ErrClosed
		}
		return udpio.Packet{}, err
	case data, ok := <-m.readCh:
		if !ok {
			return udpio.Packet{}, net.ErrClosed
		}
		packet := make([]byte, len(data))
		copy(packet, data)
		return udpio.Packet{Data: packet, Addr: m.remoteAddr, Segments: 1}, nil
	}
}

func (m *mockPacketConn) WritePackets(packets []udpio.Packet) (int, error) {
	m.writeCalls.Add(1)
	select {
	case <-m.closedCh:
		return 0, net.ErrClosed
	default:
	}
	m.mu.Lock()
	fn := m.writeFn
	for _, packet := range packets {
		copied := make([]byte, len(packet.Data))
		copy(copied, packet.Data)
		m.writes = append(m.writes, copied)
	}
	m.mu.Unlock()
	if fn != nil {
		return fn(packets)
	}
	return len(packets), nil
}

func (m *mockPacketConn) ReadFrom(buffer []byte) (int, net.Addr, error) {
	packet, err := m.ReadPacket()
	if err != nil {
		return 0, nil, err
	}
	n := copy(buffer, packet.Data)
	return n, packet.Addr, nil
}

func (m *mockPacketConn) WriteTo(data []byte, addr net.Addr) (int, error) {
	packet := make([]byte, len(data))
	copy(packet, data)
	if _, err := m.WritePackets([]udpio.Packet{{Data: packet, Addr: addr}}); err != nil {
		return 0, err
	}
	return len(data), nil
}

func (m *mockPacketConn) Close() error {
	m.closeOnce.Do(func() {
		close(m.closedCh)
	})
	return nil
}

func (m *mockPacketConn) LocalAddr() net.Addr {
	return m.localAddr
}

func (m *mockPacketConn) SetDeadline(time.Time) error {
	return nil
}

func (m *mockPacketConn) SetReadDeadline(time.Time) error {
	return nil
}

func (m *mockPacketConn) SetWriteDeadline(time.Time) error {
	return nil
}

func (m *mockPacketConn) setWriteFn(fn func([]udpio.Packet) (int, error)) {
	m.mu.Lock()
	m.writeFn = fn
	m.mu.Unlock()
}

func (m *mockPacketConn) written() [][]byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	result := make([][]byte, len(m.writes))
	copy(result, m.writes)
	return result
}

func (m *mockPacketConn) resetWrites() {
	m.mu.Lock()
	m.writes = nil
	m.mu.Unlock()
}

func (m *mockPacketConn) inject(data []byte) {
	select {
	case m.readCh <- data:
	default:
	}
}

func (m *mockPacketConn) failRead(err error) {
	m.readErrors <- err
}

func (m *mockPacketConn) isClosed() bool {
	select {
	case <-m.closedCh:
		return true
	default:
		return false
	}
}
