package udpx

import (
	"bytes"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// 接口变化后把连接换到新 socket：流不动，服务端跟到新的源地址。
func TestRepathKeepsStreams(t *testing.T) {
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, peers := testListen(t, listenerConn, credential, Options{MTU: mtuIPv4})
	defer listener.Close()
	ctx := testContext(t, 20*time.Second)
	migrated := udpConn(t)
	client := testDial(t, ctx, udpConn(t), listenerConn.LocalAddr(), credential, Options{
		MTU: mtuIPv4,
		NewPath: func() (net.PacketConn, net.Addr, error) {
			return migrated, listenerConn.LocalAddr(), nil
		},
	})
	server := testAccept(t, ctx, peers)
	stream, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	payload := testPayload(4096)
	_, err = stream.Write(payload)
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, accepted, len(payload))

	client.Repath()
	waitPath(t, client.Conn, migrated)

	afterMigration := testPayload(8192)
	_, err = stream.Write(afterMigration)
	if err != nil {
		t.Fatalf("write after migration: %v", err)
	}
	readAll(t, accepted, len(afterMigration))
	_, err = accepted.Write(payload)
	if err != nil {
		t.Fatalf("the server could not write after migration: %v", err)
	}
	readAll(t, stream, len(payload))
	if server.RemoteAddr().String() != migrated.LocalAddr().String() {
		t.Fatalf("the server still sends to %v", server.RemoteAddr())
	}
}

// 换路径时在途的数据不会丢：resetPath 把它们重新排队，换到新路径后照旧送达。
func TestRepathRequeuesFlightData(t *testing.T) {
	client, server, listener, repath := testSetupRepath(t, Options{}, Options{})
	defer listener.Close()
	defer server.CloseWithError(nil)
	ctx := testContext(t, 20*time.Second)
	stream, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	payload := testPayload(256 * 1024)
	_, err = stream.Write(payload)
	if err != nil {
		t.Fatal(err)
	}
	repath(udpConn(t))
	if read := readAll(t, accepted, len(payload)); !bytes.Equal(read, payload) {
		t.Fatal("the payload arrived corrupted across the migration")
	}
}

func TestSameHost(t *testing.T) {
	binding := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 1000}
	if !sameHost(binding, &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 2000}) {
		t.Fatal("the same address on another port was taken as a new path")
	}
	if sameHost(binding, &net.UDPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 1000}) {
		t.Fatal("another address was taken as the same path")
	}
}

func TestRepathAcrossAddresses(t *testing.T) {
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, peers := testListen(t, listenerConn, credential, Options{MTU: mtuIPv4})
	defer listener.Close()
	ctx := testContext(t, 20*time.Second)
	moved, err := net.ListenPacket("udp", "127.0.0.2:0")
	if err != nil {
		t.Fatal(err)
	}
	client := testDial(t, ctx, udpConn(t), listenerConn.LocalAddr(), credential, Options{
		MTU: mtuIPv4,
		NewPath: func() (net.PacketConn, net.Addr, error) {
			return moved, listenerConn.LocalAddr(), nil
		},
	})
	server := testAccept(t, ctx, peers)
	stream, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	payload := testPayload(4096)
	_, err = stream.Write(payload)
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, accepted, len(payload))
	client.Repath()
	waitPath(t, client.Conn, moved)
	_, err = stream.Write(payload)
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, accepted, len(payload))
	if !strings.HasPrefix(server.RemoteAddr().String(), "127.0.0.2:") {
		t.Fatalf("the server still sends to %v", server.RemoteAddr())
	}
	_, err = accepted.Write(payload)
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, stream, len(payload))
}

// failingSocket 在路径「断掉」之后拒绝写出，模拟 network is unreachable。
type failingSocket struct {
	net.PacketConn
	failing atomic.Bool
}

func (c *failingSocket) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.failing.Load() {
		return 0, syscall.ENETUNREACH
	}
	return c.PacketConn.WriteTo(p, addr)
}

// 路径失效时先换路径再继续，而不是把会话断掉。
func TestPathFailureMigrates(t *testing.T) {
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, peers := testListen(t, listenerConn, credential, Options{MTU: mtuIPv4})
	defer listener.Close()
	ctx := testContext(t, 20*time.Second)
	socket := &failingSocket{PacketConn: udpConn(t)}
	migrated := make(chan struct{}, 1)
	client := testDial(t, ctx, socket, listenerConn.LocalAddr(), credential, Options{
		MTU: mtuIPv4,
		NewPath: func() (net.PacketConn, net.Addr, error) {
			select {
			case migrated <- struct{}{}:
			default:
			}
			return udpConn(t), listenerConn.LocalAddr(), nil
		},
	})
	server := testAccept(t, ctx, peers)
	stream, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	payload := testPayload(4096)
	_, err = stream.Write(payload)
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, accepted, len(payload))

	socket.failing.Store(true)
	_, err = stream.Write(payload)
	if err != nil {
		t.Fatalf("write on a dead path: %v", err)
	}
	readAll(t, accepted, len(payload))
	select {
	case <-migrated:
	default:
		t.Fatal("the dead path did not request a migration")
	}
}

// 网络接口变化时上层直接关掉会话 socket：读循环不能把它当成连接结束，流必须换到新 socket 继续收发。
func TestSocketCloseMigrates(t *testing.T) {
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, peers := testListen(t, listenerConn, credential, Options{MTU: mtuIPv4})
	defer listener.Close()
	ctx := testContext(t, 20*time.Second)
	socket := udpConn(t)
	migrated := udpConn(t)
	client := testDial(t, ctx, socket, listenerConn.LocalAddr(), credential, Options{
		MTU: mtuIPv4,
		NewPath: func() (net.PacketConn, net.Addr, error) {
			return migrated, listenerConn.LocalAddr(), nil
		},
	})
	server := testAccept(t, ctx, peers)
	stream, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	payload := testPayload(4096)
	_, err = stream.Write(payload)
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, accepted, len(payload))

	_ = socket.Close()
	waitPath(t, client.Conn, migrated)

	afterMigration := testPayload(8192)
	_, err = stream.Write(afterMigration)
	if err != nil {
		t.Fatalf("write after migration: %v", err)
	}
	readAll(t, accepted, len(afterMigration))
	_, err = accepted.Write(payload)
	if err != nil {
		t.Fatalf("the server could not write after migration: %v", err)
	}
	readAll(t, stream, len(payload))
	if server.RemoteAddr().String() != migrated.LocalAddr().String() {
		t.Fatalf("the server still sends to %v", server.RemoteAddr())
	}
}

func TestRepathUnderLoad(t *testing.T) {
	client, server, listener, repath := testSetupRepath(t, Options{}, Options{})
	defer listener.Close()
	defer server.CloseWithError(nil)
	ctx := testContext(t, 30*time.Second)
	stream, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	payload := testPayload(1 << 20)
	var written int
	var writeErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for written < len(payload) {
			n, err := stream.Write(payload[written : written+min(16<<10, len(payload)-written)])
			written += n
			if err != nil {
				writeErr = err
				return
			}
		}
		_ = stream.Close()
	}()
	read := make([]byte, 0, len(payload))
	go func() {
		defer wg.Done()
		buffer := make([]byte, 32<<10)
		for len(read) < len(payload) {
			n, err := accepted.Read(buffer)
			read = append(read, buffer[:n]...)
			if err != nil {
				return
			}
		}
	}()
	for range 12 {
		time.Sleep(5 * time.Millisecond)
		repath(udpConn(t))
	}
	wg.Wait()
	if writeErr != nil {
		t.Fatalf("write: %v", writeErr)
	}
	if !bytes.Equal(read, payload[:len(read)]) {
		t.Fatalf("the first %d bytes arrived corrupted", len(read))
	}
	if len(read) != len(payload) {
		t.Fatalf("%d of %d bytes arrived", len(read), len(payload))
	}
}
