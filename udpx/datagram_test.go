package udpx

import (
	"bytes"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestDatagramRoundTrip(t *testing.T) {
	client, server, _ := testSetup(t, Options{}, Options{})
	ctx := testContext(t, 10*time.Second)
	payload := testPayload(1000)
	if err := client.SendDatagram(payload); err != nil {
		t.Fatal(err)
	}
	datagram, err := server.ReceiveDatagram(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(datagram, payload) {
		t.Fatal("the datagram changed on the way")
	}
}

func TestDatagramEmpty(t *testing.T) {
	client, server, _ := testSetup(t, Options{}, Options{})
	ctx := testContext(t, 10*time.Second)
	if err := client.SendDatagram(nil); err != nil {
		t.Fatal(err)
	}
	datagram, err := server.ReceiveDatagram(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(datagram) != 0 {
		t.Fatalf("%d bytes", len(datagram))
	}
}

func TestDatagramFragments(t *testing.T) {
	client, server, _ := testSetup(t, Options{}, Options{})
	ctx := testContext(t, 10*time.Second)
	for _, size := range []int{16 * 1024, maxDatagramSize} {
		payload := testPayload(size)
		if err := client.SendDatagram(payload); err != nil {
			t.Fatal(err)
		}
		datagram, err := server.ReceiveDatagram(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(datagram, payload) {
			t.Fatalf("the datagram of %d bytes changed on the way", size)
		}
	}
}

func TestDatagramTooLarge(t *testing.T) {
	client, _, _ := testSetup(t, Options{}, Options{})
	if err := client.SendDatagram(make([]byte, maxDatagramSize+1)); err == nil {
		t.Fatal("an oversized datagram was accepted")
	}
}

func TestDatagramKeepsOrder(t *testing.T) {
	client, server, _ := testSetup(t, Options{}, Options{})
	ctx := testContext(t, 10*time.Second)
	for _, payload := range [][]byte{[]byte("one"), []byte("two")} {
		if err := client.SendDatagram(payload); err != nil {
			t.Fatal(err)
		}
	}
	for _, expected := range []string{"one", "two"} {
		datagram, err := server.ReceiveDatagram(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if string(datagram) != expected {
			t.Fatalf("read %q, want %q", datagram, expected)
		}
	}
}

// 分片乱序到达时照样重组出完整的消息。
func TestDatagramFragmentsOutOfOrder(t *testing.T) {
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, peers := testListen(t, listenerConn, credential, Options{MTU: mtuIPv4})
	defer listener.Close()
	link := newSimulatedLink(t, listenerConn.LocalAddr(), linkOptions{delay: 5 * time.Millisecond, stagger: 20 * time.Millisecond})
	ctx := testContext(t, 20*time.Second)
	client := testDial(t, ctx, udpConn(t), link.clientAddr(), credential, Options{MTU: mtuIPv4})
	server := testAccept(t, ctx, peers)
	payloads := [][]byte{testPayload(16 * 1024), testPayload(9 * 1024), testPayload(1400)}
	for _, payload := range payloads {
		if err := client.SendDatagram(payload); err != nil {
			t.Fatal(err)
		}
	}
	arrived := make(map[int]bool)
	for range payloads {
		datagram, err := server.ReceiveDatagram(ctx)
		if err != nil {
			t.Fatal(err)
		}
		index := -1
		for candidate, payload := range payloads {
			if bytes.Equal(datagram, payload) {
				index = candidate
			}
		}
		if index < 0 {
			t.Fatalf("a datagram of %d bytes is none of the ones sent", len(datagram))
		}
		arrived[index] = true
	}
	if len(arrived) != len(payloads) {
		t.Fatalf("%d of %d datagrams arrived", len(arrived), len(payloads))
	}
}

// 换路径时队列与在途里还有一条大数据报：它按新路径的 MTU 重新分片送达，后面的数据报不被它挡住。
func TestDatagramSurvivesPathReset(t *testing.T) {
	client, server, listener, repath := testSetupRepath(t, Options{}, Options{})
	defer listener.Close()
	ctx := testContext(t, 10*time.Second)
	stream, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = accepted.Close()
	_ = stream.Close()
	big := testPayload(16 * 1024)
	if err = client.SendDatagram(big); err != nil {
		t.Fatal(err)
	}
	repath(udpConn(t))
	if err = client.SendDatagram([]byte("after")); err != nil {
		t.Fatal(err)
	}
	datagram, err := server.ReceiveDatagram(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(datagram, big) {
		t.Fatalf("the datagram of %d bytes arrived as %d bytes", len(big), len(datagram))
	}
	datagram, err = server.ReceiveDatagram(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if string(datagram) != "after" {
		t.Fatalf("read %q", datagram)
	}
}

// cappedSocket 记下发出去的最大包，并在 capped 置位后拒收超过 mtuMin 的包，模拟路径的 MTU 变小。
type cappedSocket struct {
	net.PacketConn
	capped  atomic.Bool
	largest atomic.Int64
}

func (c *cappedSocket) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.largest.Store(max(c.largest.Load(), int64(len(p))))
	if c.capped.Load() && len(p) > mtuMin {
		return 0, syscall.EMSGSIZE
	}
	return c.PacketConn.WriteTo(p, addr)
}

// 路径的 MTU 变小时，队列里的大数据报按新的大小重新分片送达，后面的数据报不被它挡住。
func TestDatagramRefragmentsWhenThePathShrinks(t *testing.T) {
	socket := &cappedSocket{PacketConn: udpConn(t)}
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, peers := testListen(t, listenerConn, credential, Options{MTU: mtuIPv4})
	defer listener.Close()
	ctx := testContext(t, 10*time.Second)
	client := testDial(t, ctx, socket, listenerConn.LocalAddr(), credential, Options{})
	server := testAccept(t, ctx, peers)
	// 等客户端把 MTU 探测到最大并确认。
	for socket.largest.Load() < mtuIPv4 {
		select {
		case <-ctx.Done():
			t.Fatal("the client never probed the largest MTU")
		case <-time.After(time.Millisecond):
		}
	}
	time.Sleep(50 * time.Millisecond)
	socket.capped.Store(true)
	// 足够大，一批发不完：MTU 下调时它正发到一半。
	big := testPayload(60 * 1024)
	if err := client.SendDatagram(big); err != nil {
		t.Fatal(err)
	}
	if err := client.SendDatagram([]byte("after")); err != nil {
		t.Fatal(err)
	}
	datagram, err := server.ReceiveDatagram(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(datagram, big) {
		t.Fatalf("the datagram of %d bytes arrived as %d bytes", len(big), len(datagram))
	}
	datagram, err = server.ReceiveDatagram(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if string(datagram) != "after" {
		t.Fatalf("read %q", datagram)
	}
}
