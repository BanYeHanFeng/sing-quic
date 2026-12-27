package netem

import (
	"net"
	"testing"
	"time"
)

func echoServer(t *testing.T) net.PacketConn {
	t.Helper()
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	go func() {
		buffer := make([]byte, maxPacketSize)
		for {
			n, source, readErr := socket.ReadFrom(buffer)
			if readErr != nil {
				return
			}
			_, _ = socket.WriteTo(buffer[:n], source)
		}
	}()
	return socket
}

func clientSocket(t *testing.T) net.PacketConn {
	t.Helper()
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	return socket
}

func newTestLink(t *testing.T, options Options) *Link {
	t.Helper()
	server := echoServer(t)
	link, err := New(server.LocalAddr(), options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(link.Close)
	return link
}

func roundTrip(t *testing.T, link *Link, client net.PacketConn, payload []byte, timeout time.Duration) ([]byte, bool) {
	t.Helper()
	if _, err := client.WriteTo(payload, link.ClientAddr()); err != nil {
		t.Fatal(err)
	}
	if err := client.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, maxPacketSize)
	n, _, err := client.ReadFrom(buffer)
	if err != nil {
		return nil, false
	}
	return buffer[:n], true
}

func TestLinkDeliversInBothDirections(t *testing.T) {
	link := newTestLink(t, Options{Delay: 5 * time.Millisecond})
	client := clientSocket(t)
	payload := []byte("ping")
	if _, ok := roundTrip(t, link, client, payload, time.Second); !ok {
		t.Fatal("no answer crossed the link")
	}
	if got := link.SentFromClient(); got != 1 {
		t.Fatalf("%d packets from the client", got)
	}
	if got := link.LargestFromClient(); got != len(payload) {
		t.Fatalf("largest client packet %d", got)
	}
	if got := link.LargestFromServer(); got != len(payload) {
		t.Fatalf("largest server packet %d", got)
	}
}

func TestLinkDropsEverything(t *testing.T) {
	link := newTestLink(t, Options{Loss: 1})
	client := clientSocket(t)
	if _, ok := roundTrip(t, link, client, []byte("ping"), 100*time.Millisecond); ok {
		t.Fatal("a packet crossed a lossy link")
	}
	if got := link.Dropped(); got != 1 {
		t.Fatalf("%d dropped packets", got)
	}
}

func TestLinkDropsOnlyTheReturnPath(t *testing.T) {
	link := newTestLink(t, Options{LossReturn: 1})
	client := clientSocket(t)
	if _, ok := roundTrip(t, link, client, []byte("ping"), 100*time.Millisecond); ok {
		t.Fatal("the answer crossed a link that drops the return path")
	}
	link.SetReturnLoss(0)
	if _, ok := roundTrip(t, link, client, []byte("ping"), time.Second); !ok {
		t.Fatal("the answer did not cross after the loss cleared")
	}
}

func TestLinkCapsPacketSize(t *testing.T) {
	link := newTestLink(t, Options{MaxSize: 100})
	client := clientSocket(t)
	if _, ok := roundTrip(t, link, client, make([]byte, 101), 100*time.Millisecond); ok {
		t.Fatal("an oversized packet crossed the link")
	}
	if _, ok := roundTrip(t, link, client, make([]byte, 100), time.Second); !ok {
		t.Fatal("a packet at the limit was dropped")
	}
}

func TestLinkDuplicatesPackets(t *testing.T) {
	link := newTestLink(t, Options{Duplicate: 1})
	client := clientSocket(t)
	first, ok := roundTrip(t, link, client, []byte("ping"), time.Second)
	if !ok {
		t.Fatal("no answer crossed the link")
	}
	if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, maxPacketSize)
	if _, _, err := client.ReadFrom(buffer); err != nil {
		t.Fatal("the duplicated answer did not arrive")
	}
	if string(first) != "ping" {
		t.Fatalf("answer %q", first)
	}
	if got := link.SentFromClient(); got != 1 {
		t.Fatalf("%d packets from the client", got)
	}
}

func TestLinkQueueLimitDropsUnderRateLimit(t *testing.T) {
	link := newTestLink(t, Options{Rate: 1000, QueueLimit: 100})
	client := clientSocket(t)
	received := 0
	for index := 0; index < 10; index++ {
		if _, ok := roundTrip(t, link, client, make([]byte, 50), 20*time.Millisecond); ok {
			received++
		}
	}
	if received >= 10 {
		t.Fatal("the queue limit did not drop any packet")
	}
	if link.Dropped() == 0 {
		t.Fatal("no packet was dropped")
	}
}

func TestLinkStaggersPackets(t *testing.T) {
	link := newTestLink(t, Options{Delay: 2 * time.Millisecond, Stagger: 30 * time.Millisecond})
	client := clientSocket(t)
	for index := 0; index < 4; index++ {
		if _, err := client.WriteTo([]byte{byte(index)}, link.ClientAddr()); err != nil {
			t.Fatal(err)
		}
	}
	received := make([]byte, 0, 4)
	deadline := time.Now().Add(time.Second)
	for len(received) < 4 && time.Now().Before(deadline) {
		if err := client.SetReadDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		buffer := make([]byte, maxPacketSize)
		n, _, err := client.ReadFrom(buffer)
		if err != nil {
			break
		}
		received = append(received, buffer[:n]...)
	}
	if len(received) != 4 {
		t.Fatalf("%d answers arrived", len(received))
	}
	ordered := true
	for index := range received {
		if received[index] != byte(index) {
			ordered = false
		}
	}
	if ordered {
		t.Fatal("nothing was reordered")
	}
}

func TestLinkDropScheduleIsDeterministic(t *testing.T) {
	link := newTestLink(t, Options{Drop: func(returning bool, index int) bool {
		return !returning && index%2 == 0
	}})
	client := clientSocket(t)
	received := 0
	for index := 0; index < 6; index++ {
		if _, ok := roundTrip(t, link, client, []byte{byte(index)}, 200*time.Millisecond); ok {
			received++
		}
	}
	if received != 3 {
		t.Fatalf("%d of 6 packets arrived", received)
	}
	if got := link.Dropped(); got != 3 {
		t.Fatalf("%d drops", got)
	}
}
