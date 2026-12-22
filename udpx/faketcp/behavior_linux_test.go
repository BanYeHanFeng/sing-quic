//go:build linux

package faketcp

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"testing"
	"time"
)

func waitFor(t *testing.T, timeout time.Duration, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

//nolint:paralleltest // raw socket tests share process-wide port state
func TestClientAcknowledgesReceivedData(t *testing.T) {
	requireRoot(t)
	serverPort := pickFreePort(t)
	listenerConn, err := Listen(ListenOptions{
		ListenAddr: netip.MustParseAddr("127.0.0.1"),
		Port:       serverPort,
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listenerConn.Close()
	listener := listenerConn.(*Listener)
	listener.ignoreReset.Store(true)
	client, err := Dial(context.Background(), ClientOptions{
		Server:        netip.MustParseAddrPort("127.0.0.1:" + strconv.Itoa(int(serverPort))),
		Local:         netip.MustParseAddr("127.0.0.1"),
		SourcePortMin: 20600,
		SourcePortMax: 20619,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer client.Close()
	client.(*clientConn).ignoreReset.Store(true)
	remote := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(serverPort)}
	if _, err = client.WriteTo([]byte("hello"), remote); err != nil {
		t.Fatalf("client write: %v", err)
	}
	listenerBuffer := make([]byte, 256)
	_ = listener.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, source, err := listener.ReadFrom(listenerBuffer)
	if err != nil || string(listenerBuffer[:n]) != "hello" {
		t.Fatalf("listener read %q %v", listenerBuffer[:n], err)
	}
	if _, err = listener.WriteTo([]byte("from server"), source); err != nil {
		t.Fatalf("listener write: %v", err)
	}
	ack := make([]byte, 256)
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err = client.ReadFrom(ack)
	if err != nil || string(ack[:n]) != "from server" {
		t.Fatalf("client read %q %v", ack[:n], err)
	}
	// The client's delayed ACK confirms the server's segment, emptying the
	// server retransmission queue.
	udpSource := source.(*net.UDPAddr)
	key := streamKey{addr: netip.MustParseAddr(udpSource.IP.String()), port: uint16(udpSource.Port)}
	waitFor(t, 2*time.Second, "client ACK to drain the server send queue", func() bool {
		listener.mu.Lock()
		defer listener.mu.Unlock()
		stream, loaded := listener.streams[key]
		return loaded && len(stream.send.queue) == 0 && stream.send.una == stream.sndNext
	})
}

//nolint:paralleltest // raw socket tests share process-wide port state
func TestClientRetransmitsUnacknowledgedData(t *testing.T) {
	requireRoot(t)
	serverAddr := netip.MustParseAddrPort("127.0.0.1:" + strconv.Itoa(int(pickFreePort(t))))
	client, err := Dial(context.Background(), ClientOptions{
		Server:        serverAddr,
		Local:         netip.MustParseAddr("127.0.0.1"),
		SourcePortMin: 20620,
		SourcePortMax: 20639,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer client.Close()
	conn := client.(*clientConn)
	conn.ignoreReset.Store(true)
	conn.mu.Lock()
	conn.state = clientStateHandshaking
	conn.localISN = 1000
	conn.sndNext = 1001
	conn.window = newTCPWindow(linuxStackProfile, conn.localISN, 1460)
	conn.mu.Unlock()
	synAck := buildSegment(serverAddr, conn.local, 5000, 1001, tcpFlagSYN|tcpFlagACK, testServerSynHeader(), nil)
	conn.handlePacket(synAck)
	tracer := &recordingTracer{}
	conn.SetTracer(tracer)
	if _, err = conn.WriteTo([]byte("retransmit me"), conn.remoteAddr); err != nil {
		t.Fatalf("write: %v", err)
	}
	waitFor(t, 2*time.Second, "RTO retransmission", func() bool {
		return tracer.count("faketcp:segment_retransmitted", "") >= 1
	})
}

//nolint:paralleltest // raw socket tests share process-wide port state
func TestListenerHonorsPeerMSS(t *testing.T) {
	requireRoot(t)
	serverPort := pickFreePort(t)
	listenerConn, err := Listen(ListenOptions{
		ListenAddr: netip.MustParseAddr("127.0.0.1"),
		Port:       serverPort,
		PathMTU:    1500,
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listenerConn.Close()
	listener := listenerConn.(*Listener)
	listener.ignoreReset.Store(true)
	src := netip.MustParseAddrPort("127.0.0.1:20640")
	dst := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), serverPort)
	syn := buildSegment(src, dst, 5000, 0, tcpFlagSYN, segmentHeader{
		ttl:     linuxTTL,
		ipID:    1,
		window:  synWindowField(1360),
		options: clientSynOptions(1360, 1),
	}, nil)
	listener.handleRawPacket(syn, nil, 0, time.Now())
	key := streamKey{addr: src.Addr(), port: src.Port()}
	stream := listener.halfOpen[key]
	if stream == nil {
		t.Fatal("listener did not create a half-open stream")
	}
	if stream.mss != 1460 {
		t.Fatalf("server advertised MSS %d, want 1460", stream.mss)
	}
	if stream.maxPayload != 1348 {
		t.Fatalf("server segment payload limit %d, want 1348 (peer MSS 1360 minus timestamps)", stream.maxPayload)
	}
	ack := buildSegment(src, dst, 5001, stream.localISN+1, tcpFlagACK, testClientHeader(2), nil)
	listener.handleRawPacket(ack, nil, 0, time.Now())
	if _, loaded := listener.streams[key]; !loaded {
		t.Fatal("listener did not establish the stream")
	}
	oversized := make([]byte, stream.maxPayload+1)
	if _, err = listener.WriteTo(oversized, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(src.Port())}); err == nil {
		t.Fatal("listener accepted a segment over the peer MSS")
	}
}

//nolint:paralleltest // raw socket tests share process-wide port state
func TestClientHonorsPeerMSS(t *testing.T) {
	requireRoot(t)
	serverAddr := netip.MustParseAddrPort("127.0.0.1:" + strconv.Itoa(int(pickFreePort(t))))
	client, err := Dial(context.Background(), ClientOptions{
		Server:        serverAddr,
		Local:         netip.MustParseAddr("127.0.0.1"),
		SourcePortMin: 20660,
		SourcePortMax: 20679,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer client.Close()
	conn := client.(*clientConn)
	conn.ignoreReset.Store(true)
	conn.mu.Lock()
	conn.state = clientStateHandshaking
	conn.localISN = 1000
	conn.sndNext = 1001
	conn.window = newTCPWindow(linuxStackProfile, conn.localISN, 1460)
	conn.mu.Unlock()
	offer := parseSynOptions(clientSynOptions(1460, 1))
	header := segmentHeader{
		ttl:     linuxTTL,
		ipID:    1,
		window:  synWindowField(1000),
		options: serverSynOptions(1000, offer, 2),
	}
	synAck := buildSegment(serverAddr, conn.local, 5000, 1001, tcpFlagSYN|tcpFlagACK, header, nil)
	conn.handlePacket(synAck)
	if got, want := conn.MaxPayload(nil), 1000-tcpTimestampOptionLen-frameHeaderLen; got != want {
		t.Fatalf("client payload limit %d, want %d", got, want)
	}
	if _, err = conn.WriteTo(make([]byte, conn.MaxPayload(nil)+1), conn.remoteAddr); !errors.Is(err, syscall.EMSGSIZE) {
		t.Fatalf("oversized write reported %v, want EMSGSIZE", err)
	}
	if _, err = conn.WriteTo(make([]byte, conn.MaxPayload(nil)), conn.remoteAddr); err != nil {
		t.Fatalf("write at the peer MSS failed: %v", err)
	}
}

//nolint:paralleltest // raw socket tests share process-wide port state
func TestClientAcknowledgesOutOfOrderSegments(t *testing.T) {
	requireRoot(t)
	serverAddr := netip.MustParseAddrPort("127.0.0.1:" + strconv.Itoa(int(pickFreePort(t))))
	client, err := Dial(context.Background(), ClientOptions{
		Server:        serverAddr,
		Local:         netip.MustParseAddr("127.0.0.1"),
		SourcePortMin: 20680,
		SourcePortMax: 20699,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer client.Close()
	conn := client.(*clientConn)
	conn.ignoreReset.Store(true)
	conn.mu.Lock()
	conn.state = clientStateHandshaking
	conn.localISN = 1000
	conn.sndNext = 1001
	conn.window = newTCPWindow(linuxStackProfile, conn.localISN, 1460)
	conn.mu.Unlock()
	conn.handlePacket(buildSegment(serverAddr, conn.local, 5000, 1001, tcpFlagSYN|tcpFlagACK, testServerSynHeader(), nil))
	conn.mu.Lock()
	next := conn.recv.next
	conn.mu.Unlock()
	second := buildSegment(serverAddr, conn.local, next+5, 1001, tcpFlagACK|tcpFlagPSH, testServerHeader(tcpFlagACK|tcpFlagPSH, 1), []byte("second"))
	conn.handlePacket(second)
	conn.mu.Lock()
	if conn.recv.next != next {
		conn.mu.Unlock()
		t.Fatalf("out-of-order segment advanced the ACK number by %d", conn.recv.next-next)
	}
	conn.mu.Unlock()
	first := buildSegment(serverAddr, conn.local, next, 1001, tcpFlagACK|tcpFlagPSH, testServerHeader(tcpFlagACK|tcpFlagPSH, 2), []byte("first"))
	conn.handlePacket(first)
	conn.mu.Lock()
	after := conn.recv.next
	conn.mu.Unlock()
	if after != next+11 {
		t.Fatalf("filling the gap moved the ACK number to %d, want %d", after, next+11)
	}
	buffer := make([]byte, 32)
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := client.ReadFrom(buffer)
	if err != nil || !bytes.Equal(buffer[:n], []byte("second")) {
		t.Fatalf("payload delivery %q %v", buffer[:n], err)
	}
}

//nolint:paralleltest // raw socket tests share process-wide port state
func TestClientSplitsMergedPayload(t *testing.T) {
	requireRoot(t)
	serverAddr := netip.MustParseAddrPort("127.0.0.1:" + strconv.Itoa(int(pickFreePort(t))))
	client, err := Dial(context.Background(), ClientOptions{
		Server:        serverAddr,
		Local:         netip.MustParseAddr("127.0.0.1"),
		SourcePortMin: 20700,
		SourcePortMax: 20719,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer client.Close()
	conn := client.(*clientConn)
	conn.ignoreReset.Store(true)
	conn.mu.Lock()
	conn.state = clientStateHandshaking
	conn.localISN = 1000
	conn.sndNext = 1001
	conn.window = newTCPWindow(linuxStackProfile, conn.localISN, 1460)
	conn.mu.Unlock()
	conn.handlePacket(buildSegment(serverAddr, conn.local, 5000, 1001, tcpFlagSYN|tcpFlagACK, testServerSynHeader(), nil))
	conn.mu.Lock()
	next := conn.recv.next
	conn.mu.Unlock()
	merged := appendFrame(appendFrame(nil, []byte("first")), []byte("second"))
	segment := buildSegment(serverAddr, conn.local, next, 1001, tcpFlagACK|tcpFlagPSH, testServerHeader(tcpFlagACK|tcpFlagPSH, 1), merged)
	conn.handlePacket(segment)
	buffer := make([]byte, 32)
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := client.ReadFrom(buffer)
	if err != nil || string(buffer[:n]) != "first" {
		t.Fatalf("first merged datagram %q %v", buffer[:n], err)
	}
	n, _, err = client.ReadFrom(buffer)
	if err != nil || string(buffer[:n]) != "second" {
		t.Fatalf("second merged datagram %q %v", buffer[:n], err)
	}
	conn.mu.Lock()
	after := conn.recv.next
	conn.mu.Unlock()
	if after != next+uint32(len(merged)) {
		t.Fatalf("merged payload advanced the ACK number to %d, want %d", after, next+uint32(len(merged)))
	}
}
