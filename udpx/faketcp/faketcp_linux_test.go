//go:build linux

package faketcp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/udpx/engine"
	"github.com/sagernet/sing-quic/udpx/handshake"
	"github.com/sagernet/sing-quic/udpx/udpio"
)

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("faketcp integration tests require root")
	}
}

//nolint:paralleltest // raw socket tests share process-wide port state
func TestBuildFilterProgramShape(t *testing.T) {
	for _, filter := range []bpfFilter{
		{
			srcIP:   netip.MustParseAddr("192.0.2.1"),
			dstIP:   netip.MustParseAddr("198.51.100.2"),
			srcPort: 443,
			dstPort: 20000,
		},
		{
			ipv6:    true,
			srcIP:   netip.MustParseAddr("2001:db8::1"),
			dstIP:   netip.MustParseAddr("2001:db8::2"),
			srcPort: 443,
			dstPort: 20000,
		},
	} {
		program := buildFilter(filter)
		if len(program) == 0 || len(program) > 64 {
			t.Fatalf("unexpected filter length %d", len(program))
		}
		if program[len(program)-2].K != 0xffff || program[len(program)-1].K != 0 {
			t.Fatal("filter must end in accept/reject returns")
		}
	}
}

func TestDefaultSourcePortRange(t *testing.T) {
	t.Parallel()
	low, high := DefaultSourcePortRange()
	if low == 0 || high < low {
		t.Fatalf("invalid default range %d-%d", low, high)
	}
	kernelLow, kernelHigh := kernelEphemeralPortRange()
	if high >= kernelLow && low <= kernelHigh {
		t.Logf("kernel range %d-%d overlaps fallback %d-%d", kernelLow, kernelHigh, low, high)
	}
}

func pickFreePort(t *testing.T) uint16 {
	t.Helper()
	return pickFreePortFor(t, "udp4", "127.0.0.1:0")
}

func pickFreePortFor(t *testing.T, network, address string) uint16 {
	t.Helper()
	conn, err := net.ListenPacket(network, address)
	if err != nil {
		t.Fatalf("pick free port: %v", err)
	}
	port := uint16(conn.LocalAddr().(*net.UDPAddr).Port)
	_ = conn.Close()
	return port
}

func requireIPv6Loopback(t *testing.T) {
	t.Helper()
	probe, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback is unavailable: %v", err)
	}
	_ = probe.Close()
}

//nolint:paralleltest // raw socket tests share process-wide port state
func TestLoopbackExchange(t *testing.T) {
	serverPort := pickFreePort(t)
	clientPortMin := uint16(20000)
	clientPortMax := uint16(20039)

	listener, err := Listen(ListenOptions{
		ListenAddr: netip.MustParseAddr("127.0.0.1"),
		Port:       serverPort,
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	listener.(*Listener).ignoreReset.Store(true)

	client, err := Dial(context.Background(), ClientOptions{
		Server:        netip.MustParseAddrPort("127.0.0.1:" + strconv.Itoa(int(serverPort))),
		Local:         netip.MustParseAddr("127.0.0.1"),
		SourcePortMin: clientPortMin,
		SourcePortMax: clientPortMax,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer client.Close()
	client.(*clientConn).ignoreReset.Store(true)

	remote := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(serverPort)}
	payload := []byte("hello from client")
	if n, err := client.WriteTo(payload, remote); err != nil || n != len(payload) {
		t.Fatalf("client write: n=%d err=%v", n, err)
	}

	serverBuffer := make([]byte, 2048)
	_ = listener.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, source, err := listener.ReadFrom(serverBuffer)
	if err != nil {
		t.Fatalf("server read: %v", err)
	}
	if !bytes.Equal(serverBuffer[:n], payload) {
		t.Fatalf("server got payload %q", serverBuffer[:n])
	}
	udpSource, ok := source.(*net.UDPAddr)
	if !ok || !udpSource.IP.Equal(net.IPv4(127, 0, 0, 1)) || udpSource.Port < int(clientPortMin) || udpSource.Port > int(clientPortMax) {
		t.Fatalf("unexpected source address %v", source)
	}

	response := []byte("hello from server")
	if n, err := listener.WriteTo(response, source); err != nil || n != len(response) {
		t.Fatalf("server write: n=%d err=%v", n, err)
	}
	clientBuffer := make([]byte, 2048)
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, remoteSource, err := client.ReadFrom(clientBuffer)
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	if !bytes.Equal(clientBuffer[:n], response) {
		t.Fatalf("client got payload %q", clientBuffer[:n])
	}
	if remoteSource.String() != remote.String() {
		t.Fatalf("unexpected remote source %v", remoteSource)
	}

	oversized := make([]byte, maxSegmentPayloadFor(netip.MustParseAddr("127.0.0.1"))+1)
	if _, err = client.WriteTo(oversized, remote); !errors.Is(err, syscall.EMSGSIZE) {
		t.Fatalf("expected EMSGSIZE, got %v", err)
	}
}

//nolint:paralleltest // raw socket tests share process-wide port state
func TestLoopbackExchangeIPv6(t *testing.T) {
	requireRoot(t)
	requireIPv6Loopback(t)
	serverPort := pickFreePortFor(t, "udp6", "[::1]:0")
	clientPortMin := uint16(20100)
	clientPortMax := uint16(20139)

	listener, err := Listen(ListenOptions{
		ListenAddr: netip.MustParseAddr("::1"),
		Port:       serverPort,
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	listener.(*Listener).ignoreReset.Store(true)

	client, err := Dial(context.Background(), ClientOptions{
		Server:        netip.MustParseAddrPort("[::1]:" + strconv.Itoa(int(serverPort))),
		Local:         netip.MustParseAddr("::1"),
		SourcePortMin: clientPortMin,
		SourcePortMax: clientPortMax,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer client.Close()
	client.(*clientConn).ignoreReset.Store(true)

	remote := &net.UDPAddr{IP: net.ParseIP("::1"), Port: int(serverPort)}
	payload := []byte("hello from client v6")
	if n, err := client.WriteTo(payload, remote); err != nil || n != len(payload) {
		t.Fatalf("client write: n=%d err=%v", n, err)
	}

	serverBuffer := make([]byte, 2048)
	_ = listener.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, source, err := listener.ReadFrom(serverBuffer)
	if err != nil {
		t.Fatalf("server read: %v", err)
	}
	if !bytes.Equal(serverBuffer[:n], payload) {
		t.Fatalf("server got payload %q", serverBuffer[:n])
	}
	udpSource, ok := source.(*net.UDPAddr)
	if !ok || !udpSource.IP.Equal(net.ParseIP("::1")) || udpSource.Port < int(clientPortMin) || udpSource.Port > int(clientPortMax) {
		t.Fatalf("unexpected source address %v", source)
	}

	response := []byte("hello from server v6")
	if n, err := listener.WriteTo(response, source); err != nil || n != len(response) {
		t.Fatalf("server write: n=%d err=%v", n, err)
	}
	clientBuffer := make([]byte, 2048)
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, remoteSource, err := client.ReadFrom(clientBuffer)
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	if !bytes.Equal(clientBuffer[:n], response) {
		t.Fatalf("client got payload %q", clientBuffer[:n])
	}
	if remoteSource.String() != remote.String() {
		t.Fatalf("unexpected remote source %v", remoteSource)
	}

	oversized := make([]byte, maxSegmentPayloadFor(netip.MustParseAddr("::1"))+1)
	if _, err = client.WriteTo(oversized, remote); !errors.Is(err, syscall.EMSGSIZE) {
		t.Fatalf("expected EMSGSIZE, got %v", err)
	}
}

//nolint:paralleltest // raw socket tests share process-wide port state
func TestDualStackListenerAcceptsBothFamilies(t *testing.T) {
	requireRoot(t)
	requireIPv6Loopback(t)
	serverPort := pickFreePortFor(t, "udp4", "127.0.0.1:0")

	listenerConn, err := Listen(ListenOptions{
		ListenAddr: netip.MustParseAddr("::"),
		Port:       serverPort,
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listenerConn.Close()
	listener := listenerConn.(*Listener)
	listener.ignoreReset.Store(true)
	if listener.socket4 == nil || listener.socket6 == nil {
		t.Fatal("dual-stack listener did not open both address families")
	}

	for _, testCase := range []struct {
		name   string
		server string
		local  string
		portLo uint16
		portHi uint16
	}{
		{"ipv4", "127.0.0.1:" + strconv.Itoa(int(serverPort)), "127.0.0.1", 20200, 20219},
		{"ipv6", "[::1]:" + strconv.Itoa(int(serverPort)), "::1", 20220, 20239},
	} {
		client, dialErr := Dial(context.Background(), ClientOptions{
			Server:        netip.MustParseAddrPort(testCase.server),
			Local:         netip.MustParseAddr(testCase.local),
			SourcePortMin: testCase.portLo,
			SourcePortMax: testCase.portHi,
		})
		if dialErr != nil {
			t.Fatalf("%s dial: %v", testCase.name, dialErr)
		}
		client.(*clientConn).ignoreReset.Store(true)
		remote, parseErr := net.ResolveUDPAddr("udp", testCase.server)
		if parseErr != nil {
			t.Fatalf("%s resolve: %v", testCase.name, parseErr)
		}
		payload := []byte("hello " + testCase.name)
		if _, writeErr := client.WriteTo(payload, remote); writeErr != nil {
			t.Fatalf("%s write: %v", testCase.name, writeErr)
		}
		buffer := make([]byte, 128)
		_ = listenerConn.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, source, readErr := listenerConn.ReadFrom(buffer)
		if readErr != nil || !bytes.Equal(buffer[:n], payload) {
			t.Fatalf("%s read: %q %v", testCase.name, buffer[:n], readErr)
		}
		if _, writeErr := listenerConn.WriteTo([]byte("ack "+testCase.name), source); writeErr != nil {
			t.Fatalf("%s server write: %v", testCase.name, writeErr)
		}
		_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, _, readErr = client.ReadFrom(buffer)
		if readErr != nil || string(buffer[:n]) != "ack "+testCase.name {
			t.Fatalf("%s client read: %q %v", testCase.name, buffer[:n], readErr)
		}
		_ = client.Close()
	}
}

//nolint:paralleltest // raw socket tests share process-wide port state
func TestListenerWriteWithoutStreamFails(t *testing.T) {
	requireRoot(t)
	serverPort := pickFreePort(t)
	listener, err := Listen(ListenOptions{
		ListenAddr: netip.MustParseAddr("127.0.0.1"),
		Port:       serverPort,
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	payload := []byte("no such stream")
	remote := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 23456}
	if _, err = listener.WriteTo(payload, remote); !errors.Is(err, udpio.ErrStreamClosed) {
		t.Fatalf("write without a stream reported %v", err)
	}
	batch := listener.(udpio.Conn)
	if written, err := batch.WritePackets([]udpio.Packet{{Data: payload, Addr: remote}}); err == nil || written != 0 {
		t.Fatalf("batch write without a stream reported written=%d err=%v", written, err)
	}
}

//nolint:paralleltest // raw socket tests share process-wide port state
func TestClientOutOfOrderDelivery(t *testing.T) {
	serverPort := pickFreePort(t)

	client, err := Dial(context.Background(), ClientOptions{
		Server:        netip.MustParseAddrPort("127.0.0.1:" + strconv.Itoa(int(serverPort))),
		Local:         netip.MustParseAddr("127.0.0.1"),
		SourcePortMin: 20040,
		SourcePortMax: 20049,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer client.Close()
	conn := client.(*clientConn)
	conn.ignoreReset.Store(true)
	serverAddr := netip.MustParseAddrPort("127.0.0.1:" + strconv.Itoa(int(serverPort)))

	conn.mu.Lock()
	conn.state = clientStateHandshaking
	conn.localISN = 1000
	conn.sndNext = 1001
	conn.mu.Unlock()
	synAck := buildSegment(serverAddr, conn.local, 5000, 1001, tcpFlagSYN|tcpFlagACK, handshakeOptions, nil)
	conn.handlePacket(synAck)
	conn.mu.Lock()
	established := conn.state == clientStateEstablished
	conn.mu.Unlock()
	if !established {
		t.Fatal("client did not establish after SYN-ACK")
	}

	first := buildSegment(serverAddr, conn.local, 5001, 1001, tcpFlagACK|tcpFlagPSH, nil, []byte("first"))
	second := buildSegment(serverAddr, conn.local, 5020, 1001, tcpFlagACK|tcpFlagPSH, nil, []byte("second"))
	conn.handlePacket(second)
	conn.handlePacket(first)

	buffer := make([]byte, 64)
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := client.ReadFrom(buffer)
	if err != nil || string(buffer[:n]) != "second" {
		t.Fatalf("expected out-of-order second packet first, got %q %v", buffer[:n], err)
	}
	n, _, err = client.ReadFrom(buffer)
	if err != nil || string(buffer[:n]) != "first" {
		t.Fatalf("expected delayed first packet second, got %q %v", buffer[:n], err)
	}
}

//nolint:paralleltest // raw socket tests share process-wide port state
func TestClientResetFailsPath(t *testing.T) {
	serverPort := pickFreePort(t)
	client, err := Dial(context.Background(), ClientOptions{
		Server:        netip.MustParseAddrPort("127.0.0.1:" + strconv.Itoa(int(serverPort))),
		Local:         netip.MustParseAddr("127.0.0.1"),
		SourcePortMin: 20050,
		SourcePortMax: 20059,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer client.Close()
	conn := client.(*clientConn)
	serverAddr := netip.MustParseAddrPort("127.0.0.1:" + strconv.Itoa(int(serverPort)))
	conn.mu.Lock()
	conn.state = clientStateHandshaking
	conn.localISN = 2000
	conn.sndNext = 2001
	conn.mu.Unlock()
	conn.handlePacket(buildSegment(serverAddr, conn.local, 6000, 2001, tcpFlagSYN|tcpFlagACK, handshakeOptions, nil))
	conn.handlePacket(buildSegment(serverAddr, conn.local, 6001, 2001, tcpFlagRST|tcpFlagACK, nil, nil))
	remote := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(serverPort)}
	if _, err = client.WriteTo([]byte("after reset"), remote); !errors.Is(err, net.ErrClosed) && !strings.Contains(err.Error(), "reset") {
		t.Fatalf("expected closed error after RST, got %v", err)
	}
	buffer := make([]byte, 64)
	_ = client.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, _, err = client.ReadFrom(buffer); err == nil {
		t.Fatal("expected read error after RST")
	}
}

type udpxTestHandler struct {
	streams   chan *engine.Stream
	datagrams chan []byte
	closed    chan error
}

func newUDPXTestHandler() *udpxTestHandler {
	return &udpxTestHandler{
		streams:   make(chan *engine.Stream, 8),
		datagrams: make(chan []byte, 64),
		closed:    make(chan error, 1),
	}
}

func (h *udpxTestHandler) OnDatagram(_ *engine.Conn, data []byte) {
	select {
	case h.datagrams <- append([]byte(nil), data...):
	default:
	}
}

func (h *udpxTestHandler) OnStream(_ *engine.Conn, stream *engine.Stream) {
	h.streams <- stream
}

func (h *udpxTestHandler) OnClose(_ *engine.Conn, cause error) {
	select {
	case h.closed <- cause:
	default:
	}
}

type udpxTestVerifier struct {
	credential handshake.Credential
}

func (v udpxTestVerifier) Lookup(keyID [handshake.KeyIDLen]byte) (handshake.Credential, bool) {
	if keyID != v.credential.KeyID() {
		return handshake.Credential{}, false
	}
	return v.credential, true
}

//nolint:paralleltest // raw socket tests share process-wide port state
func TestUDPXOverFakeTCP(t *testing.T) {
	serverPort := pickFreePort(t)
	listenerConn, err := Listen(ListenOptions{
		ListenAddr: netip.MustParseAddr("127.0.0.1"),
		Port:       serverPort,
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listenerConn.Close()
	listenerConn.(*Listener).ignoreReset.Store(true)

	credential := handshake.NewCredential("password")
	serverHandler := newUDPXTestHandler()
	udpxListener, err := engine.Listen(listenerConn, udpxTestVerifier{credential: credential}, engine.Config{MTU: 1452}, engine.Dependencies{
		NewHandler: func(*engine.Conn) engine.Handler { return serverHandler },
	})
	if err != nil {
		t.Fatalf("udpx listen: %v", err)
	}
	defer udpxListener.Close()

	fakeClient, err := Dial(context.Background(), ClientOptions{
		Server:        netip.MustParseAddrPort("127.0.0.1:" + strconv.Itoa(int(serverPort))),
		Local:         netip.MustParseAddr("127.0.0.1"),
		SourcePortMin: 20060,
		SourcePortMax: 20079,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	fakeClient.(*clientConn).ignoreReset.Store(true)
	clientHandler := newUDPXTestHandler()
	client, err := engine.Dial(context.Background(), fakeClient, fakeClient.(*clientConn).RemoteAddr(), credential, engine.Config{MTU: 1452}, engine.Dependencies{
		NewHandler: func(*engine.Conn) engine.Handler { return clientHandler },
	})
	if err != nil {
		t.Fatalf("udpx dial: %v", err)
	}
	defer client.CloseWithError(nil)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	if _, err = stream.Write([]byte("hello stream")); err != nil {
		t.Fatalf("write stream: %v", err)
	}
	var accepted *engine.Stream
	select {
	case accepted = <-serverHandler.streams:
	case <-ctx.Done():
		t.Fatal("server did not accept the stream")
	}
	buffer := make([]byte, 64)
	n, err := accepted.Read(buffer)
	if err != nil || string(buffer[:n]) != "hello stream" {
		t.Fatalf("server stream read %q %v", buffer[:n], err)
	}
	if _, err = accepted.Write([]byte("hello client")); err != nil {
		t.Fatalf("server stream write: %v", err)
	}
	n, err = stream.Read(buffer)
	if err != nil || string(buffer[:n]) != "hello client" {
		t.Fatalf("client stream read %q %v", buffer[:n], err)
	}

	if err = client.SendDatagram([]byte("datagram up")); err != nil {
		t.Fatalf("client datagram: %v", err)
	}
	select {
	case data := <-serverHandler.datagrams:
		if string(data) != "datagram up" {
			t.Fatalf("server datagram %q", data)
		}
	case <-ctx.Done():
		t.Fatal("server did not receive the datagram")
	}
}

//nolint:paralleltest // raw socket tests share process-wide port state
func TestUDPXOverFakeTCPIPv6(t *testing.T) {
	requireRoot(t)
	requireIPv6Loopback(t)
	serverPort := pickFreePortFor(t, "udp6", "[::1]:0")
	listenerConn, err := Listen(ListenOptions{
		ListenAddr: netip.MustParseAddr("::1"),
		Port:       serverPort,
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listenerConn.Close()
	listenerConn.(*Listener).ignoreReset.Store(true)

	credential := handshake.NewCredential("password")
	serverHandler := newUDPXTestHandler()
	udpxListener, err := engine.Listen(listenerConn, udpxTestVerifier{credential: credential}, engine.Config{MTU: 1232}, engine.Dependencies{
		NewHandler: func(*engine.Conn) engine.Handler { return serverHandler },
	})
	if err != nil {
		t.Fatalf("udpx listen: %v", err)
	}
	defer udpxListener.Close()

	fakeClient, err := Dial(context.Background(), ClientOptions{
		Server:        netip.MustParseAddrPort("[::1]:" + strconv.Itoa(int(serverPort))),
		Local:         netip.MustParseAddr("::1"),
		SourcePortMin: 20300,
		SourcePortMax: 20319,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	fakeClient.(*clientConn).ignoreReset.Store(true)
	clientHandler := newUDPXTestHandler()
	client, err := engine.Dial(context.Background(), fakeClient, fakeClient.(*clientConn).RemoteAddr(), credential, engine.Config{MTU: 1232}, engine.Dependencies{
		NewHandler: func(*engine.Conn) engine.Handler { return clientHandler },
	})
	if err != nil {
		t.Fatalf("udpx dial: %v", err)
	}
	defer client.CloseWithError(nil)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	if _, err = stream.Write([]byte("hello stream v6")); err != nil {
		t.Fatalf("write stream: %v", err)
	}
	var accepted *engine.Stream
	select {
	case accepted = <-serverHandler.streams:
	case <-ctx.Done():
		t.Fatal("server did not accept the stream")
	}
	buffer := make([]byte, 64)
	n, err := accepted.Read(buffer)
	if err != nil || string(buffer[:n]) != "hello stream v6" {
		t.Fatalf("server stream read %q %v", buffer[:n], err)
	}
	if _, err = accepted.Write([]byte("hello client v6")); err != nil {
		t.Fatalf("server stream write: %v", err)
	}
	n, err = stream.Read(buffer)
	if err != nil || string(buffer[:n]) != "hello client v6" {
		t.Fatalf("client stream read %q %v", buffer[:n], err)
	}
	if err = client.SendDatagram([]byte("datagram up v6")); err != nil {
		t.Fatalf("client datagram: %v", err)
	}
	select {
	case data := <-serverHandler.datagrams:
		if string(data) != "datagram up v6" {
			t.Fatalf("server datagram %q", data)
		}
	case <-ctx.Done():
		t.Fatal("server did not receive the datagram")
	}
}

//nolint:paralleltest // raw socket tests share process-wide port state
func TestUDPXEndsAfterTimeoutWhenFakeTCPPeerCloses(t *testing.T) {
	serverPort := pickFreePort(t)
	listenerConn, err := Listen(ListenOptions{
		ListenAddr: netip.MustParseAddr("127.0.0.1"),
		Port:       serverPort,
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listenerConn.Close()
	listenerConn.(*Listener).ignoreReset.Store(true)

	credential := handshake.NewCredential("password")
	serverHandler := newUDPXTestHandler()
	udpxListener, err := engine.Listen(listenerConn, udpxTestVerifier{credential: credential}, engine.Config{MTU: 1452, IdleTimeout: 500 * time.Millisecond}, engine.Dependencies{
		NewHandler: func(*engine.Conn) engine.Handler { return serverHandler },
	})
	if err != nil {
		t.Fatalf("udpx listen: %v", err)
	}
	defer udpxListener.Close()

	fakeClient, err := Dial(context.Background(), ClientOptions{
		Server:        netip.MustParseAddrPort("127.0.0.1:" + strconv.Itoa(int(serverPort))),
		Local:         netip.MustParseAddr("127.0.0.1"),
		SourcePortMin: 20080,
		SourcePortMax: 20099,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	fakeClient.(*clientConn).ignoreReset.Store(true)
	client, err := engine.Dial(context.Background(), fakeClient, fakeClient.(*clientConn).RemoteAddr(), credential, engine.Config{MTU: 1452}, engine.Dependencies{
		NewHandler: func(*engine.Conn) engine.Handler { return newUDPXTestHandler() },
	})
	if err != nil {
		t.Fatalf("udpx dial: %v", err)
	}
	defer client.CloseWithError(nil)

	if err = client.SendDatagram([]byte("up")); err != nil {
		t.Fatalf("client datagram: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	select {
	case <-serverHandler.datagrams:
	case <-ctx.Done():
		t.Fatal("the server did not receive the datagram")
	}

	_ = fakeClient.Close()
	select {
	case cause := <-serverHandler.closed:
		if !errors.Is(cause, engine.ErrIdleTimeout) && !errors.Is(cause, engine.ErrProbeTimeout) {
			t.Fatalf("the session ended with %v", cause)
		}
		if !engine.IsNormalClose(cause) {
			t.Fatalf("a silent fake TCP peer was reported as a failure: %v", cause)
		}
	case <-ctx.Done():
		t.Fatal("the server did not time out after the fake TCP flow closed")
	}
}

//nolint:paralleltest // raw socket tests share process-wide port state
func TestUDPXOverFakeTCPBulkStream(t *testing.T) {
	serverPort := pickFreePort(t)
	listenerConn, err := Listen(ListenOptions{
		ListenAddr: netip.MustParseAddr("127.0.0.1"),
		Port:       serverPort,
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listenerConn.Close()
	listenerConn.(*Listener).ignoreReset.Store(true)

	credential := handshake.NewCredential("password")
	serverHandler := newUDPXTestHandler()
	udpxListener, err := engine.Listen(listenerConn, udpxTestVerifier{credential: credential}, engine.Config{MTU: 1452}, engine.Dependencies{
		NewHandler: func(*engine.Conn) engine.Handler { return serverHandler },
	})
	if err != nil {
		t.Fatalf("udpx listen: %v", err)
	}
	defer udpxListener.Close()

	fakeClient, err := Dial(context.Background(), ClientOptions{
		Server:        netip.MustParseAddrPort("127.0.0.1:" + strconv.Itoa(int(serverPort))),
		Local:         netip.MustParseAddr("127.0.0.1"),
		SourcePortMin: 20140,
		SourcePortMax: 20159,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	fakeClient.(*clientConn).ignoreReset.Store(true)
	client, err := engine.Dial(context.Background(), fakeClient, fakeClient.(*clientConn).RemoteAddr(), credential, engine.Config{MTU: 1452}, engine.Dependencies{
		NewHandler: func(*engine.Conn) engine.Handler { return newUDPXTestHandler() },
	})
	if err != nil {
		t.Fatalf("udpx dial: %v", err)
	}
	defer client.CloseWithError(nil)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	payload := make([]byte, 512*1024)
	for index := range payload {
		payload[index] = byte(index * 31)
	}
	received := make([]byte, len(payload))
	go func() {
		_, _ = stream.Write(payload)
		_ = stream.CloseWrite()
	}()
	var accepted *engine.Stream
	select {
	case accepted = <-serverHandler.streams:
	case <-ctx.Done():
		t.Fatal("server did not accept the stream")
	}
	if _, err = io.ReadFull(accepted, received); err != nil {
		t.Fatalf("server read: %v", err)
	}
	if !bytes.Equal(received, payload) {
		t.Fatal("the bulk upload arrived corrupted")
	}
	received = make([]byte, len(payload))
	go func() {
		_, _ = accepted.Write(payload)
		_ = accepted.CloseWrite()
	}()
	if _, err = io.ReadFull(stream, received); err != nil {
		t.Fatalf("client read: %v", err)
	}
	if !bytes.Equal(received, payload) {
		t.Fatal("the bulk download arrived corrupted")
	}
}

type pathMigrationHandler struct {
	datagrams chan []byte
	closed    chan error
}

func newPathMigrationHandler() *pathMigrationHandler {
	return &pathMigrationHandler{
		datagrams: make(chan []byte, 16),
		closed:    make(chan error, 1),
	}
}

func (h *pathMigrationHandler) OnDatagram(_ *engine.Conn, data []byte) {
	select {
	case h.datagrams <- append([]byte(nil), data...):
	default:
	}
}

func (h *pathMigrationHandler) OnStream(*engine.Conn, *engine.Stream) {}

func (h *pathMigrationHandler) OnClose(_ *engine.Conn, cause error) {
	select {
	case h.closed <- cause:
	default:
	}
}

//nolint:paralleltest // raw socket tests share process-wide port state
func TestUDPXOverFakeTCPMigratesPath(t *testing.T) {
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
	listenerConn.(*Listener).ignoreReset.Store(true)

	credential := handshake.NewCredential("password")
	serverHandler := newPathMigrationHandler()
	var serverConn *engine.Conn
	udpxListener, err := engine.Listen(listenerConn, udpxTestVerifier{credential: credential}, engine.Config{MTU: 1452}, engine.Dependencies{
		NewHandler: func(conn *engine.Conn) engine.Handler {
			serverConn = conn
			return serverHandler
		},
	})
	if err != nil {
		t.Fatalf("udpx listen: %v", err)
	}
	defer udpxListener.Close()

	serverAddress := netip.MustParseAddrPort("127.0.0.1:" + strconv.Itoa(int(serverPort)))
	dialFake := func() net.PacketConn {
		conn, dialErr := Dial(context.Background(), ClientOptions{
			Server:        serverAddress,
			Local:         netip.MustParseAddr("127.0.0.1"),
			SourcePortMin: 20220,
			SourcePortMax: 20239,
		})
		if dialErr != nil {
			t.Fatalf("dial fake TCP: %v", dialErr)
		}
		conn.(*clientConn).ignoreReset.Store(true)
		return conn
	}
	firstPath := dialFake()
	clientHandler := newUDPXTestHandler()
	client, err := engine.Dial(context.Background(), firstPath, firstPath.(*clientConn).RemoteAddr(), credential, engine.Config{MTU: 1452}, engine.Dependencies{
		NewHandler: func(*engine.Conn) engine.Handler { return clientHandler },
		NewPath: func() (net.PacketConn, net.Addr, error) {
			time.Sleep(200 * time.Millisecond)
			conn := dialFake()
			return conn, conn.(*clientConn).RemoteAddr(), nil
		},
	})
	if err != nil {
		t.Fatalf("udpx dial: %v", err)
	}
	defer client.CloseWithError(nil)

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err = client.SendDatagram([]byte("before migration")); err != nil {
		t.Fatalf("send datagram before migration: %v", err)
	}
	select {
	case data := <-serverHandler.datagrams:
		if string(data) != "before migration" {
			t.Fatalf("server datagram %q", data)
		}
	case <-ctx.Done():
		t.Fatal("server did not receive the datagram before migration")
	}

	if err = firstPath.Close(); err != nil {
		t.Fatalf("close first path: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for client.Stats().PathSwitches < 1 {
		if time.Now().After(deadline) {
			t.Fatalf("client did not migrate to a new path, switches %d", client.Stats().PathSwitches)
		}
		time.Sleep(20 * time.Millisecond)
	}
	select {
	case cause := <-serverHandler.closed:
		t.Fatalf("server closed the udpx session when the old fake TCP path ended: %v", cause)
	default:
	}

	if err = client.SendDatagram([]byte("after migration")); err != nil {
		t.Fatalf("send datagram after migration: %v", err)
	}
	select {
	case data := <-serverHandler.datagrams:
		if string(data) != "after migration" {
			t.Fatalf("server datagram after migration %q", data)
		}
	case <-ctx.Done():
		t.Fatal("server did not receive the datagram after migration")
	}
	if err = serverConn.SendDatagram([]byte("server reply")); err != nil {
		t.Fatalf("send server reply: %v", err)
	}
	select {
	case data := <-clientHandler.datagrams:
		if string(data) != "server reply" {
			t.Fatalf("client datagram %q", data)
		}
	case <-ctx.Done():
		t.Fatal("client did not receive the datagram after migration")
	}
	select {
	case cause := <-serverHandler.closed:
		t.Fatalf("server closed the udpx session after migration: %v", cause)
	default:
	}
}

//nolint:paralleltest // raw socket tests share process-wide port state
func TestClientSequenceDoesNotAdvanceOnSendFailure(t *testing.T) {
	requireRoot(t)
	serverAddr := netip.MustParseAddrPort("127.0.0.1:" + strconv.Itoa(int(pickFreePort(t))))
	client, err := Dial(context.Background(), ClientOptions{
		Server:        serverAddr,
		Local:         netip.MustParseAddr("127.0.0.1"),
		SourcePortMin: 20240,
		SourcePortMax: 20259,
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
	conn.mu.Unlock()
	serverEndpoint := netip.AddrPortFrom(serverAddr.Addr(), serverAddr.Port())
	synAck := buildSegment(serverEndpoint, conn.local, 5000, 1001, tcpFlagSYN|tcpFlagACK, handshakeOptions, nil)
	conn.handlePacket(synAck)
	conn.mu.Lock()
	established := conn.state == clientStateEstablished
	before := conn.sndNext
	conn.mu.Unlock()
	if !established {
		t.Fatal("fake TCP handshake did not complete")
	}
	conn.socket.close()
	if _, err = conn.WriteTo(make([]byte, maxSegmentPayloadFor(serverAddr.Addr())), conn.remoteAddr); err == nil {
		t.Fatal("write on a closed raw socket succeeded")
	}
	conn.mu.Lock()
	after := conn.sndNext
	conn.mu.Unlock()
	if after != before {
		t.Fatalf("failed send advanced the sequence by %d bytes", after-before)
	}
}
