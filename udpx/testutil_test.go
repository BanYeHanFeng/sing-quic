package udpx

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func udpConn(t *testing.T) net.PacketConn {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
	})
	return conn
}

func skipInShort(t *testing.T) {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping simulated path test in short mode")
	}
}

func testContext(t *testing.T, timeout time.Duration) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	t.Cleanup(cancel)
	return ctx
}

func waitDone(t *testing.T, ctx context.Context, timeout time.Duration) {
	t.Helper()
	select {
	case <-ctx.Done():
	case <-time.After(timeout):
		t.Fatal("the connection did not end")
	}
}

type testVerifier struct {
	credential Credential
}

func (v testVerifier) Lookup(keyID [keyIDLen]byte) (Credential, bool) {
	if keyID != v.credential.KeyID() {
		return Credential{}, false
	}
	return v.credential, true
}

type testPeer struct {
	*Conn
	streams   chan *Stream
	datagrams chan []byte
	closed    chan error
}

func newTestPeer(conn *Conn) *testPeer {
	return &testPeer{
		Conn:      conn,
		streams:   make(chan *Stream, initialStreams),
		datagrams: make(chan []byte, 4096),
		closed:    make(chan error, 1),
	}
}

func (p *testPeer) OnDatagram(conn *Conn, data []byte) {
	p.datagrams <- data
}

func (p *testPeer) OnStream(conn *Conn, stream *Stream) {
	p.streams <- stream
}

func (p *testPeer) OnClose(conn *Conn, cause error) {
	select {
	case p.closed <- cause:
	default:
	}
}

func (p *testPeer) AcceptStream(ctx context.Context) (*Stream, error) {
	select {
	case stream := <-p.streams:
		return stream, nil
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	case <-p.Context().Done():
		return nil, context.Cause(p.Context())
	}
}

func (p *testPeer) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	select {
	case datagram := <-p.datagrams:
		return datagram, nil
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	case <-p.Context().Done():
		return nil, context.Cause(p.Context())
	}
}

func testListen(t *testing.T, socket net.PacketConn, credential Credential, config Config, deps Dependencies) (*Listener, chan *testPeer) {
	t.Helper()
	peers := make(chan *testPeer, 8)
	deps.NewHandler = func(conn *Conn) Handler {
		peer := newTestPeer(conn)
		peers <- peer
		return peer
	}
	listener, err := Listen(socket, testVerifier{credential: credential}, config, deps)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = listener.Close()
	})
	return listener, peers
}

func testAccept(t *testing.T, ctx context.Context, peers chan *testPeer) *testPeer {
	t.Helper()
	select {
	case peer := <-peers:
		return peer
	case <-ctx.Done():
		t.Fatal("the listener accepted no connection")
		return nil
	}
}

func testDial(t *testing.T, ctx context.Context, socket net.PacketConn, remote net.Addr, credential Credential, config Config, deps Dependencies) *testPeer {
	t.Helper()
	var peer *testPeer
	newHandler := deps.NewHandler
	deps.NewHandler = func(conn *Conn) Handler {
		if newHandler != nil {
			return newHandler(conn)
		}
		peer = newTestPeer(conn)
		return peer
	}
	conn, err := Dial(ctx, socket, remote, credential, config, deps)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = conn.CloseWithError(nil)
	})
	if peer == nil {
		peer = &testPeer{Conn: conn}
	}
	return peer
}

func testSetup(t *testing.T, clientConfig, serverConfig Config) (*testPeer, *testPeer, *Listener) {
	t.Helper()
	return testSetupDeps(t, clientConfig, serverConfig, Dependencies{}, Dependencies{})
}

func testSetupDeps(t *testing.T, clientConfig, serverConfig Config, clientDeps, serverDeps Dependencies) (*testPeer, *testPeer, *Listener) {
	t.Helper()
	if clientConfig.MTU == 0 {
		clientConfig.MTU = mtuIPv4
	}
	if serverConfig.MTU == 0 {
		serverConfig.MTU = mtuIPv4
	}
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, peers := testListen(t, listenerConn, credential, serverConfig, serverDeps)
	client := testDial(t, testContext(t, 5*time.Second), udpConn(t), listenerConn.LocalAddr(), credential, clientConfig, clientDeps)
	server := testAccept(t, testContext(t, 5*time.Second), peers)
	return client, server, listener
}

func waitPath(t *testing.T, conn *Conn, socket net.PacketConn) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for conn.LocalAddr().String() != socket.LocalAddr().String() {
		if time.Now().After(deadline) {
			t.Fatal("the connection did not take the new path")
		}
		time.Sleep(time.Millisecond)
	}
}

func testSetupRepath(t *testing.T, clientConfig, serverConfig Config) (*testPeer, *testPeer, *Listener, func(net.PacketConn)) {
	t.Helper()
	sockets := make(chan net.PacketConn, 1)
	var client *testPeer
	clientDeps := Dependencies{
		NewPath: func() (net.PacketConn, net.Addr, error) {
			select {
			case socket := <-sockets:
				return socket, client.RemoteAddr(), nil
			default:
				return nil, nil, errors.New("no socket to switch to")
			}
		},
	}
	var server *testPeer
	var listener *Listener
	client, server, listener = testSetupDeps(t, clientConfig, serverConfig, clientDeps, Dependencies{})
	return client, server, listener, func(socket net.PacketConn) {
		t.Helper()
		sockets <- socket
		client.Repath()
		waitPath(t, client.Conn, socket)
	}
}

func testPayload(size int) []byte {
	payload := make([]byte, size)
	for index := range payload {
		payload[index] = byte(index*7 + index/251)
	}
	return payload
}

func readAll(t *testing.T, stream *Stream, expected int) []byte {
	t.Helper()
	read := make([]byte, 0, expected)
	buffer := make([]byte, 32*1024)
	for len(read) < expected {
		n, err := stream.Read(buffer)
		if err != nil {
			t.Fatalf("read %d of %d bytes: %v", len(read), expected, err)
		}
		read = append(read, buffer[:n]...)
	}
	return read
}
