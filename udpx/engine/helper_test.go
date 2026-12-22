package engine

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/internal/leakcheck"
	"github.com/sagernet/sing-quic/internal/vclock"
	"github.com/sagernet/sing-quic/udpx/handshake"
)

type virtualClock struct {
	clock *vclock.Clock
}

func newVirtualClock() (Clock, *vclock.Clock) {
	clock := vclock.New(time.Unix(1700000000, 0))
	return virtualClock{clock: clock}, clock
}

func (v virtualClock) Now() time.Time {
	return v.clock.Now()
}

func (v virtualClock) AfterFunc(d time.Duration, f func()) Timer {
	return v.clock.AfterFunc(d, f)
}

type testHandler struct {
	conn       *Conn
	closed     chan error
	onClose    func(*Conn, error)
	onStream   func(*Conn, *Stream)
	onDatagram func(*Conn, []byte)
	closeCount atomic.Int32
}

func newTestHandler() *testHandler {
	return &testHandler{closed: make(chan error, 1)}
}

func (h *testHandler) OnDatagram(conn *Conn, data []byte) {
	if h.onDatagram != nil {
		h.onDatagram(conn, data)
	}
}

func (h *testHandler) OnStream(conn *Conn, stream *Stream) {
	if h.onStream != nil {
		h.onStream(conn, stream)
	}
}

func (h *testHandler) OnClose(conn *Conn, cause error) {
	h.closeCount.Add(1)
	if h.onClose != nil {
		h.onClose(conn, cause)
	}
	select {
	case h.closed <- cause:
	default:
	}
}

type serverCreated struct {
	conn    *Conn
	handler *testHandler
}

type testPair struct {
	client        *Conn
	server        *Conn
	clientHandler *testHandler
	serverHandler *testHandler
	listener      *Listener
	serverSocket  net.PacketConn
	clientSocket  net.PacketConn
	serverAddr    net.Addr
}

type setupOptions struct {
	password         string
	serverConfig     Config
	clientConfig     Config
	serverDeps       Dependencies
	clientDeps       Dependencies
	serverOnClose    func(*Conn, error)
	clientOnClose    func(*Conn, error)
	serverOnStream   func(*Conn, *Stream)
	clientOnStream   func(*Conn, *Stream)
	serverOnDatagram func(*Conn, []byte)
	clientOnDatagram func(*Conn, []byte)
	clientRemote     func(server net.Addr) net.Addr
}

func listenUDP(t testing.TB) net.PacketConn {
	t.Helper()
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = socket.Close()
	})
	return socket
}

func setupPair(t testing.TB, options setupOptions) *testPair {
	t.Helper()
	password := options.password
	if password == "" {
		password = "udpx engine test password"
	}
	credential := handshake.NewCredential(password)
	serverSocket := listenUDP(t)
	serverReady := make(chan serverCreated, 1)
	serverDeps := options.serverDeps
	if serverDeps.NewHandler != nil {
		t.Fatal("server NewHandler is owned by setupPair")
	}
	serverDeps.NewHandler = func(conn *Conn) Handler {
		handler := newTestHandler()
		handler.onClose = options.serverOnClose
		handler.onStream = options.serverOnStream
		handler.onDatagram = options.serverOnDatagram
		serverReady <- serverCreated{conn: conn, handler: handler}
		return handler
	}
	listener, err := Listen(serverSocket, nil, handshake.NewMemoryVerifier(credential), options.serverConfig, serverDeps)
	if err != nil {
		t.Fatal(err)
	}
	clientHandler := newTestHandler()
	clientHandler.onClose = options.clientOnClose
	clientHandler.onStream = options.clientOnStream
	clientHandler.onDatagram = options.clientOnDatagram
	clientDeps := options.clientDeps
	if clientDeps.NewHandler != nil {
		t.Fatal("client NewHandler is owned by setupPair")
	}
	clientDeps.NewHandler = func(conn *Conn) Handler {
		clientHandler.conn = conn
		return clientHandler
	}
	clientSocket := listenUDP(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	remote := serverSocket.LocalAddr()
	if options.clientRemote != nil {
		remote = options.clientRemote(remote)
	}
	client, err := Dial(ctx, clientSocket, nil, remote, credential, options.clientConfig, clientDeps)
	if err != nil {
		t.Fatal(err)
	}
	var created serverCreated
	select {
	case created = <-serverReady:
	case <-time.After(3 * time.Second):
		client.CloseWithError(ErrProbeTimeout)
		t.Fatal("server did not create the connection")
	}
	pair := &testPair{
		client:        client,
		server:        created.conn,
		clientHandler: clientHandler,
		serverHandler: created.handler,
		listener:      listener,
		serverSocket:  serverSocket,
		clientSocket:  clientSocket,
		serverAddr:    serverSocket.LocalAddr(),
	}
	t.Cleanup(func() {
		pair.client.CloseWithError(net.ErrClosed)
		pair.listener.Close()
		waitChanClosed(pair.client.Done(), 2*time.Second)
		waitChanClosed(pair.server.Done(), 2*time.Second)
		waitChanClosed(pair.listener.readDone, 2*time.Second)
	})
	return pair
}

func testLeakCheck(t *testing.T) {
	leakcheck.Check(t)
}

func waitFor(t *testing.T, timeout time.Duration, condition func() bool, message string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if condition() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal(message)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func waitChanClosed(ch <-chan struct{}, timeout time.Duration) {
	select {
	case <-ch:
	case <-time.After(timeout):
	}
}

func waitHandlerClosed(t *testing.T, handler *testHandler, timeout time.Duration) error {
	t.Helper()
	select {
	case cause := <-handler.closed:
		return cause
	case <-time.After(timeout):
		t.Fatal("connection did not close")
		return nil
	}
}
