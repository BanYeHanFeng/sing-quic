package udpx

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestIsNormalClose(t *testing.T) {
	for _, err := range []error{
		nil,
		net.ErrClosed,
		io.EOF,
		context.Canceled,
		ErrIdleTimeout,
		ErrProbeTimeout,
		ErrStreamReset,
		syscall.ENETUNREACH,
		syscall.EHOSTUNREACH,
		syscall.ENETDOWN,
		os.ErrDeadlineExceeded,
	} {
		if !IsNormalClose(err) {
			t.Fatalf("%v is not a normal close", err)
		}
	}
	for _, err := range []error{
		net.UnknownNetworkError("tcp"),
		errors.New("broken"),
	} {
		if IsNormalClose(err) {
			t.Fatalf("%v is a normal close", err)
		}
	}
}

func TestHandshakeOverSocket(t *testing.T) {
	client, server, _ := testSetup(t, Config{}, Config{})
	if client.RemoteAddr().String() != server.LocalAddr().String() {
		t.Fatalf("client peer is %v, server local address is %v", client.RemoteAddr(), server.LocalAddr())
	}
	if client.LocalAddr().String() != server.RemoteAddr().String() {
		t.Fatalf("server peer is %v, client local address is %v", server.RemoteAddr(), client.LocalAddr())
	}
	select {
	case <-client.Context().Done():
		t.Fatalf("client ended after the handshake: %v", context.Cause(client.Context()))
	default:
	}
	if err := client.CloseWithError(nil); err != nil {
		t.Fatal(err)
	}
	waitDone(t, server.Context(), time.Second)
	if cause := context.Cause(server.Context()); !errors.Is(cause, net.ErrClosed) {
		t.Fatalf("server ended with %v", cause)
	}
}

func TestMissingHandlerIsRejected(t *testing.T) {
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	if _, err := Listen(listenerConn, testVerifier{credential: credential}, Config{}, Dependencies{}); err == nil {
		t.Fatal("Listen accepted a missing NewHandler")
	}
	if _, err := Dial(testContext(t, 5*time.Second), udpConn(t), listenerConn.LocalAddr(), credential, Config{}, Dependencies{}); err == nil {
		t.Fatal("Dial accepted a missing NewHandler")
	}
}

func TestWrongPasswordOverSocket(t *testing.T) {
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, _ := testListen(t, listenerConn, credential, Config{MTU: mtuIPv4}, Dependencies{})
	defer listener.Close()
	ctx := testContext(t, 2*time.Second)
	_, err := Dial(ctx, udpConn(t), listenerConn.LocalAddr(), NewCredential("other"), Config{MTU: mtuIPv4}, Dependencies{})
	if err == nil {
		t.Fatal("the handshake accepted another password")
	}
}

func TestUnknownConnectionID(t *testing.T) {
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, _ := testListen(t, listenerConn, credential, Config{MTU: mtuIPv4}, Dependencies{})
	defer listener.Close()
	client := udpConn(t)
	packet := header{ConnectionID: connectionID{1, 2, 3, 4, 5, 6, 7, 8}, Type: packetTypeData, PacketNumber: 1}.appendTo(nil)
	packet = append(packet, make([]byte, tagLen)...)
	_, err := client.WriteTo(packet, listenerConn.LocalAddr())
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-listener.ctx.Done():
		t.Fatal("the listener ended on a stray packet")
	case <-time.After(100 * time.Millisecond):
	}
}

func TestPacketTamperedOnTheWire(t *testing.T) {
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, peers := testListen(t, listenerConn, credential, Config{MTU: mtuIPv4}, Dependencies{})
	defer listener.Close()
	tamper := udpConn(t)
	client := testDial(t, testContext(t, 5*time.Second), tamper, listenerConn.LocalAddr(), credential, Config{MTU: mtuIPv4}, Dependencies{})
	server := testAccept(t, testContext(t, 5*time.Second), peers)
	stream, err := client.OpenStream(testContext(t, 5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	packet := make([]byte, 0, 128)
	packet = header{Type: packetTypeData}.appendTo(packet)
	packet = append(packet, make([]byte, tagLen)...)
	packet[headerLen] ^= 0xff
	_, err = tamper.WriteTo(packet, listenerConn.LocalAddr())
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-server.Context().Done():
		t.Fatal("a tampered packet ended the connection")
	case <-time.After(100 * time.Millisecond):
	}
	if _, err = stream.Write([]byte("still here")); err != nil {
		t.Fatal(err)
	}
}

func TestRepeatedHelloIsOneAssociation(t *testing.T) {
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, peers := testListen(t, listenerConn, credential, Config{MTU: mtuIPv4}, Dependencies{})
	defer listener.Close()
	link := newSimulatedLink(t, listenerConn.LocalAddr(), linkOptions{lossReturn: 1})
	release := time.AfterFunc(400*time.Millisecond, func() { link.setReturnLoss(0) })
	defer release.Stop()
	ctx := testContext(t, 10*time.Second)
	client := testDial(t, ctx, udpConn(t), link.clientAddr(), credential, Config{MTU: mtuIPv4}, Dependencies{})
	server := testAccept(t, ctx, peers)
	select {
	case extra := <-peers:
		t.Fatalf("a repeated hello created another connection: %v", extra)
	case <-time.After(100 * time.Millisecond):
	}
	stream, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, stream, []byte("ping"))
	accepted, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if read := readAll(t, accepted, 4); string(read) != "ping" {
		t.Fatalf("read %q", read)
	}
}

func TestDemux(t *testing.T) {
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, peers := testListen(t, listenerConn, credential, Config{MTU: mtuIPv4}, Dependencies{})
	defer listener.Close()
	ctx := testContext(t, 5*time.Second)
	var clients []*testPeer
	for range 2 {
		clients = append(clients, testDial(t, ctx, udpConn(t), listenerConn.LocalAddr(), credential, Config{MTU: mtuIPv4}, Dependencies{}))
	}
	servers := make([]*testPeer, 0, len(clients))
	for range clients {
		servers = append(servers, testAccept(t, ctx, peers))
	}
	for index, client := range clients {
		stream, err := client.OpenStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = stream.Write([]byte{byte('c' + index)}); err != nil {
			t.Fatal(err)
		}
		if err = stream.CloseWrite(); err != nil {
			t.Fatal(err)
		}
	}
	for index, server := range servers {
		stream, err := server.AcceptStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		read := readAll(t, stream, 1)
		if !bytes.Equal(read, []byte{byte('c' + index)}) {
			t.Fatalf("server %d read %q", index, read)
		}
	}
}

func TestIdleTimeout(t *testing.T) {
	client, server, _ := testSetup(t, Config{IdleTimeout: 200 * time.Millisecond}, Config{IdleTimeout: 200 * time.Millisecond})
	waitDone(t, client.Context(), 3*time.Second)
	if cause := context.Cause(client.Context()); !errors.Is(cause, ErrIdleTimeout) {
		t.Fatalf("the client ended with %v", cause)
	}
	waitDone(t, server.Context(), 3*time.Second)
}

func TestKeepAlive(t *testing.T) {
	client, server, _ := testSetup(t, Config{IdleTimeout: 300 * time.Millisecond, KeepAlivePeriod: 50 * time.Millisecond}, Config{IdleTimeout: 300 * time.Millisecond})
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-client.Context().Done():
			t.Fatalf("the client ended with %v", context.Cause(client.Context()))
		default:
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = client.CloseWithError(nil)
	waitDone(t, server.Context(), time.Second)
}

func waitGoroutines(t *testing.T, baseline int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var current int
	for time.Now().Before(deadline) {
		current = runtime.NumGoroutine()
		if current <= baseline {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	buffer := make([]byte, 1<<20)
	n := runtime.Stack(buffer, true)
	t.Fatalf("%d goroutines are left after the connection ended, baseline %d\n%s", current, baseline, buffer[:n])
}

func TestCloseLeavesNoGoroutines(t *testing.T) {
	baseline := runtime.NumGoroutine()
	client, server, listener := testSetup(t, Config{}, Config{})
	ctx := testContext(t, 10*time.Second)
	stream, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = stream.Write(testPayload(64 * 1024)); err != nil {
		t.Fatal(err)
	}
	accepted, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = stream.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err = io.Copy(io.Discard, accepted); err != nil {
		t.Fatal(err)
	}
	_ = accepted.Close()
	_ = stream.Close()
	_ = client.CloseWithError(nil)
	_ = server.CloseWithError(nil)
	_ = listener.Close()
	waitGoroutines(t, baseline, 5*time.Second)
}

func TestPeerCloseEndsTheAssociation(t *testing.T) {
	client, server, _ := testSetup(t, Config{}, Config{})
	if err := client.CloseWithError(nil); err != nil {
		t.Fatal(err)
	}
	waitDone(t, server.Context(), 3*time.Second)
	if cause := context.Cause(server.Context()); !errors.Is(cause, net.ErrClosed) {
		t.Fatalf("the server ended with %v", cause)
	}
}

func TestIdleTimeoutIsSentToThePeer(t *testing.T) {
	baseline := runtime.NumGoroutine()
	client, server, listener := testSetup(t, Config{IdleTimeout: 150 * time.Millisecond}, Config{IdleTimeout: 10 * time.Second})
	waitDone(t, client.Context(), 3*time.Second)
	if cause := context.Cause(client.Context()); !errors.Is(cause, ErrIdleTimeout) {
		t.Fatalf("the client ended with %v", cause)
	}
	waitDone(t, server.Context(), 2*time.Second)
	if cause := context.Cause(server.Context()); !errors.Is(cause, ErrIdleTimeout) {
		t.Fatalf("the server ended with %v", cause)
	}
	_ = listener.Close()
	waitGoroutines(t, baseline, 5*time.Second)
}

func TestHelloAfterTheSocketWentIdle(t *testing.T) {
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, peers := testListen(t, listenerConn, credential, Config{}, Dependencies{})
	defer listener.Close()
	first := testDial(t, testContext(t, 5*time.Second), udpConn(t), listenerConn.LocalAddr(), credential, Config{}, Dependencies{})
	testAccept(t, testContext(t, 5*time.Second), peers)
	stream, err := first.OpenStream(first.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = stream.Write(testPayload(1024)); err != nil {
		t.Fatal(err)
	}
	_ = first.CloseWithError(nil)
	time.Sleep(2100 * time.Millisecond)
	testDial(t, testContext(t, 5*time.Second), udpConn(t), listenerConn.LocalAddr(), credential, Config{}, Dependencies{})
}

func TestSocketCloseEndsTheConnection(t *testing.T) {
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, _ := testListen(t, listenerConn, credential, Config{}, Dependencies{})
	defer listener.Close()
	socket := udpConn(t)
	client := testDial(t, testContext(t, 5*time.Second), socket, listenerConn.LocalAddr(), credential, Config{}, Dependencies{})
	_ = socket.Close()
	waitDone(t, client.Context(), 3*time.Second)
	if cause := context.Cause(client.Context()); !errors.Is(cause, net.ErrClosed) {
		t.Fatalf("the client ended with %v", cause)
	}
}

type blockingStreamHandler struct {
	entered chan *Stream
	release chan struct{}
}

func (h *blockingStreamHandler) OnDatagram(conn *Conn, data []byte) {}

func (h *blockingStreamHandler) OnStream(conn *Conn, stream *Stream) {
	h.entered <- stream
	<-h.release
	_ = stream.Close()
}

func (h *blockingStreamHandler) OnClose(conn *Conn, cause error) {}

func TestOnStreamIsConcurrent(t *testing.T) {
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	entered := make(chan *Stream, 4)
	release := make(chan struct{})
	listener, err := Listen(listenerConn, testVerifier{credential: credential}, Config{MTU: mtuIPv4}, Dependencies{
		NewHandler: func(conn *Conn) Handler {
			return &blockingStreamHandler{entered: entered, release: release}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client := testDial(t, testContext(t, 5*time.Second), udpConn(t), listenerConn.LocalAddr(), credential, Config{MTU: mtuIPv4}, Dependencies{})
	ctx := testContext(t, 10*time.Second)
	for range 2 {
		if _, err := client.OpenStream(ctx); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("the second stream waited for the first")
		}
	}
	close(release)
}

type countingHandler struct {
	datagrams atomic.Int32
	closes    atomic.Int32
	streams   chan *Stream
	closed    chan error
	once      sync.Once
}

func newCountingHandler() *countingHandler {
	return &countingHandler{streams: make(chan *Stream, 4), closed: make(chan error, 4)}
}

func (h *countingHandler) OnDatagram(conn *Conn, data []byte) {
	h.datagrams.Add(1)
}

func (h *countingHandler) OnStream(conn *Conn, stream *Stream) {
	h.streams <- stream
}

func (h *countingHandler) OnClose(conn *Conn, cause error) {
	h.closes.Add(1)
	h.once.Do(func() {
		h.closed <- cause
	})
}

func TestOnCloseIsDeliveredOnce(t *testing.T) {
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	handler := newCountingHandler()
	listener, err := Listen(listenerConn, testVerifier{credential: credential}, Config{MTU: mtuIPv4}, Dependencies{
		NewHandler: func(conn *Conn) Handler {
			return handler
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client := testDial(t, testContext(t, 5*time.Second), udpConn(t), listenerConn.LocalAddr(), credential, Config{MTU: mtuIPv4}, Dependencies{})
	if err := client.SendDatagram([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for handler.datagrams.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if handler.datagrams.Load() != 1 {
		t.Fatalf("%d datagrams arrived", handler.datagrams.Load())
	}
	_ = client.CloseWithError(nil)
	select {
	case <-handler.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("OnClose was not called")
	}
	time.Sleep(100 * time.Millisecond)
	if count := handler.closes.Load(); count != 1 {
		t.Fatalf("OnClose was called %d times", count)
	}
}

func TestDialRejectsWhenTheHandlerRefuses(t *testing.T) {
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, _ := testListen(t, listenerConn, credential, Config{MTU: mtuIPv4}, Dependencies{})
	defer listener.Close()
	socket := udpConn(t)
	_, err := Dial(testContext(t, 5*time.Second), socket, listenerConn.LocalAddr(), credential, Config{MTU: mtuIPv4}, Dependencies{NewHandler: func(conn *Conn) Handler {
		return nil
	}})
	if err == nil {
		t.Fatal("Dial accepted a refused connection")
	}
	if _, writeErr := socket.WriteTo(nil, listenerConn.LocalAddr()); writeErr == nil {
		t.Fatal("the socket was left open")
	}
}

type closingHandler struct {
	closed chan error
}

func (h *closingHandler) OnDatagram(conn *Conn, data []byte) {}

func (h *closingHandler) OnStream(conn *Conn, stream *Stream) {
	_ = stream.Close()
}

func (h *closingHandler) OnClose(conn *Conn, cause error) {
	_ = conn.CloseWithError(nil)
	h.closed <- cause
}

func TestCloseFromOnCloseReturns(t *testing.T) {
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	handler := &closingHandler{closed: make(chan error, 1)}
	listener, err := Listen(listenerConn, testVerifier{credential: credential}, Config{MTU: mtuIPv4}, Dependencies{
		NewHandler: func(conn *Conn) Handler {
			return handler
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client := testDial(t, testContext(t, 5*time.Second), udpConn(t), listenerConn.LocalAddr(), credential, Config{MTU: mtuIPv4}, Dependencies{})
	_ = client.CloseWithError(nil)
	select {
	case <-handler.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("OnClose did not return after closing the connection again")
	}
}

func TestCloseRaces(t *testing.T) {
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	serverHandler := newCountingHandler()
	listener, err := Listen(listenerConn, testVerifier{credential: credential}, Config{MTU: mtuIPv4}, Dependencies{
		NewHandler: func(conn *Conn) Handler {
			return serverHandler
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	clientHandler := newCountingHandler()
	client := testDial(t, testContext(t, 5*time.Second), udpConn(t), listenerConn.LocalAddr(), credential, Config{MTU: mtuIPv4}, Dependencies{NewHandler: func(conn *Conn) Handler {
		return clientHandler
	}})
	ctx := testContext(t, 10*time.Second)
	stream, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var accepted *Stream
	select {
	case accepted = <-serverHandler.streams:
	case <-ctx.Done():
		t.Fatal("the server accepted no stream")
	}
	mustWrite(t, stream, testPayload(4096))
	readAll(t, accepted, 4096)

	var group sync.WaitGroup
	for range 8 {
		group.Add(1)
		go func() {
			defer group.Done()
			_ = client.CloseWithError(nil)
		}()
	}
	group.Add(3)
	go func() {
		defer group.Done()
		for {
			if _, writeErr := stream.Write(testPayload(1024)); writeErr != nil {
				return
			}
		}
	}()
	go func() {
		defer group.Done()
		for {
			if _, readErr := accepted.Read(make([]byte, 1024)); readErr != nil {
				return
			}
		}
	}()
	go func() {
		defer group.Done()
		for {
			if sendErr := client.SendDatagram([]byte("x")); sendErr != nil {
				return
			}
		}
	}()
	waitGroup(t, &group, 10*time.Second)
	for _, handler := range []*countingHandler{clientHandler, serverHandler} {
		select {
		case <-handler.closed:
		case <-time.After(5 * time.Second):
			t.Fatal("OnClose was not called")
		}
		if count := handler.closes.Load(); count != 1 {
			t.Fatalf("OnClose was called %d times", count)
		}
	}
}
