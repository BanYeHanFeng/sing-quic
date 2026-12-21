package udpx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/internal/leakcheck"
	"github.com/sagernet/sing-quic/udpx/engine"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/klauspost/compress/zstd"
)

type testHandler struct {
	connections chan testConnection
	packets     chan testPacketConnection
}

type testConnection struct {
	conn        net.Conn
	source      M.Socksaddr
	destination M.Socksaddr
}

type testPacketConnection struct {
	conn        N.PacketConn
	source      M.Socksaddr
	destination M.Socksaddr
	closed      chan error
}

func newTestHandler() *testHandler {
	return &testHandler{
		connections: make(chan testConnection, 8),
		packets:     make(chan testPacketConnection, 8),
	}
}

func (h *testHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	h.connections <- testConnection{conn: conn, source: source, destination: destination}
}

func (h *testHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	closed := make(chan error, 1)
	go func() {
		<-ctx.Done()
		closed <- context.Cause(ctx)
	}()
	h.packets <- testPacketConnection{conn: conn, source: source, destination: destination, closed: closed}
}

func (h *testHandler) connection(t *testing.T, ctx context.Context) testConnection {
	t.Helper()
	select {
	case conn := <-h.connections:
		return conn
	case <-ctx.Done():
		t.Fatal("the service did not hand the connection over")
		return testConnection{}
	}
}

func (h *testHandler) packetConnection(t *testing.T, ctx context.Context) testPacketConnection {
	t.Helper()
	select {
	case conn := <-h.packets:
		return conn
	case <-ctx.Done():
		t.Fatal("the service did not hand the packet connection over")
		return testPacketConnection{}
	}
}

type testDialer struct {
	server M.Socksaddr
}

func (d testDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	var dialer net.Dialer
	return dialer.DialContext(ctx, "udp", d.server.String())
}

func (d testDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	var listenConfig net.ListenConfig
	return listenConfig.ListenPacket(ctx, "udp", "")
}

type gatedDialer struct {
	server  M.Socksaddr
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (d *gatedDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	d.once.Do(func() { close(d.started) })
	select {
	case <-d.release:
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
	var dialer net.Dialer
	return dialer.DialContext(ctx, "udp", d.server.String())
}

func (d *gatedDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	var listenConfig net.ListenConfig
	return listenConfig.ListenPacket(ctx, "udp", "")
}

func testSetup(t *testing.T, password string) (*Client, *testHandler) {
	t.Helper()
	return testSetupDialer(t, password, "", nil)
}

func testSetupTrace(t *testing.T, password string, traceDir string) (*Client, *testHandler) {
	t.Helper()
	return testSetupDialer(t, password, traceDir, nil)
}

func startTestService(t *testing.T, handler ServiceHandler, traceDir string) (*Service[int], M.Socksaddr) {
	t.Helper()
	ctx := testContext(t, 20*time.Second)
	service, err := NewService[int](ServiceOptions{
		Context: ctx,
		Handler: handler,
		TransportOptions: TransportOptions{
			Trace: TraceOptions{Path: traceDir},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	listenerConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err = service.Start(listenerConn); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = service.Close()
		_ = listenerConn.Close()
	})
	return service, M.SocksaddrFromNet(listenerConn.LocalAddr())
}

func newTestClient(t *testing.T, ctx context.Context, dialer N.Dialer, server M.Socksaddr, password string, traceDir string) *Client {
	t.Helper()
	client, err := NewClient(ClientOptions{
		Context:       ctx,
		Dialer:        dialer,
		ServerAddress: server,
		Password:      password,
		TransportOptions: TransportOptions{
			Trace: TraceOptions{Path: traceDir},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = client.CloseWithError(nil)
	})
	return client
}

func testSetupDialer(t *testing.T, password string, traceDir string, newDialer func(M.Socksaddr) N.Dialer) (*Client, *testHandler) {
	t.Helper()
	ctx := testContext(t, 20*time.Second)
	handler := newTestHandler()
	service, server := startTestService(t, handler, traceDir)
	service.UpdateUsers([]UserEntry[int]{{User: 0, Password: password}})
	clientDialer := N.Dialer(testDialer{server: server})
	if newDialer != nil {
		clientDialer = newDialer(server)
	}
	client := newTestClient(t, ctx, clientDialer, server, password, traceDir)
	return client, handler
}

func testContext(t *testing.T, timeout time.Duration) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	t.Cleanup(cancel)
	return ctx
}

func TestClientRetriesDialAfterNetworkChange(t *testing.T) {
	ctx := testContext(t, 20*time.Second)
	dialer := &gatedDialer{started: make(chan struct{}), release: make(chan struct{})}
	client, handler := testSetupDialer(t, "password", "", func(server M.Socksaddr) N.Dialer {
		dialer.server = server
		return dialer
	})
	dialed := make(chan net.Conn, 1)
	dialFailed := make(chan error, 1)
	go func() {
		conn, err := client.DialConn(ctx, M.ParseSocksaddr("example.com:80"))
		if err != nil {
			dialFailed <- err
			return
		}
		dialed <- conn
	}()
	select {
	case <-dialer.started:
	case <-ctx.Done():
		t.Fatal("the client never dialed")
	}
	client.Reset()
	close(dialer.release)
	select {
	case conn := <-dialed:
		defer conn.Close()
	case err := <-dialFailed:
		t.Fatal("the dial was not retried: ", err)
	case <-ctx.Done():
		t.Fatal("the dial did not finish")
	}
	serverConn := handler.connection(t, ctx)
	if serverConn.destination.String() != "example.com:80" {
		t.Fatalf("the service was asked for %v", serverConn.destination)
	}
}

func TestClientMigratesSessionOnNetworkChange(t *testing.T) {
	client, handler := testSetup(t, "password")
	ctx := testContext(t, 20*time.Second)
	conn, err := client.DialConn(ctx, M.ParseSocksaddr("example.com:80"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	serverConn := handler.connection(t, ctx)
	_, err = conn.Write([]byte("before"))
	if err != nil {
		t.Fatal(err)
	}
	readTestPayload(t, serverConn.conn, 6)

	client.Reset()
	_, err = conn.Write([]byte("after!"))
	if err != nil {
		t.Fatalf("write after the network change: %v", err)
	}
	readTestPayload(t, serverConn.conn, 6)

	_, err = serverConn.conn.Write([]byte("reply"))
	if err != nil {
		t.Fatalf("the server could not write after the migration: %v", err)
	}
	readTestPayload(t, conn, 5)
	select {
	case extra := <-handler.connections:
		_ = extra.conn.Close()
		t.Fatal("the migration established a second session")
	default:
	}
}

func readTestPayload(t *testing.T, conn net.Conn, size int) {
	t.Helper()
	read := make([]byte, size)
	_, err := io.ReadFull(conn, read)
	if err != nil {
		t.Fatalf("read %d bytes: %v", size, err)
	}
}

func TestClientSessionsAreShared(t *testing.T) {
	client, handler := testSetup(t, "password")
	ctx := testContext(t, 20*time.Second)
	first, err := client.DialConn(ctx, M.ParseSocksaddr("example.com:80"))
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := client.DialConn(ctx, M.ParseSocksaddr("example.com:81"))
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	firstServer := handler.connection(t, ctx)
	secondServer := handler.connection(t, ctx)
	if firstServer.source.String() != secondServer.source.String() {
		t.Fatalf("the connections came from %v and %v", firstServer.source, secondServer.source)
	}
}

func TestConnections(t *testing.T) {
	leakcheck.Check(t)
	client, handler := testSetup(t, "password")
	ctx := testContext(t, 20*time.Second)
	destination := M.ParseSocksaddr("example.com:443")
	conn, err := client.DialConn(ctx, destination)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if conn.LocalAddr().String() != destination.String() {
		t.Fatalf("the connection was made to %v", conn.LocalAddr())
	}
	_, err = conn.Write([]byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	serverConn := handler.connection(t, ctx)
	if serverConn.destination.String() != destination.String() {
		t.Fatalf("the service was asked for %v", serverConn.destination)
	}
	request := make([]byte, 5)
	_, err = readFull(serverConn.conn, request)
	if err != nil {
		t.Fatal(err)
	}
	if string(request) != "hello" {
		t.Fatalf("the request arrived as %q", request)
	}
	_, err = serverConn.conn.Write([]byte("world"))
	if err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 5)
	_, err = readFull(conn, response)
	if err != nil {
		t.Fatal(err)
	}
	if string(response) != "world" {
		t.Fatalf("the answer arrived as %q", response)
	}
	err = conn.(interface{ CloseWrite() error }).CloseWrite()
	if err != nil {
		t.Fatal(err)
	}
	if n, readErr := serverConn.conn.Read(make([]byte, 1)); n != 0 || readErr == nil {
		t.Fatalf("the end of the request read as %d, %v", n, readErr)
	}
	_, err = serverConn.conn.Write([]byte("more"))
	if err != nil {
		t.Fatal(err)
	}
	more := make([]byte, 4)
	_, err = readFull(conn, more)
	if err != nil {
		t.Fatal(err)
	}
	if string(more) != "more" {
		t.Fatalf("the rest of the answer arrived as %q", more)
	}
}

func TestMultiplexedConnections(t *testing.T) {
	client, handler := testSetup(t, "password")
	ctx := testContext(t, 20*time.Second)
	first, err := client.DialConn(ctx, M.ParseSocksaddr("first.example:80"))
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := client.DialConn(ctx, M.ParseSocksaddr("second.example:80"))
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	_, err = first.Write([]byte("one"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = second.Write([]byte("two"))
	if err != nil {
		t.Fatal(err)
	}
	seen := make(map[string]bool)
	for range 2 {
		serverConn := handler.connection(t, ctx)
		payload := make([]byte, 3)
		_, err = readFull(serverConn.conn, payload)
		if err != nil {
			t.Fatal(err)
		}
		switch string(payload) {
		case "one":
			if serverConn.destination.String() != "first.example:80" {
				t.Fatalf("the first connection goes to %v", serverConn.destination)
			}
		case "two":
			if serverConn.destination.String() != "second.example:80" {
				t.Fatalf("the second connection goes to %v", serverConn.destination)
			}
		default:
			t.Fatalf("a connection carried %q", payload)
		}
		seen[string(payload)] = true
	}
	if !seen["one"] || !seen["two"] {
		t.Fatalf("the connections are %v", seen)
	}
}

func TestPacketConnections(t *testing.T) {
	leakcheck.Check(t)
	client, handler := testSetup(t, "password")
	ctx := testContext(t, 20*time.Second)
	packetConn, err := client.ListenPacket(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer packetConn.Close()
	destination := M.ParseSocksaddr("1.1.1.1:53")
	_, err = packetConn.WriteTo([]byte("query"), destination)
	if err != nil {
		t.Fatal(err)
	}
	serverConn := handler.packetConnection(t, ctx)
	if serverConn.destination.String() != destination.String() {
		t.Fatalf("the packet connection goes to %v", serverConn.destination)
	}
	request := buf.New()
	defer request.Release()
	source, err := serverConn.conn.ReadPacket(request)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(request.Bytes(), []byte("query")) {
		t.Fatalf("the query arrived as %q", request.Bytes())
	}
	if source.String() != destination.String() {
		t.Fatalf("the query came from %v", source)
	}
	answer := buf.NewSize(6)
	answer.Write([]byte("answer"))
	err = serverConn.conn.WritePacket(answer, source)
	if err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 16*1024)
	n, responseSource, err := packetConn.ReadFrom(response)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(response[:n], []byte("answer")) {
		t.Fatalf("the answer arrived as %q", response[:n])
	}
	if responseSource.String() != destination.String() {
		t.Fatalf("the answer came from %v", responseSource)
	}
}

func TestDissociatedChannelIsNotRebuilt(t *testing.T) {
	leakcheck.Check(t)
	client, handler := testSetup(t, "password")
	ctx := testContext(t, 20*time.Second)
	packetConn, err := client.ListenPacket(ctx)
	if err != nil {
		t.Fatal(err)
	}
	channel := packetConn.(*channelConn).channel
	destination := M.ParseSocksaddr("1.1.1.1:53")
	if _, err = packetConn.WriteTo([]byte("query"), destination); err != nil {
		t.Fatal(err)
	}
	serverConn := handler.packetConnection(t, ctx)
	request := buf.New()
	defer request.Release()
	if _, err = serverConn.conn.ReadPacket(request); err != nil {
		t.Fatal(err)
	}
	if err = packetConn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-serverConn.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the dissociate never closed the channel")
	}
	_ = serverConn.conn.Close()
	current, err := client.getSession(ctx)
	if err != nil {
		t.Fatal(err)
	}
	late, err := udpMessage{destination: destination, data: []byte("late")}.pack(channel)
	if err != nil {
		t.Fatal(err)
	}
	err = current.conn.SendDatagram(late.Bytes())
	late.Release()
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-handler.packets:
		t.Fatal("the service rebuilt a dissociated channel")
	case <-time.After(time.Second):
	}
}

func TestLargeTransfer(t *testing.T) {
	client, handler := testSetup(t, "password")
	ctx := testContext(t, 60*time.Second)
	const size = 4 * 1024 * 1024
	payload := make([]byte, size)
	for index := range payload {
		payload[index] = byte(index % 251)
	}
	conn, err := client.DialConn(ctx, M.ParseSocksaddr("example.com:80"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	serverConn := handler.connection(t, ctx)
	written := make(chan error, 1)
	go func() {
		_, writeErr := serverConn.conn.Write(payload)
		written <- writeErr
	}()
	read := make([]byte, 0, size)
	buffer := make([]byte, 32*1024)
	for len(read) < size {
		n, readErr := conn.Read(buffer)
		if readErr != nil {
			t.Fatalf("read %d of %d bytes: %v", len(read), size, readErr)
		}
		read = append(read, buffer[:n]...)
	}
	if !bytes.Equal(read, payload) {
		t.Fatal("the payload changed on the way")
	}
	if err = <-written; err != nil {
		t.Fatal(err)
	}
}

func TestWrongPassword(t *testing.T) {
	client, _ := testSetup(t, "password")
	ctx := testContext(t, 2*time.Second)
	wrongClient, err := NewClient(ClientOptions{
		Context:       ctx,
		Dialer:        client.dialer,
		ServerAddress: client.serverAddr,
		Password:      "not-password",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer wrongClient.CloseWithError(nil)
	_, err = wrongClient.DialConn(ctx, M.ParseSocksaddr("example.com:80"))
	if err == nil {
		t.Fatal("a client with the wrong password was accepted")
	}
}

func readFull(conn net.Conn, p []byte) (int, error) {
	read := 0
	for read < len(p) {
		n, err := conn.Read(p[read:])
		read += n
		if err != nil {
			return read, err
		}
	}
	return read, nil
}

func TestResetReusesTheSession(t *testing.T) {
	client, handler := testSetup(t, "password")
	ctx := testContext(t, 20*time.Second)
	first, err := client.DialConn(ctx, M.ParseSocksaddr("example.com:80"))
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	firstServer := handler.connection(t, ctx)
	client.Reset()
	second, err := client.DialConn(ctx, M.ParseSocksaddr("example.com:81"))
	if err != nil {
		t.Fatalf("the client did not connect after the network change: %v", err)
	}
	defer second.Close()
	secondServer := handler.connection(t, ctx)
	client.access.Lock()
	clientAddr := client.session.conn.LocalAddr().String()
	client.access.Unlock()
	if secondServer.source.String() != clientAddr {
		t.Fatalf("the connection after the network change came from %v, the client now uses %v", secondServer.source, clientAddr)
	}
	if firstServer.source.String() == secondServer.source.String() {
		t.Fatalf("the connection after the network change kept the stale source %v", secondServer.source)
	}
}

func TestTraceRecordsChannels(t *testing.T) {
	dir := t.TempDir()
	client, handler := testSetupTrace(t, "password", dir)
	ctx := testContext(t, 20*time.Second)
	packetConn, err := client.ListenPacket(ctx)
	if err != nil {
		t.Fatal(err)
	}
	destination := M.ParseSocksaddr("1.1.1.1:53")
	_, err = packetConn.WriteTo([]byte("query"), destination)
	if err != nil {
		t.Fatal(err)
	}
	serverConn := handler.packetConnection(t, ctx)
	request := buf.New()
	defer request.Release()
	_, err = serverConn.conn.ReadPacket(request)
	if err != nil {
		t.Fatal(err)
	}
	answer := buf.NewSize(6)
	answer.Write([]byte("answer"))
	err = serverConn.conn.WritePacket(answer, destination)
	if err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 16*1024)
	_, _, err = packetConn.ReadFrom(response)
	if err != nil {
		t.Fatal(err)
	}
	_ = packetConn.Close()
	_ = client.CloseWithError(nil)

	actions := readChannelActions(t, dir)
	for _, action := range []string{"opened", "closed"} {
		if actions[action] == 0 {
			t.Fatalf("the traces have no channel %s event, only %v", action, actions)
		}
	}
}

func readChannelActions(t *testing.T, dir string) map[string]int {
	t.Helper()
	return waitChannelActions(t, dir, func(actions map[string]int) bool {
		return actions["opened"] > 0 && actions["closed"] > 0
	})
}

func waitChannelActions(t *testing.T, dir string, ready func(actions map[string]int) bool) map[string]int {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		actions := make(map[string]int)
		matches, err := filepath.Glob(filepath.Join(dir, "*.sqlog.zst"))
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range matches {
			content, err := readCompressedTrace(t, match)
			if err != nil {
				continue
			}
			for _, chunk := range strings.Split(string(content), "\x1e") {
				var record struct {
					Name string       `json:"name"`
					Data channelEvent `json:"data"`
				}
				if json.Unmarshal([]byte(chunk), &record) != nil || record.Name != "udpx:channel" {
					continue
				}
				actions[record.Data.Action]++
			}
		}
		if ready(actions) {
			return actions
		}
		if time.Now().After(deadline) {
			t.Fatalf("the traces are %v", actions)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func readCompressedTrace(t *testing.T, path string) ([]byte, error) {
	t.Helper()
	compressed, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	decoder, err := zstd.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, err
	}
	defer decoder.Close()
	return io.ReadAll(decoder)
}

func TestUpdateUsers(t *testing.T) {
	ctx := testContext(t, 20*time.Second)
	handler := newTestHandler()
	service, server := startTestService(t, handler, "")
	service.UpdateUsers([]UserEntry[int]{{User: 0, Password: "old-password"}})

	first := newTestClient(t, ctx, testDialer{server: server}, server, "old-password", "")
	conn, err := first.DialConn(ctx, M.ParseSocksaddr("example.com:80"))
	if err != nil {
		t.Fatal(err)
	}
	handler.connection(t, ctx)
	_ = conn.Close()

	service.UpdateUsers([]UserEntry[int]{{User: 1, Password: "new-password"}})

	rejected := newTestClient(t, ctx, testDialer{server: server}, server, "old-password", "")
	dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if _, err = rejected.DialConn(dialCtx, M.ParseSocksaddr("example.com:80")); err == nil {
		t.Fatal("a removed user was accepted")
	}

	accepted := newTestClient(t, ctx, testDialer{server: server}, server, "new-password", "")
	second, err := accepted.DialConn(ctx, M.ParseSocksaddr("example.com:80"))
	if err != nil {
		t.Fatalf("the updated user was rejected: %v", err)
	}
	defer second.Close()
	if _, err = second.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	serverConn := handler.connection(t, ctx)
	readTestPayload(t, serverConn.conn, 5)
}

func TestStreamDeadlines(t *testing.T) {
	client, handler := testSetup(t, "password")
	ctx := testContext(t, 20*time.Second)
	conn, err := client.DialConn(ctx, M.ParseSocksaddr("example.com:80"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	serverConn := handler.connection(t, ctx)

	if err = serverConn.conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err = serverConn.conn.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read past the deadline: %v", err)
	}
	if err = serverConn.conn.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	readTestPayload(t, serverConn.conn, 4)

	if err = conn.SetWriteDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Write(make([]byte, 512*1024)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("write past the window: %v", err)
	}
	if err = conn.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
}

func TestChannelQueueFullDropsMessages(t *testing.T) {
	dir := t.TempDir()
	client, handler := testSetupTrace(t, "password", dir)
	ctx := testContext(t, 60*time.Second)
	packetConn, err := client.ListenPacket(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer packetConn.Close()
	destination := M.ParseSocksaddr("1.1.1.1:53")
	if _, err = packetConn.WriteTo([]byte("first"), destination); err != nil {
		t.Fatal(err)
	}
	_ = handler.packetConnection(t, ctx)
	const send = 2 * channelBacklog
	sent := 0
	for sent < send {
		if _, err = packetConn.WriteTo([]byte("burst"), destination); err != nil {
			if errors.Is(err, engine.ErrDatagramQueueFull) {
				time.Sleep(time.Millisecond)
				continue
			}
			t.Fatal(err)
		}
		sent++
	}
	_ = packetConn.Close()
	_ = client.CloseWithError(nil)
	waitChannelActions(t, dir, func(actions map[string]int) bool {
		return actions["dropped"] > 0
	})
}

func TestSessionReconnectsAfterClose(t *testing.T) {
	leakcheck.Check(t)
	client, handler := testSetup(t, "password")
	ctx := testContext(t, 20*time.Second)
	first, err := client.DialConn(ctx, M.ParseSocksaddr("example.com:80"))
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	handler.connection(t, ctx)

	client.access.Lock()
	current := client.session
	client.access.Unlock()
	if current == nil {
		t.Fatal("the client has no session")
	}
	current.closeWithError(net.ErrClosed)

	second, err := client.DialConn(ctx, M.ParseSocksaddr("example.com:81"))
	if err != nil {
		t.Fatalf("the client did not redial: %v", err)
	}
	defer second.Close()
	if _, err = second.Write([]byte("again!")); err != nil {
		t.Fatal(err)
	}
	serverConn := handler.connection(t, ctx)
	if serverConn.destination.String() != "example.com:81" {
		t.Fatalf("the new session was asked for %v", serverConn.destination)
	}
	readTestPayload(t, serverConn.conn, 6)
}

func TestClientRehandshakesAfterServerForgetsSession(t *testing.T) {
	leakcheck.Check(t)
	ctx := testContext(t, 20*time.Second)
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := M.SocksaddrFromNet(socket.LocalAddr())
	startService := func(handler ServiceHandler, socket net.PacketConn) *Service[int] {
		service, err := NewService[int](ServiceOptions{Context: ctx, Handler: handler})
		if err != nil {
			t.Fatal(err)
		}
		service.UpdateUsers([]UserEntry[int]{{User: 0, Password: "password"}})
		if err = service.Start(socket); err != nil {
			t.Fatal(err)
		}
		return service
	}
	firstHandler := newTestHandler()
	firstService := startService(firstHandler, socket)
	t.Cleanup(func() {
		_ = firstService.Close()
		_ = socket.Close()
	})
	dialer := &countingDialer{server: server}
	client := newTestClient(t, ctx, dialer, server, "password", "")

	first, err := client.DialConn(ctx, M.ParseSocksaddr("example.com:80"))
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	serverConn := firstHandler.connection(t, ctx)
	if _, err = first.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	readTestPayload(t, serverConn.conn, 5)

	// The server restarts on the same address: every session it held is gone.
	if err = firstService.Close(); err != nil {
		t.Fatal(err)
	}
	if err = socket.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := net.ListenPacket("udp", server.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = restarted.Close()
	})
	secondHandler := newTestHandler()
	secondService := startService(secondHandler, restarted)
	t.Cleanup(func() {
		_ = secondService.Close()
	})

	// Traffic on the forgotten session makes the server answer with a
	// stateless hint, so the client re-handshakes without waiting for its
	// probe timeout.
	if _, err = first.Write([]byte("again")); err != nil && !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
	waitForCondition(t, 2*time.Second, func() bool {
		return dialer.calls.Load() >= 2
	}, "the client did not re-handshake after the session reset")
	second, err := client.DialConn(ctx, M.ParseSocksaddr("example.com:81"))
	if err != nil {
		t.Fatalf("the client did not dial the restarted server: %v", err)
	}
	defer second.Close()
	secondConn := secondHandler.connection(t, ctx)
	if secondConn.destination.String() != "example.com:81" {
		t.Fatalf("the restarted service was asked for %v", secondConn.destination)
	}
	if _, err = second.Write([]byte("fresh")); err != nil {
		t.Fatal(err)
	}
	readTestPayload(t, secondConn.conn, 5)
}

func waitForCondition(t *testing.T, timeout time.Duration, condition func() bool, message string) {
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

type countingDialer struct {
	server M.Socksaddr
	gate   chan struct{}
	calls  atomic.Int64
}

func (d *countingDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	d.calls.Add(1)
	if d.gate != nil {
		select {
		case <-d.gate:
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		}
	}
	var dialer net.Dialer
	return dialer.DialContext(ctx, "udp", d.server.String())
}

func (d *countingDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	var listenConfig net.ListenConfig
	return listenConfig.ListenPacket(ctx, "udp", "")
}

func TestConcurrentDialOpensOneSession(t *testing.T) {
	leakcheck.Check(t)
	const dialers = 8
	ctx := testContext(t, 20*time.Second)
	handler := newTestHandler()
	service, server := startTestService(t, handler, "")
	service.UpdateUsers([]UserEntry[int]{{User: 0, Password: "password"}})
	dialer := &countingDialer{server: server, gate: make(chan struct{})}
	client := newTestClient(t, ctx, dialer, server, "password", "")

	var group sync.WaitGroup
	conns := make(chan net.Conn, dialers)
	failures := make(chan error, dialers)
	for range dialers {
		group.Add(1)
		go func() {
			defer group.Done()
			conn, err := client.DialConn(ctx, M.ParseSocksaddr("example.com:80"))
			if err != nil {
				failures <- err
				return
			}
			conns <- conn
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(dialer.gate)
	group.Wait()
	close(conns)
	close(failures)
	for err := range failures {
		t.Fatal(err)
	}
	opened := make([]net.Conn, 0, dialers)
	for conn := range conns {
		opened = append(opened, conn)
	}
	if len(opened) != dialers {
		t.Fatalf("%d of %d connections were established", len(opened), dialers)
	}
	if calls := dialer.calls.Load(); calls != 1 {
		t.Fatalf("the client dialed %d transports", calls)
	}
	for range dialers {
		handler.connection(t, ctx)
	}
	for _, conn := range opened {
		_ = conn.Close()
	}
}

func TestChannelTombstonesAreBounded(t *testing.T) {
	now := time.Now()
	var tombstones channelTombstones
	for id := uint32(0); id < channelTombstoneCapacity; id++ {
		tombstones.bury(id, now)
	}
	if !tombstones.contains(0, now) || !tombstones.contains(channelTombstoneCapacity-1, now) {
		t.Fatal("a fresh tombstone is missing")
	}
	tombstones.bury(channelTombstoneCapacity, now)
	if tombstones.contains(0, now) {
		t.Fatal("the oldest tombstone survived the eviction")
	}
	if !tombstones.contains(channelTombstoneCapacity, now) {
		t.Fatal("the newest tombstone was evicted")
	}
	if tombstones.contains(channelTombstoneCapacity, now.Add(channelTombstoneTTL)) {
		t.Fatal("a tombstone outlived its TTL")
	}
}

func TestMalformedDatagramClosesSession(t *testing.T) {
	leakcheck.Check(t)
	client, handler := testSetup(t, "password")
	ctx := testContext(t, 20*time.Second)
	conn, err := client.DialConn(ctx, M.ParseSocksaddr("example.com:80"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	handler.connection(t, ctx)
	current, err := client.getSession(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = current.conn.SendDatagram([]byte{0x00, 0x01}); err != nil {
		t.Fatal(err)
	}
	if err = conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("the malformed datagram left the session running")
	}
	var peerClose *engine.PeerCloseError
	if !errors.As(err, &peerClose) || peerClose.Code != engine.CloseCodeProtocolError {
		t.Fatalf("the session failed with %v", err)
	}
}
