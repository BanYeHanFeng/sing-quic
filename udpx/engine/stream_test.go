package engine

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/udpx/handshake"
	"github.com/sagernet/sing-quic/udpx/wire"
)

type streamPair struct {
	*testPair
	clientStreams chan *Stream
	serverStreams chan *Stream
}

func setupStreamPair(t *testing.T, options setupOptions) *streamPair {
	t.Helper()
	clientStreams := make(chan *Stream, 128)
	serverStreams := make(chan *Stream, 128)
	options.serverOnStream = func(_ *Conn, stream *Stream) {
		serverStreams <- stream
	}
	options.clientOnStream = func(_ *Conn, stream *Stream) {
		clientStreams <- stream
	}
	pair := setupPair(t, options)
	return &streamPair{testPair: pair, clientStreams: clientStreams, serverStreams: serverStreams}
}

func (p *streamPair) open(t *testing.T) *Stream {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := p.client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return stream
}

func (p *streamPair) acceptServer(t *testing.T) *Stream {
	t.Helper()
	select {
	case stream := <-p.serverStreams:
		return stream
	case <-time.After(5 * time.Second):
		t.Fatal("the server did not accept a stream")
		return nil
	}
}

func testStreamPayload(size int) []byte {
	payload := make([]byte, size)
	for index := range payload {
		payload[index] = byte(index*31 + index/251)
	}
	return payload
}

func readFull(t *testing.T, stream *Stream, size int, timeout time.Duration) []byte {
	t.Helper()
	type result struct {
		data []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		buffer := make([]byte, size)
		_, err := io.ReadFull(stream, buffer)
		done <- result{data: buffer, err: err}
	}()
	select {
	case res := <-done:
		if res.err != nil {
			t.Fatalf("read full: %v", res.err)
		}
		return res.data
	case <-time.After(timeout):
		t.Fatal("read timed out")
		return nil
	}
}

func writePaced(t *testing.T, stream *Stream, data []byte, piece int, pause time.Duration) {
	t.Helper()
	for len(data) > 0 {
		size := min(piece, len(data))
		if _, err := stream.Write(data[:size]); err != nil {
			t.Fatalf("paced write: %v", err)
		}
		data = data[size:]
		if len(data) > 0 {
			time.Sleep(pause)
		}
	}
}

func TestStreamRoundTripLarge(t *testing.T) {
	pair := setupStreamPair(t, setupOptions{})
	payload := testStreamPayload(1536 * 1024)
	client := pair.open(t)
	writeDone := make(chan error, 1)
	go func() {
		if _, err := client.Write(payload); err != nil {
			writeDone <- err
			return
		}
		writeDone <- client.CloseWrite()
	}()
	server := pair.acceptServer(t)
	received := readFull(t, server, len(payload), 10*time.Second)
	if !bytes.Equal(received, payload) {
		t.Fatal("payload mismatch")
	}
	if _, err := server.Read(make([]byte, 16)); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF, got %v", err)
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	stats := pair.client.Stats()
	if stats.StreamFramesSent == 0 || stats.StreamBytesSent < uint64(len(payload)) {
		t.Fatalf("unexpected client stream stats: %+v", stats)
	}
	if pair.server.Stats().StreamBytesRecv < uint64(len(payload)) {
		t.Fatalf("unexpected server stream stats: %+v", pair.server.Stats())
	}
	testLeakCheck(t)
}

func TestStreamEmptyWriteAndCloseWrite(t *testing.T) {
	pair := setupStreamPair(t, setupOptions{})
	client := pair.open(t)
	if n, err := client.Write(nil); n != 0 || err != nil {
		t.Fatalf("empty write: %d %v", n, err)
	}
	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	server := pair.acceptServer(t)
	if n, err := server.Read(make([]byte, 8)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF on zero length FIN, got %d %v", n, err)
	}
	if _, err := server.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	if err := server.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	reply := readFull(t, client, 4, 5*time.Second)
	if string(reply) != "pong" {
		t.Fatalf("unexpected reply %q", reply)
	}
	if _, err := client.Read(make([]byte, 8)); !errors.Is(err, io.EOF) {
		t.Fatalf("expected client EOF, got %v", err)
	}
	testLeakCheck(t)
}

func TestStreamOutOfOrderAndDuplicateSegments(t *testing.T) {
	conn := newUnitConn(t, false)
	defer conn.Close()
	stream := newStream(conn, 0)
	pushOrder := []struct {
		offset uint64
		data   string
		fin    bool
	}{
		{offset: 4, data: "ef", fin: true},
		{offset: 2, data: "cd", fin: false},
		{offset: 0, data: "abcd", fin: false},
		{offset: 0, data: "ab", fin: false},
		{offset: 1, data: "bc", fin: false},
	}
	for _, item := range pushOrder {
		if _, err := stream.push(item.offset, []byte(item.data), item.fin); err != nil {
			t.Fatalf("push %d: %v", item.offset, err)
		}
	}
	received, err := io.ReadAll(stream)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(received) != "abcdef" {
		t.Fatalf("unexpected data %q", received)
	}
	if _, err := stream.push(4, []byte("ef"), true); err != nil {
		t.Fatalf("duplicate FIN push: %v", err)
	}
	other := newStream(conn, 2)
	if _, err := other.push(2, []byte("ab"), true); err != nil {
		t.Fatal(err)
	}
	if _, err := other.push(0, []byte("abc"), true); !errors.Is(err, ErrProtocolError) {
		t.Fatalf("expected conflicting final offset error, got %v", err)
	}
}

func TestStreamSendWindowBlocksAndResumes(t *testing.T) {
	pair := setupStreamPair(t, setupOptions{})
	client := pair.open(t)
	window := testStreamPayload(initialStreamWindow)
	writePaced(t, client, window, 64*1024, 5*time.Millisecond)
	server := pair.acceptServer(t)
	extra := make(chan error, 1)
	go func() {
		_, err := client.Write([]byte("extra"))
		extra <- err
	}()
	select {
	case err := <-extra:
		t.Fatalf("write completed before the peer read: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	received := readFull(t, server, len(window), 5*time.Second)
	if !bytes.Equal(received, window) {
		t.Fatal("stream payload mismatch")
	}
	select {
	case err := <-extra:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("blocked write did not resume after window update")
	}
	testLeakCheck(t)
}

func TestStreamConnectionWindowShared(t *testing.T) {
	pair := setupStreamPair(t, setupOptions{})
	payload := testStreamPayload(initialStreamWindow)
	streams := make([]*Stream, 0, 5)
	for range 5 {
		streams = append(streams, pair.open(t))
	}
	for index := range 4 {
		writePaced(t, streams[index], payload, 64*1024, 5*time.Millisecond)
	}
	serverStreams := make([]*Stream, 0, 4)
	for len(serverStreams) < 4 {
		select {
		case stream := <-pair.serverStreams:
			serverStreams = append(serverStreams, stream)
		case <-time.After(5 * time.Second):
			t.Fatal("missing accepted stream")
		}
	}
	fifth := make(chan error, 1)
	go func() {
		_, err := streams[4].Write([]byte("fifth"))
		fifth <- err
	}()
	select {
	case err := <-fifth:
		t.Fatalf("fifth stream wrote beyond the connection window: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	for index := range 2 {
		if received := readFull(t, serverStreams[index], len(payload), 5*time.Second); !bytes.Equal(received, payload) {
			t.Fatal("stream payload mismatch")
		}
	}
	select {
	case err := <-fifth:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("connection window was not released after reading")
	}
	testLeakCheck(t)
}

func TestStreamCloseWriteAndReset(t *testing.T) {
	pair := setupStreamPair(t, setupOptions{})
	client := pair.open(t)
	if _, err := client.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	server := pair.acceptServer(t)
	if received := readFull(t, server, 5, 5*time.Second); string(received) != "hello" {
		t.Fatalf("unexpected data %q", received)
	}
	if _, err := server.Read(make([]byte, 8)); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF, got %v", err)
	}
	if err := server.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Read(make([]byte, 8)); !errors.Is(err, io.EOF) {
		t.Fatalf("expected client EOF, got %v", err)
	}

	client2 := pair.open(t)
	if _, err := client2.Write([]byte("unread")); err != nil {
		t.Fatal(err)
	}
	server2 := pair.acceptServer(t)
	if err := client2.Close(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool {
		_, err := server2.Read(make([]byte, 16))
		if err == nil {
			return false
		}
		if !errors.Is(err, ErrStreamReset) || !errors.Is(err, net.ErrClosed) {
			t.Fatalf("unexpected reset error: %v", err)
		}
		return true
	}, "server did not observe the stream reset")
	if _, err := client2.Read(make([]byte, 8)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected closed read, got %v", err)
	}
	if _, err := client2.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected closed write, got %v", err)
	}
	testLeakCheck(t)
}

func TestStreamCloseKeepsFinalReply(t *testing.T) {
	pair := setupStreamPair(t, setupOptions{})
	client := pair.open(t)
	if _, err := client.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	server := pair.acceptServer(t)
	if received := readFull(t, server, 7, 5*time.Second); string(received) != "request" {
		t.Fatalf("unexpected request %q", received)
	}
	if _, err := server.Read(make([]byte, 8)); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF on the request, got %v", err)
	}
	if _, err := server.Write([]byte("answer")); err != nil {
		t.Fatal(err)
	}
	if err := server.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	if reply := readFull(t, client, 6, 5*time.Second); string(reply) != "answer" {
		t.Fatalf("unexpected reply %q", reply)
	}
	if n, err := client.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("the reply stream ended as %d, %v", n, err)
	}
	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	testLeakCheck(t)
}

func TestStreamAcceptsManyOutOfOrderSegments(t *testing.T) {
	pair := setupStreamPair(t, setupOptions{})
	client := pair.open(t)
	if _, err := client.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	server := pair.acceptServer(t)
	server.mu.Lock()
	server.recv.limit = maxStreamWindow
	server.mu.Unlock()
	const segments = 2048
	const gap = 2048
	const size = 1200
	for index := 0; index < segments; index++ {
		offset := uint64(gap + index*size)
		if _, err := server.push(offset, make([]byte, size), false); err != nil {
			t.Fatalf("push segment %d: %v", index, err)
		}
	}
	if _, err := server.push(1, make([]byte, gap-1), false); err != nil {
		t.Fatal(err)
	}
	received := readFull(t, server, gap+segments*size, 5*time.Second)
	for index, value := range received {
		if value != 0 {
			t.Fatalf("received byte %d = %d", index, value)
		}
	}
	_ = client.CloseWrite()
	_ = server.CloseWrite()
	_ = client.Close()
	_ = server.Close()
	testLeakCheck(t)
}

func TestStreamDeadlines(t *testing.T) {
	pair := setupStreamPair(t, setupOptions{})
	client := pair.open(t)
	if err := client.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Read(make([]byte, 8)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected read deadline, got %v", err)
	}
	_ = client.SetReadDeadline(time.Time{})

	writePaced(t, client, testStreamPayload(initialStreamWindow), 64*1024, 5*time.Millisecond)
	server := pair.acceptServer(t)
	if err := client.SetWriteDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write([]byte("blocked")); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected write deadline, got %v", err)
	}
	_ = client.SetWriteDeadline(time.Time{})

	client2 := pair.open(t)
	if _, err := client2.Write([]byte("data")); err != nil {
		t.Fatal(err)
	}
	server2 := pair.acceptServer(t)
	readErr := make(chan error, 1)
	go func() {
		_, err := server2.Read(make([]byte, 4))
		if err != nil {
			readErr <- err
			return
		}
		_, err = server2.Read(make([]byte, 8))
		readErr <- err
	}()
	time.Sleep(50 * time.Millisecond)
	if err := client2.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-readErr:
		if !errors.Is(err, ErrStreamReset) {
			t.Fatalf("expected reset error, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("blocked read was not woken by reset")
	}

	client3 := pair.open(t)
	writePaced(t, client3, testStreamPayload(initialStreamWindow), 64*1024, 5*time.Millisecond)
	_ = pair.acceptServer(t)
	writeErr := make(chan error, 1)
	go func() {
		_, err := client3.Write([]byte("blocked"))
		writeErr <- err
	}()
	time.Sleep(50 * time.Millisecond)
	if err := client3.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-writeErr:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("expected closed write error, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("blocked write was not woken by CloseWrite")
	}
	_ = server
	testLeakCheck(t)
}

func TestStreamCreditReturnedAfterManyStreams(t *testing.T) {
	const totalStreams = initialStreams + 320
	clientStreams := make(chan *Stream, 8)
	serverStreams := make(chan *Stream, 8)
	pair := setupPair(t, setupOptions{
		serverOnStream: func(_ *Conn, stream *Stream) {
			go func() {
				_, _ = io.Copy(io.Discard, stream)
				_ = stream.CloseWrite()
			}()
		},
		clientOnStream: func(_ *Conn, stream *Stream) {
			clientStreams <- stream
		},
	})
	_ = serverStreams
	for index := range totalStreams {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		stream, err := pair.client.OpenStream(ctx)
		cancel()
		if err != nil {
			t.Fatalf("open stream %d: %v", index, err)
		}
		if _, err := stream.Write([]byte{byte(index)}); err != nil {
			t.Fatalf("write stream %d: %v", index, err)
		}
		if err := stream.CloseWrite(); err != nil {
			t.Fatalf("close write stream %d: %v", index, err)
		}
	}
	waitFor(t, 15*time.Second, func() bool {
		return pair.client.Stats().StreamsClosed >= uint64(totalStreams)
	}, "stream credit was not returned")
	testLeakCheck(t)
}

func TestStreamPeerResetReturnsCredit(t *testing.T) {
	conn := newUnitConn(t, false)
	defer conn.Close()
	now := conn.clock.Now()
	if err := conn.handleStreamFrame(&wire.StreamFrame{StreamID: 0, Offset: 0, Data: []byte("data")}, now); err != nil {
		t.Fatal(err)
	}
	stream := conn.streams[0]
	if stream == nil {
		t.Fatal("stream was not opened")
	}
	if err := conn.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: 0, FinalOffset: 4}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Read(make([]byte, 4)); !errors.Is(err, ErrStreamReset) {
		t.Fatalf("expected reset error, got %v", err)
	}
	if _, err := stream.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected closed write, got %v", err)
	}
	limitBefore := conn.streamPeerLimit
	conn.maybeRemoveStream(stream)
	if _, exists := conn.streams[0]; exists {
		t.Fatal("reset stream was not removed")
	}
	if conn.streamPeerLimit != limitBefore+1 || conn.streamMaxStreamsPending != conn.streamPeerLimit {
		t.Fatal("reset stream credit was not returned")
	}
}

func TestStreamConnectionWindowNoLeak(t *testing.T) {
	pair := setupStreamPair(t, setupOptions{})
	payload := testStreamPayload(128 * 1024)
	for round := range 10 {
		closedBefore := pair.client.Stats().StreamsClosed
		aborted := pair.open(t)
		writePaced(t, aborted, payload, 64*1024, 5*time.Millisecond)
		select {
		case <-pair.serverStreams:
		case <-time.After(5 * time.Second):
			t.Fatal("aborted stream was not accepted")
		}
		if err := aborted.Close(); err != nil {
			t.Fatal(err)
		}
		waitFor(t, 5*time.Second, func() bool {
			return pair.client.Stats().StreamsClosed > closedBefore
		}, "aborted stream was not removed")
		completed := pair.open(t)
		writePaced(t, completed, payload, 64*1024, 5*time.Millisecond)
		if err := completed.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		var peer *Stream
		select {
		case peer = <-pair.serverStreams:
		case <-time.After(5 * time.Second):
			t.Fatal("completed stream was not accepted")
		}
		if received := readFull(t, peer, len(payload), 5*time.Second); !bytes.Equal(received, payload) {
			t.Fatalf("round %d payload mismatch", round)
		}
		if _, err := peer.Read(make([]byte, 8)); !errors.Is(err, io.EOF) {
			t.Fatalf("round %d expected EOF, got %v", round, err)
		}
		if err := peer.CloseWrite(); err != nil {
			t.Fatal(err)
		}
	}
	final := pair.open(t)
	finalPayload := testStreamPayload(initialStreamWindow)
	writePaced(t, final, finalPayload, 64*1024, 5*time.Millisecond)
	if err := final.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var peer *Stream
	select {
	case peer = <-pair.serverStreams:
	case <-time.After(5 * time.Second):
		t.Fatal("final stream was not accepted")
	}
	if received := readFull(t, peer, len(finalPayload), 10*time.Second); !bytes.Equal(received, finalPayload) {
		t.Fatal("final payload mismatch after repeated resets")
	}
	testLeakCheck(t)
}

func TestStreamOpenCanceledByContext(t *testing.T) {
	pair := setupStreamPair(t, setupOptions{})
	go func() {
		for range pair.serverStreams {
		}
	}()
	for index := range initialStreams {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		stream, err := pair.client.OpenStream(ctx)
		cancel()
		if err != nil {
			t.Fatalf("open stream %d: %v", index, err)
		}
		if _, err := stream.Write([]byte{1}); err != nil {
			t.Fatalf("write stream %d: %v", index, err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := pair.client.OpenStream(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline exceeded without stream credit, got %v", err)
	}
	testLeakCheck(t)
}

func TestStreamSkipAndCreditViolations(t *testing.T) {
	conn := newUnitConn(t, false)
	defer conn.Close()
	now := conn.clock.Now()
	if err := conn.handleStreamFrame(&wire.StreamFrame{StreamID: 6, Offset: 0, Data: []byte("x")}, now); err != nil {
		t.Fatal(err)
	}
	if _, skipped := conn.streamSkipped[1]; !skipped {
		t.Fatal("skipped sequence 1 not recorded")
	}
	if _, skipped := conn.streamSkipped[2]; !skipped {
		t.Fatal("skipped sequence 2 not recorded")
	}
	if conn.streamPeerNext != 4 {
		t.Fatalf("unexpected peer next sequence %d", conn.streamPeerNext)
	}
	if err := conn.handleStreamFrame(&wire.StreamFrame{StreamID: 0, Offset: 0, Data: []byte("a")}, now); err != nil {
		t.Fatal(err)
	}
	if _, skipped := conn.streamSkipped[0]; skipped {
		t.Fatal("sequence 0 should have been opened")
	}
	if _, skipped := conn.streamSkipped[1]; !skipped {
		t.Fatal("sequence 1 should still be skipped")
	}
	limitBefore := conn.streamPeerLimit
	if err := conn.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: 2, FinalOffset: 0}, now); err != nil {
		t.Fatal(err)
	}
	if conn.streamPeerLimit != limitBefore+1 {
		t.Fatalf("skipped stream credit was not returned: %d -> %d", limitBefore, conn.streamPeerLimit)
	}
	if conn.streamMaxStreamsPending != conn.streamPeerLimit {
		t.Fatal("MAX_STREAMS was not scheduled")
	}
	beyond := conn.streamPeerLimit << 1
	err := conn.handleStreamFrame(&wire.StreamFrame{StreamID: beyond, Offset: 0, Data: []byte("y")}, now)
	if !errors.Is(err, ErrFlowControlError) {
		t.Fatalf("expected flow control error, got %v", err)
	}
	if err := conn.handleStreamFrame(&wire.StreamFrame{StreamID: 1, Offset: 0, Data: []byte("z")}, now); err != nil {
		t.Fatalf("local direction frame should be dropped: %v", err)
	}
	if _, exists := conn.streams[1]; exists {
		t.Fatal("local direction frame opened a peer stream")
	}
}

func TestStreamReceiveWindowViolationAndResetConflict(t *testing.T) {
	conn := newUnitConn(t, false)
	defer conn.Close()
	now := conn.clock.Now()
	if err := conn.handleStreamFrame(&wire.StreamFrame{StreamID: 0, Offset: 0, Data: []byte("abc")}, now); err != nil {
		t.Fatal(err)
	}
	err := conn.handleStreamFrame(&wire.StreamFrame{StreamID: 0, Offset: initialStreamWindow, Data: []byte("x")}, now)
	if !errors.Is(err, ErrFlowControlError) {
		t.Fatalf("expected stream window error, got %v", err)
	}
	delete(conn.streams, 0)
	if err := conn.handleStreamFrame(&wire.StreamFrame{StreamID: 0, Offset: 0, Data: []byte("old")}, now); err != nil {
		t.Fatalf("closed stream frame should be dropped: %v", err)
	}
	if _, exists := conn.streams[0]; exists {
		t.Fatal("closed stream was recreated")
	}
	if err := conn.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: 6, FinalOffset: 0}, now); err != nil {
		t.Fatal(err)
	}
	if err := conn.handleStreamFrame(&wire.StreamFrame{StreamID: 2, Offset: 0, Data: []byte("abc")}, now); err != nil {
		t.Fatal(err)
	}
	if err := conn.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: 2, FinalOffset: 4}, now); err != nil {
		t.Fatal(err)
	}
	if err := conn.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: 2, FinalOffset: 4}, now); err != nil {
		t.Fatalf("repeated reset should be idempotent: %v", err)
	}
	if err := conn.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: 2, FinalOffset: 8}, now); !errors.Is(err, ErrProtocolError) {
		t.Fatalf("expected protocol error for conflicting reset, got %v", err)
	}
	conn2 := newUnitConn(t, false)
	defer conn2.Close()
	now = conn2.clock.Now()
	for index := range 4 {
		if err := conn2.handleStreamFrame(&wire.StreamFrame{StreamID: uint64(index) << 1, Offset: 0, Data: []byte("abc")}, now); err != nil {
			t.Fatal(err)
		}
		_ = index
	}
	if err := conn2.handleStreamFrame(&wire.StreamFrame{StreamID: 0, Offset: initialConnectionWindow, Data: []byte("x")}, now); !errors.Is(err, ErrFlowControlError) {
		t.Fatalf("expected connection window error, got %v", err)
	}
}

func TestStreamThroughputSmoke(t *testing.T) {
	pair := setupStreamPair(t, setupOptions{})
	const size = 4 << 20
	payload := testStreamPayload(size)
	client := pair.open(t)
	writeDone := make(chan error, 1)
	start := time.Now()
	go func() {
		_, err := client.Write(payload)
		if err == nil {
			err = client.CloseWrite()
		}
		writeDone <- err
	}()
	server := pair.acceptServer(t)
	readDone := make(chan error, 1)
	checksum := make(chan byte, 1)
	go func() {
		buffer := make([]byte, 64*1024)
		total := 0
		var sum byte
		for {
			n, err := server.Read(buffer)
			for _, value := range buffer[:n] {
				sum += value
			}
			total += n
			if errors.Is(err, io.EOF) {
				if total != size {
					readDone <- errors.New("short read")
				} else {
					checksum <- sum
					readDone <- nil
				}
				return
			}
			if err != nil {
				readDone <- err
				return
			}
		}
	}()
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	if err := <-readDone; err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	var expected byte
	for _, value := range payload {
		expected += value
	}
	if received := <-checksum; received != expected {
		t.Fatal("payload checksum mismatch")
	}
	throughput := float64(size) / elapsed.Seconds() / (1024 * 1024)
	t.Logf("stream single-flow 4 MiB: %v, %.1f MiB/s", elapsed, throughput)
	stats := pair.client.Stats()
	t.Logf("client packets sent=%d dropped-in=%d, frames sent=%d", stats.PacketsSent, stats.PacketsQueueDropped, stats.StreamFramesSent)
	if stats.StreamBytesSent < size {
		t.Fatalf("unexpected stream bytes sent %d", stats.StreamBytesSent)
	}
	testLeakCheck(t)
}

func newUnitConn(t *testing.T, initiator bool) *Conn {
	t.Helper()
	key := make([]byte, wire.KeyLen)
	for index := range key {
		key[index] = byte(index + 1)
	}
	sendCipher, err := wire.NewCipher(key, wire.SuiteChaCha20Poly1305)
	if err != nil {
		t.Fatal(err)
	}
	recvKey := make([]byte, wire.KeyLen)
	for index := range recvKey {
		recvKey[index] = byte(index + 2)
	}
	recvCipher, err := wire.NewCipher(recvKey, wire.SuiteChaCha20Poly1305)
	if err != nil {
		t.Fatal(err)
	}
	socket := &mockPacketConn{
		localAddr:  &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2000},
		remoteAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 3000},
		readCh:     make(chan []byte, 1),
		readErrors: make(chan error, 1),
		closedCh:   make(chan struct{}),
	}
	result := &handshake.Result{
		LocalID: wire.CID{Bytes: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}, Len: 8},
		PeerID:  wire.CID{Bytes: [8]byte{8, 7, 6, 5, 4, 3, 2, 1}, Len: 8},
		Send:    sendCipher,
		Recv:    recvCipher,
	}
	deps := Dependencies{}
	conn := newConn(buildPath(socket, socket.remoteAddr, initialPathGeneration, true), result, Config{}, deps, initiator, nil)
	return conn
}

func prepareQueuedStreamSend(t *testing.T, conn *Conn, written, sent int) *Stream {
	t.Helper()
	stream := conn.allocateStream(conn.clock.Now())
	if allowed := conn.reserveSendData(uint64(written)); allowed != uint64(written) {
		t.Fatalf("reserved %d bytes of connection credit, want %d", allowed, written)
	}
	stream.mu.Lock()
	stream.appendSendLocked(make([]byte, written))
	stream.markSentLocked(0, uint64(sent))
	stream.mu.Unlock()
	return stream
}

func TestStreamPeerResetReturnsUnsentConnectionCredit(t *testing.T) {
	conn := newUnitConn(t, true)
	defer conn.Close()
	const (
		written = 300 << 10
		sent    = 100 << 10
	)
	stream := prepareQueuedStreamSend(t, conn, written, sent)
	if conn.sendDataUsed != written {
		t.Fatalf("connection credit usage is %d, want %d", conn.sendDataUsed, written)
	}
	if _, err := stream.resetFromPeer(0); err != nil {
		t.Fatalf("peer reset: %v", err)
	}
	if conn.sendDataUsed != sent {
		t.Fatalf("connection credit usage is %d after peer reset, want %d", conn.sendDataUsed, sent)
	}
	if _, err := stream.Write([]byte("x")); !errors.Is(err, ErrStreamReset) {
		t.Fatalf("write after peer reset returned %v", err)
	}
	if conn.sendDataUsed != sent {
		t.Fatalf("rejected write changed connection credit usage to %d", conn.sendDataUsed)
	}
}

func TestStreamLocalResetAdvertisesSentOffsetAndReturnsUnsentCredit(t *testing.T) {
	conn := newUnitConn(t, true)
	defer conn.Close()
	const (
		written = 300 << 10
		sent    = 100 << 10
	)
	stream := prepareQueuedStreamSend(t, conn, written, sent)
	if err := stream.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if stream.resetOffset != sent {
		t.Fatalf("reset final offset is %d, want the sent offset %d", stream.resetOffset, sent)
	}
	if conn.sendDataUsed != sent {
		t.Fatalf("connection credit usage is %d after local reset, want %d", conn.sendDataUsed, sent)
	}
}
