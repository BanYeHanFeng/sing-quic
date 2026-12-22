package engine

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/udpx/handshake"
	"github.com/sagernet/sing-quic/udpx/udpio"
	"github.com/sagernet/sing-quic/udpx/wire"
)

func TestHandshakePingAndClose(t *testing.T) {
	testLeakCheck(t)
	pair := setupPair(t, setupOptions{})
	if pair.client.PeerID() != pair.server.LocalID() {
		t.Fatal("client peer ID does not match server local ID")
	}
	if pair.server.PeerID() != pair.client.LocalID() {
		t.Fatal("server peer ID does not match client local ID")
	}
	if err := pair.client.Ping(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return pair.server.Stats().PingsReceived >= 1
	}, "server did not receive the ping")
	waitFor(t, 2*time.Second, func() bool {
		return pair.client.Stats().AcksReceived >= 1
	}, "client did not receive the ack")
	if err := pair.client.Ping(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return pair.client.Stats().PeerAckLargest >= 1
	}, "client did not receive the second ack")
	if err := pair.client.CloseWithError(net.ErrClosed); err != nil {
		t.Fatal(err)
	}
	clientCause := waitHandlerClosed(t, pair.clientHandler, 2*time.Second)
	if !errors.Is(clientCause, net.ErrClosed) || !IsNormalClose(clientCause) {
		t.Fatalf("unexpected client close cause: %v", clientCause)
	}
	serverCause := waitHandlerClosed(t, pair.serverHandler, 2*time.Second)
	if !errors.Is(serverCause, net.ErrClosed) || !IsNormalClose(serverCause) {
		t.Fatalf("unexpected server close cause: %v", serverCause)
	}
	if pair.clientHandler.closeCount.Load() != 1 || pair.serverHandler.closeCount.Load() != 1 {
		t.Fatal("OnClose was not delivered exactly once")
	}
	<-pair.client.Done()
	<-pair.server.Done()
	if pair.client.Context().Err() == nil || pair.server.Context().Err() == nil {
		t.Fatal("closing did not cancel the connection context")
	}
}

func TestCloseWithCustomErrorAndConcurrentClose(t *testing.T) {
	testLeakCheck(t)
	pair := setupPair(t, setupOptions{})
	customError := errors.New("test closing reason")
	var waitGroup sync.WaitGroup
	for range 8 {
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			if err := pair.client.CloseWithError(customError); err != nil {
				t.Errorf("CloseWithError returned %v", err)
			}
		}()
	}
	waitGroup.Wait()
	if cause := waitHandlerClosed(t, pair.clientHandler, 2*time.Second); !errors.Is(cause, customError) {
		t.Fatalf("unexpected client close cause: %v", cause)
	}
	serverCause := waitHandlerClosed(t, pair.serverHandler, 2*time.Second)
	var peerClose *PeerCloseError
	if !errors.As(serverCause, &peerClose) {
		t.Fatalf("server close cause is not a peer close error: %v", serverCause)
	}
	if peerClose.Code != CloseCodeInternalError || peerClose.Reason != customError.Error() {
		t.Fatalf("unexpected peer close frame: %+v", peerClose)
	}
	if IsNormalClose(serverCause) {
		t.Fatal("internal error close was classified as normal")
	}
	if pair.clientHandler.closeCount.Load() != 1 {
		t.Fatalf("OnClose delivered %d times", pair.clientHandler.closeCount.Load())
	}
	if err := pair.client.CloseWithError(nil); err != nil {
		t.Fatal(err)
	}
}

func TestCloseFromOnCloseReturns(t *testing.T) {
	testLeakCheck(t)
	pair := setupPair(t, setupOptions{
		clientOnClose: func(conn *Conn, cause error) {
			if err := conn.CloseWithError(nil); err != nil {
				t.Errorf("CloseWithError from OnClose returned %v", err)
			}
		},
	})
	if err := pair.client.CloseWithError(net.ErrClosed); err != nil {
		t.Fatal(err)
	}
	waitHandlerClosed(t, pair.clientHandler, 2*time.Second)
	waitHandlerClosed(t, pair.serverHandler, 2*time.Second)
	if pair.clientHandler.closeCount.Load() != 1 {
		t.Fatalf("OnClose delivered %d times", pair.clientHandler.closeCount.Load())
	}
}

func TestIdleTimeoutVirtualClock(t *testing.T) {
	testLeakCheck(t)
	clientClock, clientVirtual := newVirtualClock()
	serverClock, _ := newVirtualClock()
	pair := setupPair(t, setupOptions{
		serverConfig: Config{IdleTimeout: 30 * time.Second},
		clientConfig: Config{IdleTimeout: 30 * time.Second},
		serverDeps:   Dependencies{Clock: serverClock},
		clientDeps:   Dependencies{Clock: clientClock},
	})
	clientVirtual.Advance(31 * time.Second)
	clientCause := waitHandlerClosed(t, pair.clientHandler, 2*time.Second)
	if !errors.Is(clientCause, ErrIdleTimeout) || !IsNormalClose(clientCause) {
		t.Fatalf("unexpected client close cause: %v", clientCause)
	}
	serverCause := waitHandlerClosed(t, pair.serverHandler, 2*time.Second)
	if !errors.Is(serverCause, ErrIdleTimeout) || !IsNormalClose(serverCause) {
		t.Fatalf("unexpected server close cause: %v", serverCause)
	}
}

func TestKeepAliveAndDelayedAckVirtualClock(t *testing.T) {
	testLeakCheck(t)
	clientClock, clientVirtual := newVirtualClock()
	serverClock, serverVirtual := newVirtualClock()
	pair := setupPair(t, setupOptions{
		serverConfig: Config{IdleTimeout: 30 * time.Second},
		clientConfig: Config{IdleTimeout: 30 * time.Second, KeepAlivePeriod: 5 * time.Second},
		serverDeps:   Dependencies{Clock: serverClock},
		clientDeps:   Dependencies{Clock: clientClock},
	})
	pings := pair.server.Stats().PingsReceived
	clientVirtual.Advance(5 * time.Second)
	waitFor(t, 2*time.Second, func() bool {
		return pair.server.Stats().PingsReceived > pings
	}, "keepalive ping was not received")
	pings = pair.server.Stats().PingsReceived
	serverVirtual.Advance(30 * time.Millisecond)
	waitFor(t, 2*time.Second, func() bool {
		return pair.client.Stats().AcksReceived >= 1
	}, "delayed ack was not sent")
	clientVirtual.Advance(5 * time.Second)
	waitFor(t, 2*time.Second, func() bool {
		return pair.server.Stats().PingsReceived > pings
	}, "second keepalive ping was not received")
	pings = pair.server.Stats().PingsReceived
	serverVirtual.Advance(30 * time.Millisecond)
	waitFor(t, 2*time.Second, func() bool {
		return pair.client.Stats().PeerAckLargest >= 1
	}, "second ack was not received")
	for range 4 {
		if err := pair.client.Ping(); err != nil {
			t.Fatal(err)
		}
		waitFor(t, 2*time.Second, func() bool {
			return pair.server.Stats().PingsReceived > pings
		}, "additional ping was not received")
		pings = pair.server.Stats().PingsReceived
	}
	waitFor(t, 2*time.Second, func() bool {
		return pair.client.Stats().AcksReceived >= 3
	}, "ack threshold did not trigger an immediate ack")
	if pair.client.Context().Err() != nil || pair.server.Context().Err() != nil {
		t.Fatal("keepalive connection closed unexpectedly")
	}
}

func TestLateHandshakePacketIsDropped(t *testing.T) {
	testLeakCheck(t)
	pair := setupPair(t, setupOptions{})
	sender, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	packet, err := wire.AppendLongHeader(nil, wire.LongHeader{
		Type:    wire.HandshakeServerHello,
		Version: wire.Version,
		CID:     wire.CID{Bytes: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}, Len: 8},
	})
	if err != nil {
		t.Fatal(err)
	}
	packet = append(packet, make([]byte, 96)...)
	if _, err = sender.WriteTo(packet, pair.client.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return pair.client.Stats().LateHandshake >= 1
	}, "late handshake packet was not counted")
	if pair.client.Context().Err() != nil {
		t.Fatal("late handshake packet closed the connection")
	}
	if err := pair.client.Ping(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return pair.server.Stats().PingsReceived >= 1
	}, "connection stopped working after a late handshake packet")
}

func TestListenerDuplicateHelloIsIgnored(t *testing.T) {
	testLeakCheck(t)
	credential := handshake.NewCredential("duplicate hello password")
	serverSocket := listenUDP(t)
	var created atomic.Int32
	createdCh := make(chan serverCreated, 4)
	deps := Dependencies{NewHandler: func(conn *Conn) Handler {
		created.Add(1)
		handler := newTestHandler()
		createdCh <- serverCreated{conn: conn, handler: handler}
		return handler
	}}
	listener, err := Listen(serverSocket, nil, handshake.NewMemoryVerifier(credential), Config{}, deps)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		listener.Close()
		waitChanClosed(listener.readDone, 2*time.Second)
	})
	clientSocket := listenUDP(t)
	clientHandshake, err := handshake.NewClientHandshake(handshake.ClientOptions{
		Credential: credential,
		Features:   handshake.SupportedFeatures(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer clientHandshake.Close()
	hello := append([]byte(nil), clientHandshake.Hello()...)
	if _, err = clientSocket.WriteTo(hello, listener.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	var first serverCreated
	select {
	case first = <-createdCh:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not create the first connection")
	}
	if _, err = clientSocket.WriteTo(hello, listener.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return listener.Stats().Handshake.CacheHits >= 1
	}, "duplicate hello was not served from the response cache")
	time.Sleep(50 * time.Millisecond)
	if created.Load() != 1 {
		t.Fatalf("duplicate hello created %d connections", created.Load())
	}
	select {
	case extra := <-createdCh:
		extra.conn.CloseWithError(net.ErrClosed)
		t.Fatal("duplicate hello created another connection")
	default:
	}
	first.conn.CloseWithError(net.ErrClosed)
	<-first.conn.Done()
}

func TestMultipleConnectionsShareListenerSocket(t *testing.T) {
	testLeakCheck(t)
	pair := setupPair(t, setupOptions{})
	credential := handshake.NewCredential("udpx engine test password")
	secondHandler := newTestHandler()
	secondSocket := listenUDP(t)
	secondDeps := Dependencies{NewHandler: func(conn *Conn) Handler {
		secondHandler.conn = conn
		return secondHandler
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	second, err := Dial(ctx, secondSocket, nil, pair.serverAddr, credential, Config{}, secondDeps)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		second.CloseWithError(net.ErrClosed)
		waitChanClosed(second.Done(), 2*time.Second)
	})
	if err := second.Ping(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return second.Stats().AcksReceived >= 1
	}, "second connection did not receive its ack")
	if err := second.CloseWithError(net.ErrClosed); err != nil {
		t.Fatal(err)
	}
	waitHandlerClosed(t, secondHandler, 2*time.Second)
	if err := pair.client.Ping(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return pair.server.Stats().PingsReceived >= 1
	}, "first connection stopped working after the second closed")
	if pair.client.Context().Err() != nil {
		t.Fatal("first connection closed")
	}
}

func TestNATRebindingUpdatesRemote(t *testing.T) {
	testLeakCheck(t)
	pair := setupPair(t, setupOptions{clientConfig: Config{MTU: minMTU}})
	header, err := wire.AppendShortHeader(nil, wire.ShortHeader{
		CID:          pair.client.PeerID(),
		PNLength:     1,
		PacketNumber: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	payload := wire.AppendPing(nil)
	packet := pair.client.sendCipher.Load().Seal(header, header, 0, payload)
	sender, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	if _, err = sender.WriteTo(packet, pair.serverSocket.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return pair.server.Stats().PingsReceived >= 1
	}, "server did not process the authenticated packet")
	waitFor(t, 2*time.Second, func() bool {
		return sameAddr(pair.server.RemoteAddr(), sender.LocalAddr())
	}, "server did not update its remote address")
	if pair.server.Stats().PathSwitches != 0 {
		t.Fatal("NAT rebinding changed the path generation")
	}
}

func TestSetPathSwitchesSocketAndDropsOldGeneration(t *testing.T) {
	testLeakCheck(t)
	pair := setupPair(t, setupOptions{})
	oldSocket := pair.clientSocket
	mock := newMockPacketConn(pair.clientSocket.LocalAddr(), pair.serverAddr)
	if err := pair.client.SetPath(mock, nil, pair.serverAddr); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return pair.client.Stats().PathSwitches == 1
	}, "path switch was not applied")
	if _, err := oldSocket.WriteTo([]byte{1}, pair.serverAddr); err == nil {
		t.Fatal("old path socket was left open")
	}
	if err := pair.client.Ping(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return len(mock.written()) >= 1
	}, "new path did not receive packets")
	writes := mock.written()
	header, _, err := wire.ParseShortHeader(writes[0])
	if err != nil {
		t.Fatal(err)
	}
	if header.CID != pair.client.PeerID() {
		t.Fatal("packet on the new path has the wrong connection ID")
	}
	pair.client.enqueueInbound(inboundPacket{generation: initialPathGeneration})
	waitFor(t, 2*time.Second, func() bool {
		return pair.client.Stats().GenerationDrops >= 1
	}, "old generation packet was not dropped")
	if pair.client.Context().Err() != nil {
		t.Fatal("old generation packet closed the connection")
	}
	mock.inject([]byte{0x80, 0x00, 0x02, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8})
	waitFor(t, 2*time.Second, func() bool {
		return pair.client.Stats().LateHandshake >= 1
	}, "late handshake frame on the new path was not dropped")
	newRemote := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 65500}
	if err := pair.client.SetPath(nil, nil, newRemote); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return sameAddr(pair.client.RemoteAddr(), newRemote)
	}, "remote address update was not applied")
	if pair.client.Stats().PathSwitches != 1 {
		t.Fatal("remote rebinding changed the path generation")
	}
}

func TestWriteFailureMessageTooLongReducesMTU(t *testing.T) {
	testLeakCheck(t)
	cache := NewMTUCache()
	pair := setupPair(t, setupOptions{
		clientConfig: Config{MTU: defaultIPv4MTU},
		clientDeps:   Dependencies{MTUCache: cache},
	})
	mock := newMockPacketConn(pair.clientSocket.LocalAddr(), pair.serverAddr)
	const pathMTU = 1352
	mock.setWriteFn(func(packets []udpio.Packet) (int, error) {
		for _, packet := range packets {
			if len(packet.Data) > pathMTU {
				return 0, syscall.EMSGSIZE
			}
		}
		return len(packets), nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := pair.client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := pair.client.SetPath(mock, nil, pair.serverAddr); err != nil {
		t.Fatal(err)
	}
	if _, err = stream.Write(testStreamPayload(16 * 1024)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return pair.client.Stats().MessageTooLong >= 1
	}, "message too long write error was not handled")
	waitFor(t, 2*time.Second, func() bool {
		return pair.client.MTU() == pathMTU
	}, "mtu was not reduced")
	if pair.client.Context().Err() != nil {
		t.Fatal("message too long closed the connection")
	}
	if pair.client.MTU() != pathMTU {
		t.Fatalf("mtu after the refusal is %d, want %d", pair.client.MTU(), pathMTU)
	}
	if remembered, valid := cache.load(pair.serverAddr, time.Now()); !valid || remembered != pathMTU {
		t.Fatalf("the refused path mtu was remembered as %d (valid %v)", remembered, valid)
	}
	mock.resetWrites()
	if err := pair.client.Ping(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return len(mock.written()) >= 1
	}, "connection did not keep sending after mtu reduction")
}

func TestPartialWriteRequeuesUnsentPackets(t *testing.T) {
	testLeakCheck(t)
	pair := setupPair(t, setupOptions{})
	mock := newMockPacketConn(pair.clientSocket.LocalAddr(), pair.serverAddr)
	var calls atomic.Int32
	mock.setWriteFn(func(packets []udpio.Packet) (int, error) {
		if calls.Add(1) == 1 {
			return 0, nil
		}
		return len(packets), nil
	})
	if err := pair.client.SetPath(mock, nil, pair.serverAddr); err != nil {
		t.Fatal(err)
	}
	if err := pair.client.Ping(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return pair.client.Stats().PartialWrites >= 1
	}, "partial write was not recorded")
	if pair.client.Context().Err() != nil {
		t.Fatal("partial write closed the connection")
	}
	waitFor(t, 2*time.Second, func() bool {
		return calls.Load() >= 2
	}, "unsent packet was not retransmitted")
	if pair.client.Stats().WriteErrors < 1 {
		t.Fatal("partial write error was not recorded")
	}
}

func TestPathFailureRecoversThroughNewPath(t *testing.T) {
	testLeakCheck(t)
	path1 := newMockPacketConn(nil, nil)
	path2 := newMockPacketConn(nil, nil)
	var failPath1 atomic.Bool
	path1.setWriteFn(func(packets []udpio.Packet) (int, error) {
		if failPath1.Load() {
			return 0, syscall.ENETUNREACH
		}
		return len(packets), nil
	})
	var newPathCalls atomic.Int32
	var serverAddr net.Addr
	pair := setupPair(t, setupOptions{
		clientDeps: Dependencies{
			NewPath: func() (net.PacketConn, net.PacketConn, net.Addr, error) {
				newPathCalls.Add(1)
				return path2, nil, serverAddr, nil
			},
		},
	})
	serverAddr = pair.serverAddr
	path1.remoteAddr = pair.serverAddr
	path2.remoteAddr = pair.serverAddr
	if err := pair.client.SetPath(path1, nil, pair.serverAddr); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return pair.client.Stats().PathSwitches == 1
	}, "initial path switch was not applied")
	failPath1.Store(true)
	if err := pair.client.Ping(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return newPathCalls.Load() == 1
	}, "NewPath was not called on path failure")
	waitFor(t, 2*time.Second, func() bool {
		return pair.client.Stats().PathRecoveries == 1 && pair.client.Stats().PathSwitches == 2
	}, "connection did not switch to the new path")
	if !path1.isClosed() {
		t.Fatal("failed path socket was not closed")
	}
	if pair.client.Context().Err() != nil {
		t.Fatal("path failure closed the connection")
	}
	path2.resetWrites()
	if err := pair.client.Ping(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return len(path2.written()) >= 1
	}, "new path did not receive packets")
}

func TestPathFailureWithoutNewPathClosesConnection(t *testing.T) {
	testLeakCheck(t)
	path1 := newMockPacketConn(nil, nil)
	var failPath1 atomic.Bool
	path1.setWriteFn(func(packets []udpio.Packet) (int, error) {
		if failPath1.Load() {
			return 0, syscall.ENETUNREACH
		}
		return len(packets), nil
	})
	var newPathCalls atomic.Int32
	pair := setupPair(t, setupOptions{
		clientDeps: Dependencies{
			NewPath: func() (net.PacketConn, net.PacketConn, net.Addr, error) {
				newPathCalls.Add(1)
				return nil, nil, nil, errors.New("no alternative path")
			},
		},
	})
	path1.remoteAddr = pair.serverAddr
	if err := pair.client.SetPath(path1, nil, pair.serverAddr); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return pair.client.Stats().PathSwitches == 1
	}, "initial path switch was not applied")
	failPath1.Store(true)
	if err := pair.client.Ping(); err != nil {
		t.Fatal(err)
	}
	cause := waitHandlerClosed(t, pair.clientHandler, 2*time.Second)
	if !errors.Is(cause, syscall.ENETUNREACH) {
		t.Fatalf("unexpected close cause: %v", cause)
	}
	if !IsNormalClose(cause) {
		t.Fatal("path failure was not classified as a normal close")
	}
	if newPathCalls.Load() != 1 {
		t.Fatalf("NewPath called %d times", newPathCalls.Load())
	}
}

func TestPathFailureWithoutNewPathKeepsServerConnection(t *testing.T) {
	testLeakCheck(t)
	pair := setupPair(t, setupOptions{})
	path := newMockPacketConn(nil, nil)
	path.remoteAddr = pair.clientSocket.LocalAddr()
	path.setWriteFn(func([]udpio.Packet) (int, error) {
		return 0, syscall.ENETUNREACH
	})
	if err := pair.server.SetPath(path, nil, pair.clientSocket.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return pair.server.Stats().PathSwitches == 1
	}, "server path switch was not applied")
	if err := pair.server.Ping(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return pair.server.Stats().WriteErrors >= 1
	}, "server write error was not recorded")
	if pair.server.Context().Err() != nil {
		t.Fatal("path failure closed a server connection without a replacement path")
	}
}

func TestWriteFailurePausesSendPath(t *testing.T) {
	testLeakCheck(t)
	serverClock, serverVirtual := newVirtualClock()
	pair := setupPair(t, setupOptions{
		serverDeps: Dependencies{Clock: serverClock},
	})
	path := newMockPacketConn(nil, nil)
	path.remoteAddr = pair.clientSocket.LocalAddr()
	var failing atomic.Bool
	failing.Store(true)
	path.setWriteFn(func(packets []udpio.Packet) (int, error) {
		if failing.Load() {
			return 0, syscall.ENETUNREACH
		}
		return len(packets), nil
	})
	if err := pair.server.SetPath(path, nil, pair.clientSocket.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return pair.server.Stats().PathSwitches == 1
	}, "server path switch was not applied")
	if err := pair.server.Ping(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return pair.server.Stats().WriteErrors >= 1
	}, "server write error was not recorded")
	for range 100 {
		serverVirtual.Advance(50 * time.Millisecond)
		time.Sleep(2 * time.Millisecond)
	}
	if calls := path.writeCalls.Load(); calls > 16 {
		t.Fatalf("blocked path wrote %d times in 5s", calls)
	}
	batches := pair.server.Stats().WriteBatches
	failing.Store(false)
	for range 40 {
		serverVirtual.Advance(100 * time.Millisecond)
		time.Sleep(2 * time.Millisecond)
		if pair.server.Stats().WriteBatches > batches {
			return
		}
	}
	t.Fatal("the paused path did not resume after recovery")
}

func TestReadErrorRecoversThroughNewPath(t *testing.T) {
	testLeakCheck(t)
	path1 := newMockPacketConn(nil, nil)
	path2 := newMockPacketConn(nil, nil)
	var newPathCalls atomic.Int32
	var serverAddr net.Addr
	pair := setupPair(t, setupOptions{
		clientDeps: Dependencies{
			NewPath: func() (net.PacketConn, net.PacketConn, net.Addr, error) {
				newPathCalls.Add(1)
				return path2, nil, serverAddr, nil
			},
		},
	})
	serverAddr = pair.serverAddr
	path1.remoteAddr = pair.serverAddr
	path2.remoteAddr = pair.serverAddr
	if err := pair.client.SetPath(path1, nil, pair.serverAddr); err != nil {
		t.Fatal(err)
	}
	path1.failRead(udpio.ErrStreamClosed)
	waitFor(t, 2*time.Second, func() bool {
		return newPathCalls.Load() == 1
	}, "NewPath was not called on read error")
	waitFor(t, 2*time.Second, func() bool {
		return pair.client.Stats().ReadErrors >= 1 && pair.client.Stats().PathSwitches == 2
	}, "read error did not switch path")
	if pair.client.Context().Err() != nil {
		t.Fatal("recoverable read error closed the connection")
	}
	if err := pair.client.Ping(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return len(path2.written()) >= 1
	}, "recovered read path did not send packets")
}

func TestRepathDebouncesAndAppliesNewPath(t *testing.T) {
	testLeakCheck(t)
	clientClock, clientVirtual := newVirtualClock()
	path2 := newMockPacketConn(nil, nil)
	var newPathCalls atomic.Int32
	var allowNewPath atomic.Bool
	var serverAddr net.Addr
	pair := setupPair(t, setupOptions{
		clientDeps: Dependencies{
			Clock: clientClock,
			NewPath: func() (net.PacketConn, net.PacketConn, net.Addr, error) {
				newPathCalls.Add(1)
				if !allowNewPath.Load() {
					return nil, nil, nil, errors.New("no path yet")
				}
				return path2, nil, serverAddr, nil
			},
		},
	})
	serverAddr = pair.serverAddr
	path2.remoteAddr = pair.serverAddr
	pair.client.Repath()
	waitFor(t, 2*time.Second, func() bool {
		return newPathCalls.Load() == 1
	}, "repath did not call NewPath")
	pair.client.Repath()
	time.Sleep(50 * time.Millisecond)
	if newPathCalls.Load() != 1 {
		t.Fatalf("repath was not debounced, NewPath called %d times", newPathCalls.Load())
	}
	if pair.client.Context().Err() != nil {
		t.Fatal("failed repath closed the connection")
	}
	clientVirtual.Advance(time.Second)
	pair.client.Repath()
	waitFor(t, 2*time.Second, func() bool {
		return newPathCalls.Load() == 2
	}, "repath did not run after the debounce interval")
	allowNewPath.Store(true)
	clientVirtual.Advance(time.Second)
	pair.client.Repath()
	waitFor(t, 2*time.Second, func() bool {
		return newPathCalls.Load() == 3 && pair.client.Stats().PathSwitches == 1
	}, "repath did not switch to the new path")
	if err := pair.client.Ping(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return len(path2.written()) >= 1
	}, "repath did not send on the new path")
}

func TestInboundQueueDropsWhenFull(t *testing.T) {
	conn := &Conn{inbound: make(chan *inboundBatch, inboundQueueSize)}
	for index := range inboundQueueSize + 7 {
		conn.enqueueInbound(inboundPacket{generation: uint64(index)})
	}
	if len(conn.inbound) != inboundQueueSize {
		t.Fatalf("inbound queue length is %d", len(conn.inbound))
	}
	if conn.statsQueueDropped.Load() != 7 {
		t.Fatalf("queue dropped %d packets", conn.statsQueueDropped.Load())
	}
	closeConn := func() {
		for len(conn.inbound) > 0 {
			releaseInboundBatch(<-conn.inbound)
		}
	}
	closeConn()
}

func TestClosedConnectionRejectsRequests(t *testing.T) {
	testLeakCheck(t)
	pair := setupPair(t, setupOptions{})
	if err := pair.client.CloseWithError(net.ErrClosed); err != nil {
		t.Fatal(err)
	}
	<-pair.client.Done()
	if err := pair.client.Ping(); err == nil {
		t.Fatal("Ping succeeded on a closed connection")
	}
	if err := pair.client.SetPath(newMockPacketConn(nil, nil), nil, pair.serverAddr); err == nil {
		t.Fatal("SetPath succeeded on a closed connection")
	}
	pair.client.Repath()
}

func TestCloseWriteTimeoutFinishesDuringStalledWrite(t *testing.T) {
	testLeakCheck(t)
	clientClock, clientVirtual := newVirtualClock()
	pair := setupPair(t, setupOptions{
		clientDeps: Dependencies{Clock: clientClock},
	})
	mock := newMockPacketConn(pair.clientSocket.LocalAddr(), pair.serverAddr)
	started := make(chan struct{}, 1)
	mock.setWriteFn(func([]udpio.Packet) (int, error) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-mock.closedCh
		return 0, net.ErrClosed
	})
	if err := pair.client.SetPath(mock, nil, pair.serverAddr); err != nil {
		t.Fatal(err)
	}
	if err := pair.client.CloseWithError(net.ErrClosed); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("the stalled write was not handed to the writer")
	}
	for range 80 {
		select {
		case <-pair.client.Done():
		default:
			clientVirtual.Advance(closeWriteTimeout / 8)
			time.Sleep(2 * time.Millisecond)
			continue
		}
		break
	}
	cause := waitHandlerClosed(t, pair.clientHandler, 2*time.Second)
	if !errors.Is(cause, net.ErrClosed) {
		t.Fatalf("unexpected close cause: %v", cause)
	}
	<-pair.client.Done()
	if !mock.isClosed() {
		t.Fatal("owned path socket was not closed")
	}
}

func TestListenerDropsMalformedAndUnknownCID(t *testing.T) {
	testLeakCheck(t)
	pair := setupPair(t, setupOptions{})
	sender, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	if _, err = sender.WriteTo([]byte{0x00}, pair.serverSocket.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return pair.listener.Stats().Malformed >= 1
	}, "malformed packet was not counted")
	unknown := make([]byte, 1+8+1+wire.TagLen)
	unknown[0] = 2 << 5
	for index := range 8 {
		unknown[1+index] = 0xee
	}
	if _, err = sender.WriteTo(unknown, pair.serverSocket.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return pair.listener.Stats().UnknownCID >= 1
	}, "unknown CID packet was not counted")
	if pair.client.Context().Err() != nil || pair.server.Context().Err() != nil {
		t.Fatal("invalid packets affected established connections")
	}
}

func TestUnknownCIDHintClosesClientSession(t *testing.T) {
	testLeakCheck(t)
	pair := setupPair(t, setupOptions{})
	// Forget the server side session without telling the client.
	pair.listener.mu.Lock()
	delete(pair.listener.conns, pair.server.LocalID())
	pair.listener.mu.Unlock()
	if err := pair.client.Ping(); err != nil {
		t.Fatal(err)
	}
	cause := waitHandlerClosed(t, pair.clientHandler, 2*time.Second)
	if !errors.Is(cause, ErrSessionReset) {
		t.Fatalf("the client closed with %v", cause)
	}
	if resets := pair.client.Stats().SessionResets; resets == 0 {
		t.Fatal("the client did not count the session reset")
	}
	if pair.listener.Stats().UnknownCID == 0 {
		t.Fatal("the listener did not count the unknown cid")
	}
	pair.server.abortWithCause(net.ErrClosed)
	waitChanClosed(pair.server.Done(), 2*time.Second)
}

func TestSessionResetHintNeedsThePeerCID(t *testing.T) {
	testLeakCheck(t)
	pair := setupPair(t, setupOptions{})
	packet, err := wire.AppendSessionReset(nil, wire.CID{Bytes: [8]byte{9, 9, 9, 9, 9, 9, 9, 9}, Len: 8})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = pair.serverSocket.WriteTo(packet, pair.client.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return pair.client.Stats().LateHandshake >= 1
	}, "a hint for another connection id was not ignored")
	if pair.client.Context().Err() != nil {
		t.Fatal("a hint for another connection id closed the connection")
	}
}

func TestListenerHandlerRefusalDoesNotCreateConnection(t *testing.T) {
	testLeakCheck(t)
	credential := handshake.NewCredential("refused password")
	serverSocket := listenUDP(t)
	var handlerCalls atomic.Int32
	listener, err := Listen(serverSocket, nil, handshake.NewMemoryVerifier(credential), Config{}, Dependencies{
		NewHandler: func(*Conn) Handler {
			handlerCalls.Add(1)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		listener.Close()
		waitChanClosed(listener.readDone, 2*time.Second)
	})
	clientSocket := listenUDP(t)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, err = Dial(ctx, clientSocket, nil, listener.LocalAddr(), credential, Config{}, Dependencies{
		NewHandler: func(conn *Conn) Handler {
			return newTestHandler()
		},
	})
	if err == nil {
		t.Fatal("Dial succeeded although the server handler refused the connection")
	}
	if handlerCalls.Load() != 1 {
		t.Fatalf("server handler called %d times", handlerCalls.Load())
	}
	if listener.Stats().Handshake.Accepted != 1 {
		t.Fatalf("handshake was accepted %d times", listener.Stats().Handshake.Accepted)
	}
	_ = clientSocket
}
