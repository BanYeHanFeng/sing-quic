package engine

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/udpx/handshake"
	"github.com/sagernet/sing-quic/udpx/udpio"
	"github.com/sagernet/sing-quic/udpx/wire"
)

func TestAddressComparisonWithIPv6Zone(t *testing.T) {
	link0 := &net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 1234, Zone: "eth0"}
	link0Other := &net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 4321, Zone: "eth0"}
	link1 := &net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 1234, Zone: "eth1"}
	global := &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 1234}
	mapped := &net.UDPAddr{IP: net.ParseIP("::ffff:10.0.0.1"), Port: 1234}
	plain := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 1234}
	if !sameAddr(link0, link0) || !sameHost(link0, link0) {
		t.Fatal("an address did not equal itself")
	}
	if sameAddr(link0, link0Other) {
		t.Fatal("another port was taken as the same address")
	}
	if !sameHost(link0, link0Other) {
		t.Fatal("the same host on another port was taken as another host")
	}
	if sameAddr(link0, link1) || sameHost(link0, link1) {
		t.Fatal("another zone was taken as the same address")
	}
	if hostKey(link0) == hostKey(link1) {
		t.Fatal("another zone shared the mtu cache entry")
	}
	if !sameAddr(mapped, plain) || !sameHost(mapped, plain) {
		t.Fatal("an IPv4-mapped address was taken as IPv6")
	}
	if hostKey(global) == hostKey(link0) {
		t.Fatal("different hosts shared the mtu cache entry")
	}
	if remoteIsIPv6(mapped) {
		t.Fatal("an IPv4-mapped address was treated as IPv6")
	}
	if !remoteIsIPv6(global) || !remoteIsIPv6(link0) {
		t.Fatal("an IPv6 address was treated as IPv4")
	}
}

func TestMTUCandidatesFollowTransportLimit(t *testing.T) {
	v4 := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 1}
	v6 := &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 1}
	mapped := &net.UDPAddr{IP: net.ParseIP("::ffff:10.0.0.1"), Port: 1}
	if limit := udpio.DefaultPayloadLimit(v4); limit != defaultIPv4MTU {
		t.Fatalf("ipv4 UDP payload limit %d", limit)
	}
	if limit := udpio.DefaultPayloadLimit(mapped); limit != defaultIPv4MTU {
		t.Fatalf("mapped UDP payload limit %d", limit)
	}
	if limit := udpio.DefaultPayloadLimit(v6); limit != defaultIPv6MTU {
		t.Fatalf("ipv6 UDP payload limit %d", limit)
	}
	for _, testCase := range []struct {
		limit    int
		expected []int
	}{
		{limit: 1472, expected: []int{1472, 1452, 1352, 1232, minMTU}},
		{limit: 1460, expected: []int{1460, 1452, 1352, 1232, minMTU}},
		{limit: 1452, expected: []int{1452, 1352, 1232, minMTU}},
		{limit: 1440, expected: []int{1440, 1352, 1232, minMTU}},
		{limit: minMTU, expected: []int{minMTU}},
	} {
		if candidates := mtuCandidatesForLimit(testCase.limit); !slices.Equal(candidates, testCase.expected) {
			t.Fatalf("limit %d candidates: %v, want %v", testCase.limit, candidates, testCase.expected)
		}
	}
	var state mtuState
	state.init(initialMTU(0, defaultIPv6MTU), 0, defaultIPv6MTU, 0, false)
	if state.size != minMTU {
		t.Fatalf("an ipv6 path started at %d", state.size)
	}
	if candidate, loaded := state.next(state.size); !loaded || candidate != defaultIPv6MTU {
		t.Fatalf("an ipv6 path probes %d (%v)", candidate, loaded)
	}
	if candidate, loaded := state.next(defaultIPv6MTU); loaded {
		t.Fatalf("an ipv6 path probed above its transport limit: %d", candidate)
	}
}

func TestPathSwitchResetsRecoveryAndInheritsMTU(t *testing.T) {
	unit := newRecoveryUnit(t, Dependencies{}, Config{MTU: defaultIPv4MTU})
	c := unit.conn
	now := time.Unix(1700000000, 0)
	c.rtt.sample(10*time.Millisecond, 0)
	c.probes = 2
	c.probeSince = now
	c.reorderShift = 2
	c.spurious = append(c.spurious, spuriousPacket{packetNumber: 7})
	c.mtuState.size = 1352
	c.setMTU(1352)
	c.mtuState.refuse(defaultIPv4MTU)
	c.mtuState.candidates = []int{1352, 1232, minMTU}
	oldCC := c.cc
	stream := c.allocateStream(now)
	if _, err := stream.Write(testStreamPayload(6000)); err != nil {
		t.Fatal(err)
	}
	packets, metas := sealStreamPackets(t, unit, stream, now, 3)
	if len(packets) != 3 || len(metas) != 3 {
		t.Fatalf("built %d packets for the path switch test", len(packets))
	}
	moved := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4444}
	if err := c.applySetPath(newMockPacketConn(nil, nil), nil, moved, false, now); err != nil {
		t.Fatal(err)
	}
	if c.inFlight.len() != 0 {
		t.Fatalf("the path switch kept %d packets in flight", c.inFlight.len())
	}
	stream.mu.Lock()
	retransmit := append([]streamRange(nil), stream.retransmit...)
	stream.mu.Unlock()
	expected := uint64(0)
	for _, meta := range metas {
		for _, streamRange := range meta.ranges {
			expected += streamRange.length
		}
	}
	retransmitBytes := uint64(0)
	for _, streamRange := range retransmit {
		retransmitBytes += streamRange.length
	}
	if retransmitBytes != expected {
		t.Fatalf("the path switch requeued %d of %d unacknowledged bytes", retransmitBytes, expected)
	}
	if c.rtt.sampled {
		t.Fatal("the path switch kept the old rtt samples")
	}
	if c.cc == oldCC {
		t.Fatal("the path switch kept the old congestion controller")
	}
	if c.probes != 0 || !c.probeSince.IsZero() || c.reorderShift != 0 || len(c.spurious) != 0 {
		t.Fatalf("the path switch kept recovery state: probes=%d since=%v shift=%d spurious=%d",
			c.probes, c.probeSince, c.reorderShift, len(c.spurious))
	}
	if c.MTU() != 1352 || !slices.Contains(c.mtuState.refused, defaultIPv4MTU) {
		t.Fatalf("the same host lost its mtu state: mtu=%d refused=%v", c.MTU(), c.mtuState.refused)
	}
	if len(c.pathFrames) != 1 {
		t.Fatalf("the path switch queued %d path frames", len(c.pathFrames))
	}
	if wire.FrameType(c.pathFrames[0][0]&0x0f) != wire.FrameTypePathChallenge {
		t.Fatalf("the path switch queued frame type %d", c.pathFrames[0][0]&0x0f)
	}
	if c.pathGeneration() != initialPathGeneration+1 {
		t.Fatalf("the path generation is %d", c.pathGeneration())
	}
}

func TestPathChallengeAndResponseFrames(t *testing.T) {
	unit := newRecoveryUnit(t, Dependencies{}, Config{})
	c := unit.conn
	now := time.Unix(1700000000, 0)

	c.startPathChallenge(now)
	if !c.pathChallengeSet {
		t.Fatal("the path challenge was not armed")
	}
	token := c.pathChallenge
	builder := newPacketBuilder(c, c.path.Load())
	c.collectPathFrames(builder)
	builder.sealCurrent()
	if len(builder.packets) != 1 {
		t.Fatalf("the challenge produced %d packets", len(builder.packets))
	}
	decoded := decodeOutputPackets(t, unit, builder.packets)
	if len(decoded[0].frames) != 1 || decoded[0].frames[0].frameType != wire.FrameTypePathChallenge {
		t.Fatalf("unexpected challenge packet: %+v", decoded[0].frames)
	}
	sent, err := wire.ParsePathTokenBody(decoded[0].frames[0].raw)
	if err != nil || sent != token {
		t.Fatalf("challenge token %d (%v), want %d", sent, err, token)
	}
	if c.Stats().PathChallengesSent != 1 {
		t.Fatalf("challenges sent %d", c.Stats().PathChallengesSent)
	}

	c.handlePathResponse(token+1, now)
	if !c.pathChallengeSet {
		t.Fatal("a wrong token validated the path")
	}
	c.handlePathResponse(token, now)
	if c.pathChallengeSet || c.Stats().PathsValidated != 1 {
		t.Fatalf("the response did not validate the path: set=%v validated=%d", c.pathChallengeSet, c.Stats().PathsValidated)
	}
	c.handlePathResponse(token, now)
	if c.Stats().PathsValidated != 1 {
		t.Fatal("a repeated response validated the path twice")
	}

	c.handlePathChallenge(99)
	if c.Stats().PathChallengesRecv != 1 {
		t.Fatalf("challenges received %d", c.Stats().PathChallengesRecv)
	}
	builder = newPacketBuilder(c, c.path.Load())
	c.collectPathFrames(builder)
	builder.sealCurrent()
	if len(builder.packets) != 1 {
		t.Fatalf("the response produced %d packets", len(builder.packets))
	}
	decoded = decodeOutputPackets(t, unit, builder.packets)
	if len(decoded[0].frames) != 1 || decoded[0].frames[0].frameType != wire.FrameTypePathResponse {
		t.Fatalf("unexpected response packet: %+v", decoded[0].frames)
	}
	echo, err := wire.ParsePathTokenBody(decoded[0].frames[0].raw)
	if err != nil || echo != 99 {
		t.Fatalf("response token %d (%v), want 99", echo, err)
	}
	if c.Stats().PathResponsesSent != 1 {
		t.Fatalf("responses sent %d", c.Stats().PathResponsesSent)
	}
}

func TestPathSwitchValidatesNewPath(t *testing.T) {
	testLeakCheck(t)
	pair := setupPair(t, setupOptions{clientConfig: Config{MTU: minMTU}})
	migrated := listenUDP(t)
	if err := pair.client.SetPath(migrated, nil, pair.serverAddr); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, func() bool {
		return pair.client.Stats().PathSwitches == 1
	}, "the path switch was not applied")
	waitFor(t, 3*time.Second, func() bool {
		return pair.client.Stats().PathsValidated >= 1
	}, "the new path was not validated")
	waitFor(t, 3*time.Second, func() bool {
		return sameAddr(pair.server.RemoteAddr(), migrated.LocalAddr())
	}, "the server did not move to the new path")
	if pair.client.Stats().PathResponsesSent == 0 {
		t.Fatal("the client did not answer the server challenge")
	}
	if pair.client.Stats().PathChallengesRecv == 0 {
		t.Fatal("the client did not receive a challenge")
	}
}

func TestSilentPathRecoversThroughNewPath(t *testing.T) {
	testLeakCheck(t)
	clientClock, clientVirtual := newVirtualClock()
	var serverAddr net.Addr
	path2 := newMockPacketConn(nil, nil)
	var newPathCalls atomic.Int32
	pair := setupPair(t, setupOptions{
		clientConfig: Config{IdleTimeout: 4 * time.Second},
		clientDeps: Dependencies{
			Clock: clientClock,
			NewPath: func() (net.PacketConn, net.PacketConn, net.Addr, error) {
				newPathCalls.Add(1)
				return path2, nil, serverAddr, nil
			},
		},
	})
	serverAddr = pair.serverAddr
	path2.remoteAddr = pair.serverAddr
	silent := newMockPacketConn(pair.clientSocket.LocalAddr(), pair.serverAddr)
	silent.setWriteFn(func(packets []udpio.Packet) (int, error) {
		return len(packets), nil
	})
	if err := pair.client.SetPath(silent, nil, pair.serverAddr); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return pair.client.Stats().PathSwitches == 1
	}, "the initial path switch was not applied")
	if err := pair.client.Ping(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if pair.client.Stats().PathRecoveries >= 1 && pair.client.Stats().PathSwitches >= 2 {
			break
		}
		clientVirtual.Advance(200 * time.Millisecond)
		time.Sleep(2 * time.Millisecond)
	}
	if pair.client.Stats().PathRecoveries < 1 || pair.client.Stats().PathSwitches < 2 {
		t.Fatalf("the silent path was not replaced: recoveries=%d switches=%d",
			pair.client.Stats().PathRecoveries, pair.client.Stats().PathSwitches)
	}
	if newPathCalls.Load() != 1 {
		t.Fatalf("NewPath called %d times", newPathCalls.Load())
	}
	if pair.client.Context().Err() != nil {
		t.Fatal("the silent path closed the connection")
	}
	if !silent.isClosed() {
		t.Fatal("the silent path socket was not closed")
	}
	path2.resetWrites()
	if err := pair.client.Ping(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return len(path2.written()) >= 1
	}, "the new path did not receive packets")
}

var errSilentPathTest = errors.New("silent path test")

func TestSilentPathClosesSessionAfterRecoveryLimit(t *testing.T) {
	testLeakCheck(t)
	clientClock, clientVirtual := newVirtualClock()
	var serverAddr net.Addr
	var newPathCalls atomic.Int32
	pair := setupPair(t, setupOptions{
		clientConfig: Config{IdleTimeout: 30 * time.Second},
		clientDeps: Dependencies{
			Clock: clientClock,
			NewPath: func() (net.PacketConn, net.PacketConn, net.Addr, error) {
				newPathCalls.Add(1)
				return newMockPacketConn(nil, serverAddr), nil, serverAddr, nil
			},
		},
	})
	serverAddr = pair.serverAddr
	// Swap in a socket that swallows everything, then silence the peer so no
	// packet can ever prove the path alive again: every migration is silent.
	silent := newMockPacketConn(nil, pair.serverAddr)
	silent.setWriteFn(func(packets []udpio.Packet) (int, error) {
		return len(packets), nil
	})
	if err := pair.client.SetPath(silent, nil, pair.serverAddr); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return pair.client.Stats().PathSwitches == 1
	}, "the initial path switch was not applied")
	pair.server.abortWithCause(errSilentPathTest)
	if err := pair.client.Ping(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if pair.clientHandler.closeCount.Load() > 0 {
			break
		}
		clientVirtual.Advance(200 * time.Millisecond)
		time.Sleep(2 * time.Millisecond)
	}
	cause := waitHandlerClosed(t, pair.clientHandler, time.Second)
	if !errors.Is(cause, ErrProbeTimeout) {
		t.Fatalf("the silent path closed with %v", cause)
	}
	if calls := newPathCalls.Load(); calls != maxPathRecoveries {
		t.Fatalf("NewPath called %d times, want %d", calls, maxPathRecoveries)
	}
	if recoveries := pair.client.Stats().PathRecoveries; recoveries != maxPathRecoveries {
		t.Fatalf("path recoveries %d, want %d", recoveries, maxPathRecoveries)
	}
}

func TestPathRecoveryLimitResetsOnReceivedPacket(t *testing.T) {
	unit := newRecoveryUnit(t, Dependencies{NewPath: func() (net.PacketConn, net.PacketConn, net.Addr, error) {
		return newMockPacketConn(nil, nil), nil, nil, nil
	}}, Config{})
	c := unit.conn
	now := time.Unix(1700000000, 0)
	c.pathRecoveries = maxPathRecoveries
	if c.canRecoverPath() {
		t.Fatal("a connection that never received a packet kept migrating")
	}
	c.notePathAlive()
	if !c.canRecoverPath() {
		t.Fatal("a received packet did not clear the recovery limit")
	}
	c.pathRecoveries = maxPathRecoveries
	if c.canRecoverPath() {
		t.Fatal("the recovery limit was not enforced")
	}
	if !c.recoverPath(c.path.Load(), now) {
		t.Fatal("an explicit path change was refused by the recovery limit")
	}
	if c.pathRecoveries != maxPathRecoveries+1 {
		t.Fatalf("path recoveries %d after an explicit path change", c.pathRecoveries)
	}
}

func TestPathFailureStreamCloseIsNormalClose(t *testing.T) {
	if !IsNormalClose(udpio.ErrStreamClosed) {
		t.Fatal("a transport stream close was not classified as a normal close")
	}
	if !IsNormalClose(syscall.ENETUNREACH) || !IsNormalClose(net.ErrClosed) {
		t.Fatal("socket path failures were not classified as normal closes")
	}
	if IsNormalClose(errors.New("boom")) {
		t.Fatal("an unknown error was classified as a normal close")
	}
}

func TestRemoteChangeToOtherHostResetsMTU(t *testing.T) {
	unit := newRecoveryUnit(t, Dependencies{}, Config{})
	c := unit.conn
	now := time.Unix(1700000000, 0)
	c.mtuState.size = 1352
	c.setMTU(1352)
	c.mtuState.refuse(defaultIPv4MTU)
	previous := c.path.Load()
	otherHost := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 3100}
	c.updateRemote(otherHost, now)
	if c.MTU() != minMTU {
		t.Fatalf("another host kept the mtu at %d", c.MTU())
	}
	if len(c.mtuState.refused) != 0 {
		t.Fatalf("another host kept the refused candidates: %v", c.mtuState.refused)
	}
	if c.pathGeneration() != previous.Generation {
		t.Fatalf("a remote change moved the generation to %d", c.pathGeneration())
	}
	if len(c.pathFrames) != 1 || wire.FrameType(c.pathFrames[0][0]&0x0f) != wire.FrameTypePathChallenge {
		t.Fatalf("a remote change did not arm a path challenge: %d frames", len(c.pathFrames))
	}
	sameHost := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 4000}
	c.updateRemote(sameHost, now)
	if c.MTU() != minMTU || len(c.mtuState.refused) != 0 {
		t.Fatalf("a rebinding on the same host reset the mtu state: mtu=%d refused=%v", c.MTU(), c.mtuState.refused)
	}
}

func TestNATRebindingChallengesNewRemote(t *testing.T) {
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
	packet := pair.client.sendCipher.Load().Seal(header, header, 0, wire.AppendPing(nil))
	sender, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	if _, err = sender.WriteTo(packet, pair.serverSocket.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return sameAddr(pair.server.RemoteAddr(), sender.LocalAddr())
	}, "the server did not move to the new remote")
	var token uint64
	found := false
	decrypt := pair.client.recvCipher.Load()
	tracker := &wire.PacketNumberTracker{}
	buffer := make([]byte, 2048)
	deadline := time.Now().Add(2 * time.Second)
	if err = sender.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	for !found && time.Now().Before(deadline) {
		n, _, readErr := sender.ReadFrom(buffer)
		if readErr != nil {
			break
		}
		raw := buffer[:n]
		shortHeader, headerLen, parseErr := wire.ParseShortHeader(raw)
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		number, reconstructErr := tracker.Reconstruct(shortHeader.PacketNumber, shortHeader.PNLength)
		if reconstructErr != nil {
			t.Fatal(reconstructErr)
		}
		payload, openErr := decrypt.Open(nil, raw[:headerLen], number, raw[headerLen:])
		if openErr != nil {
			t.Fatalf("open server packet: %v", openErr)
		}
		tracker.Update(number)
		decoder := wire.Decoder{}
		decoder.Reset(payload)
		for decoder.Next() {
			frame := decoder.Frame()
			if frame.Type != wire.FrameTypePathChallenge {
				continue
			}
			token, err = wire.ParsePathTokenBody(frame.Body)
			if err != nil {
				t.Fatal(err)
			}
			found = true
			break
		}
	}
	if !found {
		t.Fatal("the server did not challenge the new remote")
	}
	responseHeader, err := wire.AppendShortHeader(nil, wire.ShortHeader{
		CID:          pair.client.PeerID(),
		PNLength:     1,
		PacketNumber: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	response := pair.client.sendCipher.Load().Seal(responseHeader, responseHeader, 1, wire.AppendPathResponse(nil, token))
	if _, err = sender.WriteTo(response, pair.serverSocket.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return pair.server.Stats().PathsValidated >= 1
	}, "the server did not validate the response")
}

func setupSocketPair(t *testing.T, serverSocket, clientSocket net.PacketConn, remote net.Addr) (*Conn, *Conn, chan *Stream) {
	t.Helper()
	credential := handshake.NewCredential("udpx engine address family test")
	streams := make(chan *Stream, 4)
	created := make(chan *Conn, 1)
	listener, err := Listen(serverSocket, nil, handshake.NewMemoryVerifier(credential), Config{}, Dependencies{
		NewHandler: func(conn *Conn) Handler {
			handler := newTestHandler()
			handler.onStream = func(_ *Conn, stream *Stream) {
				streams <- stream
			}
			created <- conn
			return handler
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := Dial(ctx, clientSocket, nil, remote, credential, Config{}, Dependencies{
		NewHandler: func(*Conn) Handler {
			return newTestHandler()
		},
	})
	if err != nil {
		listener.Close()
		t.Fatal(err)
	}
	var server *Conn
	select {
	case server = <-created:
	case <-time.After(3 * time.Second):
		client.CloseWithError(net.ErrClosed)
		listener.Close()
		t.Fatal("the server did not create the connection")
	}
	t.Cleanup(func() {
		client.CloseWithError(net.ErrClosed)
		listener.Close()
		waitChanClosed(client.Done(), 2*time.Second)
		waitChanClosed(server.Done(), 2*time.Second)
	})
	return client, server, streams
}

func transferStream(t *testing.T, client *Conn, accepted chan *Stream) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	payload := testStreamPayload(32 * 1024)
	written := make(chan error, 1)
	go func() {
		if _, writeErr := stream.Write(payload); writeErr != nil {
			written <- writeErr
			return
		}
		written <- stream.CloseWrite()
	}()
	var serverStream *Stream
	select {
	case serverStream = <-accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("the server did not accept the stream")
	}
	read := make([]byte, len(payload))
	if _, err = io.ReadFull(serverStream, read); err != nil {
		t.Fatal(err)
	}
	if err = <-written; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(read, payload) {
		t.Fatal("the payload changed on the way")
	}
}

func TestIPv6LoopbackPath(t *testing.T) {
	testLeakCheck(t)
	serverSocket, err := net.ListenPacket("udp", "[::1]:0")
	if err != nil {
		t.Skip("IPv6 loopback is not available: ", err)
	}
	t.Cleanup(func() { _ = serverSocket.Close() })
	clientSocket, err := net.ListenPacket("udp", "[::1]:0")
	if err != nil {
		t.Skip("IPv6 loopback is not available: ", err)
	}
	t.Cleanup(func() { _ = clientSocket.Close() })
	client, server, streams := setupSocketPair(t, serverSocket, clientSocket, serverSocket.LocalAddr())
	waitFor(t, 3*time.Second, func() bool {
		return client.MTU() == defaultIPv6MTU && server.MTU() == defaultIPv6MTU
	}, "the IPv6 path did not reach its family maximum")
	if client.Stats().MTUProbes == 0 || server.Stats().MTUProbes == 0 {
		t.Fatal("the IPv6 path raised its mtu without probing")
	}
	if client.MTU() > defaultIPv6MTU {
		t.Fatalf("an IPv6 path grew to %d", client.MTU())
	}
	transferStream(t, client, streams)
}

func TestDualStackListenerUsesIPv4Family(t *testing.T) {
	testLeakCheck(t)
	serverSocket, err := net.ListenPacket("udp", ":0")
	if err != nil {
		t.Skip("dual-stack sockets are not available: ", err)
	}
	t.Cleanup(func() { _ = serverSocket.Close() })
	local, loaded := serverSocket.LocalAddr().(*net.UDPAddr)
	if !loaded {
		t.Skip("unexpected listener address")
	}
	remote := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: local.Port}
	clientSocket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clientSocket.Close() })
	client, server, streams := setupSocketPair(t, serverSocket, clientSocket, remote)
	waitFor(t, 3*time.Second, func() bool {
		return client.MTU() == defaultIPv4MTU && server.MTU() == defaultIPv4MTU
	}, "the dual-stack path did not use the IPv4 mtu family")
	if remoteIsIPv6(server.RemoteAddr()) {
		t.Fatalf("the dual-stack listener treated %v as IPv6", server.RemoteAddr())
	}
	transferStream(t, client, streams)
}

func TestStalePathWriteResultIsIgnored(t *testing.T) {
	unit := newRecoveryUnit(t, Dependencies{}, Config{MTU: defaultIPv4MTU})
	c := unit.conn
	now := time.Unix(1700000000, 0)
	oldPath := c.path.Load()
	stream := c.allocateStream(now)
	if _, err := stream.Write(testStreamPayload(2048)); err != nil {
		t.Fatal(err)
	}
	builder := newPacketBuilder(c, oldPath)
	builder.now = now
	builder.allowNewData = true
	if !stream.tryAppendStreamFrame(builder) {
		t.Fatal("the stream frame was not built")
	}
	builder.sealCurrent()
	batch := writeBatch{path: oldPath, packets: builder.packets, sent: builder.metas}
	c.writeBusy = true
	moved := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5555}
	if err := c.applySetPath(newMockPacketConn(nil, nil), nil, moved, false, now); err != nil {
		t.Fatal(err)
	}
	stream.mu.Lock()
	requeued := len(stream.retransmit)
	stream.mu.Unlock()
	if requeued == 0 {
		t.Fatal("the path switch did not requeue the in-flight stream range")
	}
	inFlightBytes := uint64(0)
	for _, meta := range batch.sent {
		for _, streamRange := range meta.ranges {
			inFlightBytes += streamRange.length
		}
	}
	if inFlightBytes == 0 {
		t.Fatal("the batch carried no stream range")
	}
	c.handleWriteResult(writeResult{batch: batch, written: 0, err: syscall.ENETUNREACH}, now.Add(time.Millisecond))
	if c.closing {
		t.Fatal("a stale path write result closed the connection")
	}
	if c.writeBusy {
		t.Fatal("the stale write result left the writer busy")
	}
	stream.mu.Lock()
	after := append([]streamRange(nil), stream.retransmit...)
	stream.mu.Unlock()
	if len(after) == 0 {
		t.Fatal("the requeued stream range was dropped by the stale write result")
	}
	total := uint64(0)
	for _, streamRange := range after {
		total += streamRange.length
	}
	if total != inFlightBytes {
		t.Fatalf("the stale write result requeued %d bytes, want %d", total, inFlightBytes)
	}
}

func TestSharedSocketIsNotClosedOnPathSwitch(t *testing.T) {
	testLeakCheck(t)
	pair := setupPair(t, setupOptions{clientConfig: Config{MTU: minMTU}})
	mock := newMockPacketConn(nil, nil)
	if err := pair.server.SetPath(mock, nil, pair.clientSocket.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return pair.server.Stats().PathSwitches == 1
	}, "the server path switch was not applied")
	if _, err := pair.serverSocket.WriteTo([]byte{0}, pair.clientSocket.LocalAddr()); err != nil {
		t.Fatal("the shared listener socket was closed by the path switch: ", err)
	}
	if err := pair.client.Ping(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return len(mock.written()) >= 1
	}, "the new server path did not send packets")
}

func TestSplitPathEndpoints(t *testing.T) {
	sendSocket := newMockPacketConn(nil, nil)
	recvSocket := newMockPacketConn(nil, nil)
	remote := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2000}
	path := buildPath(sendSocket, recvSocket, remote, initialPathGeneration, true)
	if sameSocket(path.Send.socket, path.Recv.socket) {
		t.Fatal("split path shared one endpoint")
	}
	if path.Send.io == path.Recv.io {
		t.Fatal("split path shared one transport")
	}
	if !sameAddr(path.Send.socket.LocalAddr(), sendSocket.localAddr) && path.Send.socket.LocalAddr() != nil {
		t.Fatal("send endpoint mismatch")
	}
	path.closeOwnedSockets()
	if !sendSocket.isClosed() || !recvSocket.isClosed() {
		t.Fatal("split path did not close both endpoints")
	}
}

func TestSplitPathMigrationClosesOldEndpoints(t *testing.T) {
	unit := newRecoveryUnit(t, Dependencies{}, Config{})
	c := unit.conn
	now := time.Unix(1700000000, 0)
	remote := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2000}
	firstSend := newMockPacketConn(nil, nil)
	firstRecv := newMockPacketConn(nil, nil)
	if err := c.applySetPath(firstSend, firstRecv, remote, true, now); err != nil {
		t.Fatal(err)
	}
	if !sameSocket(c.path.Load().Send.socket, firstSend) || !sameSocket(c.path.Load().Recv.socket, firstRecv) {
		t.Fatal("split endpoints were not applied")
	}
	secondSend := newMockPacketConn(nil, nil)
	secondRecv := newMockPacketConn(nil, nil)
	moved := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 3000}
	if err := c.applySetPath(secondSend, secondRecv, moved, true, now); err != nil {
		t.Fatal(err)
	}
	if !sameSocket(c.path.Load().Send.socket, secondSend) || !sameSocket(c.path.Load().Recv.socket, secondRecv) {
		t.Fatal("split endpoints were not migrated")
	}
	if !firstSend.isClosed() || !firstRecv.isClosed() {
		t.Fatal("previous split endpoints were not closed")
	}
	if secondSend.isClosed() || secondRecv.isClosed() {
		t.Fatal("new split endpoints were closed")
	}
	secondSend.Close()
	secondRecv.Close()
}
