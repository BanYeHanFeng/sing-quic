package udpx

import (
	"io"
	"net"
	"slices"
	"testing"
	"time"
)

func TestMTUCacheRemembersPerAddress(t *testing.T) {
	cache := NewMTUCache()
	phone := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 1234}
	moved := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 4321}
	other := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 1234}
	if _, valid := cache.load(phone); valid {
		t.Fatal("an unknown peer loaded a remembered mtu")
	}
	cache.store(phone, mtuMin)
	if remembered, valid := cache.load(phone); !valid || remembered != mtuMin {
		t.Fatalf("the smallest mtu was remembered as %d (valid %v)", remembered, valid)
	}
	cache.store(phone, 1352)
	if remembered, valid := cache.load(moved); !valid || remembered != 1352 {
		t.Fatalf("the same address on another port loaded %d (valid %v)", remembered, valid)
	}
	if _, valid := cache.load(other); valid {
		t.Fatal("another peer loaded a remembered mtu")
	}
	cache.values[remoteHost(phone)] = mtuMemory{size: 1352, at: time.Now().Add(-mtuMemoryTTL - time.Second)}
	if _, valid := cache.load(phone); valid {
		t.Fatal("an expired memory was still loaded")
	}
}

func TestMTUCacheIsBounded(t *testing.T) {
	cache := NewMTUCache()
	now := time.Now()
	stale := &net.UDPAddr{IP: net.IPv4(10, 1, 0, 1), Port: 1}
	cache.store(stale, mtuMin)
	cache.values[remoteHost(stale)] = mtuMemory{size: mtuMin, at: now.Add(-mtuMemoryTTL - time.Second)}
	for index := range mtuCacheLimit - 1 {
		cache.store(&net.UDPAddr{IP: net.IPv4(10, 2, byte(index>>8), byte(index)), Port: 1}, mtuMin)
	}
	cache.values[remoteHost(stale)] = mtuMemory{size: mtuMin, at: now.Add(-mtuMemoryTTL - time.Second)}
	cache.store(&net.UDPAddr{IP: net.IPv4(10, 3, 0, 1), Port: 1}, mtuMin)
	if len(cache.values) > mtuCacheLimit {
		t.Fatalf("the cache grew to %d entries", len(cache.values))
	}
	if _, loaded := cache.values[remoteHost(stale)]; loaded {
		t.Fatal("an expired memory survived the eviction")
	}
}

func TestMTUProbeTimeoutFollowsThePath(t *testing.T) {
	var s sender
	if timeout := s.mtuProbeTimeout(); timeout != max(mtuProbeFloor, 2*s.rtt.pto()) {
		t.Fatalf("a path without samples waits %v", timeout)
	}
	s.rtt.sample(20*time.Millisecond, 0)
	if timeout := s.mtuProbeTimeout(); timeout != mtuProbeFloor {
		t.Fatalf("a low latency path waits %v", timeout)
	}
	s.rtt.sample(400*time.Millisecond, 0)
	if timeout := s.mtuProbeTimeout(); timeout >= 2*400*time.Millisecond {
		t.Fatalf("a single high sample moved the probe timeout to %v", timeout)
	}
	for range 32 {
		s.rtt.sample(400*time.Millisecond, 0)
	}
	if timeout := s.mtuProbeTimeout(); timeout < 2*400*time.Millisecond {
		t.Fatalf("a high latency path waits %v", timeout)
	}
}

func TestMTUMemoryDecidesWhereProbingStarts(t *testing.T) {
	peer := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 1234}
	cases := []struct {
		name       string
		remembered int
		valid      bool
		expected   int
	}{
		{name: "unknown path", expected: mtuIPv4},
		{name: "expired memory", remembered: 1352, expected: mtuIPv4},
		{name: "remembered above the floor", remembered: 1352, valid: true, expected: 1352},
		{name: "remembered at the floor", remembered: mtuMin, valid: true, expected: mtuIPv4},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			var state mtuState
			state.init(mtuMin, 0, peer, testCase.remembered, testCase.valid)
			candidate, loaded := state.next(state.size)
			if !loaded || candidate != testCase.expected {
				t.Fatalf("probed %d (loaded %v), expected %d", candidate, loaded, testCase.expected)
			}
		})
	}
}

func TestMTUStateIsInheritedAcrossPaths(t *testing.T) {
	peer := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 1234}
	var previous mtuState
	previous.init(mtuMin, 0, peer, 0, false)
	previous.size = 1352
	previous.dropFrom(1352)
	var state mtuState
	state.inherit(previous, 0, peer)
	if state.size != 1352 {
		t.Fatalf("the path dropped to %d after the migration", state.size)
	}
	candidate, loaded := state.next(state.size)
	if !loaded || candidate != mtuIPv4 {
		t.Fatalf("the migrated path probes %d (loaded %v)", candidate, loaded)
	}
}

func TestSilentPathKeepsTheMTUCandidate(t *testing.T) {
	epoch := time.Now()
	conn := &Conn{
		config: Config{IdleTimeout: 4 * time.Second},
		deps:   Dependencies{}.withDefaults(),
		path:   pathState{epoch: epoch},
		tracer: &tracer{},
	}
	conn.path.current.Store(&connPath{remote: &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 1}})
	conn.send.init(conn, mtuMin)
	conn.path.lastHeard.Store(int64(time.Second))
	conn.send.mtu.start(mtuIPv4, 0, epoch.Add(time.Second), time.Second)
	if err := conn.send.runTimers(epoch.Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(conn.send.mtu.candidates, mtuIPv4) {
		t.Fatal("an unanswered probe on a silent path retired the candidate")
	}
	conn.path.lastHeard.Store(int64(4500 * time.Millisecond))
	conn.send.mtu.start(mtuIPv4, 1, epoch.Add(4*time.Second), time.Second)
	if err := conn.send.runTimers(epoch.Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(conn.send.mtu.candidates, mtuIPv4) {
		t.Fatal("an unanswered probe on a live path kept the candidate")
	}
}

func TestUnansweredProbesAreNotRemembered(t *testing.T) {
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, _ := testListen(t, listenerConn, credential, Config{MTU: mtuMin}, Dependencies{})
	defer listener.Close()
	link := newSimulatedLink(t, listenerConn.LocalAddr(), linkOptions{maxSize: mtuMin})
	cache := NewMTUCache()
	ctx := testContext(t, 20*time.Second)
	client := testDial(t, ctx, udpConn(t), link.clientAddr(), credential, Config{}, Dependencies{MTUCache: cache})
	defer client.CloseWithError(nil)
	s := &client.Conn.send
	deadline := time.Now().Add(time.Duration(len(mtuCandidatesIPv4)) * mtuProbeFloor * 16)
	exhausted := false
	for time.Now().Before(deadline) {
		s.mu.Lock()
		exhausted = !s.mtu.active && s.mtu.exhausted()
		s.mu.Unlock()
		if exhausted {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !exhausted {
		t.Fatal("the path kept probing an mtu it never carried")
	}
	if remembered, valid := cache.load(link.clientAddr()); valid {
		t.Fatalf("unanswered probes were remembered as %d", remembered)
	}
}

func TestMTUProbeRaisesTheSize(t *testing.T) {
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, peers := testListen(t, listenerConn, credential, Config{}, Dependencies{})
	defer listener.Close()
	link := newSimulatedLink(t, listenerConn.LocalAddr(), linkOptions{})
	ctx := testContext(t, 20*time.Second)
	client := testDial(t, ctx, udpConn(t), link.clientAddr(), credential, Config{}, Dependencies{})
	defer client.CloseWithError(nil)
	server := testAccept(t, ctx, peers)
	stream, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			if _, writeErr := stream.Write(testPayload(64 * 1024)); writeErr != nil {
				return
			}
		}
	}()
	go func() {
		_, _ = io.Copy(io.Discard, stream)
	}()
	go func() {
		for {
			if _, writeErr := accepted.Write(testPayload(64 * 1024)); writeErr != nil {
				return
			}
		}
	}()
	go func() {
		_, _ = io.Copy(io.Discard, accepted)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if link.largestFromClient() == mtuIPv4 && link.largestFromServer() == mtuIPv4 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("largest packets: %d from the client, %d from the server", link.largestFromClient(), link.largestFromServer())
}

func TestMTUStaysAtTheConfiguredSize(t *testing.T) {
	const mtu = 1352
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, peers := testListen(t, listenerConn, credential, Config{MTU: mtu}, Dependencies{})
	defer listener.Close()
	link := newSimulatedLink(t, listenerConn.LocalAddr(), linkOptions{})
	ctx := testContext(t, 20*time.Second)
	client := testDial(t, ctx, udpConn(t), link.clientAddr(), credential, Config{MTU: mtu}, Dependencies{})
	defer client.CloseWithError(nil)
	server := testAccept(t, ctx, peers)
	stream, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	payload := testPayload(256 * 1024)
	go func() {
		_, _ = stream.Write(payload)
		_ = stream.CloseWrite()
	}()
	go func() {
		_, _ = accepted.Write(payload)
		_ = accepted.CloseWrite()
	}()
	read, err := readExactly(accepted, len(payload))
	if err != nil {
		t.Fatal(err)
	}
	requirePayload(t, read, payload)
	read, err = readExactly(stream, len(payload))
	if err != nil {
		t.Fatal(err)
	}
	requirePayload(t, read, payload)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if link.largestFromClient() == mtu && link.largestFromServer() == mtu {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("largest packets: %d from the client, %d from the server", link.largestFromClient(), link.largestFromServer())
}

func TestMTURememberedAcrossSessions(t *testing.T) {
	const limit = 1352
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, _ := testListen(t, listenerConn, credential, Config{MTU: mtuIPv4}, Dependencies{})
	defer listener.Close()
	link := newSimulatedLink(t, listenerConn.LocalAddr(), linkOptions{maxSize: limit})
	cache := NewMTUCache()
	reach := func() time.Duration {
		t.Helper()
		ctx := testContext(t, 20*time.Second)
		start := time.Now()
		link.resetLargest()
		client := testDial(t, ctx, udpConn(t), link.clientAddr(), credential, Config{}, Dependencies{MTUCache: cache})
		defer client.CloseWithError(nil)
		deadline := time.Now().Add(10 * time.Second)
		for link.largestFromClient() < limit {
			if time.Now().After(deadline) {
				t.Fatal("no packet of the size the path takes was sent")
			}
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(300 * time.Millisecond)
		return time.Since(start)
	}
	first := reach()
	if first < 900*time.Millisecond {
		t.Fatalf("the first session reached %d bytes after %v without a remembered mtu", limit, first)
	}
	second := reach()
	if second > 500*time.Millisecond {
		t.Fatalf("the second session needed %v to reach %d bytes", second, limit)
	}
}

func TestMTUSurvivesMigration(t *testing.T) {
	const mtu = 1352
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, peers := testListen(t, listenerConn, credential, Config{MTU: mtu}, Dependencies{})
	defer listener.Close()
	link := newSimulatedLink(t, listenerConn.LocalAddr(), linkOptions{})
	ctx := testContext(t, 20*time.Second)
	migrated := udpConn(t)
	client := testDial(t, ctx, udpConn(t), link.clientAddr(), credential, Config{MTU: mtu}, Dependencies{NewPath: func() (net.PacketConn, net.Addr, error) {
		return migrated, link.clientAddr(), nil
	}})
	defer client.CloseWithError(nil)
	server := testAccept(t, ctx, peers)
	transfer := func() {
		t.Helper()
		stream, err := client.OpenStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		accepted, err := server.AcceptStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		payload := testPayload(128 * 1024)
		go func() {
			_, _ = stream.Write(payload)
			_ = stream.CloseWrite()
		}()
		go func() {
			_, _ = accepted.Write(payload)
			_ = accepted.CloseWrite()
		}()
		read, err := readExactly(accepted, len(payload))
		if err != nil {
			t.Fatal(err)
		}
		requirePayload(t, read, payload)
		read, err = readExactly(stream, len(payload))
		if err != nil {
			t.Fatal(err)
		}
		requirePayload(t, read, payload)
		_ = stream.Close()
		_ = accepted.Close()
	}
	transfer()
	client.Repath()
	waitPath(t, client.Conn, migrated)
	link.resetLargest()
	transfer()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if link.largestFromClient() == mtu && link.largestFromServer() == mtu {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("largest packets after the migration: %d from the client, %d from the server", link.largestFromClient(), link.largestFromServer())
}
