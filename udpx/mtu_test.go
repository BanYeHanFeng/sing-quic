package udpx

import (
	"io"
	"net"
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

// 探测超时跟着 RTT 走：低延迟链路不等满固定的一秒，高延迟链路也不会把还活着的探测判死。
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
	if timeout := s.mtuProbeTimeout(); timeout < 2*400*time.Millisecond {
		t.Fatalf("a high latency path waits %v", timeout)
	}
}

// 记忆决定新会话从哪里开始探测：探到最小值的路径不再重走整条阶梯。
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
		{name: "remembered at the floor", remembered: mtuMin, valid: true, expected: 0},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			var state mtuState
			state.init(mtuMin, 0, peer, testCase.remembered, testCase.valid)
			candidate, loaded := state.next(state.size)
			if testCase.expected == 0 {
				if loaded {
					t.Fatalf("a path remembered at the floor still probes %d", candidate)
				}
				return
			}
			if !loaded || candidate != testCase.expected {
				t.Fatalf("probed %d (loaded %v), expected %d", candidate, loaded, testCase.expected)
			}
		})
	}
}

// 阶梯走完也没探上去，这条路径按当前大小记账，下一条会话不必重走一遍。
func TestMTUStopsProbingAfterReachingTheFloor(t *testing.T) {
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, _ := testListen(t, listenerConn, credential, Options{MTU: mtuMin})
	defer listener.Close()
	link := newSimulatedLink(t, listenerConn.LocalAddr(), linkOptions{maxSize: mtuMin})
	cache := NewMTUCache()
	ctx := testContext(t, 20*time.Second)
	client := testDial(t, ctx, udpConn(t), link.clientAddr(), credential, Options{MTUCache: cache})
	defer client.CloseWithError(nil)
	var (
		remembered int
		valid      bool
	)
	deadline := time.Now().Add(time.Duration(len(mtuCandidatesIPv4)) * mtuProbeFloor * 8)
	for time.Now().Before(deadline) {
		if remembered, valid = cache.load(link.clientAddr()); valid {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !valid || remembered != mtuMin {
		t.Fatalf("the path was remembered as %d (valid %v) after probing the whole ladder", remembered, valid)
	}
}

func TestMTUProbeRaisesTheSize(t *testing.T) {
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, peers := testListen(t, listenerConn, credential, Options{})
	defer listener.Close()
	link := newSimulatedLink(t, listenerConn.LocalAddr(), linkOptions{})
	ctx := testContext(t, 20*time.Second)
	client := testDial(t, ctx, udpConn(t), link.clientAddr(), credential, Options{})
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

// 配置了 MTU 就按它发包，既不探测也不超出。
func TestMTUStaysAtTheConfiguredSize(t *testing.T) {
	const mtu = 1352
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, peers := testListen(t, listenerConn, credential, Options{MTU: mtu})
	defer listener.Close()
	link := newSimulatedLink(t, listenerConn.LocalAddr(), linkOptions{})
	ctx := testContext(t, 20*time.Second)
	client := testDial(t, ctx, udpConn(t), link.clientAddr(), credential, Options{MTU: mtu})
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

// 上一条会话确证过的 MTU，下一条会话一次往返就能用上，不必再从最小值逐级试。
func TestMTURememberedAcrossSessions(t *testing.T) {
	const limit = 1352
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, _ := testListen(t, listenerConn, credential, Options{MTU: mtuIPv4})
	defer listener.Close()
	link := newSimulatedLink(t, listenerConn.LocalAddr(), linkOptions{maxSize: limit})
	cache := NewMTUCache()
	reach := func() time.Duration {
		t.Helper()
		ctx := testContext(t, 20*time.Second)
		start := time.Now()
		link.resetLargest()
		client := testDial(t, ctx, udpConn(t), link.clientAddr(), credential, Options{MTUCache: cache})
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

// 换路径之后，配置好的 MTU 仍然是它，不会被悄悄改回最小值。
func TestMTUSurvivesMigration(t *testing.T) {
	const mtu = 1352
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, peers := testListen(t, listenerConn, credential, Options{MTU: mtu})
	defer listener.Close()
	link := newSimulatedLink(t, listenerConn.LocalAddr(), linkOptions{})
	ctx := testContext(t, 20*time.Second)
	migrated := udpConn(t)
	client := testDial(t, ctx, udpConn(t), link.clientAddr(), credential, Options{
		MTU: mtu,
		NewPath: func() (net.PacketConn, net.Addr, error) {
			return migrated, link.clientAddr(), nil
		},
	})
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
