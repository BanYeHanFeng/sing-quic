package engine

import (
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/udpx/handshake"
	"github.com/sagernet/sing-quic/udpx/udpio"
	"github.com/sagernet/sing-quic/udpx/wire"
)

func echoProbeSocket(localAddr *net.UDPAddr, remoteAddr net.Addr, drop func(count int) bool) *mockPacketConn {
	socket := newMockPacketConn(localAddr, remoteAddr)
	count := 0
	socket.setWriteFn(func(packets []udpio.Packet) (int, error) {
		if drop != nil && drop(count) {
			count++
			return len(packets), nil
		}
		count++
		for _, packet := range packets {
			nonce, response, err := wire.ParsePathProbe(packet.Data)
			if err != nil || response {
				continue
			}
			reply, err := wire.AppendPathProbe(nil, nonce, true)
			if err != nil {
				continue
			}
			socket.inject(reply)
		}
		return len(packets), nil
	})
	return socket
}

func newProbeUnit(t *testing.T, config Config, active *mockPacketConn, newPath func() (net.PacketConn, net.Addr, error)) *Conn {
	t.Helper()
	key := make([]byte, wire.KeyLen)
	for index := range key {
		key[index] = byte(index + 11)
	}
	sendCipher, err := wire.NewCipher(key, wire.SuiteChaCha20Poly1305)
	if err != nil {
		t.Fatal(err)
	}
	recvKey := make([]byte, wire.KeyLen)
	for index := range recvKey {
		recvKey[index] = byte(index + 23)
	}
	recvCipher, err := wire.NewCipher(recvKey, wire.SuiteChaCha20Poly1305)
	if err != nil {
		t.Fatal(err)
	}
	result := &handshake.Result{
		LocalID: wire.CID{Bytes: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}, Len: 8},
		PeerID:  wire.CID{Bytes: [8]byte{8, 7, 6, 5, 4, 3, 2, 1}, Len: 8},
		Send:    sendCipher,
		Recv:    recvCipher,
	}
	conn := newConn(buildPath(active, active.remoteAddr, initialPathGeneration, true), result, config, Dependencies{NewPath: newPath}, true, nil)
	conn.handler = newTestHandler()
	conn.start()
	t.Cleanup(func() {
		conn.CloseWithError(net.ErrClosed)
		waitChanClosed(conn.Done(), 2*time.Second)
	})
	return conn
}

func TestListenerEchoesPathProbe(t *testing.T) {
	testLeakCheck(t)
	pair := setupPair(t, setupOptions{})
	probeSocket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer probeSocket.Close()
	request, err := wire.AppendPathProbe(nil, 0x1234567890abcdef, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = probeSocket.WriteTo(request, pair.serverAddr); err != nil {
		t.Fatal(err)
	}
	if err = probeSocket.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 256)
	n, _, err := probeSocket.ReadFrom(buffer)
	if err != nil {
		t.Fatal(err)
	}
	nonce, response, err := wire.ParsePathProbe(buffer[:n])
	if err != nil {
		t.Fatal(err)
	}
	if response != true || nonce != 0x1234567890abcdef {
		t.Fatalf("unexpected probe reply nonce=%x response=%v", nonce, response)
	}
	if n != wire.PathProbeSize {
		t.Fatalf("probe reply size %d", n)
	}
	waitFor(t, 2*time.Second, func() bool {
		return pair.listener.Stats().PathProbes >= 1
	}, "probe was not counted")

	if _, err = probeSocket.WriteTo(buffer[:n], pair.serverAddr); err != nil {
		t.Fatal(err)
	}
	if err = probeSocket.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, _, err = probeSocket.ReadFrom(buffer); err == nil {
		t.Fatal("a probe response was echoed back")
	}
}

func TestProbeBetterDecision(t *testing.T) {
	cases := []struct {
		name string
		pair probePair
		want bool
	}{
		{
			name: "clear improvement",
			pair: probePair{samples: 120, activeOnly: 12, activeLost: 12},
			want: true,
		},
		{
			name: "borderline evidence",
			pair: probePair{samples: 60, activeOnly: 6, activeLost: 6},
			want: false,
		},
		{
			name: "significant but below minimum improvement",
			pair: probePair{samples: 300, activeOnly: 21, activeLost: 21},
			want: false,
		},
		{
			name: "common mode loss",
			pair: probePair{samples: 120, activeLost: 24, candidateLost: 24},
			want: false,
		},
		{
			name: "worse candidate",
			pair: probePair{samples: 120, candidateOnly: 12, candidateLost: 12},
			want: false,
		},
	}
	for _, testCase := range cases {
		if got := probeBetter(testCase.pair); got != testCase.want {
			t.Fatalf("%s: got %v, want %v", testCase.name, got, testCase.want)
		}
	}
	good := probePair{samples: 120, activeLost: 12, candidateLost: 1, activeOnly: 11, candidateOnly: 0}
	if good.activeLoss() != 0.1 || good.candidateLoss() != 1.0/120 || good.improvement() != 11.0/120 {
		t.Fatalf("unexpected pair rates: %+v", good)
	}
	if !good.significant() {
		t.Fatal("a candidate winning 11 discordant rounds against 0 was not significant")
	}
}

func TestProbePairsMatchesRounds(t *testing.T) {
	now := time.Now()
	conn := &Conn{probeConfig: PathProbeConfig{
		Candidates: 1,
		Interval:   100 * time.Millisecond,
		Timeout:    time.Second,
		Window:     time.Second,
		Cooldown:   time.Second,
	}.withDefaults()}
	active := &pathEntry{}
	candidate := &pathEntry{}
	for round := uint64(1); round <= 20; round++ {
		active.probeResults = append(active.probeResults, probeResult{
			round:  round,
			sentAt: now.Add(-time.Duration(20-round) * 50 * time.Millisecond),
			ok:     round != 3 && round != 5,
		})
	}
	for round := uint64(2); round <= 20; round++ {
		candidate.probeResults = append(candidate.probeResults, probeResult{
			round:  round,
			sentAt: now.Add(-time.Duration(20-round) * 50 * time.Millisecond),
			ok:     round != 2,
		})
	}
	pair, ok := conn.probePairs(active, candidate, now)
	if !ok {
		t.Fatal("pair was not evaluated")
	}
	if pair.samples != 19 || pair.activeLost != 2 || pair.candidateLost != 1 ||
		pair.activeOnly != 2 || pair.candidateOnly != 1 {
		t.Fatalf("unexpected paired stats: %+v", pair)
	}
	if stale, ok := conn.probePairs(active, candidate, now.Add(time.Minute)); ok {
		t.Fatalf("stale probes were paired: %+v", stale)
	}
}

func TestPathProbeMigratesToBestCandidate(t *testing.T) {
	testLeakCheck(t)
	serverAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}
	active := echoProbeSocket(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10001}, serverAddr, func(count int) bool {
		return count%2 == 0
	})
	good := echoProbeSocket(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10002}, serverAddr, nil)
	bad := echoProbeSocket(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10003}, serverAddr, func(int) bool {
		return true
	})
	candidates := []*mockPacketConn{good, bad}
	var offerIndex atomic.Int32
	conn := newProbeUnit(t, Config{
		MTU: minMTU,
		PathProbe: PathProbeConfig{
			Candidates: 2,
			Interval:   10 * time.Millisecond,
			Timeout:    40 * time.Millisecond,
			Window:     300 * time.Millisecond,
			Cooldown:   50 * time.Millisecond,
		},
	}, active, func() (net.PacketConn, net.Addr, error) {
		index := int(offerIndex.Add(1)) - 1
		if index >= len(candidates) {
			return nil, nil, net.ErrClosed
		}
		return candidates[index], serverAddr, nil
	})
	waitFor(t, 3*time.Second, func() bool {
		return conn.Stats().PathMigrations >= 1
	}, "the connection did not migrate to the good candidate")
	if sameAddr(conn.RemoteAddr(), nil) {
		t.Fatal("missing remote address")
	}
	if !sameAddr(conn.LocalAddr(), good.LocalAddr()) {
		t.Fatalf("migrated to %v instead of the good candidate", conn.LocalAddr())
	}
	if conn.Stats().PathSwitches != 1 {
		t.Fatalf("unexpected path switches: %d", conn.Stats().PathSwitches)
	}
	if conn.Stats().PathProbesSent == 0 || conn.Stats().PathProbesReceived == 0 {
		t.Fatalf("probes were not exchanged: sent=%d received=%d", conn.Stats().PathProbesSent, conn.Stats().PathProbesReceived)
	}
	time.Sleep(200 * time.Millisecond)
	if conn.Stats().PathMigrations != 1 {
		t.Fatalf("connection migrated again: %d", conn.Stats().PathMigrations)
	}
}

func TestPathProbeStaysOnGoodActivePath(t *testing.T) {
	testLeakCheck(t)
	serverAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}
	active := echoProbeSocket(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10001}, serverAddr, nil)
	bad := echoProbeSocket(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10002}, serverAddr, func(int) bool {
		return true
	})
	var offers atomic.Int32
	conn := newProbeUnit(t, Config{
		MTU: minMTU,
		PathProbe: PathProbeConfig{
			Candidates: 1,
			Interval:   10 * time.Millisecond,
			Timeout:    40 * time.Millisecond,
			Window:     300 * time.Millisecond,
			Cooldown:   50 * time.Millisecond,
		},
	}, active, func() (net.PacketConn, net.Addr, error) {
		offers.Add(1)
		return bad, serverAddr, nil
	})
	waitFor(t, 3*time.Second, func() bool {
		return conn.Stats().PathProbesReceived >= 15
	}, "probes were not exchanged")
	if conn.Stats().PathMigrations != 0 || conn.Stats().PathSwitches != 0 {
		t.Fatalf("connection migrated away from a good path: migrations=%d switches=%d",
			conn.Stats().PathMigrations, conn.Stats().PathSwitches)
	}
	if !sameAddr(conn.LocalAddr(), active.LocalAddr()) {
		t.Fatalf("active path changed to %v", conn.LocalAddr())
	}
}

func TestPathProbeRecyclesCandidates(t *testing.T) {
	testLeakCheck(t)
	serverAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}
	active := echoProbeSocket(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10001}, serverAddr, nil)
	var offers atomic.Int32
	conn := newProbeUnit(t, Config{
		MTU: minMTU,
		PathProbe: PathProbeConfig{
			Candidates: 2,
			Interval:   10 * time.Millisecond,
			Timeout:    40 * time.Millisecond,
			Window:     100 * time.Millisecond,
			Cooldown:   50 * time.Millisecond,
		},
	}, active, func() (net.PacketConn, net.Addr, error) {
		index := offers.Add(1)
		socket := echoProbeSocket(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(20000 + index)}, serverAddr, nil)
		return socket, serverAddr, nil
	})
	waitFor(t, 4*time.Second, func() bool {
		return offers.Load() >= 4
	}, "candidates were not recycled")
	if count := len(conn.entries); count > 3 {
		t.Fatalf("candidate pool grew to %d entries", count)
	}
	if conn.Stats().PathMigrations != 0 {
		t.Fatalf("equal paths caused %d migrations", conn.Stats().PathMigrations)
	}
}

func TestPathProbeConfigDefaults(t *testing.T) {
	if config := (PathProbeConfig{}).withDefaults(); config.enabled() {
		t.Fatal("zero path probe config was enabled")
	}
	config := PathProbeConfig{Candidates: 8}.withDefaults()
	if config.Interval != defaultPathProbeInterval || config.Window != defaultPathProbeWindow ||
		config.Timeout != defaultPathProbeTimeout || config.Cooldown != defaultPathProbeCooldown {
		t.Fatalf("unexpected defaults: %+v", config)
	}
	if config.minSamples() < 4 {
		t.Fatalf("min samples %d", config.minSamples())
	}
	narrow := PathProbeConfig{Candidates: 1, Interval: time.Second, Window: time.Second}.withDefaults()
	if narrow.Window < 8*narrow.Interval || narrow.Timeout >= narrow.Window {
		t.Fatalf("narrow config was not normalized: %+v", narrow)
	}
}

func TestPathProbeRecoveryUsesCandidate(t *testing.T) {
	testLeakCheck(t)
	serverAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}
	var failActive atomic.Bool
	active := newMockPacketConn(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10001}, serverAddr)
	active.setWriteFn(func(packets []udpio.Packet) (int, error) {
		if failActive.Load() {
			return 0, syscall.ENETUNREACH
		}
		for _, packet := range packets {
			nonce, response, err := wire.ParsePathProbe(packet.Data)
			if err != nil || response {
				continue
			}
			reply, err := wire.AppendPathProbe(nil, nonce, true)
			if err == nil {
				active.inject(reply)
			}
		}
		return len(packets), nil
	})
	candidate := echoProbeSocket(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10002}, serverAddr, nil)
	var offers atomic.Int32
	conn := newProbeUnit(t, Config{
		MTU: minMTU,
		PathProbe: PathProbeConfig{
			Candidates: 1,
			Interval:   10 * time.Millisecond,
			Timeout:    40 * time.Millisecond,
			Window:     300 * time.Millisecond,
			Cooldown:   50 * time.Millisecond,
		},
	}, active, func() (net.PacketConn, net.Addr, error) {
		if offers.Add(1) > 1 {
			return nil, nil, net.ErrClosed
		}
		return candidate, serverAddr, nil
	})
	waitFor(t, 3*time.Second, func() bool {
		return conn.Stats().PathProbesReceived >= 30
	}, "probes were not exchanged")
	if conn.Stats().PathMigrations != 0 {
		t.Fatalf("equal paths caused %d migrations", conn.Stats().PathMigrations)
	}
	failActive.Store(true)
	if err := conn.Ping(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, func() bool {
		return conn.Stats().PathRecoveries >= 1
	}, "path failure did not recover through the candidate")
	if !sameAddr(conn.LocalAddr(), candidate.LocalAddr()) {
		t.Fatalf("recovered to %v instead of the candidate", conn.LocalAddr())
	}
	if offers.Load() != 1 {
		t.Fatalf("recovery dialed %d extra paths", offers.Load())
	}
	if conn.Context().Err() != nil {
		t.Fatal("path failure closed the connection")
	}
}
