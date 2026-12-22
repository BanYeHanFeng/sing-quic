package engine

import (
	"net"
	"slices"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/udpx/udpio"
	"github.com/sagernet/sing-quic/udpx/wire"
)

const (
	defaultIPv4MTU = 1472
	defaultIPv6MTU = 1452
	maxMTU         = 1472
)

func TestMTUCacheRemembersPerHost(t *testing.T) {
	cache := NewMTUCache()
	now := time.Unix(1700000000, 0)
	phone := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 1234}
	moved := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 4321}
	other := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 1234}
	if _, valid := cache.load(phone, now); valid {
		t.Fatal("an unknown peer loaded a remembered mtu")
	}
	cache.store(phone, minMTU, now)
	if remembered, valid := cache.load(phone, now); !valid || remembered != minMTU {
		t.Fatalf("the smallest mtu was remembered as %d (valid %v)", remembered, valid)
	}
	cache.store(phone, 1352, now)
	if remembered, valid := cache.load(moved, now); !valid || remembered != 1352 {
		t.Fatalf("the same host on another port loaded %d (valid %v)", remembered, valid)
	}
	if _, valid := cache.load(other, now); valid {
		t.Fatal("another host loaded a remembered mtu")
	}
	if _, valid := cache.load(phone, now.Add(mtuMemoryTTL+time.Second)); valid {
		t.Fatal("an expired memory was still loaded")
	}
}

func TestMTUCacheIsBounded(t *testing.T) {
	cache := NewMTUCache()
	now := time.Unix(1700000000, 0)
	stale := &net.UDPAddr{IP: net.IPv4(10, 1, 0, 1), Port: 1}
	cache.store(stale, minMTU, now)
	cache.values[hostKey(stale)] = mtuMemory{size: minMTU, at: now.Add(-mtuMemoryTTL - time.Second)}
	for index := range mtuCacheLimit - 1 {
		cache.store(&net.UDPAddr{IP: net.IPv4(10, 2, byte(index>>8), byte(index)), Port: 1}, minMTU, now)
	}
	cache.values[hostKey(stale)] = mtuMemory{size: minMTU, at: now.Add(-mtuMemoryTTL - time.Second)}
	cache.store(&net.UDPAddr{IP: net.IPv4(10, 3, 0, 1), Port: 1}, minMTU, now)
	if len(cache.values) > mtuCacheLimit {
		t.Fatalf("the cache grew to %d entries", len(cache.values))
	}
	if _, loaded := cache.values[hostKey(stale)]; loaded {
		t.Fatal("an expired memory survived the eviction")
	}
}

func TestMTUProbeTimeoutFollowsThePath(t *testing.T) {
	unit := newRecoveryUnit(t, Dependencies{}, Config{})
	c := unit.conn
	if timeout := c.mtuProbeTimeout(); timeout != mtuProbeInitialTimeout {
		t.Fatalf("a path without samples waits %v", timeout)
	}
	c.rtt.sample(20*time.Millisecond, 0)
	if timeout := c.mtuProbeTimeout(); timeout != mtuProbeFloor {
		t.Fatalf("a low latency path waits %v", timeout)
	}
	c.rtt.sample(400*time.Millisecond, 0)
	if timeout := c.mtuProbeTimeout(); timeout >= 2*400*time.Millisecond {
		t.Fatalf("a single high sample moved the probe timeout to %v", timeout)
	}
	for range 32 {
		c.rtt.sample(400*time.Millisecond, 0)
	}
	if timeout := c.mtuProbeTimeout(); timeout < 2*400*time.Millisecond {
		t.Fatalf("a high latency path waits %v", timeout)
	}
}

func TestMTUMemoryDecidesWhereProbingStarts(t *testing.T) {
	cases := []struct {
		name       string
		remembered int
		valid      bool
		expected   int
	}{
		{name: "unknown path", expected: defaultIPv4MTU},
		{name: "expired memory", remembered: 1352, expected: defaultIPv4MTU},
		{name: "remembered above the floor", remembered: 1352, valid: true, expected: 1352},
		{name: "remembered at the floor", remembered: minMTU, valid: true, expected: defaultIPv4MTU},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			var state mtuState
			state.init(minMTU, 0, defaultIPv4MTU, testCase.remembered, testCase.valid)
			candidate, loaded := state.next(state.size)
			if !loaded || candidate != testCase.expected {
				t.Fatalf("probed %d (loaded %v), expected %d", candidate, loaded, testCase.expected)
			}
		})
	}
}

func TestMTUStateIsInheritedAcrossPaths(t *testing.T) {
	var previous mtuState
	previous.init(minMTU, 0, defaultIPv4MTU, 0, false)
	previous.size = 1352
	previous.dropFrom(1352)
	var state mtuState
	state.inherit(previous, 0, defaultIPv4MTU)
	if state.size != 1352 {
		t.Fatalf("the path dropped to %d after the migration", state.size)
	}
	candidate, loaded := state.next(state.size)
	if !loaded || candidate != defaultIPv4MTU {
		t.Fatalf("the migrated path probes %d (loaded %v)", candidate, loaded)
	}
}

func TestMTUMigrationSkipsTheRefusedCandidate(t *testing.T) {
	var previous mtuState
	previous.init(minMTU, 0, defaultIPv4MTU, 0, false)
	previous.start(defaultIPv4MTU, 1, time.Now(), time.Second)
	previous.dropCandidate()
	previous.start(1352, 2, time.Now(), time.Second)
	previous.confirm()
	previous.size = 1352
	var state mtuState
	state.inherit(previous, 0, defaultIPv4MTU)
	if state.size != 1352 {
		t.Fatalf("the migrated path started at %d", state.size)
	}
	if candidate, loaded := state.next(state.size); !loaded || candidate != 1452 {
		t.Fatalf("the migrated path probed %d (%v), expected 1452", candidate, loaded)
	}
	if !slices.Contains(state.refused, defaultIPv4MTU) {
		t.Fatal("the refused candidate was forgotten")
	}
}

func TestMTUConfiguredOverrideDoesNotProbe(t *testing.T) {
	unit := newRecoveryUnit(t, Dependencies{}, Config{MTU: 1352})
	c := unit.conn
	if c.MTU() != 1352 {
		t.Fatalf("configured mtu 1352 started at %d", c.MTU())
	}
	if c.mtuProbeReady() {
		t.Fatal("a configured mtu kept probing upwards")
	}
	if next, loaded := c.mtuState.nextBelow(c.mtuState.size); !loaded || next != 1232 {
		t.Fatalf("a refusal cannot step down below the configured mtu: %d (%v)", next, loaded)
	}
	clamped := newRecoveryUnit(t, Dependencies{}, Config{MTU: 2000})
	if clamped.conn.MTU() != maxMTU {
		t.Fatalf("an oversized mtu was not clamped: %d", clamped.conn.MTU())
	}
	floor := newRecoveryUnit(t, Dependencies{}, Config{MTU: 500})
	if floor.conn.MTU() != minMTU {
		t.Fatalf("a too small mtu was not clamped: %d", floor.conn.MTU())
	}
}

func TestMTUDifferentHostResetsRefusedCandidates(t *testing.T) {
	unit := newRecoveryUnit(t, Dependencies{}, Config{})
	c := unit.conn
	now := time.Unix(1700000000, 0)
	c.mtuState.start(defaultIPv4MTU, 1, now, time.Second)
	c.mtuState.dropCandidate()
	c.mtuState.size = 1352
	c.setMTU(1352)
	sameHost := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9999}
	if err := c.applySetPath(newMockPacketConn(nil, nil), nil, sameHost, false, now); err != nil {
		t.Fatal(err)
	}
	if c.MTU() != 1352 {
		t.Fatalf("the same host reset the mtu to %d", c.MTU())
	}
	if !slices.Contains(c.mtuState.refused, defaultIPv4MTU) {
		t.Fatal("the same host forgot a refused candidate")
	}
	otherHost := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 9999}
	if err := c.applySetPath(newMockPacketConn(nil, nil), nil, otherHost, false, now); err != nil {
		t.Fatal(err)
	}
	if c.MTU() != minMTU {
		t.Fatalf("another host kept the mtu at %d", c.MTU())
	}
	if len(c.mtuState.refused) != 0 {
		t.Fatalf("another host kept the refused candidates: %v", c.mtuState.refused)
	}
	if candidate, loaded := c.mtuState.next(c.mtuState.size); !loaded || candidate != defaultIPv4MTU {
		t.Fatalf("another host probes %d (%v)", candidate, loaded)
	}
}

func TestMTUProbeFillsCandidateAndRaisesMTU(t *testing.T) {
	unit := newRecoveryUnit(t, Dependencies{}, Config{})
	c := unit.conn
	now := time.Unix(1700000000, 0)
	if c.MTU() != minMTU {
		t.Fatalf("an unconfigured path started at %d", c.MTU())
	}
	builder := newPacketBuilder(c, c.path.Load())
	builder.now = now
	c.packMTUProbe(builder, now)
	if len(builder.packets) != 1 {
		t.Fatalf("the probe produced %d packets", len(builder.packets))
	}
	if size := len(builder.packets[0].Data); size != defaultIPv4MTU {
		t.Fatalf("the probe packet is %d bytes, want %d", size, defaultIPv4MTU)
	}
	if !c.mtuState.active || c.mtuState.candidate != defaultIPv4MTU {
		t.Fatalf("the probe state is %+v", c.mtuState)
	}
	if c.MTU() != minMTU {
		t.Fatalf("the mtu rose before the probe was acknowledged: %d", c.MTU())
	}
	decoded := decodeOutputPackets(t, unit, builder.packets)
	if len(decoded) != 1 || len(decoded[0].frames) != 2 {
		t.Fatalf("the probe did not carry ping and padding: %+v", decoded)
	}
	if decoded[0].frames[0].frameType != wire.FrameTypePing || decoded[0].frames[1].frameType != wire.FrameTypePadding {
		t.Fatalf("unexpected probe frames: %+v", decoded[0].frames)
	}
	probeNumber := decoded[0].packetNumber
	c.handlePeerAck(ackFrameOf(probeNumber), now.Add(time.Millisecond))
	if c.MTU() != defaultIPv4MTU {
		t.Fatalf("an acknowledged probe left the mtu at %d", c.MTU())
	}
	if c.mtuState.active {
		t.Fatal("the probe stayed active after the acknowledgement")
	}
}

func TestMTUProbeTimeoutDropsCandidateOnLivePath(t *testing.T) {
	unit := newRecoveryUnit(t, Dependencies{}, Config{})
	c := unit.conn
	now := time.Unix(1700000000, 0)
	c.lastHeard = now
	builder := newPacketBuilder(c, c.path.Load())
	builder.now = now
	c.packMTUProbe(builder, now)
	deadline := c.mtuState.deadline
	c.lastHeard = deadline.Add(-time.Second)
	c.runMTUTimers(deadline.Add(-time.Millisecond))
	if !c.mtuState.active {
		t.Fatal("the probe timed out before its deadline")
	}
	c.lastHeard = deadline
	c.runMTUTimers(deadline)
	if c.mtuState.active {
		t.Fatal("the probe stayed active after its deadline")
	}
	if slices.Contains(c.mtuState.candidates, defaultIPv4MTU) {
		t.Fatal("an unanswered probe kept the candidate on a live path")
	}
	if c.statsMTUProbeFailures.Load() != 1 {
		t.Fatalf("probe failures %d", c.statsMTUProbeFailures.Load())
	}
	if c.MTU() != minMTU {
		t.Fatalf("the timeout changed the mtu to %d", c.MTU())
	}
	if candidate, loaded := c.mtuState.next(c.mtuState.size); !loaded || candidate != 1452 {
		t.Fatalf("the next probe is %d (%v), expected 1452", candidate, loaded)
	}
}

func TestMTUProbeTimeoutRetriesCandidate(t *testing.T) {
	unit := newRecoveryUnit(t, Dependencies{}, Config{IdleTimeout: time.Minute})
	c := unit.conn
	now := time.Unix(1700000000, 0)
	c.lastHeard = now
	builder := newPacketBuilder(c, c.path.Load())
	builder.now = now
	c.packMTUProbe(builder, now)
	deadline := c.mtuState.deadline
	c.lastHeard = deadline
	c.runMTUTimers(deadline)
	if slices.Contains(c.mtuState.candidates, defaultIPv4MTU) {
		t.Fatal("a timed out candidate stayed in the probe list")
	}
	retryAt := deadline.Add(mtuRetryDelay)
	if next := c.mtuState.nextRetry(); !next.Equal(retryAt) {
		t.Fatalf("the timed out candidate is retried at %v", next)
	}
	// A migration starts with a clean probe list: the new path may carry the
	// size the old one dropped.
	var migrated mtuState
	migrated.inherit(c.mtuState, 0, defaultIPv4MTU)
	if candidate, loaded := migrated.next(migrated.size); !loaded || candidate != defaultIPv4MTU {
		t.Fatalf("the migrated path probes %d (%v)", candidate, loaded)
	}
	if len(migrated.retries) != 0 {
		t.Fatalf("the migrated path kept %d retries", len(migrated.retries))
	}
	// The timer wakes the connection up when the cool-down ends.
	smaller := c.mtuState
	smaller.dropValue(1452)
	smaller.dropValue(1352)
	smaller.dropValue(1232)
	c.mtuState = smaller
	if got := c.nextDeadline(deadline); !got.Equal(retryAt) {
		t.Fatalf("the connection wakes at %v, want %v", got, retryAt)
	}
	c.mtuState.revive(retryAt.Add(-time.Millisecond))
	if slices.Contains(c.mtuState.candidates, defaultIPv4MTU) {
		t.Fatal("the candidate was revived before its cool-down")
	}
	c.lastHeard = retryAt
	c.runTimers(retryAt)
	if !slices.Contains(c.mtuState.candidates, defaultIPv4MTU) {
		t.Fatal("the timed out candidate was retired forever")
	}
	if first := c.mtuState.candidates[0]; first != defaultIPv4MTU {
		t.Fatalf("the revived candidate probes in %d first", first)
	}
	// A refusal by the socket is authoritative and survives the cool-down.
	c.mtuState.candidate = defaultIPv4MTU
	c.mtuState.dropCandidate()
	if len(c.mtuState.retries) != 0 {
		t.Fatal("a refused candidate kept its retry")
	}
	// Retries are bounded.
	for attempt := range mtuMaxRetries + 1 {
		c.mtuState.retryLater(defaultIPv4MTU, now)
		if attempt == mtuMaxRetries && len(c.mtuState.retries) != 0 {
			t.Fatal("a candidate that timed out again and again was kept")
		}
	}
}

func TestMTUSilentPathKeepsCandidate(t *testing.T) {
	unit := newRecoveryUnit(t, Dependencies{}, Config{IdleTimeout: 4 * time.Second})
	c := unit.conn
	now := time.Unix(1700000000, 0)
	c.lastHeard = now.Add(-3 * time.Second)
	builder := newPacketBuilder(c, c.path.Load())
	builder.now = now
	c.packMTUProbe(builder, now)
	deadline := c.mtuState.deadline
	c.lastHeard = deadline.Add(-3 * time.Second)
	c.runMTUTimers(deadline)
	if !slices.Contains(c.mtuState.candidates, defaultIPv4MTU) {
		t.Fatal("an unanswered probe on a silent path retired the candidate")
	}
	if c.statsMTUProbeFailures.Load() != 0 {
		t.Fatal("a silent path counted a probe failure")
	}
}

func TestMTUProbeRaisesBothPeers(t *testing.T) {
	testLeakCheck(t)
	pair := setupPair(t, setupOptions{})
	waitFor(t, 3*time.Second, func() bool {
		return pair.client.MTU() == defaultIPv4MTU && pair.server.MTU() == defaultIPv4MTU
	}, "the loopback path did not reach the largest candidate")
	if pair.client.Stats().MTUProbes == 0 || pair.server.Stats().MTUProbes == 0 {
		t.Fatal("the mtu was raised without probing")
	}
}

func TestMTUUnansweredProbesAreNotRemembered(t *testing.T) {
	testLeakCheck(t)
	clientClock, clientVirtual := newVirtualClock()
	cache := NewMTUCache()
	pair := setupPair(t, setupOptions{
		clientConfig: Config{IdleTimeout: 60 * time.Second},
		clientDeps:   Dependencies{Clock: clientClock, MTUCache: cache},
	})
	silent := newMockPacketConn(pair.clientSocket.LocalAddr(), pair.serverAddr)
	silent.setWriteFn(func(packets []udpio.Packet) (int, error) {
		return len(packets), nil
	})
	if err := pair.client.SetPath(silent, nil, pair.serverAddr); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if pair.client.Stats().MTUProbeFailures >= 3 {
			break
		}
		clientVirtual.Advance(100 * time.Millisecond)
		time.Sleep(time.Millisecond)
	}
	if failures := pair.client.Stats().MTUProbeFailures; failures < 3 {
		t.Fatalf("the path kept probing an mtu it never carried: %d failures", failures)
	}
	if pair.client.MTU() != minMTU {
		t.Fatalf("an unanswered probe changed the mtu to %d", pair.client.MTU())
	}
	cache.mu.Lock()
	remembered := len(cache.values)
	cache.mu.Unlock()
	if remembered != 0 {
		t.Fatalf("unanswered probes were remembered in %d cache entries", remembered)
	}
}

func TestMTULimitFollowsTransportReporter(t *testing.T) {
	unit := newRecoveryUnit(t, Dependencies{}, Config{})
	c := unit.conn
	unit.socket.maxPayload = 1460
	c.initMTU(unit.socket.remoteAddr)
	if c.mtuState.limit != 1460 {
		t.Fatalf("the transport limit is %d, want 1460", c.mtuState.limit)
	}
	if c.MTU() != minMTU {
		t.Fatalf("the path started at %d", c.MTU())
	}
	builder := newPacketBuilder(c, c.path.Load())
	builder.now = time.Unix(1700000000, 0)
	c.packMTUProbe(builder, builder.now)
	if len(builder.packets) != 1 || len(builder.packets[0].Data) != 1460 {
		t.Fatalf("the probe did not respect the transport limit: %d packets", len(builder.packets))
	}
	if candidate, loaded := c.mtuState.next(c.MTU()); loaded && candidate > 1460 {
		t.Fatalf("a candidate above the transport limit was queued: %d", candidate)
	}
}
