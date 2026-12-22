package engine

import (
	"net"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-quic/udpx/udpio"
	"github.com/sagernet/sing-quic/udpx/wire"
)

const (
	mtuProbeFloor = 250 * time.Millisecond
	// mtuProbeInitialTimeout covers probes sent before the path has an RTT
	// sample: sizing them from the initial RTT retires the largest candidate
	// on slow links before its answer can arrive.
	mtuProbeInitialTimeout = 2 * time.Second
	// mtuRetryDelay is the cool-down before a candidate that timed out is
	// probed again. Unlike a refusal of the socket, a timeout does not prove
	// that the path cannot carry the size.
	mtuRetryDelay = 30 * time.Second
	mtuMaxRetries = 2
	mtuMemoryTTL  = 10 * time.Minute
	mtuCacheLimit = 1024
)

var mtuLadder = []int{1452, 1352, 1232, minMTU}

func normalizeMTULimit(limit int) int {
	if limit < minMTU {
		return minMTU
	}
	return limit
}

func mtuCandidatesForLimit(limit int) []int {
	limit = normalizeMTULimit(limit)
	candidates := []int{limit}
	for _, candidate := range mtuLadder {
		if candidate < limit && candidate >= minMTU {
			candidates = append(candidates, candidate)
		}
	}
	return candidates
}

func candidatesBelow(configured, limit int) []int {
	return slices.DeleteFunc(mtuCandidatesForLimit(limit), func(candidate int) bool {
		return candidate >= configured
	})
}

func initialMTU(configured, limit int) int {
	limit = normalizeMTULimit(limit)
	if configured > 0 {
		return min(max(configured, minMTU), limit)
	}
	return minMTU
}

type MTUCache struct {
	mu     sync.Mutex
	values map[string]mtuMemory
}

type mtuMemory struct {
	size int
	at   time.Time
}

func NewMTUCache() *MTUCache {
	return &MTUCache{values: make(map[string]mtuMemory)}
}

func (c *MTUCache) load(remote net.Addr, now time.Time) (int, bool) {
	if c == nil || remote == nil {
		return 0, false
	}
	key := hostKey(remote)
	c.mu.Lock()
	defer c.mu.Unlock()
	memory, loaded := c.values[key]
	if !loaded {
		return 0, false
	}
	if now.Sub(memory.at) > mtuMemoryTTL {
		delete(c.values, key)
		return 0, false
	}
	return memory.size, true
}

func (c *MTUCache) store(remote net.Addr, size int, now time.Time) {
	if c == nil || remote == nil {
		return
	}
	key := hostKey(remote)
	c.mu.Lock()
	if _, loaded := c.values[key]; !loaded && len(c.values) >= mtuCacheLimit {
		c.evictLocked(now)
	}
	c.values[key] = mtuMemory{size: size, at: now}
	c.mu.Unlock()
}

func (c *MTUCache) evictLocked(now time.Time) {
	var oldestKey string
	var oldestAt time.Time
	for key, memory := range c.values {
		if now.Sub(memory.at) > mtuMemoryTTL {
			delete(c.values, key)
			continue
		}
		if oldestKey == "" || memory.at.Before(oldestAt) {
			oldestKey, oldestAt = key, memory.at
		}
	}
	if len(c.values) >= mtuCacheLimit && oldestKey != "" {
		delete(c.values, oldestKey)
	}
}

type mtuRetry struct {
	value   int
	at      time.Time
	attempt int
}

type mtuState struct {
	size       int
	limit      int
	candidates []int
	refused    []int
	retries    []mtuRetry
	active     bool
	packet     uint64
	candidate  int
	deadline   time.Time
}

func (m *mtuState) init(size, configured, limit int, remembered int, rememberedValid bool) {
	m.limit = normalizeMTULimit(limit)
	m.size = size
	if configured > 0 {
		m.candidates = candidatesBelow(configured, m.limit)
		return
	}
	m.candidates = mtuCandidatesForLimit(m.limit)
	if !rememberedValid || remembered < minMTU || remembered > m.limit || !slices.Contains(m.candidates, remembered) {
		return
	}
	ordered := make([]int, 0, len(m.candidates))
	ordered = append(ordered, remembered)
	for _, candidate := range m.candidates {
		if candidate != remembered {
			ordered = append(ordered, candidate)
		}
	}
	m.candidates = ordered
}

func (m *mtuState) inherit(previous mtuState, configured, limit int) {
	m.limit = normalizeMTULimit(limit)
	m.refused = slices.Clone(previous.refused)
	if configured > 0 {
		m.size = min(max(previous.size, minMTU), initialMTU(configured, m.limit))
		m.candidates = filterRefused(candidatesBelow(configured, m.limit), m.refused)
		return
	}
	m.size = min(max(previous.size, minMTU), m.limit)
	m.candidates = filterRefused(mtuCandidatesForLimit(m.limit), m.refused)
}

func filterRefused(candidates, refused []int) []int {
	return slices.DeleteFunc(candidates, func(candidate int) bool {
		return slices.Contains(refused, candidate)
	})
}

func (m *mtuState) next(current int) (int, bool) {
	for _, candidate := range m.candidates {
		if candidate > current {
			return candidate, true
		}
	}
	return 0, false
}

func (m *mtuState) exhausted() bool {
	_, loaded := m.next(m.size)
	return !loaded
}

func (m *mtuState) nextBelow(current int) (int, bool) {
	next := 0
	for _, candidate := range m.candidates {
		if candidate < current && candidate > next {
			next = candidate
		}
	}
	if next == 0 {
		return 0, false
	}
	m.dropFrom(next)
	return next, true
}

func (m *mtuState) refuse(value int) {
	if !slices.Contains(m.refused, value) {
		m.refused = append(m.refused, value)
	}
}

func (m *mtuState) start(candidate int, packetNumber uint64, now time.Time, timeout time.Duration) {
	m.active = true
	m.candidate = candidate
	m.packet = packetNumber
	m.deadline = now.Add(timeout)
}

func (m *mtuState) confirm() {
	m.dropValue(m.candidate)
}

func (m *mtuState) dropCandidate() {
	m.refuse(m.candidate)
	m.dropValue(m.candidate)
	m.dropRetry(m.candidate)
}

// retryLater schedules a timed out candidate to be probed again. The cool-down
// doubles and the candidate is dropped after mtuMaxRetries attempts.
func (m *mtuState) retryLater(value int, now time.Time) {
	for index := range m.retries {
		if m.retries[index].value != value {
			continue
		}
		entry := &m.retries[index]
		if entry.attempt >= mtuMaxRetries {
			m.retries = slices.Delete(m.retries, index, index+1)
			return
		}
		entry.attempt++
		entry.at = now.Add(mtuRetryDelay << (entry.attempt - 1))
		return
	}
	m.retries = append(m.retries, mtuRetry{value: value, at: now.Add(mtuRetryDelay), attempt: 1})
}

func (m *mtuState) dropRetry(value int) {
	for index := range m.retries {
		if m.retries[index].value == value {
			m.retries = slices.Delete(m.retries, index, index+1)
			return
		}
	}
}

func (m *mtuState) nextRetry() time.Time {
	var next time.Time
	for _, entry := range m.retries {
		if next.IsZero() || entry.at.Before(next) {
			next = entry.at
		}
	}
	return next
}

// revive returns due candidates to the probe list, largest first. Candidates
// the socket refused stay retired.
func (m *mtuState) revive(now time.Time) {
	if len(m.retries) == 0 {
		return
	}
	kept := m.retries[:0]
	for _, entry := range m.retries {
		if now.Before(entry.at) {
			kept = append(kept, entry)
			continue
		}
		if slices.Contains(m.refused, entry.value) {
			continue
		}
		m.insertCandidate(entry.value)
	}
	for index := len(kept); index < len(m.retries); index++ {
		m.retries[index] = mtuRetry{}
	}
	m.retries = kept
}

func (m *mtuState) insertCandidate(value int) {
	if value < minMTU || value > m.limit || slices.Contains(m.candidates, value) {
		return
	}
	index := 0
	for index < len(m.candidates) && m.candidates[index] > value {
		index++
	}
	m.candidates = slices.Insert(m.candidates, index, value)
}

func (m *mtuState) dropValue(value int) {
	kept := m.candidates[:0]
	for _, candidate := range m.candidates {
		if candidate == value {
			continue
		}
		kept = append(kept, candidate)
	}
	m.candidates = kept
	m.active = false
}

func (m *mtuState) dropFrom(value int) {
	kept := m.candidates[:0]
	for _, candidate := range m.candidates {
		if candidate >= value {
			continue
		}
		kept = append(kept, candidate)
	}
	m.candidates = kept
}

func (c *Conn) mtuLimit() int {
	path := c.path.Load()
	if path == nil {
		return udpio.DefaultPayloadLimit(nil)
	}
	return udpio.PayloadLimit(path.IO, path.Remote)
}

func (c *Conn) initMTU(remote net.Addr) {
	remembered, rememberedValid := c.loadRememberedMTU(remote)
	limit := c.mtuLimit()
	initial := initialMTU(c.config.MTU, limit)
	c.mtuState = mtuState{}
	c.mtuState.init(initial, c.config.MTU, limit, remembered, rememberedValid)
	c.setMTU(c.mtuState.size)
}

func (c *Conn) loadRememberedMTU(remote net.Addr) (int, bool) {
	if c.deps.MTUCache == nil {
		return 0, false
	}
	return c.deps.MTUCache.load(remote, c.clock.Now())
}

func (c *Conn) rememberMTU(now time.Time) {
	if c.deps.MTUCache == nil {
		return
	}
	path := c.path.Load()
	if path == nil || path.Remote == nil {
		return
	}
	c.deps.MTUCache.store(path.Remote, c.mtuState.size, now)
}

func (c *Conn) setMTU(size int) {
	c.mtuState.size = size
	c.mtu.Store(int64(size))
}

func (c *Conn) payloadRoom(mtu int, packetNumber uint64) int {
	largestAcked := uint64(0)
	if c.largestAckedVal {
		largestAcked = c.largestAcked
	}
	pnLength := wire.SelectPacketNumberLength(packetNumber, largestAcked)
	headerLen := 1 + int(c.peerID.Len) + int(pnLength)
	room := mtu - headerLen - wire.TagLen
	if room < 0 {
		return 0
	}
	return room
}

func (c *Conn) mtuProbeReady() bool {
	if c.config.MTU > 0 || c.mtuState.active {
		return false
	}
	_, loaded := c.mtuState.next(c.mtuState.size)
	return loaded
}

func (c *Conn) mtuProbeTimeout() time.Duration {
	timeout := 2 * c.rtt.pto()
	if !c.rtt.sampled {
		timeout = max(timeout, mtuProbeInitialTimeout)
	}
	return max(mtuProbeFloor, timeout)
}

func (c *Conn) packMTUProbe(b *packetBuilder, now time.Time) {
	if !b.canContinue() {
		return
	}
	candidate, loaded := c.mtuState.next(c.mtuState.size)
	if !loaded {
		return
	}
	packetNumber := c.sendPN
	payloadLen := c.payloadRoom(candidate, packetNumber)
	if payloadLen < 2 {
		return
	}
	payload := make([]byte, 0, payloadLen)
	payload = wire.AppendPing(payload)
	payload = appendProbePadding(payload, payloadLen)
	if len(payload) != payloadLen {
		return
	}
	packet, meta, err := c.sealPacket(b.path, packetNumber, payload)
	if err != nil {
		c.logDebug("build mtu probe: ", err)
		return
	}
	meta.trace, meta.traceRanges = c.traceFrames(payload)
	meta.ackEliciting = true
	c.sendPN++
	c.statsPingsSent.Add(1)
	c.statsMTUProbes.Add(1)
	b.packets = append(b.packets, packet)
	b.metas = append(b.metas, meta)
	c.trackSentPacket(meta, now)
	c.mtuState.start(candidate, packetNumber, now, c.mtuProbeTimeout())
	c.logDebug("mtu probe ", candidate, " pn=", packetNumber)
	c.traceMTUProbe(candidate, packetNumber, false)
}

func appendProbePadding(dst []byte, target int) []byte {
	const pingFrameLen = 2
	for len(dst) < target {
		remaining := target - len(dst)
		if body, ok := paddingBodyFor(remaining); ok {
			return wire.AppendPadding(dst, body)
		}
		if remaining < pingFrameLen {
			return dst
		}
		dst = wire.AppendPing(dst)
	}
	return dst
}

func paddingBodyFor(remaining int) (int, bool) {
	for overhead := 2; overhead <= 3; overhead++ {
		body := remaining - overhead
		if body < 0 {
			continue
		}
		if 1+varintLength(uint64(body))+body == remaining {
			return body, true
		}
	}
	return 0, false
}

func varintLength(value uint64) int {
	switch {
	case value <= 0x3f:
		return 1
	case value <= 0x3fff:
		return 2
	case value <= 0x3fffffff:
		return 4
	default:
		return 8
	}
}

func (c *Conn) pathSilent(now time.Time) bool {
	return now.Sub(c.lastHeard) >= c.config.IdleTimeout/4
}

func (c *Conn) runMTUTimers(now time.Time) {
	if !c.mtuState.active || now.Before(c.mtuState.deadline) {
		return
	}
	candidate := c.mtuState.candidate
	packetNumber := c.mtuState.packet
	c.mtuState.active = false
	c.releaseSentPacket(c.inFlight.remove(packetNumber))
	c.updateCongestionStats()
	if c.pathSilent(now) {
		c.logDebug("mtu probe of ", candidate, " unanswered on a silent path, mtu stays ", c.mtuState.size)
		c.traceMTUProbeFailed(candidate, "silent_path")
		return
	}
	c.mtuState.dropValue(candidate)
	c.mtuState.retryLater(candidate, now)
	c.statsMTUProbeFailures.Add(1)
	c.logDebug("mtu probe of ", candidate, " unanswered, mtu stays ", c.mtuState.size)
	c.traceMTUProbeFailed(candidate, "timeout")
}

func (c *Conn) handleMTUAck(ranges []wire.PNRange, now time.Time) {
	if !c.mtuState.active {
		return
	}
	if !ackContains(ranges, c.mtuState.packet) {
		return
	}
	candidate := c.mtuState.candidate
	packetNumber := c.mtuState.packet
	c.mtuState.confirm()
	c.traceMTUProbe(candidate, packetNumber, true)
	if candidate <= c.mtuState.size {
		return
	}
	c.setMTU(candidate)
	c.rememberMTU(now)
	c.logDebug("mtu confirmed ", candidate)
	c.traceMTUUpdated(candidate)
}

func (c *Conn) mtuProbeInFlight(packetNumber uint64) bool {
	return c.mtuState.active && c.mtuState.packet == packetNumber
}

func (c *Conn) handleMTURefused(batch writeBatch, written int, now time.Time) bool {
	if written < 0 {
		written = 0
	}
	if written > len(batch.sent) {
		written = len(batch.sent)
	}
	failed := batch.sent[written:]
	probeRefused := c.mtuState.active && slices.ContainsFunc(failed, func(meta sentMeta) bool {
		return meta.packetNumber == c.mtuState.packet
	})
	if probeRefused {
		candidate := c.mtuState.candidate
		c.mtuState.dropCandidate()
		c.statsMTUProbeFailures.Add(1)
		if c.mtuState.exhausted() {
			c.rememberMTU(now)
		}
		c.logDebug("mtu ", candidate, " too large for the path")
		c.traceMTUProbeFailed(candidate, "message_too_long")
		return true
	}
	refused := c.mtuState.size
	c.mtuState.refuse(refused)
	if !c.mtuStepDown(now) {
		c.logDebug("mtu ", refused, " refused by the socket and no candidate is left")
		return false
	}
	c.logDebug("mtu ", refused, " refused by the socket, mtu now ", c.mtuState.size)
	c.traceMTUReduced(c.mtuState.size, refused)
	return true
}

func (c *Conn) mtuStepDown(now time.Time) bool {
	next, loaded := c.mtuState.nextBelow(c.mtuState.size)
	if !loaded {
		return false
	}
	c.setMTU(next)
	c.rememberMTU(now)
	return true
}
