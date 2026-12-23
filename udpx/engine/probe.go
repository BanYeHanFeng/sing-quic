package engine

import (
	"math"
	"net"
	"time"

	"github.com/sagernet/sing-quic/udpx/udpio"
	"github.com/sagernet/sing-quic/udpx/wire"
)

const (
	defaultPathProbeCandidates = 8
	defaultPathProbeInterval   = 250 * time.Millisecond
	defaultPathProbeTimeout    = time.Second
	defaultPathProbeWindow     = 15 * time.Second
	defaultPathProbeCooldown   = 10 * time.Second

	pathProbeZThreshold      = 3.5
	pathProbeMinImprovement  = 0.08
	pathProbeConfirmations   = 2
	pathProbeMaxPendingOffer = 2
	pathProbeOfferBackoffMin = time.Second
	pathProbeOfferBackoffMax = 30 * time.Second
	pathProbeResponseQueue   = 32
	pathProbeWriteQueue      = 32
	pathProbeOfferQueue      = 8
)

// PathProbeConfig controls candidate path probing and migration. Candidates
// are extra sockets towards the same peer address; each one is probed with a
// stateless echo so its loss can be compared to the active path. A candidate
// replaces the active path only after a statistically significant, repeated
// improvement, which keeps stable paths from flapping on noise.
type PathProbeConfig struct {
	Candidates int
	Interval   time.Duration
	Timeout    time.Duration
	Window     time.Duration
	Cooldown   time.Duration
}

func (c PathProbeConfig) withDefaults() PathProbeConfig {
	if c.Candidates <= 0 {
		return PathProbeConfig{}
	}
	if c.Interval <= 0 {
		c.Interval = defaultPathProbeInterval
	}
	if c.Window <= 0 {
		c.Window = defaultPathProbeWindow
	}
	if c.Window < 8*c.Interval {
		c.Window = 8 * c.Interval
	}
	if c.Timeout <= 0 {
		c.Timeout = defaultPathProbeTimeout
	}
	if c.Timeout >= c.Window {
		c.Timeout = c.Window / 2
	}
	if c.Cooldown <= 0 {
		c.Cooldown = defaultPathProbeCooldown
	}
	return c
}

func (c PathProbeConfig) enabled() bool {
	return c.Candidates > 0
}

func (c PathProbeConfig) minSamples() int {
	samples := int(c.Window / c.Interval / 2)
	if samples < 4 {
		samples = 4
	}
	return samples
}

func (c PathProbeConfig) candidateLifetime(id uint64) time.Duration {
	base := 2 * c.Window
	if base <= 0 {
		return 0
	}
	jitter := c.Window
	if jitter <= 0 {
		return base
	}
	mixed := id * 0x9e3779b97f4a7c15
	return base + time.Duration(mixed%uint64(jitter))
}

type probeResult struct {
	sentAt time.Time
	ok     bool
	rtt    time.Duration
}

type pathProbeStats struct {
	samples int
	lost    int
	rtt     time.Duration
	loss    float64
}

type pendingPathProbe struct {
	entry  *pathEntry
	sentAt time.Time
}

type pathProbeResponse struct {
	entry *pathEntry
	nonce uint64
	at    time.Time
}

type pathProbeWrite struct {
	entry *pathEntry
	data  []byte
	addr  net.Addr
}

type pathOffer struct {
	socket net.PacketConn
	remote net.Addr
	err    error
}

func (c *Conn) nextPathProbeNonce() uint64 {
	c.pathProbeSeq++
	return c.pathProbeSeq
}

func (c *Conn) handlePathProbeEcho(entry *pathEntry, datagram []byte, arrival time.Time) bool {
	if !c.probeEnabled {
		return false
	}
	header, _, err := wire.ParseLongHeader(datagram)
	if err != nil {
		return false
	}
	switch header.Type {
	case wire.HandshakePathProbe:
		return true
	case wire.HandshakePathProbeResponse:
	default:
		return false
	}
	if entry == nil {
		return true
	}
	nonce, response, err := wire.ParsePathProbe(datagram)
	if err != nil || !response {
		return true
	}
	select {
	case c.probeResponses <- pathProbeResponse{entry: entry, nonce: nonce, at: arrival}:
	default:
	}
	return true
}

func (c *Conn) handlePathProbeResponse(res pathProbeResponse, now time.Time) {
	pending, loaded := c.pendingProbes[res.nonce]
	if !loaded || pending.entry != res.entry {
		return
	}
	delete(c.pendingProbes, res.nonce)
	c.statsPathProbesReceived.Add(1)
	rtt := now.Sub(pending.sentAt)
	if rtt < 0 {
		rtt = 0
	}
	c.recordProbeResult(pending.entry, probeResult{sentAt: pending.sentAt, ok: true, rtt: rtt})
}

func (c *Conn) recordProbeResult(entry *pathEntry, result probeResult) {
	if entry == nil || !c.entryAlive(entry) {
		return
	}
	entry.probeResults = append(entry.probeResults, result)
}

func (c *Conn) runPathProbes(now time.Time) {
	if !c.probeEnabled || c.closing {
		return
	}
	if now.Before(c.pathProbeNextAt) {
		return
	}
	c.pathProbeNextAt = now.Add(c.probeConfig.Interval)
	c.expirePathProbes(now)
	c.pruneProbeResults(now)
	c.sendPathProbes(now)
	c.maintainCandidates(now)
	c.recycleCandidates(now)
	c.evaluatePath(now)
}

func (c *Conn) expirePathProbes(now time.Time) {
	for nonce, pending := range c.pendingProbes {
		if now.Sub(pending.sentAt) < c.probeConfig.Timeout {
			continue
		}
		delete(c.pendingProbes, nonce)
		c.recordProbeResult(pending.entry, probeResult{sentAt: pending.sentAt})
	}
}

func (c *Conn) pruneProbeResults(now time.Time) {
	cutoff := now.Add(-c.probeConfig.Window)
	for _, entry := range c.entries {
		results := entry.probeResults[:0]
		for _, result := range entry.probeResults {
			if !result.sentAt.Before(cutoff) {
				results = append(results, result)
			}
		}
		entry.probeResults = results
	}
}

func (c *Conn) sendPathProbes(now time.Time) {
	for _, entry := range c.entries {
		if entry.remote == nil {
			continue
		}
		nonce := c.nextPathProbeNonce()
		packet, err := wire.AppendPathProbe(nil, nonce, false)
		if err != nil {
			continue
		}
		select {
		case c.probeWrites <- pathProbeWrite{entry: entry, data: packet, addr: entry.remote}:
			c.pendingProbes[nonce] = pendingPathProbe{entry: entry, sentAt: now}
			c.statsPathProbesSent.Add(1)
		default:
		}
	}
}

func (c *Conn) maintainCandidates(now time.Time) {
	if !c.probeEnabled || c.closing {
		return
	}
	active := c.activeEntry()
	count := 0
	for _, entry := range c.entries {
		if entry != active {
			count++
		}
	}
	need := c.probeConfig.Candidates - count - c.pendingOffers
	if need <= 0 {
		return
	}
	if now.Before(c.offerRetryAt) {
		return
	}
	limit := pathProbeMaxPendingOffer - c.pendingOffers
	if limit <= 0 {
		return
	}
	if need > limit {
		need = limit
	}
	for range need {
		c.pendingOffers++
		go c.offerCandidate()
	}
}

func (c *Conn) offerCandidate() {
	socket, remote, err := c.deps.NewPath()
	offer := pathOffer{socket: socket, remote: remote, err: err}
	c.offerMu.Lock()
	if c.offersClosed {
		c.offerMu.Unlock()
		if socket != nil {
			_ = socket.Close()
		}
		return
	}
	select {
	case c.probeOffers <- offer:
	default:
		if socket != nil {
			_ = socket.Close()
		}
	}
	c.offerMu.Unlock()
}

func (c *Conn) handlePathOffer(offer pathOffer, now time.Time) {
	if c.pendingOffers > 0 {
		c.pendingOffers--
	}
	if offer.err != nil || offer.socket == nil {
		if offer.err != nil {
			c.logDebug("path candidate dial failed: ", offer.err)
		}
		if offer.socket != nil {
			_ = offer.socket.Close()
		}
		c.scheduleOfferRetry(now)
		return
	}
	if c.closing {
		_ = offer.socket.Close()
		return
	}
	c.offerBackoff = 0
	c.offerRetryAt = time.Time{}
	if c.entryForSocket(offer.socket) != nil {
		_ = offer.socket.Close()
		return
	}
	remote := offer.remote
	if remote == nil {
		if current := c.path.Load(); current != nil && !c.closing {
			remote = current.Remote
		}
	}
	if remote == nil {
		_ = offer.socket.Close()
		return
	}
	entry := c.addEntry(offer.socket, udpio.New(offer.socket), remote)
	entry.expiresAt = now.Add(c.probeConfig.candidateLifetime(entry.id))
	c.startReader(entry)
	c.logDebug("path candidate added remote=", remote)
	c.trimCandidates()
}

func (c *Conn) scheduleOfferRetry(now time.Time) {
	if c.offerBackoff <= 0 {
		c.offerBackoff = pathProbeOfferBackoffMin
	} else if c.offerBackoff < pathProbeOfferBackoffMax {
		c.offerBackoff *= 2
		if c.offerBackoff > pathProbeOfferBackoffMax {
			c.offerBackoff = pathProbeOfferBackoffMax
		}
	}
	c.offerRetryAt = now.Add(c.offerBackoff)
}

func (c *Conn) recycleCandidates(now time.Time) {
	active := c.activeEntry()
	for _, entry := range c.entries {
		if entry == active || entry.expiresAt.IsZero() {
			continue
		}
		if now.Before(entry.expiresAt) {
			continue
		}
		c.dropEntry(entry, "expired")
		return
	}
}

func (c *Conn) trimCandidates() {
	if !c.probeEnabled {
		return
	}
	for {
		active := c.activeEntry()
		count := 0
		var victim *pathEntry
		for _, entry := range c.entries {
			if entry == active {
				continue
			}
			count++
			if victim == nil || entry.expiresAt.Before(victim.expiresAt) {
				victim = entry
			}
		}
		if count <= c.probeConfig.Candidates || victim == nil {
			return
		}
		c.dropEntry(victim, "pool_full")
	}
}

func (c *Conn) probeStats(entry *pathEntry, now time.Time) (pathProbeStats, bool) {
	cutoff := now.Add(-c.probeConfig.Window)
	var stats pathProbeStats
	var rttSum time.Duration
	var rttCount int
	for _, result := range entry.probeResults {
		if result.sentAt.Before(cutoff) {
			continue
		}
		stats.samples++
		if !result.ok {
			stats.lost++
			continue
		}
		rttSum += result.rtt
		rttCount++
	}
	if stats.samples < c.probeConfig.minSamples() {
		return pathProbeStats{}, false
	}
	stats.loss = float64(stats.lost) / float64(stats.samples)
	if rttCount > 0 {
		stats.rtt = rttSum / time.Duration(rttCount)
	}
	return stats, true
}

func (c *Conn) bestCandidate(active *pathEntry, now time.Time) (*pathEntry, pathProbeStats, bool) {
	var best *pathEntry
	var bestStats pathProbeStats
	for _, entry := range c.entries {
		if entry == active {
			continue
		}
		if !entry.expiresAt.IsZero() && !now.Before(entry.expiresAt) {
			continue
		}
		stats, ok := c.probeStats(entry, now)
		if !ok {
			continue
		}
		if best == nil || stats.loss < bestStats.loss-1e-9 ||
			(math.Abs(stats.loss-bestStats.loss) <= 1e-9 && stats.rtt < bestStats.rtt) {
			best = entry
			bestStats = stats
		}
	}
	return best, bestStats, best != nil
}

func probeBetter(active, candidate pathProbeStats) bool {
	improvement := active.loss - candidate.loss
	if improvement < pathProbeMinImprovement {
		return false
	}
	pooled := float64(active.lost+candidate.lost) / float64(active.samples+candidate.samples)
	if pooled <= 0 || pooled >= 1 {
		return false
	}
	standardError := math.Sqrt(pooled * (1 - pooled) * (1/float64(active.samples) + 1/float64(candidate.samples)))
	if standardError <= 0 {
		return false
	}
	return improvement/standardError >= pathProbeZThreshold
}

func (c *Conn) evaluatePath(now time.Time) {
	active := c.activeEntry()
	if active == nil {
		c.migrateConfirm = 0
		return
	}
	if !c.migrateLastAt.IsZero() && now.Sub(c.migrateLastAt) < c.probeConfig.Cooldown {
		c.migrateConfirm = 0
		return
	}
	activeStats, ok := c.probeStats(active, now)
	if !ok {
		c.migrateConfirm = 0
		return
	}
	best, bestStats, ok := c.bestCandidate(active, now)
	if !ok || !probeBetter(activeStats, bestStats) {
		c.migrateConfirm = 0
		return
	}
	c.migrateConfirm++
	if c.migrateConfirm < pathProbeConfirmations {
		return
	}
	c.migrateConfirm = 0
	c.logDebug("migrating to best path remote=", best.remote, " loss ", activeStats.loss, " -> ", bestStats.loss)
	if err := c.applySetPathWithReason(best.socket, best.remote, true, now, "probe_best"); err != nil {
		return
	}
	c.migrateLastAt = now
	c.statsPathMigrations.Add(1)
	c.tracePathProbeMigrated(best.remote, activeStats.loss, bestStats.loss)
}
