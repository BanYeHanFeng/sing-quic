package engine

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math"
	"net"
	"reflect"
	"syscall"
	"time"

	"github.com/sagernet/sing-quic/udpx/udpio"
	"github.com/sagernet/sing-quic/udpx/wire"
)

const (
	initialPathGeneration = 1
	pathRecoveryDebounce  = time.Second
	pathRetryInitial      = 200 * time.Millisecond
	pathRetryMax          = 2 * time.Second
	pathRetryMaxShift     = 4
	maxPendingPathFrames  = 8
	// maxPathRecoveries bounds consecutive path migrations that never
	// delivered a packet, so a transport that can create paths without limit
	// does not migrate forever against a session the peer already dropped;
	// the session closes instead and lets the caller re-handshake.
	maxPathRecoveries = 3
)

type Path struct {
	socket     net.PacketConn
	io         udpio.Conn
	Remote     net.Addr
	Generation uint64
	OwnsSocket bool
}

type pathEntry struct {
	id           uint64
	socket       net.PacketConn
	io           udpio.Conn
	remote       net.Addr
	readerOn     bool
	expiresAt    time.Time
	probeResults []probeResult
}

func buildPath(socket net.PacketConn, remote net.Addr, generation uint64, ownsSocket bool) *Path {
	return &Path{
		socket:     socket,
		io:         udpio.New(socket),
		Remote:     remote,
		Generation: generation,
		OwnsSocket: ownsSocket,
	}
}

func sameSocket(a, b net.PacketConn) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	valueA, valueB := reflect.ValueOf(a), reflect.ValueOf(b)
	if valueA.Type() != valueB.Type() || !valueA.Comparable() {
		return false
	}
	return a == b
}

func (p *Path) closeOwnedSockets() {
	if p == nil || !p.OwnsSocket || p.socket == nil {
		return
	}
	_ = p.socket.Close()
}

func isPathFailure(err error) bool {
	return errors.Is(err, net.ErrClosed) ||
		errors.Is(err, udpio.ErrStreamClosed) ||
		errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.ENETDOWN) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.EBADF) ||
		errors.Is(err, syscall.ENOTSOCK)
}

func isClosed(err error) bool {
	return errors.Is(err, net.ErrClosed) || errors.Is(err, udpio.ErrStreamClosed)
}

func isTimeout(err error) bool {
	netErr, isNetErr := err.(net.Error)
	return isNetErr && netErr.Timeout()
}

func isMessageTooLong(err error) bool {
	return errors.Is(err, syscall.EMSGSIZE)
}

func (c *Conn) entryForSocket(socket net.PacketConn) *pathEntry {
	if socket == nil {
		return nil
	}
	for _, entry := range c.entries {
		if sameSocket(entry.socket, socket) {
			return entry
		}
	}
	return nil
}

func (c *Conn) entryAlive(entry *pathEntry) bool {
	for _, candidate := range c.entries {
		if candidate == entry {
			return true
		}
	}
	return false
}

func (c *Conn) activeEntry() *pathEntry {
	path := c.path.Load()
	if path == nil {
		return nil
	}
	return c.entryForSocket(path.socket)
}

func (c *Conn) addEntry(socket net.PacketConn, io udpio.Conn, remote net.Addr) *pathEntry {
	c.nextEntryID++
	entry := &pathEntry{
		id:     c.nextEntryID,
		socket: socket,
		io:     io,
		remote: remote,
	}
	c.entries = append(c.entries, entry)
	return entry
}

func (c *Conn) ensurePathEntry(path *Path) *pathEntry {
	if path == nil || path.socket == nil {
		return nil
	}
	if entry := c.entryForSocket(path.socket); entry != nil {
		return entry
	}
	if !path.OwnsSocket {
		return nil
	}
	return c.addEntry(path.socket, path.io, path.Remote)
}

func (c *Conn) removeEntry(entry *pathEntry) {
	for index, candidate := range c.entries {
		if candidate == entry {
			c.entries = append(c.entries[:index], c.entries[index+1:]...)
			return
		}
	}
}

func (c *Conn) dropEntry(entry *pathEntry, reason string) {
	if entry == nil || !c.entryAlive(entry) {
		return
	}
	c.removeEntry(entry)
	if entry.socket != nil {
		_ = entry.socket.Close()
	}
	c.logDebug("path retired: ", reason, " remote=", entry.remote)
}

func (c *Conn) dropProbeCandidates(reason string) {
	active := c.activeEntry()
	for _, entry := range append([]*pathEntry(nil), c.entries...) {
		if entry == active {
			continue
		}
		c.dropEntry(entry, reason)
	}
}

func (c *Conn) updateRemote(remote net.Addr, now time.Time) {
	previous := c.path.Load()
	if previous == nil || sameAddr(previous.Remote, remote) {
		return
	}
	c.changeRemote(previous, remote, now)
}

func (c *Conn) changeRemote(previous *Path, remote net.Addr, now time.Time) {
	updated := *previous
	updated.Remote = remote
	c.path.Store(&updated)
	if entry := c.entryForSocket(previous.socket); entry != nil {
		entry.remote = remote
	}
	c.unblockPath()
	c.logDebug("peer moved from ", previous.Remote, " to ", remote)
	c.tracePathChanged(remote, "peer_moved", 0)
	if !sameHost(previous.Remote, remote) {
		c.initMTU(remote)
	}
	c.startPathChallenge(now)
}

func (c *Conn) applySetPath(socket net.PacketConn, remote net.Addr, ownsSocket bool, now time.Time) error {
	return c.applySetPathWithReason(socket, remote, ownsSocket, now, "migration")
}

func (c *Conn) applySetPathWithReason(socket net.PacketConn, remote net.Addr, ownsSocket bool, now time.Time, reason string) error {
	if c.closing {
		return net.ErrClosed
	}
	previous := c.path.Load()
	if remote == nil {
		remote = previous.Remote
	}
	if socket == nil || sameSocket(socket, previous.socket) {
		if sameAddr(previous.Remote, remote) {
			return nil
		}
		c.changeRemote(previous, remote, now)
		return nil
	}
	entry := c.entryForSocket(socket)
	nextIO := udpio.New(socket)
	if entry != nil {
		nextIO = entry.io
	}
	next := &Path{
		socket:     socket,
		io:         nextIO,
		Remote:     remote,
		Generation: previous.Generation + 1,
		OwnsSocket: ownsSocket,
	}
	c.path.Store(next)
	c.resetPathState(previous, next, now)
	c.statsPathSwitches.Add(1)
	if ownsSocket {
		if entry == nil {
			entry = c.addEntry(socket, nextIO, remote)
		}
		entry.remote = remote
		entry.expiresAt = time.Time{}
		c.startReader(entry)
		if previous.OwnsSocket {
			previousEntry := c.entryForSocket(previous.socket)
			if previousEntry != nil {
				if c.probeEnabled {
					c.demoteEntry(previousEntry, previous.Remote, now)
				} else {
					c.dropEntry(previousEntry, "replaced")
				}
			} else {
				previous.closeOwnedSockets()
			}
		}
	}
	c.trimCandidates()
	c.logDebug("migration to ", remote, " generation=", next.Generation)
	c.tracePathChanged(remote, reason, next.Generation)
	return nil
}

func (c *Conn) demoteEntry(entry *pathEntry, remote net.Addr, now time.Time) {
	entry.remote = remote
	entry.expiresAt = now.Add(c.probeConfig.candidateLifetime(entry.id))
}

func (c *Conn) resetPathState(previous, next *Path, now time.Time) {
	c.unblockPath()
	for _, packet := range c.inFlight.packets {
		c.statsPacketsLost.Add(1)
		c.requeueLostPacket(packet, "path_reset")
	}
	c.releaseSentPackets(c.inFlight.clear())
	c.spurious = nil
	c.probes = 0
	c.probeSince = time.Time{}
	c.reorderShift = 0
	c.reorderShiftAt = time.Time{}
	c.rtt = rttEstimator{}
	c.pacingWakeAt = time.Time{}
	c.keepAliveAt = time.Time{}
	c.pathFrames = nil
	previousMTU := c.mtuState
	limit := udpio.PayloadLimit(next.io, next.Remote)
	c.mtuState = mtuState{}
	if sameHost(previous.Remote, next.Remote) {
		c.mtuState.inherit(previousMTU, c.config.MTU, limit)
	} else {
		remembered, rememberedValid := c.loadRememberedMTU(next.Remote)
		c.mtuState.init(initialMTU(c.config.MTU, limit), c.config.MTU, limit, remembered, rememberedValid)
	}
	c.setMTU(c.mtuState.size)
	c.initRecovery(c.mtuState.size)
	c.updateCongestionStats()
	c.lastHeard = now
	c.startPathChallenge(now)
}

func (c *Conn) pickRecoveryEntry(failed *Path, now time.Time) *pathEntry {
	var best *pathEntry
	bestLoss := math.Inf(1)
	for _, entry := range c.entries {
		if sameSocket(entry.socket, failed.socket) {
			continue
		}
		loss := math.Inf(1)
		if stats, ok := c.probeStats(entry, now); ok {
			loss = stats.loss
		}
		if best == nil || loss < bestLoss {
			best = entry
			bestLoss = loss
		}
	}
	return best
}

func (c *Conn) recoverPath(failed *Path, now time.Time) bool {
	if c.deps.NewPath == nil {
		return false
	}
	if current := c.path.Load(); current != failed {
		return true
	}
	if !c.recoveryAttemptAt.IsZero() && now.Sub(c.recoveryAttemptAt) < pathRecoveryDebounce {
		return false
	}
	c.recoveryAttemptAt = now
	if entry := c.pickRecoveryEntry(failed, now); entry != nil {
		if err := c.applySetPathWithReason(entry.socket, entry.remote, true, now, "recovery"); err == nil {
			c.pathRecoveries++
			c.statsPathRecoveries.Add(1)
			return true
		}
	}
	socket, remote, err := c.deps.NewPath()
	if err != nil {
		if !isTimeout(err) {
			c.logDebug("no new path: ", err)
		}
		return false
	}
	if remote == nil {
		remote = failed.Remote
	}
	if err = c.applySetPathWithReason(socket, remote, true, now, "recovery"); err != nil {
		if socket != nil {
			_ = socket.Close()
		}
		return false
	}
	c.pathRecoveries++
	c.statsPathRecoveries.Add(1)
	return true
}

// canRecoverPath reports whether another migration is allowed. A migration is
// only useful while the previous ones still delivered packets; a transport that
// can create paths without limit turns the probe timeout into an endless
// migration loop otherwise.
func (c *Conn) canRecoverPath() bool {
	return c.pathRecoveries < maxPathRecoveries
}

// notePathAlive clears the recovery counter. Any packet accepted on the current
// path proves the path is usable in at least the receive direction.
func (c *Conn) notePathAlive() {
	c.pathRecoveries = 0
}

func (c *Conn) handleRepath(now time.Time) {
	if c.closing {
		return
	}
	if c.deps.NewPath == nil {
		return
	}
	if c.probeEnabled {
		c.dropProbeCandidates("repath")
	}
	if c.recoverPath(c.path.Load(), now) {
		c.traceRepath()
	}
}

func (c *Conn) handleProbeTimeout(now time.Time) {
	if c.closing {
		return
	}
	if c.deps.NewPath != nil && c.canRecoverPath() && c.recoverPath(c.path.Load(), now) {
		c.traceProbeTimeout("repath")
		return
	}
	c.traceProbeTimeout("close")
	cause, notify := c.decideClose(ErrProbeTimeout, false)
	c.beginClose(cause, notify, now)
}

func randomPathToken() (uint64, bool) {
	var buffer [8]byte
	if _, err := rand.Read(buffer[:]); err != nil {
		return 0, false
	}
	return binary.BigEndian.Uint64(buffer[:]), true
}

func (c *Conn) startPathChallenge(now time.Time) {
	token, ok := randomPathToken()
	if !ok {
		return
	}
	c.pathChallenge = token
	c.pathChallengeSet = true
	c.pathChallengeAt = now
	c.queuePathFrame(wire.AppendPathChallenge(nil, token))
}

func (c *Conn) queuePathFrame(frame []byte) {
	if len(c.pathFrames) >= maxPendingPathFrames {
		copy(c.pathFrames, c.pathFrames[1:])
		c.pathFrames[len(c.pathFrames)-1] = frame
		return
	}
	c.pathFrames = append(c.pathFrames, frame)
}

func (c *Conn) collectPathFrames(b *packetBuilder) {
	for len(c.pathFrames) > 0 {
		frame := c.pathFrames[0]
		if !b.appendControl(frame, frameKindPath) {
			return
		}
		c.pathFrames[0] = nil
		c.pathFrames = c.pathFrames[1:]
		switch wire.FrameType(frame[0] & 0x0f) {
		case wire.FrameTypePathChallenge:
			c.statsPathChallengesSent.Add(1)
		case wire.FrameTypePathResponse:
			c.statsPathResponsesSent.Add(1)
		}
	}
}

func (c *Conn) handlePathChallenge(token uint64) {
	c.statsPathChallengesRecv.Add(1)
	c.queuePathFrame(wire.AppendPathResponse(nil, token))
}

func (c *Conn) handlePathResponse(token uint64, now time.Time) {
	c.statsPathResponsesRecv.Add(1)
	if !c.pathChallengeSet || token != c.pathChallenge {
		return
	}
	c.pathChallengeSet = false
	c.statsPathsValidated.Add(1)
	c.logDebug("path validated after ", now.Sub(c.pathChallengeAt))
	c.tracePathValidated(c.pathGeneration())
}

func (c *Conn) pathGeneration() uint64 {
	if path := c.path.Load(); path != nil {
		return path.Generation
	}
	return 0
}
