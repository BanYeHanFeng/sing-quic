package engine

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"syscall"
	"time"

	"github.com/sagernet/sing-quic/udpx/udpio"
	"github.com/sagernet/sing-quic/udpx/wire"
)

const (
	initialPathGeneration = 1
	pathRecoveryDebounce  = time.Second
	maxPendingPathFrames  = 8
	// maxPathRecoveries bounds consecutive path migrations that never
	// delivered a packet. Transports with an unlimited path factory (fake TCP
	// allocates a fresh socket per migration) would otherwise migrate forever
	// against a session the peer already dropped, so the session must be
	// closed instead and let the caller re-handshake.
	maxPathRecoveries = 3
)

type Path struct {
	Socket     net.PacketConn
	IO         udpio.Conn
	Remote     net.Addr
	Generation uint64
	OwnsSocket bool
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
	c.logDebug("peer moved from ", previous.Remote, " to ", remote)
	c.tracePathChanged(remote, "peer_moved", 0)
	if !sameHost(previous.Remote, remote) {
		remembered, rememberedValid := c.loadRememberedMTU(remote)
		c.mtuState = mtuState{}
		c.mtuState.init(initialMTU(c.config.MTU, remote), c.config.MTU, remote, remembered, rememberedValid)
		c.setMTU(c.mtuState.size)
	}
	c.startPathChallenge(now)
}

func (c *Conn) applySetPath(socket net.PacketConn, remote net.Addr, ownsSocket bool, now time.Time) error {
	if c.closing {
		return net.ErrClosed
	}
	previous := c.path.Load()
	if remote == nil {
		remote = previous.Remote
	}
	if socket == nil || socket == previous.Socket {
		if sameAddr(previous.Remote, remote) {
			return nil
		}
		c.changeRemote(previous, remote, now)
		return nil
	}
	next := &Path{
		Socket:     socket,
		IO:         udpio.New(socket),
		Remote:     remote,
		Generation: previous.Generation + 1,
		OwnsSocket: ownsSocket,
	}
	c.path.Store(next)
	c.resetPathState(previous, next, now)
	c.statsPathSwitches.Add(1)
	if ownsSocket {
		c.startReader(next)
	}
	if previous.OwnsSocket {
		_ = previous.Socket.Close()
	}
	c.logDebug("migration to ", remote, " generation=", next.Generation)
	c.tracePathChanged(remote, "migration", next.Generation)
	return nil
}

func (c *Conn) resetPathState(previous, next *Path, now time.Time) {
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
	c.mtuState = mtuState{}
	if sameHost(previous.Remote, next.Remote) {
		c.mtuState.inherit(previousMTU, c.config.MTU, next.Remote)
	} else {
		remembered, rememberedValid := c.loadRememberedMTU(next.Remote)
		c.mtuState.init(initialMTU(c.config.MTU, next.Remote), c.config.MTU, next.Remote, remembered, rememberedValid)
	}
	c.setMTU(c.mtuState.size)
	c.initRecovery(c.mtuState.size)
	c.updateCongestionStats()
	c.lastHeard = now
	c.startPathChallenge(now)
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
	if err = c.applySetPath(socket, remote, true, now); err != nil {
		_ = socket.Close()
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
