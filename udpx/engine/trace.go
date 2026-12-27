package engine

import (
	"encoding/hex"
	"net"
	"time"

	"github.com/sagernet/sing-quic/udpx/handshake"
	"github.com/sagernet/sing-quic/udpx/internal/trace"
	"github.com/sagernet/sing-quic/udpx/wire"
)

func cidHex(id wire.CID) string {
	return hex.EncodeToString(id.Bytes[:id.Len])
}

func traceMillis(duration time.Duration) float64 {
	return float64(duration) / float64(time.Millisecond)
}

func (c *Conn) traceFrames(payload []byte) []trace.Frame {
	if c.tracer == nil {
		return nil
	}
	return trace.DecodeFrames(payload)
}

func (c *Conn) traceConnectionStarted(role string, result *handshake.Result, remote net.Addr, mtu int) {
	if c.tracer == nil {
		return
	}
	c.tracer.Record("transport:connection_started", trace.ConnectionStarted{
		Role:        role,
		LocalID:     cidHex(result.LocalID),
		PeerID:      cidHex(result.PeerID),
		Remote:      remote.String(),
		MTU:         mtu,
		Version:     wire.Version,
		Features:    uint64(result.Features),
		IdleTimeout: traceMillis(c.config.IdleTimeout),
		KeepAlive:   traceMillis(c.config.KeepAlivePeriod),
	})
}

func (c *Conn) traceConnectionClosed(cause error) {
	if c.tracer == nil {
		return
	}
	initiator := "remote"
	if c.closingByLocal() {
		initiator = "local"
	}
	reason := ""
	if cause != nil {
		reason = cause.Error()
	}
	c.tracer.Record("transport:connection_closed", trace.ConnectionClosed{
		Initiator: initiator,
		Trigger:   closeTriggerOf(cause),
		ErrorCode: closeCodeOf(cause),
		Reason:    reason,
	})
}

func (c *Conn) tracePacketSent(packetNumber uint64, size int, frames []trace.Frame) {
	if c.tracer == nil {
		return
	}
	c.tracer.Record("transport:packet_sent", trace.Packet{PacketNumber: packetNumber, Length: size, Frames: frames})
}

func (c *Conn) tracePacketDropped(packetNumber uint64, size int, trigger string) {
	if c.tracer == nil {
		return
	}
	c.tracer.Record("transport:packet_dropped", trace.PacketDropped{PacketNumber: packetNumber, Length: size, Trigger: trigger})
}

func (c *Conn) traceWriteResult(metas []sentMeta, written int, cause error) {
	if c.tracer == nil {
		return
	}
	trigger := "write_failed"
	if isMessageTooLong(cause) {
		trigger = "message_too_long"
	}
	for index := range metas {
		meta := &metas[index]
		if index < written {
			c.tracer.Record("transport:packet_sent", trace.Packet{
				PacketNumber: meta.packetNumber,
				Length:       meta.size,
				Frames:       meta.trace,
			})
			continue
		}
		c.tracer.Record("transport:packet_dropped", trace.PacketDropped{
			PacketNumber: meta.packetNumber,
			Length:       meta.size,
			Trigger:      trigger,
		})
	}
}

func (c *Conn) tracePacketLost(packetNumber uint64, trigger string, size int) {
	if c.tracer == nil {
		return
	}
	c.tracer.Record("recovery:packet_lost", trace.PacketLost{PacketNumber: packetNumber, Trigger: trigger, Size: size})
}

func (c *Conn) traceMetrics() {
	if c.tracer == nil || c.cc == nil {
		return
	}
	state := c.cc.State()
	if state.Mode != c.traceCCMode {
		c.tracer.Record("recovery:congestion_state_updated", trace.CongestionState{Old: c.traceCCMode, New: state.Mode})
		c.traceCCMode = state.Mode
	}
	c.tracer.Record("recovery:metrics_updated", trace.Metrics{
		MinRTT:               traceMillis(c.rtt.min),
		SmoothedRTT:          traceMillis(c.rtt.smoothed),
		LatestRTT:            traceMillis(c.rtt.latest),
		RTTVariance:          traceMillis(c.rtt.rttvar),
		CongestionWindow:     uint64(c.cc.GetCongestionWindow()),
		BytesInFlight:        uint64(c.inFlight.bytes),
		PacketsInFlight:      c.inFlight.len(),
		PTO:                  traceMillis(c.rtt.pto()),
		ProbeCount:           c.probes,
		ReorderThreshold:     c.reorderThreshold(),
		BandwidthEstimate:    uint64(state.BandwidthEstimate),
		PacingRate:           uint64(state.PacingRate),
		MaxAckHeight:         uint64(state.MaxAckHeight),
		PacingGain:           state.PacingGain,
		CongestionWindowGain: state.CongestionWindowGain,
		AtFullBandwidth:      state.IsAtFullBandwidth,
	})
}

func (c *Conn) traceMTUProbe(candidate int, packetNumber uint64, confirmed bool) {
	if c.tracer == nil {
		return
	}
	c.tracer.Record("mtu:probe", trace.MTUProbe{Candidate: candidate, PacketNumber: packetNumber, Confirmed: confirmed})
}

func (c *Conn) traceMTUProbeFailed(candidate int, reason string) {
	if c.tracer == nil {
		return
	}
	c.tracer.Record("mtu:probe_failed", trace.MTUProbeFailed{Candidate: candidate, Reason: reason})
}

func (c *Conn) traceMTUUpdated(mtu int) {
	if c.tracer == nil {
		return
	}
	c.tracer.Record("mtu:updated", trace.MTU{MTU: mtu})
}

func (c *Conn) traceMTUReduced(mtu, refused int) {
	if c.tracer == nil {
		return
	}
	c.tracer.Record("mtu:reduced", trace.MTUReduced{MTU: mtu, Refused: refused})
}

func (c *Conn) tracePathChanged(remote net.Addr, reason string, generation uint64) {
	if c.tracer == nil {
		return
	}
	remoteString := ""
	if remote != nil {
		remoteString = remote.String()
	}
	c.tracer.Record("recovery:path_changed", trace.PathChanged{Remote: remoteString, Reason: reason, Generation: generation})
}

func (c *Conn) traceRepath() {
	if c.tracer == nil {
		return
	}
	remoteString := ""
	if remote := c.RemoteAddr(); remote != nil {
		remoteString = remote.String()
	}
	c.tracer.Record("recovery:repath", trace.PathRepath{Remote: remoteString})
}

func (c *Conn) tracePTOProbe(packetNumber uint64, probeCount int) {
	if c.tracer == nil {
		return
	}
	c.tracer.Record("recovery:pto_probe", trace.PTOProbe{PacketNumber: packetNumber, ProbeCount: probeCount})
}

func (c *Conn) traceProbeTimeout(action string) {
	if c.tracer == nil {
		return
	}
	c.tracer.Record("recovery:probe_timeout", trace.ProbeTimeout{Action: action})
}

func (c *Conn) tracePathProbeMigrated(remote net.Addr, previousLoss, loss float64) {
	if c.tracer == nil {
		return
	}
	remoteString := ""
	if remote != nil {
		remoteString = remote.String()
	}
	c.tracer.Record("recovery:path_probe_migrated", trace.PathProbe{
		Remote:       remoteString,
		PreviousLoss: previousLoss,
		Loss:         loss,
	})
}

func (c *Conn) tracePathValidated(generation uint64) {
	if c.tracer == nil {
		return
	}
	c.tracer.Record("recovery:path_validated", trace.PathValidated{Generation: generation})
}

func (c *Conn) traceDatagramDropped(messageID uint32, size int, reason string) {
	if c.tracer == nil {
		return
	}
	c.tracer.Record("datagram:dropped", trace.DatagramDropped{MessageID: messageID, Size: size, Reason: reason})
}

func (c *Conn) traceDatagramRefragmented(messageID uint32) {
	if c.tracer == nil {
		return
	}
	c.tracer.Record("datagram:refragmented", trace.DatagramRefragmented{MessageID: messageID})
}

func (c *Conn) traceStream(name string, streamID uint64, reason string) {
	if c.tracer == nil {
		return
	}
	c.tracer.Record(name, trace.StreamEvent{StreamID: streamID, Reason: reason})
}

func (c *Conn) traceFECState(loss, alpha, rate float64) {
	if c.tracer == nil {
		return
	}
	c.tracer.Record("fec:state", trace.FECState{Loss: loss, Alpha: alpha, Rate: rate})
}

func (c *Conn) traceFECRecovered(packetNumber uint64, length int) {
	if c.tracer == nil {
		return
	}
	c.tracer.Record("fec:recovered", trace.FECRecovered{PacketNumber: packetNumber, Length: length})
}
