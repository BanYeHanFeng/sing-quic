package udpx

import (
	"time"

	"github.com/sagernet/sing-quic/udpx/internal/congestion"
)

func (s *sender) mtuConfirmed(ack ack) {
	if !s.mtu.active || !coversPacketNumber(ack.ranges[:ack.count], s.mtu.packet) {
		return
	}
	candidate := s.mtu.candidate
	s.mtu.confirm()
	s.conn.tracer.record("udpx:mtu_probe", traceMTUProbe{Candidate: candidate, Confirmed: true})
	if candidate <= s.mtu.size {
		return
	}
	s.mtu.size = candidate
	s.rememberMTU()
	s.conn.logDebug("mtu confirmed ", candidate)
	s.conn.tracer.record("recovery:mtu_updated", traceMTU{MTU: candidate})
}

func (s *sender) handleAck(acknowledgement ack, now time.Time) {
	if acknowledgement.count == 0 {
		return
	}
	s.noteAcked(now, acknowledgement.ranges[:acknowledgement.count])
	s.reorderDecay(now)
	s.mtuConfirmed(acknowledgement)
	priorInFlight := s.inFlight.bytes
	acked := s.inFlight.ack(acknowledgement.ranges[:acknowledgement.count])
	ackedInfo := make([]congestion.AckedPacketInfo, 0, len(acked))
	for _, packet := range acked {
		if packet.packetNumber == acknowledgement.largest {
			s.rtt.sample(now.Sub(packet.sentAt), acknowledgement.delay)
		}
		releaseFrames(packet.takeFrames())
		ackedInfo = append(ackedInfo, congestion.AckedPacketInfo{
			SendState:    packet.sendState,
			TimeSent:     packet.sentAt,
			AckDelay:     min(acknowledgement.delay, maxAckDelay),
			BytesAcked:   congestion.ByteCount(packet.size),
			PacketNumber: congestion.PacketNumber(packet.packetNumber),
		})
	}
	s.conn.smoothedRTT.Store(int64(s.rtt.smoothed))
	s.probes = 0
	s.probeSince = time.Time{}
	lowestAcked := acknowledgement.ranges[acknowledgement.count-1].start
	lost := s.inFlight.lost(now, acknowledgement.largest, lowestAcked, lossDelay(s.rtt), s.reorderThreshold())
	lostInfo := make([]congestion.LostPacketInfo, 0, len(lost))
	for _, entry := range lost {
		packet := entry.packet
		s.noteLost(packet.packetNumber)
		s.conn.tracer.record("recovery:packet_lost", tracePacketLost{
			Header:  tracePacketHeader{PacketType: "1RTT", PacketNumber: packet.packetNumber},
			Trigger: entry.trigger,
		})
		for _, frame := range packet.takeFrames() {
			if frameSpecs[frame.payload[0]&frameTypeMask].retransmittable {
				s.retransmit = append(s.retransmit, frame)
			} else {
				frame.release()
			}
		}
		lostInfo = append(lostInfo, congestion.LostPacketInfo{
			SendState:    packet.sendState,
			TimeSent:     packet.sentAt,
			BytesLost:    congestion.ByteCount(packet.size),
			PacketNumber: congestion.PacketNumber(packet.packetNumber),
		})
	}
	if len(ackedInfo) > 0 || len(lostInfo) > 0 {
		s.cc.OnCongestionEvent(priorInFlight, now, ackedInfo, lostInfo)
		s.recordMetrics()
	}
}

func (s *sender) recordMetrics() {
	if !s.conn.tracer.enabled {
		return
	}
	state := s.cc.State()
	s.conn.tracer.record("recovery:metrics_updated", traceMetrics{
		MinRTT:               traceMillis(s.rtt.min),
		SmoothedRTT:          traceMillis(s.rtt.smoothed),
		LatestRTT:            traceMillis(s.rtt.latest),
		RTTVariance:          traceMillis(s.rtt.rttvar),
		CongestionWindow:     uint64(s.cc.GetCongestionWindow()),
		BytesInFlight:        uint64(s.inFlight.bytes),
		PacketsInFlight:      s.inFlight.len(),
		PTO:                  traceMillis(s.rtt.pto()),
		ProbeCount:           s.probes,
		ReorderThreshold:     s.reorderThreshold(),
		BandwidthEstimate:    uint64(state.BandwidthEstimate),
		PacingRate:           uint64(state.PacingRate),
		MaxAckHeight:         uint64(state.MaxAckHeight),
		PacingGain:           state.PacingGain,
		CongestionWindowGain: state.CongestionWindowGain,
		AtFullBandwidth:      state.IsAtFullBandwidth,
	})
	s.recordCongestionState(state.Mode)
}

func (s *sender) recordCongestionState(mode string) {
	if !s.conn.tracer.enabled || mode == s.ccMode {
		return
	}
	s.conn.tracer.record("recovery:congestion_state_updated", traceCongestionState{
		Old: s.ccMode,
		New: mode,
	})
	s.ccMode = mode
}
