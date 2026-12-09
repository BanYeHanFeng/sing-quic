package udpx

import (
	"time"

	"github.com/sagernet/sing-quic/udpx/internal/congestion"
	"github.com/sagernet/sing-quic/udpx/internal/udpio"
)

const (
	packetThreshold = 3

	timeThreshold = 9.0 / 8.0

	// maxReorderShift 是乱序阈值的最大倍数：阈值从 packetThreshold 起每观察到一次虚假丢包
	// 翻一倍，翻到这个上限为止。阈值只增不减：乱序是路径特性，链路稳定下来之后由时间阈值兜底。
	maxReorderShift = 4

	// spuriousWindow 记着最近判丢的包号，用来认出之后又被确认的虚假丢包。
	spuriousWindow = 32

	maxSendBatch = 16

	batchRoom = maxSendBatch * maxPacketSize
)

// sentPacket 是已经打进批里的一个包。只有需要对端确认的包进在途表，也只有它们持有帧：
// 帧表被取空之后，这个包就只剩包号与统计，谁再遇到它都不会重复回收。
type sentPacket struct {
	sentAt       time.Time
	frames       []outFrame
	traced       []traceFrame
	data         []byte
	size         int
	packetNumber uint64
	sendState    congestion.SendState
}

// takeFrames 把包里的帧交给调用方。
func (p *sentPacket) takeFrames() []outFrame {
	frames := p.frames
	p.frames = nil
	return frames
}

type lostPacket struct {
	packet  *sentPacket
	trigger string
}

type inFlight struct {
	packets []*sentPacket
	bytes   congestion.ByteCount
}

func (f *inFlight) append(packet *sentPacket) {
	f.packets = append(f.packets, packet)
	f.bytes += congestion.ByteCount(packet.size)
}

func (f *inFlight) len() int {
	return len(f.packets)
}

func (f *inFlight) oldest() *sentPacket {
	if len(f.packets) == 0 {
		return nil
	}
	return f.packets[0]
}

func (f *inFlight) ack(ranges []pnRange) []*sentPacket {
	acked := make([]*sentPacket, 0, len(f.packets))
	kept := 0
	for _, packet := range f.packets {
		if coversPacketNumber(ranges, packet.packetNumber) {
			acked = append(acked, packet)
			continue
		}
		f.packets[kept] = packet
		kept++
	}
	for index := kept; index < len(f.packets); index++ {
		f.packets[index] = nil
	}
	f.packets = f.packets[:kept]
	f.recount()
	return acked
}

func (f *inFlight) lost(now time.Time, largestAcked uint64, lossDelay time.Duration, ackTruncated bool, threshold uint64) []lostPacket {
	var lost []lostPacket
	for _, packet := range f.packets {
		trigger := lostTrigger(packet, now, largestAcked, lossDelay, ackTruncated, threshold)
		if trigger == "" {
			break
		}
		lost = append(lost, lostPacket{packet: packet, trigger: trigger})
	}
	if len(lost) == 0 {
		return nil
	}
	count := len(lost)
	remaining := copy(f.packets, f.packets[count:])
	for index := remaining; index < len(f.packets); index++ {
		f.packets[index] = nil
	}
	f.packets = f.packets[:remaining]
	f.recount()
	return lost
}

func (f *inFlight) remove(packet *sentPacket) {
	for index, candidate := range f.packets {
		if candidate != packet {
			continue
		}
		f.packets = append(f.packets[:index], f.packets[index+1:]...)
		f.recount()
		return
	}
}

func (f *inFlight) clear() []*sentPacket {
	packets := f.packets
	f.packets = nil
	f.bytes = 0
	return packets
}

func (f *inFlight) recount() {
	var bytes congestion.ByteCount
	for _, packet := range f.packets {
		bytes += congestion.ByteCount(packet.size)
	}
	f.bytes = bytes
}

func coversPacketNumber(ranges []pnRange, packetNumber uint64) bool {
	for _, current := range ranges {
		if packetNumber < current.start {
			continue
		}
		return packetNumber <= current.end
	}
	return false
}

func lostTrigger(packet *sentPacket, now time.Time, largestAcked uint64, lossDelay time.Duration, ackTruncated bool, threshold uint64) string {
	if largestAcked < packet.packetNumber {
		return ""
	}
	if !ackTruncated && largestAcked-packet.packetNumber >= threshold {
		return "reordering_threshold"
	}
	if now.Sub(packet.sentAt) >= lossDelay {
		return "time_threshold"
	}
	return ""
}

// noteLost 记下刚判丢的包号：它之后要是又被确认，这次判丢就是乱序造成的。
func (s *sender) noteLost(packetNumber uint64) {
	s.spurious[s.spuriousNext] = packetNumber
	s.spuriousNext = (s.spuriousNext + 1) % spuriousWindow
	if s.spuriousLen < spuriousWindow {
		s.spuriousLen++
	}
}

// noteAcked 检查对端的确认有没有覆盖到判丢的包：覆盖到了说明那次判丢是乱序造成的，
// 乱序阈值翻倍。真正丢掉的包不会再出现在确认里，阈值因此只跟得上路径的乱序程度。
func (s *sender) noteAcked(ranges []pnRange) {
	for index := 0; index < s.spuriousLen; index++ {
		if !coversPacketNumber(ranges, s.spurious[index]) {
			continue
		}
		s.spurious[index] = s.spurious[s.spuriousLen-1]
		s.spuriousLen--
		index--
		if s.reorderShift < maxReorderShift {
			s.reorderShift++
		}
	}
}

// reorderThreshold 是当前的乱序阈值：判丢的包号差达到它就算乱序丢包。
func (s *sender) reorderThreshold() uint64 {
	return packetThreshold << s.reorderShift
}

// batch 只在发送循环的两次 step 之间存活：step 里打包，write 里按 socket 的反馈记账。
type batch struct {
	buffer  []byte
	packets []udpio.Packet
	sent    []*sentPacket
}

func newBatch() batch {
	return batch{buffer: make([]byte, 0, batchRoom)}
}

func (b *batch) reset() {
	for index := range b.sent {
		b.sent[index] = nil
	}
	b.sent = b.sent[:0]
	b.packets = b.packets[:0]
	b.buffer = b.buffer[:0]
}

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
	s.noteAcked(acknowledgement.ranges[:acknowledgement.count])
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
	lost := s.inFlight.lost(now, acknowledgement.largest, lossDelay(s.rtt), acknowledgement.count >= maxAckRanges, s.reorderThreshold())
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

// recordMetrics 记录一次恢复与拥塞控制的完整快照，没有开启 qlog 时不做任何取数。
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
