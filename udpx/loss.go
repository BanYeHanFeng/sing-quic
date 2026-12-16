package udpx

import (
	"time"

	"github.com/sagernet/sing-quic/udpx/internal/congestion"
)

const (
	packetThreshold = 3

	timeThreshold = 9.0 / 8.0

	maxReorderShift = 4

	spuriousWindow = 128

	reorderDecayRounds = 64

	reorderDecayFloor = time.Second
)

type sentPacket struct {
	sentAt       time.Time
	frames       []outFrame
	traced       []traceFrame
	data         []byte
	size         int
	packetNumber uint64
	sendState    congestion.SendState
}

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

func (f *inFlight) lost(now time.Time, largestAcked, lowestAcked uint64, lossDelay time.Duration, threshold uint64) []lostPacket {
	var lost []lostPacket
	for _, packet := range f.packets {
		trigger := lostTrigger(packet, now, largestAcked, lowestAcked, lossDelay, threshold)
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

func lostTrigger(packet *sentPacket, now time.Time, largestAcked, lowestAcked uint64, lossDelay time.Duration, threshold uint64) string {
	if largestAcked < packet.packetNumber {
		return ""
	}
	if packet.packetNumber >= lowestAcked && largestAcked-packet.packetNumber >= threshold {
		return "reordering_threshold"
	}
	if now.Sub(packet.sentAt) >= lossDelay {
		return "time_threshold"
	}
	return ""
}

func (s *sender) noteLost(packetNumber uint64) {
	if len(s.spurious) == spuriousWindow {
		copy(s.spurious, s.spurious[1:])
		s.spurious = s.spurious[:spuriousWindow-1]
	}
	s.spurious = append(s.spurious, packetNumber)
}

func (s *sender) noteAcked(now time.Time, ranges []pnRange) {
	spurious := s.spurious[:0]
	for _, packetNumber := range s.spurious {
		if !coversPacketNumber(ranges, packetNumber) {
			spurious = append(spurious, packetNumber)
			continue
		}
		if s.reorderShift < maxReorderShift {
			s.reorderShift++
			s.reorderShiftAt = now
		}
	}
	s.spurious = spurious
}

func (s *sender) reorderDecay(now time.Time) {
	if s.reorderShift == 0 {
		return
	}
	interval := max(reorderDecayRounds*s.rtt.smoothed, reorderDecayFloor)
	if now.Sub(s.reorderShiftAt) < interval {
		return
	}
	s.reorderShift--
	s.reorderShiftAt = now
}

func (s *sender) reorderThreshold() uint64 {
	return packetThreshold << s.reorderShift
}
