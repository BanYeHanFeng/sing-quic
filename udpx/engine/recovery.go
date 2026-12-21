package engine

import (
	"time"

	"github.com/sagernet/sing-quic/udpx/internal/congestion"
	"github.com/sagernet/sing-quic/udpx/wire"
)

// probeSilenceBackoff is the number of backoff steps unanswered probes get
// before the path is declared dead.
const probeSilenceBackoff = 4

const (
	packetThreshold                = 3
	maxReorderShift                = 2
	timeThreshold                  = 9.0 / 8.0
	spuriousWindow                 = 128
	reorderDecayRounds             = 64
	reorderDecayFloor              = time.Second
	maxProbeBackoff                = 5
	minProbeSilence                = time.Second
	initialCongestionWindowPackets = 32
	maxRTTSampleFactor             = 3
	maxInFlightPackets             = 16384
	maxControlRetransmit           = 256
)

type rttEstimator struct {
	smoothed time.Duration
	rttvar   time.Duration
	latest   time.Duration
	min      time.Duration
	sampled  bool
}

func (e *rttEstimator) sample(latest, ackDelay time.Duration) {
	if latest <= 0 {
		latest = time.Microsecond
	}
	if ackDelay > maxAckDelay {
		ackDelay = maxAckDelay
	}
	if !e.sampled {
		e.sampled = true
		e.latest = latest
		e.smoothed = latest
		e.rttvar = latest / 2
		e.min = latest
		return
	}
	if latest < e.min {
		e.min = latest
	}
	adjusted := latest
	if adjusted >= e.min+ackDelay {
		adjusted -= ackDelay
	}
	if e.smoothed > 0 && adjusted > maxRTTSampleFactor*e.smoothed {
		adjusted = maxRTTSampleFactor * e.smoothed
	}
	e.latest = adjusted
	difference := e.smoothed - adjusted
	if difference < 0 {
		difference = -difference
	}
	e.rttvar = (3*e.rttvar + difference) / 4
	e.smoothed = (7*e.smoothed + adjusted) / 8
}

func (e *rttEstimator) rto() time.Duration {
	if !e.sampled {
		return initialRTT
	}
	variation := 4 * e.rttvar
	if variation < timerGranularity {
		variation = timerGranularity
	}
	return e.smoothed + variation
}

func (e *rttEstimator) pto() time.Duration {
	return e.rto() + maxAckDelay
}

func (e *rttEstimator) MinRTT() time.Duration {
	return e.min
}

func lossDelay(rtt rttEstimator) time.Duration {
	base := rtt.smoothed
	if rtt.latest > base {
		base = rtt.latest
	}
	if base <= 0 {
		base = initialRTT
	}
	delay := time.Duration(float64(base)*timeThreshold) + maxAckDelay
	if delay < timerGranularity {
		delay = timerGranularity
	}
	return delay
}

func (c *Conn) delayedAck() time.Duration {
	return delayedAckFor(c.rtt.smoothed)
}

func (c *Conn) ackRangeLifetime() time.Duration {
	return max(3*c.rtt.pto(), lossDelay(c.rtt))
}

func (c *Conn) initRecovery(mtu int) {
	c.cc = congestion.NewBbrController(congestion.ByteCount(mtu), initialCongestionWindowPackets)
	c.cc.SetMinRTTProvider(&c.rtt)
}

type sentPacket struct {
	packetNumber uint64
	sentAt       time.Time
	size         int
	ranges       []streamRange
	arena        *rangeArena
	controls     [][]byte
	datagrams    int
	sendState    congestion.SendState
}

type inFlightPackets struct {
	packets []*sentPacket
	bytes   congestion.ByteCount
}

func (f *inFlightPackets) append(packet *sentPacket) {
	f.packets = append(f.packets, packet)
	f.bytes += congestion.ByteCount(packet.size)
}

func (f *inFlightPackets) len() int {
	return len(f.packets)
}

func (f *inFlightPackets) oldest() *sentPacket {
	if len(f.packets) == 0 {
		return nil
	}
	return f.packets[0]
}

func (f *inFlightPackets) remove(packetNumber uint64) *sentPacket {
	for index, packet := range f.packets {
		if packet.packetNumber != packetNumber {
			continue
		}
		f.packets = append(f.packets[:index], f.packets[index+1:]...)
		f.bytes -= congestion.ByteCount(packet.size)
		return packet
	}
	return nil
}

func (f *inFlightPackets) ack(ranges []wire.PNRange, acked []*sentPacket) []*sentPacket {
	if len(f.packets) == 0 {
		return acked[:0]
	}
	acked = acked[:0]
	kept := f.packets[:0]
	var bytes congestion.ByteCount
	for _, packet := range f.packets {
		if ackContains(ranges, packet.packetNumber) {
			acked = append(acked, packet)
			continue
		}
		kept = append(kept, packet)
		bytes += congestion.ByteCount(packet.size)
	}
	for index := len(kept); index < len(f.packets); index++ {
		f.packets[index] = nil
	}
	f.packets = kept
	f.bytes = bytes
	return acked
}

func (f *inFlightPackets) clear() []*sentPacket {
	dropped := f.packets
	clear(dropped)
	f.packets = nil
	f.bytes = 0
	return dropped
}

func (c *Conn) acquireSentPacket() *sentPacket {
	if free := len(c.sentFree); free > 0 {
		packet := c.sentFree[free-1]
		c.sentFree = c.sentFree[:free-1]
		return packet
	}
	return &sentPacket{}
}

func (c *Conn) releaseSentPacket(packet *sentPacket) {
	if packet == nil {
		return
	}
	packet.arena.release()
	packet.arena = nil
	packet.ranges = nil
	packet.controls = nil
	if len(c.sentFree) >= maxInFlightPackets {
		return
	}
	c.sentFree = append(c.sentFree, packet)
}

func (c *Conn) releaseSentPackets(packets []*sentPacket) {
	for _, packet := range packets {
		c.releaseSentPacket(packet)
	}
}

func lostTrigger(packet *sentPacket, now time.Time, largestAcked uint64, delay time.Duration, threshold uint64) string {
	if largestAcked <= packet.packetNumber {
		return ""
	}
	if largestAcked-packet.packetNumber >= threshold {
		return "reordering_threshold"
	}
	if now.Sub(packet.sentAt) >= delay {
		return "time_threshold"
	}
	return ""
}

func (c *Conn) reorderThreshold() uint64 {
	return packetThreshold << min(c.reorderShift, uint8(maxReorderShift))
}

type spuriousPacket struct {
	packetNumber uint64
	ranges       []streamRange
}

func (c *Conn) noteSpurious(packetNumber uint64, ranges []streamRange) {
	if len(c.spurious) == spuriousWindow {
		copy(c.spurious, c.spurious[1:])
		c.spurious[len(c.spurious)-1] = spuriousPacket{}
		c.spurious = c.spurious[:spuriousWindow-1]
	}
	c.spurious = append(c.spurious, spuriousPacket{
		packetNumber: packetNumber,
		ranges:       append([]streamRange(nil), ranges...),
	})
}

func (c *Conn) noteSpuriousAcknowledged(ranges []wire.PNRange, now time.Time) {
	if len(c.spurious) == 0 {
		return
	}
	kept := c.spurious[:0]
	for _, entry := range c.spurious {
		if !ackContains(ranges, entry.packetNumber) {
			kept = append(kept, entry)
			continue
		}
		for _, streamRange := range entry.ranges {
			stream := c.streams[streamRange.streamID]
			if stream == nil {
				continue
			}
			stream.removeRetransmit(streamRange.offset, streamRange.length)
		}
		c.statsSpuriousLosses.Add(1)
		if c.reorderShift < maxReorderShift {
			c.reorderShift++
			c.reorderShiftAt = now
		}
	}
	for index := len(kept); index < len(c.spurious); index++ {
		c.spurious[index] = spuriousPacket{}
	}
	c.spurious = kept
}

func (c *Conn) reorderDecay(now time.Time) {
	if c.reorderShift == 0 {
		return
	}
	interval := max(reorderDecayRounds*c.rtt.smoothed, reorderDecayFloor)
	if now.Sub(c.reorderShiftAt) < interval {
		return
	}
	c.reorderShift--
	c.reorderShiftAt = now
}

func (c *Conn) trackSentPacket(meta sentMeta, now time.Time) {
	if !meta.ackEliciting {
		return
	}
	packet := c.acquireSentPacket()
	packet.packetNumber = meta.packetNumber
	packet.sentAt = now
	packet.size = meta.size
	packet.ranges = meta.ranges
	packet.arena = meta.arena
	packet.controls = meta.controls
	packet.datagrams = meta.datagrams
	packet.sendState = c.cc.OnPacketSent(now, c.inFlight.bytes, congestion.PacketNumber(meta.packetNumber), congestion.ByteCount(meta.size))
	c.inFlight.append(packet)
	c.appLimited = false
	c.updateCongestionStats()
	if c.inFlight.len() > maxInFlightPackets {
		oldest := c.inFlight.oldest()
		if oldest != nil {
			c.inFlight.remove(oldest.packetNumber)
			c.requeueLostPacket(oldest, "tracker_overflow")
			c.releaseSentPacket(oldest)
		}
	}
}

func (c *Conn) requeueLostPacket(packet *sentPacket, trigger string) {
	c.noteSpurious(packet.packetNumber, packet.ranges)
	requeued := false
	for _, streamRange := range packet.ranges {
		stream := c.streams[streamRange.streamID]
		if stream == nil {
			continue
		}
		stream.markLost(streamRange)
		requeued = true
	}
	for _, control := range packet.controls {
		c.queueControlRetransmit(control)
		requeued = true
	}
	if !requeued && packet.datagrams == 0 && !c.closing && !c.mtuProbeInFlight(packet.packetNumber) {
		c.pingPending = true
	}
	c.tracePacketLost(packet.packetNumber, trigger, packet.size)
}

func (c *Conn) queueControlRetransmit(payload []byte) {
	if len(payload) == 0 {
		return
	}
	if len(c.controlRetransmit) >= maxControlRetransmit {
		copy(c.controlRetransmit, c.controlRetransmit[1:])
		c.controlRetransmit = c.controlRetransmit[:len(c.controlRetransmit)-1]
	}
	c.controlRetransmit = append(c.controlRetransmit, payload)
}

func (c *Conn) collectRetransmitControls(b *packetBuilder) {
	for len(c.controlRetransmit) > 0 {
		frame := c.controlRetransmit[0]
		if len(frame) > b.maxPayload() {
			c.controlRetransmit = c.controlRetransmit[1:]
			continue
		}
		if !b.appendControl(frame, frameKindControl) {
			return
		}
		c.statsFramesRetransmitted.Add(1)
		c.controlRetransmit[0] = nil
		c.controlRetransmit = c.controlRetransmit[1:]
	}
}

func (c *Conn) requeueUnsent(metas []sentMeta, now time.Time) {
	if len(metas) == 0 {
		return
	}
	priorInFlight := c.inFlight.bytes
	lostInfos := make([]congestion.LostPacketInfo, 0, len(metas))
	for _, meta := range metas {
		packet := c.inFlight.remove(meta.packetNumber)
		if packet == nil {
			if meta.ack {
				c.rx.requeueAck(now)
			}
			continue
		}
		c.statsPacketsLost.Add(1)
		c.requeueLostPacket(packet, "write_failed")
		lostInfos = append(lostInfos, congestion.LostPacketInfo{
			SendState:    packet.sendState,
			TimeSent:     packet.sentAt,
			BytesLost:    congestion.ByteCount(packet.size),
			PacketNumber: congestion.PacketNumber(packet.packetNumber),
		})
		c.releaseSentPacket(packet)
	}
	if len(lostInfos) > 0 && c.cc != nil {
		c.cc.OnCongestionEvent(priorInFlight, now, nil, lostInfos)
	}
	c.updateCongestionStats()
}

func (c *Conn) handlePeerAck(frame *wire.AckFrame, now time.Time) {
	c.statsAcksReceived.Add(1)
	if frame.Count == 0 {
		return
	}
	ranges := frame.Ranges[:frame.Count]
	c.handleMTUAck(ranges, now)
	if c.sendPN > 0 && frame.Largest < c.sendPN {
		if !c.largestAckedVal || frame.Largest > c.largestAcked {
			c.largestAcked = frame.Largest
			c.largestAckedVal = true
			c.statsPeerAckLargest.Store(frame.Largest)
		}
	}
	c.noteSpuriousAcknowledged(ranges, now)
	c.reorderDecay(now)
	c.probes = 0
	c.probeSince = time.Time{}
	ackDelay := time.Duration(min(frame.Delay, uint64(maxAckDelay/time.Microsecond))) * time.Microsecond
	priorInFlight := c.inFlight.bytes
	ackedPackets := c.inFlight.ack(ranges, c.ackedPackets[:0])
	ackedInfos := c.ackedInfos[:0]
	for _, packet := range ackedPackets {
		if packet.packetNumber == frame.Largest {
			c.rtt.sample(now.Sub(packet.sentAt), ackDelay)
		}
		for _, streamRange := range packet.ranges {
			stream := c.streams[streamRange.streamID]
			if stream == nil {
				continue
			}
			stream.markAcked(streamRange.offset, streamRange.length, streamRange.fin)
			c.maybeRemoveStream(stream)
		}
		ackedInfos = append(ackedInfos, congestion.AckedPacketInfo{
			SendState:    packet.sendState,
			TimeSent:     packet.sentAt,
			AckDelay:     ackDelay,
			BytesAcked:   congestion.ByteCount(packet.size),
			PacketNumber: congestion.PacketNumber(packet.packetNumber),
		})
		c.releaseSentPacket(packet)
	}
	lostInfos := c.detectLost(now, frame.Largest, c.lostInfos[:0])
	if len(ackedInfos) > 0 || len(lostInfos) > 0 {
		c.cc.OnCongestionEvent(priorInFlight, now, ackedInfos, lostInfos)
	}
	c.ackedPackets = ackedPackets[:0]
	c.ackedInfos = ackedInfos[:0]
	c.lostInfos = lostInfos[:0]
	c.updateCongestionStats()
	c.traceMetrics()
}

func (c *Conn) detectLost(now time.Time, largestAcked uint64, lostInfos []congestion.LostPacketInfo) []congestion.LostPacketInfo {
	if c.inFlight.len() == 0 {
		return lostInfos[:0]
	}
	delay := lossDelay(c.rtt)
	threshold := c.reorderThreshold()
	lostInfos = lostInfos[:0]
	kept := c.inFlight.packets[:0]
	var bytes congestion.ByteCount
	for _, packet := range c.inFlight.packets {
		trigger := lostTrigger(packet, now, largestAcked, delay, threshold)
		if trigger == "" {
			kept = append(kept, packet)
			bytes += congestion.ByteCount(packet.size)
			continue
		}
		c.statsPacketsLost.Add(1)
		c.requeueLostPacket(packet, trigger)
		lostInfos = append(lostInfos, congestion.LostPacketInfo{
			SendState:    packet.sendState,
			TimeSent:     packet.sentAt,
			BytesLost:    congestion.ByteCount(packet.size),
			PacketNumber: congestion.PacketNumber(packet.packetNumber),
		})
		c.releaseSentPacket(packet)
	}
	for index := len(kept); index < len(c.inFlight.packets); index++ {
		c.inFlight.packets[index] = nil
	}
	c.inFlight.packets = kept
	c.inFlight.bytes = bytes
	return lostInfos
}

// probeSilence bounds how long PTO probes may stay unanswered. It scales with
// the PTO so that a slow path gets every probe round trip it is owed: a fixed
// ceiling lets the path die while probes are still in flight, and a path whose
// RTT was just reset starts from the initial RTT, not from the old one.
func (c *Conn) probeSilence() time.Duration {
	silence := c.rtt.pto() << probeSilenceBackoff
	silence = max(silence, minProbeSilence)
	return min(silence, c.config.IdleTimeout/3)
}

func (c *Conn) ptoDeadline() time.Time {
	oldest := c.inFlight.oldest()
	if oldest == nil {
		return time.Time{}
	}
	deadline := oldest.sentAt.Add(c.rtt.pto() << min(c.probes, maxProbeBackoff))
	if c.probes > 0 {
		limit := c.probeSince.Add(c.probeSilence())
		if limit.Before(deadline) {
			deadline = limit
		}
	}
	return deadline
}

func (c *Conn) probeOldest(now time.Time) error {
	oldest := c.inFlight.oldest()
	if oldest == nil {
		return nil
	}
	c.probes++
	if c.probes == 1 {
		c.probeSince = now
	}
	if silence := c.probeSilence(); now.Sub(c.probeSince) >= silence {
		return ErrProbeTimeout
	}
	c.statsPTOProbes.Add(1)
	c.inFlight.remove(oldest.packetNumber)
	defer c.releaseSentPacket(oldest)
	requeued := false
	for _, streamRange := range oldest.ranges {
		if stream := c.streams[streamRange.streamID]; stream != nil {
			stream.markLost(streamRange)
			requeued = true
		}
	}
	for _, control := range oldest.controls {
		c.queueControlRetransmit(control)
		requeued = true
	}
	if !requeued && !c.mtuProbeInFlight(oldest.packetNumber) {
		c.pingPending = true
	}
	c.statsPacketsLost.Add(1)
	c.tracePacketLost(oldest.packetNumber, "pto_expired", oldest.size)
	c.updateCongestionStats()
	return nil
}

func (c *Conn) updateCongestionStats() {
	if c.cc == nil {
		return
	}
	c.statsCongestionWindow.Store(uint64(c.cc.GetCongestionWindow()))
	c.statsBytesInFlight.Store(uint64(c.inFlight.bytes))
}
