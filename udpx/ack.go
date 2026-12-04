package udpx

import (
	"encoding/binary"
	"math"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	receivedRangeLimit = 32

	maxAckRanges = receivedRangeLimit

	ackThreshold = 4

	// ackRangeLifetime 是确认区间在列表里的最短寿命：比它更久没有新包落入的区间
	// 已经不可能再被发送方当作在途包（发送方按时间阈值判丢只需要一个 RTT 量级），
	// 继续报告只会让每一帧 ACK 都带上永远填不上的空洞。
	ackRangeLifetime = time.Second

	minAckDelay = 4 * time.Millisecond

	maxAckDelay = 25 * time.Millisecond

	ackDelayLimit = math.MaxUint16 * time.Microsecond

	ackFixedLen = 8 + 2 + 1

	timerGranularity = time.Millisecond

	initialRTT = 333 * time.Millisecond
)

type pnRange struct {
	start uint64
	end   uint64
}

type receivedRange struct {
	pnRange
	at time.Time
}

type pnRanges struct {
	ranges []receivedRange
	// lowest 以下的包号已经退出记录：它们要么早已被对端判丢，要么被区间上限挤出。
	lowest uint64
}

func (r *pnRanges) add(pn uint64, now time.Time) bool {
	if pn < r.lowest || r.contains(pn) {
		return false
	}
	index := 0
	for index < len(r.ranges) && r.ranges[index].start > pn {
		index++
	}
	r.ranges = append(r.ranges, receivedRange{})
	copy(r.ranges[index+1:], r.ranges[index:])
	r.ranges[index] = receivedRange{pnRange: pnRange{start: pn, end: pn}, at: now}
	r.merge()
	return true
}

func (r *pnRanges) merge() {
	kept := r.ranges[:1]
	for _, current := range r.ranges[1:] {
		previous := &kept[len(kept)-1]
		if previous.start-current.end <= 1 {
			previous.start = current.start
			if current.at.After(previous.at) {
				previous.at = current.at
			}
			continue
		}
		kept = append(kept, current)
	}
	r.ranges = kept
	if len(r.ranges) > receivedRangeLimit {
		r.lowest = r.ranges[receivedRangeLimit].end + 1
		r.ranges = r.ranges[:receivedRangeLimit]
	}
}

// expire 丢掉已经过期的低位区间：最新区间永远保留，其余区间一旦安静超过 lifetime
// 就不再出现在 ACK 里，之后迟到的同号包也被忽略。
func (r *pnRanges) expire(now time.Time, lifetime time.Duration) {
	kept := r.ranges[:0]
	for index, current := range r.ranges {
		if index > 0 && now.Sub(current.at) > lifetime {
			if current.end+1 > r.lowest {
				r.lowest = current.end + 1
			}
			continue
		}
		kept = append(kept, current)
	}
	for index := len(kept); index < len(r.ranges); index++ {
		r.ranges[index] = receivedRange{}
	}
	r.ranges = kept
}

func (r *pnRanges) contains(pn uint64) bool {
	for _, current := range r.ranges {
		if pn < current.start {
			continue
		}
		return pn <= current.end
	}
	return false
}

func (r *pnRanges) largest() (uint64, bool) {
	if len(r.ranges) == 0 {
		return 0, false
	}
	return r.ranges[0].end, true
}

type ack struct {
	ranges  [maxAckRanges]pnRange
	delay   time.Duration
	largest uint64
	count   int
}

func parseAckFrame(body []byte) (ack, error) {
	if len(body) < ackFixedLen {
		return ack{}, errShortFrame
	}
	count := int(body[ackFixedLen-1])
	if count == 0 || count > maxAckRanges {
		return ack{}, E.New("acknowledgement of ", count, " ranges")
	}
	if len(body) < ackFixedLen+count*16 {
		return ack{}, errShortFrame
	}
	var result ack
	result.largest = binary.BigEndian.Uint64(body)
	result.delay = time.Duration(binary.BigEndian.Uint16(body[8:])) * time.Microsecond
	result.count = count
	for index := range count {
		start := binary.BigEndian.Uint64(body[ackFixedLen+index*16:])
		end := binary.BigEndian.Uint64(body[ackFixedLen+index*16+8:])
		if start > end {
			return ack{}, E.New("acknowledged range of ", start, " above ", end)
		}
		result.ranges[index] = pnRange{start: start, end: end}
	}
	return result, nil
}

func (a ack) appendTo(dst []byte) []byte {
	bodyLen := ackFixedLen + a.count*16
	dst = append(dst, frameTypeAck, byte(bodyLen>>8), byte(bodyLen))
	dst = binary.BigEndian.AppendUint64(dst, a.largest)
	delay := min(a.delay, ackDelayLimit)
	dst = binary.BigEndian.AppendUint16(dst, uint16(delay/time.Microsecond))
	dst = append(dst, byte(a.count))
	for index := range a.count {
		dst = binary.BigEndian.AppendUint64(dst, a.ranges[index].start)
		dst = binary.BigEndian.AppendUint64(dst, a.ranges[index].end)
	}
	return dst
}

type ackScheduler struct {
	ranges    pnRanges
	largestAt time.Time
	elicited  int
	pending   bool
}

func (s *ackScheduler) received(pn uint64, now time.Time) bool {
	previousLargest, hadLargest := s.ranges.largest()
	if !s.ranges.add(pn, now) {
		return false
	}
	s.pending = true
	s.elicited++
	if !hadLargest || pn > previousLargest {
		s.largestAt = now
		return s.elicited >= ackThreshold
	}
	return true
}

func (s *ackScheduler) pack(now time.Time, lifetime time.Duration) []byte {
	s.ranges.expire(now, lifetime)
	if !s.pending || len(s.ranges.ranges) == 0 {
		s.pending = false
		return nil
	}
	var packed ack
	packed.largest = s.ranges.ranges[0].end
	packed.count = min(len(s.ranges.ranges), maxAckRanges)
	for index := range packed.count {
		packed.ranges[index] = s.ranges.ranges[index].pnRange
	}
	packed.delay = now.Sub(s.largestAt)
	s.pending = false
	s.elicited = 0
	return packed.appendTo(nil)
}

type rttEstimator struct {
	smoothed time.Duration
	rttvar   time.Duration
	latest   time.Duration
	min      time.Duration
	sampled  bool
}

// sample 按 RFC 9002 修正 ack_delay：只有往返时间明显长于最小 RTT 时才扣减，
// 否则低延迟链路会把样本扣成 0，最小 RTT 从此失去意义。
func (e *rttEstimator) sample(latest, ackDelay time.Duration) {
	if latest <= 0 {
		latest = time.Microsecond
	}
	e.latest = latest
	if ackDelay > maxAckDelay {
		ackDelay = maxAckDelay
	}
	if !e.sampled {
		e.sampled = true
		e.smoothed = latest
		e.rttvar = latest / 2
		e.min = latest
		return
	}
	if latest < e.min {
		e.min = latest
	}
	if latest >= e.min+ackDelay {
		latest -= ackDelay
	}
	difference := e.smoothed - latest
	if difference < 0 {
		difference = -difference
	}
	e.rttvar = (3*e.rttvar + difference) / 4
	e.smoothed = (7*e.smoothed + latest) / 8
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

func (e *rttEstimator) MinRTT() time.Duration {
	return e.min
}
