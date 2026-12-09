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

	minAckDelay = 4 * time.Millisecond

	maxAckDelay = 25 * time.Millisecond

	// ackDelayLimit 是解析对端延迟时的上限：自己报告的延迟不会超过 maxAckDelay，
	// 对端发来的值再离谱也只影响 RTT 采样，夹住即可。
	ackDelayLimit = math.MaxUint16 * time.Microsecond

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

// appendVarint 追加一个 QUIC 式的变长整数：最高两位表示长度，其余位大端存放。
func appendVarint(dst []byte, value uint64) []byte {
	switch {
	case value <= 0x3f:
		return append(dst, byte(value))
	case value <= 0x3fff:
		return append(dst, byte(value>>8)|0x40, byte(value))
	case value <= 0x3fffffff:
		return append(dst, byte(value>>24)|0x80, byte(value>>16), byte(value>>8), byte(value))
	default:
		return append(dst, byte(value>>56)|0xc0, byte(value>>48), byte(value>>40), byte(value>>32),
			byte(value>>24), byte(value>>16), byte(value>>8), byte(value))
	}
}

// parseVarint 读出一个变长整数，返回它的值与占用的字节数。
func parseVarint(src []byte) (uint64, int, error) {
	if len(src) == 0 {
		return 0, 0, errShortFrame
	}
	length := 1 << (src[0] >> 6)
	if len(src) < length {
		return 0, 0, errShortFrame
	}
	value := uint64(src[0] & 0x3f)
	for _, b := range src[1:length] {
		value = value<<8 | uint64(b)
	}
	return value, length, nil
}

// parseAckFrame 读出对端的确认。区间按包号从大到小排列，帧体是
// largest、延迟（微秒）、除首个区间外的区间数、首个区间的长度，
// 之后每个区间是它与前一个区间之间空出的包数减一、区间长度减一。
func parseAckFrame(body []byte) (ack, error) {
	largest, offset, err := parseVarint(body)
	if err != nil {
		return ack{}, err
	}
	delay, n, err := parseVarint(body[offset:])
	if err != nil {
		return ack{}, err
	}
	offset += n
	if delay > uint64(ackDelayLimit/time.Microsecond) {
		// 延迟只是给 RTT 采样用的提示，取值再离谱也不该让整条连接作废：
		// 夹到上限后交给采样器自己再夹一次。
		delay = uint64(ackDelayLimit / time.Microsecond)
	}
	count, n, err := parseVarint(body[offset:])
	if err != nil {
		return ack{}, err
	}
	offset += n
	if count >= maxAckRanges {
		return ack{}, E.New("acknowledgement of ", count+1, " ranges")
	}
	first, n, err := parseVarint(body[offset:])
	if err != nil {
		return ack{}, err
	}
	offset += n
	if first == 0 || first-1 > largest {
		return ack{}, E.New("first acknowledged range of ", first, " packets below ", largest)
	}
	var result ack
	result.largest = largest
	result.delay = time.Duration(delay) * time.Microsecond
	result.count = int(count) + 1
	result.ranges[0] = pnRange{start: largest - (first - 1), end: largest}
	for index := 1; index < result.count; index++ {
		gap, n, err := parseVarint(body[offset:])
		if err != nil {
			return ack{}, err
		}
		offset += n
		size, n, err := parseVarint(body[offset:])
		if err != nil {
			return ack{}, err
		}
		offset += n
		previous := result.ranges[index-1]
		if gap+2 > previous.start {
			return ack{}, E.New("acknowledged range ", index, " is below the first packet")
		}
		end := previous.start - gap - 2
		if size > end {
			return ack{}, E.New("acknowledged range ", index, " of ", size+1, " packets ends below the first packet")
		}
		result.ranges[index] = pnRange{start: end - size, end: end}
	}
	return result, nil
}

// appendTo 是 parseAckFrame 的逆运算：典型的一帧只有二三十字节，
// 区间再多也是每个区间两个变长整数。至少要有一个区间，区间按包号从大到小排列且互不相邻。
func (a ack) appendTo(dst []byte) []byte {
	start := len(dst)
	dst = append(dst, frameTypeAck, 0, 0)
	dst = appendVarint(dst, a.largest)
	dst = appendVarint(dst, uint64(min(max(a.delay, 0), maxAckDelay)/time.Microsecond))
	dst = appendVarint(dst, uint64(a.count-1))
	dst = appendVarint(dst, a.ranges[0].end-a.ranges[0].start+1)
	for index := 1; index < a.count; index++ {
		previous, current := a.ranges[index-1], a.ranges[index]
		dst = appendVarint(dst, previous.start-current.end-2)
		dst = appendVarint(dst, current.end-current.start)
	}
	binary.BigEndian.PutUint16(dst[start+1:], uint16(len(dst)-start-frameHeaderLen))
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
	packed.delay = min(max(now.Sub(s.largestAt), 0), maxAckDelay)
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

// delayedAckFor 是 RTT 为 smoothed 的连接会等多久才回确认。
func delayedAckFor(smoothed time.Duration) time.Duration {
	if smoothed <= 0 {
		return maxAckDelay
	}
	return min(maxAckDelay, max(minAckDelay, smoothed/8))
}

// lossDelay 是判丢的时间阈值：一个包发出这么久还没被确认就算丢了。
// 补偿项按上限算：确认可能被对端攒到 maxAckDelay 才发，等不到它的包不能算丢——
// 按实际等待时间补偿会把抖动链路上一批还在路上的包判成丢失，白白重传。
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
