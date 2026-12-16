package udpx

import (
	"encoding/binary"
	"math"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	receivedRangeLimit = 64

	maxAckRanges = receivedRangeLimit

	ackThreshold = 4

	minAckDelay = 4 * time.Millisecond

	maxAckDelay = 25 * time.Millisecond

	ackDelayLimit = math.MaxUint16 * time.Microsecond

	timerGranularity = time.Millisecond

	initialRTT = 333 * time.Millisecond

	maxRTTSampleFactor = 3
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

func delayedAckFor(smoothed time.Duration) time.Duration {
	if smoothed <= 0 {
		return maxAckDelay
	}
	return min(maxAckDelay, max(minAckDelay, smoothed/8))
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
