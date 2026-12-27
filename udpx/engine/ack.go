package engine

import (
	"time"

	"github.com/sagernet/sing-quic/udpx/wire"
)

const (
	receivedRangeLimit = 64
	ackThreshold       = 4
	minAckDelay        = 4 * time.Millisecond
	maxAckDelay        = 25 * time.Millisecond
	timerGranularity   = time.Millisecond
	initialRTT         = 333 * time.Millisecond
	outOfOrderAckDelay = 4 * time.Millisecond
)

type pnRange struct {
	start uint64
	end   uint64
	at    time.Time
}

type ackTracker struct {
	ranges    []pnRange
	lowest    uint64
	pending   bool
	elicited  int
	largestAt time.Time
	ackAt     time.Time
	scratch   []byte
}

func delayedAckFor(smoothed time.Duration) time.Duration {
	if smoothed <= 0 {
		return maxAckDelay
	}
	return min(maxAckDelay, max(minAckDelay, smoothed/8))
}

func (t *ackTracker) acceptable(pn uint64) bool {
	if pn < t.lowest {
		return false
	}
	return !t.contains(pn)
}

func (t *ackTracker) contains(pn uint64) bool {
	for _, current := range t.ranges {
		if pn < current.start {
			continue
		}
		return pn <= current.end
	}
	return false
}

func (t *ackTracker) addRange(pn uint64, now time.Time) {
	index := 0
	for index < len(t.ranges) && t.ranges[index].start > pn {
		index++
	}
	t.ranges = append(t.ranges, pnRange{})
	copy(t.ranges[index+1:], t.ranges[index:])
	t.ranges[index] = pnRange{start: pn, end: pn, at: now}
	t.merge()
}

func (t *ackTracker) merge() {
	if len(t.ranges) == 0 {
		return
	}
	kept := t.ranges[:1]
	for _, current := range t.ranges[1:] {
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
	t.ranges = kept
	if len(t.ranges) > receivedRangeLimit {
		t.lowest = t.ranges[receivedRangeLimit].end + 1
		t.ranges = t.ranges[:receivedRangeLimit]
	}
}

func (t *ackTracker) expire(now time.Time, lifetime time.Duration) {
	kept := t.ranges[:0]
	for index, current := range t.ranges {
		if index > 0 && now.Sub(current.at) > lifetime {
			if current.end+1 > t.lowest {
				t.lowest = current.end + 1
			}
			continue
		}
		kept = append(kept, current)
	}
	for index := len(kept); index < len(t.ranges); index++ {
		t.ranges[index] = pnRange{}
	}
	t.ranges = kept
}

func (t *ackTracker) largest() (uint64, bool) {
	if len(t.ranges) == 0 {
		return 0, false
	}
	return t.ranges[0].end, true
}

func (t *ackTracker) accept(pn uint64, now time.Time) (outOfOrder bool) {
	previousLargest, hadLargest := t.largest()
	outOfOrder = hadLargest && pn < previousLargest
	t.addRange(pn, now)
	if !hadLargest || pn > previousLargest {
		t.largestAt = now
	}
	return outOfOrder
}

func (t *ackTracker) noteAckEliciting(outOfOrder bool, now time.Time, delay time.Duration) {
	if delay <= 0 {
		delay = maxAckDelay
	}
	if !t.pending {
		t.pending = true
		t.elicited = 0
		t.ackAt = now.Add(delay)
	}
	t.elicited++
	if outOfOrder {
		deadline := now.Add(outOfOrderAckDelay)
		if t.ackAt.IsZero() || deadline.Before(t.ackAt) {
			t.ackAt = deadline
		}
	} else if t.elicited >= ackThreshold {
		if t.ackAt.IsZero() || now.Before(t.ackAt) {
			t.ackAt = now
		}
	} else if t.ackAt.IsZero() || t.ackAt.After(now.Add(delay)) {
		t.ackAt = now.Add(delay)
	}
}

func (t *ackTracker) ackDue(now time.Time) bool {
	if !t.pending || len(t.ranges) == 0 {
		return false
	}
	return !now.Before(t.ackAt)
}

func (t *ackTracker) nextDeadline() time.Time {
	if !t.pending || len(t.ranges) == 0 {
		return time.Time{}
	}
	return t.ackAt
}

func (t *ackTracker) buildAck(now time.Time, lifetime time.Duration) ([]byte, bool) {
	t.expire(now, lifetime)
	if !t.pending || len(t.ranges) == 0 {
		t.pending = false
		t.elicited = 0
		return nil, false
	}
	frame := wire.AckFrame{
		Largest: t.ranges[0].end,
		Delay:   uint64(min(max(now.Sub(t.largestAt), 0), maxAckDelay) / time.Microsecond),
		Count:   min(len(t.ranges), wire.MaxAckRanges),
	}
	for index := range frame.Count {
		frame.Ranges[index] = wire.PNRange{Start: t.ranges[index].start, End: t.ranges[index].end}
	}
	encoded, err := wire.AppendAck(t.scratch[:0], &frame)
	if err != nil {
		t.pending = false
		t.elicited = 0
		return nil, false
	}
	t.scratch = encoded[:0]
	t.pending = false
	t.elicited = 0
	return encoded, true
}

func (t *ackTracker) requeueAck(now time.Time) {
	if len(t.ranges) == 0 {
		return
	}
	t.pending = true
	t.ackAt = now
}

func (t *ackTracker) clear() {
	t.ranges = t.ranges[:0]
	t.pending = false
	t.elicited = 0
	t.ackAt = time.Time{}
}
