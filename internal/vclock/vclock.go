// Package vclock provides a deterministic virtual clock for tests.
//
// Timers only fire when the test advances the clock, so retransmission,
// acknowledgement delay and timeout logic can be exercised without sleeping
// and without depending on scheduler timing. The protocol code only has to
// take a time source instead of calling time.Now directly.
package vclock

import (
	"container/heap"
	"sync"
	"time"
)

type Clock struct {
	mu     sync.Mutex
	now    time.Time
	timers timerHeap
	seq    uint64
}

func New(start time.Time) *Clock {
	return &Clock{now: start}
}

func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *Clock) AfterFunc(d time.Duration, f func()) *Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	timer := &Timer{clock: c, f: f}
	c.insertLocked(timer, d)
	return timer
}

func (c *Clock) After(d time.Duration) <-chan time.Time {
	ch := make(chan time.Time, 1)
	c.AfterFunc(d, func() {
		ch <- c.Now()
	})
	return ch
}

func (c *Clock) Pending() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.timers)
}

func (c *Clock) Advance(d time.Duration) {
	if d < 0 {
		d = 0
	}
	c.mu.Lock()
	target := c.now.Add(d)
	c.mu.Unlock()
	for {
		c.mu.Lock()
		if len(c.timers) == 0 || c.timers[0].at.After(target) {
			c.now = target
			c.mu.Unlock()
			return
		}
		timer := heap.Pop(&c.timers).(*Timer)
		timer.armed = false
		c.now = timer.at
		callback := timer.f
		c.mu.Unlock()
		if callback != nil {
			callback()
		}
	}
}

func (c *Clock) insertLocked(timer *Timer, d time.Duration) {
	if d < 0 {
		d = 0
	}
	c.seq++
	timer.seq = c.seq
	timer.at = c.now.Add(d)
	timer.armed = true
	heap.Push(&c.timers, timer)
}

type Timer struct {
	clock *Clock
	at    time.Time
	seq   uint64
	f     func()
	armed bool
	index int
}

func (t *Timer) Stop() bool {
	t.clock.mu.Lock()
	defer t.clock.mu.Unlock()
	if !t.armed {
		return false
	}
	heap.Remove(&t.clock.timers, t.index)
	t.armed = false
	return true
}

func (t *Timer) Reset(d time.Duration) {
	t.clock.mu.Lock()
	defer t.clock.mu.Unlock()
	if t.armed {
		heap.Remove(&t.clock.timers, t.index)
		t.armed = false
	}
	t.clock.insertLocked(t, d)
}

func (t *Timer) Deadline() time.Time {
	t.clock.mu.Lock()
	defer t.clock.mu.Unlock()
	if !t.armed {
		return time.Time{}
	}
	return t.at
}

type timerHeap []*Timer

func (h timerHeap) Len() int { return len(h) }

func (h timerHeap) Less(i, j int) bool {
	if h[i].at.Equal(h[j].at) {
		return h[i].seq < h[j].seq
	}
	return h[i].at.Before(h[j].at)
}

func (h timerHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index = i
	h[j].index = j
}

func (h *timerHeap) Push(value any) {
	timer := value.(*Timer)
	timer.index = len(*h)
	*h = append(*h, timer)
}

func (h *timerHeap) Pop() any {
	old := *h
	last := len(old) - 1
	timer := old[last]
	old[last] = nil
	*h = old[:last]
	return timer
}
