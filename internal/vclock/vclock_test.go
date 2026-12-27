package vclock

import (
	"testing"
	"time"
)

func TestAdvanceFiresTimersInOrder(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clock := New(start)
	var fired []string
	clock.AfterFunc(30*time.Millisecond, func() { fired = append(fired, "c") })
	clock.AfterFunc(10*time.Millisecond, func() { fired = append(fired, "a") })
	clock.AfterFunc(20*time.Millisecond, func() { fired = append(fired, "b") })
	clock.Advance(25 * time.Millisecond)
	if got := clock.Now(); !got.Equal(start.Add(25 * time.Millisecond)) {
		t.Fatalf("clock at %v", got)
	}
	if len(fired) != 2 || fired[0] != "a" || fired[1] != "b" {
		t.Fatalf("fired %v", fired)
	}
	if pending := clock.Pending(); pending != 1 {
		t.Fatalf("%d timers pending", pending)
	}
	clock.Advance(time.Second)
	if len(fired) != 3 || fired[2] != "c" {
		t.Fatalf("fired %v", fired)
	}
	if pending := clock.Pending(); pending != 0 {
		t.Fatalf("%d timers pending", pending)
	}
}

func TestStopAndReset(t *testing.T) {
	clock := New(time.Unix(0, 0))
	var stamp time.Time
	timer := clock.AfterFunc(time.Second, func() { stamp = clock.Now() })
	if !timer.Stop() {
		t.Fatal("stop reported an unarmed timer")
	}
	if timer.Stop() {
		t.Fatal("stop reported an armed timer")
	}
	clock.Advance(2 * time.Second)
	if !stamp.IsZero() {
		t.Fatal("a stopped timer fired")
	}
	timer.Reset(time.Second)
	if !timer.Deadline().Equal(clock.Now().Add(time.Second)) {
		t.Fatalf("deadline %v", timer.Deadline())
	}
	clock.Advance(time.Second)
	if !stamp.Equal(time.Unix(3, 0)) {
		t.Fatalf("timer fired at %v", stamp)
	}
}

func TestCallbackCanArmTimers(t *testing.T) {
	clock := New(time.Unix(0, 0))
	var fired []time.Time
	clock.AfterFunc(time.Second, func() {
		fired = append(fired, clock.Now())
		clock.AfterFunc(time.Second, func() {
			fired = append(fired, clock.Now())
		})
	})
	clock.Advance(5 * time.Second)
	if len(fired) != 2 || !fired[0].Equal(time.Unix(1, 0)) || !fired[1].Equal(time.Unix(2, 0)) {
		t.Fatalf("fired %v", fired)
	}
	if got := clock.Now(); !got.Equal(time.Unix(5, 0)) {
		t.Fatalf("clock at %v", got)
	}
}

func TestAfterDeliversTime(t *testing.T) {
	clock := New(time.Unix(0, 0))
	ch := clock.After(1500 * time.Millisecond)
	select {
	case at := <-ch:
		t.Fatalf("delivered early at %v", at)
	default:
	}
	clock.Advance(2 * time.Second)
	select {
	case at := <-ch:
		if !at.Equal(time.Unix(1, 0).Add(500 * time.Millisecond)) {
			t.Fatalf("delivered %v", at)
		}
	default:
		t.Fatal("nothing delivered")
	}
}
