package faketcp

import (
	"net/netip"
	"testing"
	"time"
)

func TestRecvTrackerInOrder(t *testing.T) {
	t.Parallel()
	var tracker recvTracker
	tracker.reset(1000)
	if tracker.accept(1000, 100, false) {
		t.Fatal("first in-order segment must be delayed-acknowledged")
	}
	if tracker.next != 1100 {
		t.Fatalf("next sequence %d, want 1100", tracker.next)
	}
	if !tracker.accept(1100, 100, false) {
		t.Fatal("second segment must trigger an immediate ACK")
	}
	if tracker.next != 1200 {
		t.Fatalf("next sequence %d, want 1200", tracker.next)
	}
	if !tracker.accept(1000, 100, false) {
		t.Fatal("duplicate segment must trigger an immediate ACK")
	}
	if tracker.next != 1200 {
		t.Fatalf("duplicate moved next sequence to %d", tracker.next)
	}
}

func TestRecvTrackerOutOfOrder(t *testing.T) {
	t.Parallel()
	var tracker recvTracker
	tracker.reset(1000)
	if !tracker.accept(1100, 100, false) {
		t.Fatal("gap must trigger an immediate ACK")
	}
	if tracker.next != 1000 {
		t.Fatalf("gap moved next sequence to %d", tracker.next)
	}
	if tracker.accept(1000, 100, false) {
		t.Fatal("filling the gap must not look like a duplicate to the delayed ACK logic")
	}
	if tracker.next != 1200 {
		t.Fatalf("next sequence %d, want 1200 after filling the gap", tracker.next)
	}
	if len(tracker.ooo) != 0 {
		t.Fatalf("out-of-order ranges left %+v", tracker.ooo)
	}
}

func TestRecvTrackerPartialOverlap(t *testing.T) {
	t.Parallel()
	var tracker recvTracker
	tracker.reset(1000)
	if !tracker.accept(1050, 100, false) {
		t.Fatal("out-of-order segment must trigger an immediate ACK")
	}
	// overlaps the gap and the buffered range
	tracker.accept(990, 80, false)
	if tracker.next != 1150 {
		t.Fatalf("next sequence %d, want 1150", tracker.next)
	}
	if tracker.accept(995, 20, false) == false {
		t.Fatal("fully duplicate segment must trigger an immediate ACK")
	}
}

func TestRecvTrackerFINConsumesSequence(t *testing.T) {
	t.Parallel()
	var tracker recvTracker
	tracker.reset(1000)
	if tracker.accept(1000, 0, true) {
		t.Fatal("first FIN must not look like a duplicate")
	}
	if tracker.next != 1001 {
		t.Fatalf("FIN did not consume a sequence number: %d", tracker.next)
	}
	if !tracker.accept(1000, 0, true) {
		t.Fatal("duplicate FIN must trigger an immediate ACK")
	}
}

func TestRecvTrackerWrapAround(t *testing.T) {
	t.Parallel()
	var tracker recvTracker
	tracker.reset(0xfffffffe)
	if tracker.accept(0xfffffffe, 10, false) {
		t.Fatal("first in-order wrapped segment must be delayed-acknowledged")
	}
	if tracker.next != 8 {
		t.Fatalf("wrapped next sequence %d, want 8", tracker.next)
	}
	if !tracker.accept(0xffffff00, 10, false) {
		t.Fatal("stale segment must trigger an immediate ACK")
	}
	if tracker.next != 8 {
		t.Fatalf("stale segment moved next sequence to %d", tracker.next)
	}
}

func TestSendTrackerAckAndFastRetransmit(t *testing.T) {
	t.Parallel()
	now := time.Now()
	var tracker sendTracker
	tracker.reset(1000)
	tracker.record(1000, tcpFlagACK|tcpFlagPSH, []byte("aaaaaaaaaa"), 10, now)
	tracker.record(1010, tcpFlagACK|tcpFlagPSH, []byte("bbbbbbbbbb"), 10, now)
	if got := tracker.deadline(); !got.Equal(now.Add(rtoInitial)) {
		t.Fatalf("deadline %v", got)
	}
	if tracker.ack(1000, now) {
		t.Fatal("first duplicate ACK must not retransmit")
	}
	if tracker.ack(1000, now) {
		t.Fatal("second duplicate ACK must not retransmit")
	}
	if !tracker.ack(1000, now) {
		t.Fatal("third duplicate ACK must fast retransmit")
	}
	segment, loaded := tracker.fastRetransmit(now)
	if !loaded || segment.seq != 1000 || string(segment.payload) != "aaaaaaaaaa" {
		t.Fatalf("fast retransmit returned %+v %v", segment, loaded)
	}
	if tracker.ack(1010, now) {
		t.Fatal("cumulative ACK must not fast retransmit")
	}
	if len(tracker.queue) != 1 || tracker.queue[0].seq != 1010 {
		t.Fatalf("acknowledged segment kept in queue: %+v", tracker.queue)
	}
	if tracker.ack(1020, now) && len(tracker.queue) != 0 {
		t.Fatalf("full ACK did not drain the queue: %+v", tracker.queue)
	}
	if tracker.ack(9999, now) {
		t.Fatal("ACK beyond the sent data must be ignored")
	}
}

func TestSendTrackerRTOBackoffAndAbandon(t *testing.T) {
	t.Parallel()
	now := time.Now()
	var tracker sendTracker
	tracker.reset(1000)
	tracker.record(1000, tcpFlagACK|tcpFlagPSH, []byte("data"), 4, now)
	for attempt := uint8(1); attempt <= maxRetransmits; attempt++ {
		segment, loaded, abandoned := tracker.due(now.Add(rtoMax))
		if abandoned || !loaded {
			t.Fatalf("attempt %d: loaded=%v abandoned=%v", attempt, loaded, abandoned)
		}
		if segment.retransmits != attempt {
			t.Fatalf("attempt %d: retransmits=%d", attempt, segment.retransmits)
		}
		now = now.Add(rtoMax)
	}
	if _, loaded, abandoned := tracker.due(now.Add(rtoMax)); !abandoned || loaded {
		t.Fatalf("exhausted segment was not abandoned: loaded=%v abandoned=%v", loaded, abandoned)
	}
	if len(tracker.queue) != 0 {
		t.Fatalf("abandoned segment kept in queue: %+v", tracker.queue)
	}
}

func TestSendTrackerBoundsUnackedQueue(t *testing.T) {
	t.Parallel()
	now := time.Now()
	var tracker sendTracker
	tracker.reset(0)
	payload := make([]byte, 1024)
	for index := range maxUnackedSegments + 8 {
		tracker.record(uint32(index*len(payload)), tcpFlagACK|tcpFlagPSH, payload, uint32(len(payload)), now)
	}
	if len(tracker.queue) > maxUnackedSegments {
		t.Fatalf("queue grew to %d segments", len(tracker.queue))
	}
	if tracker.bytes > maxUnackedBytes {
		t.Fatalf("queue grew to %d bytes", tracker.bytes)
	}
	if tracker.una == 0 {
		t.Fatal("trimmed segments did not advance the first unacknowledged sequence")
	}
}

func TestPayloadLimitFor(t *testing.T) {
	t.Parallel()
	v4 := netip.MustParseAddr("192.0.2.1")
	v6 := netip.MustParseAddr("2001:db8::1")
	for _, testCase := range []struct {
		addr      netip.Addr
		pathMTU   int
		peerMSS   uint16
		timestamp bool
		want      int
	}{
		{v4, 1500, 1360, true, 1348},
		{v4, 1500, 1460, true, 1448},
		{v4, 1400, 1460, true, 1348},
		{v4, 1500, 0, true, 524},
		{v6, 1500, 0, true, 1220 - tcpTimestampOptionLen},
		{v6, 1500, 1440, true, 1428},
		{v4, 1500, 1360, false, 1360},
	} {
		if got := payloadLimitFor(testCase.addr, testCase.pathMTU, testCase.peerMSS, testCase.timestamp); got != testCase.want {
			t.Fatalf("payloadLimitFor(%s, %d, %d, %v) = %d, want %d",
				testCase.addr, testCase.pathMTU, testCase.peerMSS, testCase.timestamp, got, testCase.want)
		}
	}
}

func TestFrameSplit(t *testing.T) {
	t.Parallel()
	first := []byte("first datagram")
	second := []byte("second datagram")
	merged := appendFrame(appendFrame(nil, first), second)
	frames, framed := splitFrames(merged)
	if !framed || len(frames) != 2 || string(frames[0]) != string(first) || string(frames[1]) != string(second) {
		t.Fatalf("splitFrames(%q) = %q %v", merged, frames, framed)
	}
	single, framed := splitFrames(appendFrame(nil, first))
	if !framed || len(single) != 1 || string(single[0]) != string(first) {
		t.Fatalf("single frame split %q %v", single, framed)
	}
	for _, raw := range [][]byte{[]byte("f"), []byte("first"), {0, 0}, {0, 1}, {0x10, 0x00, 1}} {
		if frames, framed := splitFrames(raw); framed {
			t.Fatalf("garbage %q parsed as frames %q", raw, frames)
		}
	}
}

func TestSendTrackerObservesRTT(t *testing.T) {
	t.Parallel()
	now := time.Now()
	var tracker sendTracker
	tracker.reset(1000)
	if tracker.rto != rtoInitial {
		t.Fatalf("initial RTO %v, want %v", tracker.rto, rtoInitial)
	}
	tracker.record(1000, tcpFlagACK|tcpFlagPSH, []byte("data"), 4, now)
	tracker.ack(1004, now.Add(100*time.Millisecond))
	if tracker.rto != 300*time.Millisecond {
		t.Fatalf("RTO after first sample %v, want 300ms", tracker.rto)
	}
	tracker.record(1004, tcpFlagACK|tcpFlagPSH, []byte("more"), 4, now)
	tracker.ack(1008, now.Add(200*time.Millisecond))
	if tracker.srtt != 112500*time.Microsecond {
		t.Fatalf("smoothed RTT %v, want 112.5ms", tracker.srtt)
	}
	if tracker.rto < rtoMin || tracker.rto > rtoMax {
		t.Fatalf("RTO %v outside [%v, %v]", tracker.rto, rtoMin, rtoMax)
	}
}
