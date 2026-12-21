package congestion

import (
	"testing"
	"time"
)

type idleSimulation struct {
	controller *bbrSender
	now        time.Time
	packet     PacketNumber
	sent       []AckedPacketInfo
	inFlight   ByteCount
}

func newIdleSimulation() *idleSimulation {
	controller := newBbrSender(testDatagramSize, initialCongestionWindowPackets)
	controller.SetMinRTTProvider(fixedRTT(testRoundTrip))
	return &idleSimulation{controller: controller, now: time.Unix(0, 0)}
}

func (s *idleSimulation) send(count int, size ByteCount) {
	s.sent = s.sent[:0]
	for index := 0; index < count; index++ {
		sentAt := s.now
		s.packet++
		state := s.controller.OnPacketSent(sentAt, s.inFlight, s.packet, size)
		s.inFlight += size
		s.sent = append(s.sent, AckedPacketInfo{
			SendState:    state,
			TimeSent:     sentAt,
			BytesAcked:   size,
			PacketNumber: s.packet,
		})
	}
}

func (s *idleSimulation) acknowledge() {
	priorInFlight := s.inFlight
	s.now = s.now.Add(testRoundTrip)
	s.controller.OnCongestionEvent(priorInFlight, s.now, s.sent, nil)
	s.inFlight = 0
	s.sent = s.sent[:0]
}

func TestBbrBandwidthSurvivesIdle(t *testing.T) {
	simulation := newIdleSimulation()
	for round := 0; round < 40; round++ {
		simulation.send(int(simulation.controller.GetCongestionWindow()/testDatagramSize), testDatagramSize)
		simulation.acknowledge()
	}
	burstBandwidth := simulation.controller.bandwidthEstimate()
	burstWindow := simulation.controller.GetCongestionWindow()
	for round := 0; round < 20; round++ {
		simulation.controller.OnAppLimited()
		simulation.send(1, 100)
		simulation.acknowledge()
	}
	idleBandwidth := simulation.controller.bandwidthEstimate()
	idleWindow := simulation.controller.GetCongestionWindow()
	if idleBandwidth < burstBandwidth*3/4 {
		t.Fatalf("bandwidth estimate of %d after twenty idle round trips, down from %d", idleBandwidth, burstBandwidth)
	}
	if idleWindow < burstWindow*3/4 {
		t.Fatalf("window of %d after twenty idle round trips, down from %d", idleWindow, burstWindow)
	}
}

func TestBbrTransferAfterIdleIsMeasured(t *testing.T) {
	simulation := newIdleSimulation()
	for round := 0; round < 40; round++ {
		simulation.send(int(simulation.controller.GetCongestionWindow()/testDatagramSize), testDatagramSize)
		simulation.acknowledge()
	}
	burstBandwidth := simulation.controller.bandwidthEstimate()
	for round := 0; round < 20; round++ {
		simulation.controller.OnAppLimited()
		simulation.send(1, 100)
		simulation.acknowledge()
	}
	for round := 0; round < 40; round++ {
		simulation.send(int(simulation.controller.GetCongestionWindow()/testDatagramSize), testDatagramSize)
		simulation.acknowledge()
	}
	if measured := simulation.controller.bandwidthEstimate(); measured < burstBandwidth {
		t.Fatalf("bandwidth estimate of %d after the transfer resumed, down from %d", measured, burstBandwidth)
	}
}

func TestBbrStartupEndsWhenTheApplicationStops(t *testing.T) {
	simulation := newIdleSimulation()
	simulation.send(32, testDatagramSize)
	simulation.acknowledge()
	if mode := simulation.controller.mode; mode != bbrModeStartup {
		t.Fatalf("mode %s after the first round", mode)
	}
	for round := 0; round < 20; round++ {
		simulation.controller.OnAppLimited()
		simulation.send(1, testDatagramSize)
		simulation.acknowledge()
	}
	if mode := simulation.controller.mode; mode == bbrModeStartup {
		t.Fatal("still in startup after twenty rounds the application did not fill")
	}
}

func TestBbrLeavesProbeRttWithoutAcknowledgements(t *testing.T) {
	simulation := newIdleSimulation()
	for round := 0; round < 40; round++ {
		simulation.send(int(simulation.controller.GetCongestionWindow()/testDatagramSize), testDatagramSize)
		simulation.acknowledge()
	}
	for elapsed := time.Duration(0); simulation.controller.mode != bbrModeProbeRtt && elapsed <= minRttExpiry+2*testRoundTrip; elapsed += testRoundTrip {
		simulation.send(1, testDatagramSize)
		simulation.acknowledge()
	}
	if mode := simulation.controller.mode; mode != bbrModeProbeRtt {
		t.Fatalf("mode %s after the minimum rtt expired", mode)
	}
	stableWindow := simulation.controller.congestionWindow
	if window := simulation.controller.GetCongestionWindow(); window != simulation.controller.minCongestionWindow {
		t.Fatalf("window of %d while probing the minimum rtt", window)
	}
	for elapsed := time.Duration(0); elapsed <= probeRttMaxStay+probeRttTime; elapsed += 100 * time.Millisecond {
		simulation.now = simulation.now.Add(100 * time.Millisecond)
		simulation.controller.OnTimePassed(simulation.now)
	}
	if mode := simulation.controller.mode; mode == bbrModeProbeRtt {
		t.Fatal("still probing the minimum rtt ten rounds later")
	}
	if window := simulation.controller.GetCongestionWindow(); window != stableWindow {
		t.Fatalf("window of %d after leaving probe rtt, expected %d", window, stableWindow)
	}
}

func TestBbrProbeRttWakesForItsDeadline(t *testing.T) {
	simulation := newIdleSimulation()
	if deadline := simulation.controller.NextDeadline(); !deadline.IsZero() {
		t.Fatalf("a deadline of %v before probe rtt", deadline)
	}
	simulation.send(100, testDatagramSize)
	settle := func(count int) {
		acked := simulation.sent[:count]
		simulation.now = simulation.now.Add(testRoundTrip)
		simulation.controller.OnCongestionEvent(simulation.inFlight, simulation.now, acked, nil)
		simulation.inFlight -= ByteCount(count) * testDatagramSize
		simulation.sent = simulation.sent[count:]
	}
	settle(1)
	simulation.now = simulation.now.Add(minRttExpiry + time.Second)
	settle(1)
	controller := simulation.controller
	if controller.mode != bbrModeProbeRtt {
		t.Fatalf("mode %s after the minimum rtt expired", controller.mode)
	}
	deadline := controller.NextDeadline()
	if want := controller.enteredProbeRttAt.Add(probeRttMaxStay); !deadline.Equal(want) {
		t.Fatalf("probe rtt wakes at %v, expected %v", deadline, want)
	}
	controller.OnTimePassed(deadline)
	if controller.mode != bbrModeProbeRtt {
		t.Fatal("probe rtt ended before its exit delay")
	}
	next := controller.NextDeadline()
	if want := deadline.Add(probeRttTime); !next.Equal(want) {
		t.Fatalf("probe rtt wakes at %v, expected %v", next, want)
	}
	controller.OnTimePassed(next)
	if controller.mode == bbrModeProbeRtt {
		t.Fatal("still probing the minimum rtt after the deadline")
	}
	if deadline := controller.NextDeadline(); !deadline.IsZero() {
		t.Fatalf("a deadline of %v after probe rtt", deadline)
	}
}

func TestBbrSkipsProbeRttOnResumingAfterIdle(t *testing.T) {
	simulation := newIdleSimulation()
	for round := 0; round < 40; round++ {
		simulation.send(int(simulation.controller.GetCongestionWindow()/testDatagramSize), testDatagramSize)
		simulation.acknowledge()
	}
	simulation.now = simulation.now.Add(minRttExpiry + time.Second)
	simulation.send(8, testDatagramSize)
	simulation.acknowledge()
	if mode := simulation.controller.mode; mode == bbrModeProbeRtt {
		t.Fatal("probe_rtt entered on the first round after an idle period")
	}
	for round := 0; round < 240 && simulation.controller.mode != bbrModeProbeRtt; round++ {
		simulation.send(8, testDatagramSize)
		simulation.acknowledge()
	}
	if mode := simulation.controller.mode; mode != bbrModeProbeRtt {
		t.Fatalf("mode %s once traffic resumed", mode)
	}
}
