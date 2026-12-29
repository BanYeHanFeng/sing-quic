package engine

import (
	"bytes"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/udpx/handshake"
	"github.com/sagernet/sing-quic/udpx/udpio"
	"github.com/sagernet/sing-quic/udpx/wire"
)

type recoveryUnit struct {
	conn    *Conn
	socket  *mockPacketConn
	decrypt *wire.Cipher
}

func newRecoveryUnit(t *testing.T, deps Dependencies, config Config) *recoveryUnit {
	t.Helper()
	key := make([]byte, wire.KeyLen)
	for index := range key {
		key[index] = byte(index + 11)
	}
	sendCipher, err := wire.NewCipher(key, wire.SuiteChaCha20Poly1305)
	if err != nil {
		t.Fatal(err)
	}
	decrypt, err := wire.NewCipher(key, wire.SuiteChaCha20Poly1305)
	if err != nil {
		t.Fatal(err)
	}
	recvKey := make([]byte, wire.KeyLen)
	for index := range recvKey {
		recvKey[index] = byte(index + 23)
	}
	recvCipher, err := wire.NewCipher(recvKey, wire.SuiteChaCha20Poly1305)
	if err != nil {
		t.Fatal(err)
	}
	socket := newMockPacketConn(
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2100},
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 3100},
	)
	result := &handshake.Result{
		LocalID: wire.CID{Bytes: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}, Len: 8},
		PeerID:  wire.CID{Bytes: [8]byte{8, 7, 6, 5, 4, 3, 2, 1}, Len: 8},
		Send:    sendCipher,
		Recv:    recvCipher,
	}
	conn := newConn(buildPath(socket, socket.remoteAddr, initialPathGeneration, false), result, config, deps, true, nil)
	conn.handler = newTestHandler()
	return &recoveryUnit{conn: conn, socket: socket, decrypt: decrypt}
}

type decodedPacket struct {
	packetNumber uint64
	frames       []decodedFrame
}

type decodedFrame struct {
	frameType wire.FrameType
	stream    wire.StreamFrame
	ack       wire.AckFrame
	raw       []byte
}

func decodeOutputPackets(t *testing.T, unit *recoveryUnit, packets []udpio.Packet) []decodedPacket {
	t.Helper()
	var tracker wire.PacketNumberTracker
	decoded := make([]decodedPacket, 0, len(packets))
	for _, packet := range packets {
		header, headerLen, err := wire.ParseShortHeader(packet.Data)
		if err != nil {
			t.Fatalf("parse short header: %v", err)
		}
		packetNumber, err := tracker.Reconstruct(header.PacketNumber, header.PNLength)
		if err != nil {
			t.Fatalf("reconstruct packet number: %v", err)
		}
		payload, err := unit.decrypt.Open(nil, packet.Data[:headerLen], packetNumber, packet.Data[headerLen:])
		if err != nil {
			t.Fatalf("open packet %d: %v", packetNumber, err)
		}
		tracker.Update(packetNumber)
		entry := decodedPacket{packetNumber: packetNumber}
		decoder := wire.Decoder{}
		decoder.Reset(payload)
		for decoder.Next() {
			frame := decoder.Frame()
			item := decodedFrame{frameType: frame.Type, raw: append([]byte(nil), frame.Body...)}
			switch frame.Type {
			case wire.FrameTypeStream:
				parsed, err := wire.ParseStreamBody(frame.Body, frame.Flags&wire.FrameFlagStreamFin != 0)
				if err != nil {
					t.Fatalf("parse stream frame: %v", err)
				}
				item.stream = parsed
			case wire.FrameTypeAck:
				if err := wire.ParseAckBody(&item.ack, frame.Body); err != nil {
					t.Fatalf("parse ack frame: %v", err)
				}
			}
			entry.frames = append(entry.frames, item)
		}
		if err := decoder.Err(); err != nil {
			t.Fatalf("decode frames: %v", err)
		}
		decoded = append(decoded, entry)
	}
	return decoded
}

func sealStreamPackets(t *testing.T, unit *recoveryUnit, stream *Stream, now time.Time, limit int) ([]udpio.Packet, []sentMeta) {
	t.Helper()
	var packets []udpio.Packet
	var metas []sentMeta
	for len(packets) < limit {
		builder := newPacketBuilder(unit.conn, unit.conn.path.Load())
		builder.now = now
		builder.allowNewData = true
		if !stream.tryAppendStreamFrame(builder) {
			break
		}
		builder.sealCurrent()
		if len(builder.packets) == 0 {
			break
		}
		packets = append(packets, builder.packets...)
		metas = append(metas, builder.metas...)
	}
	return packets, metas
}

func ackFrameOf(largest uint64, ranges ...wire.PNRange) *wire.AckFrame {
	frame := &wire.AckFrame{Largest: largest, Count: 1}
	if len(ranges) == 0 {
		frame.Ranges[0] = wire.PNRange{Start: largest, End: largest}
		return frame
	}
	frame.Count = len(ranges)
	copy(frame.Ranges[:], ranges)
	return frame
}

func TestDelayedAckUsesSmoothedRTT(t *testing.T) {
	unit := newRecoveryUnit(t, Dependencies{}, Config{})
	c := unit.conn
	now := time.Unix(1700000000, 0)

	if got := c.delayedAck(); got != maxAckDelay {
		t.Fatalf("unsampled ack delay %v, want %v", got, maxAckDelay)
	}
	c.rtt.sampled = true
	for _, tc := range []struct {
		smoothed time.Duration
		want     time.Duration
	}{
		{400 * time.Millisecond, 25 * time.Millisecond},
		{40 * time.Millisecond, 5 * time.Millisecond},
		{16 * time.Millisecond, 4 * time.Millisecond},
		{4 * time.Millisecond, 4 * time.Millisecond},
	} {
		c.rtt.smoothed = tc.smoothed
		c.rx.clear()
		c.rx.accept(1, now)
		c.rx.noteAckEliciting(false, now, c.delayedAck())
		if got := c.rx.nextDeadline().Sub(now); got != tc.want {
			t.Fatalf("smoothed %v: ack delay %v, want %v", tc.smoothed, got, tc.want)
		}
	}

	c.rtt.smoothed = 100 * time.Millisecond
	c.rx.clear()
	c.rx.accept(10, now)
	for index := range ackThreshold - 1 {
		c.rx.accept(uint64(index+11), now)
		c.rx.noteAckEliciting(false, now, c.delayedAck())
		if c.rx.ackDue(now) {
			t.Fatalf("ack due after %d packets", index+1)
		}
	}
	c.rx.accept(100, now)
	c.rx.noteAckEliciting(false, now, c.delayedAck())
	if !c.rx.ackDue(now) {
		t.Fatal("ack threshold did not trigger an immediate ack")
	}

	c.rx.clear()
	c.rx.accept(5, now)
	c.rx.accept(3, now)
	c.rx.noteAckEliciting(true, now, c.delayedAck())
	if c.rx.ackDue(now) {
		t.Fatal("out of order packet triggered an uncoalesced ack")
	}
	if !c.rx.ackDue(now.Add(outOfOrderAckDelay)) {
		t.Fatal("out of order packet did not schedule an ack")
	}
	c.rx.accept(4, now.Add(time.Millisecond))
	c.rx.noteAckEliciting(true, now.Add(time.Millisecond), c.delayedAck())
	encoded, ok := c.rx.buildAck(now.Add(outOfOrderAckDelay), c.ackRangeLifetime())
	if !ok {
		t.Fatal("coalesced ack was not built")
	}
	parsed := decodeAckFrame(t, encoded)
	if parsed.Count != 1 || parsed.Ranges[0] != (wire.PNRange{Start: 3, End: 5}) {
		t.Fatalf("reordered burst ack ranges %+v", parsed.Ranges[:parsed.Count])
	}
}

func TestAckEncodingAndRangeLifetime(t *testing.T) {
	unit := newRecoveryUnit(t, Dependencies{}, Config{})
	c := unit.conn
	now := time.Unix(1700000000, 0)
	c.rx.noteAckEliciting(false, now, c.delayedAck())
	c.rx.accept(10, now)
	c.rx.accept(8, now.Add(time.Millisecond))
	c.rx.accept(9, now.Add(2*time.Millisecond))
	c.rx.accept(5, now.Add(3*time.Millisecond))
	c.rx.accept(6, now.Add(4*time.Millisecond))
	later := now.Add(12 * time.Millisecond)
	encoded, ok := c.rx.buildAck(later, c.ackRangeLifetime())
	if !ok {
		t.Fatal("ack was not built")
	}
	parsed := decodeAckFrame(t, encoded)
	if parsed.Largest != 10 || parsed.Delay != 12000 {
		t.Fatalf("ack largest=%d delay=%d", parsed.Largest, parsed.Delay)
	}
	if parsed.Count != 2 {
		t.Fatalf("ack ranges %d, want 2", parsed.Count)
	}
	if parsed.Ranges[0] != (wire.PNRange{Start: 8, End: 10}) || parsed.Ranges[1] != (wire.PNRange{Start: 5, End: 6}) {
		t.Fatalf("unexpected ack ranges %+v", parsed.Ranges[:parsed.Count])
	}

	c.rtt.sampled = true
	c.rtt.smoothed = 20 * time.Millisecond
	c.rtt.rttvar = 5 * time.Millisecond
	wantLifetime := max(3*c.rtt.pto(), lossDelay(c.rtt))
	if got := c.ackRangeLifetime(); got != wantLifetime {
		t.Fatalf("ack range lifetime %v, want %v", got, wantLifetime)
	}
	c.rx.clear()
	c.rx.accept(1, now)
	c.rx.accept(5, now.Add(time.Second))
	c.rx.noteAckEliciting(false, now.Add(time.Second), c.delayedAck())
	old := now.Add(time.Second + wantLifetime + time.Millisecond)
	encoded, ok = c.rx.buildAck(old, c.ackRangeLifetime())
	if !ok {
		t.Fatal("ack was not built after range expiry")
	}
	parsed = decodeAckFrame(t, encoded)
	if parsed.Count != 1 || parsed.Largest != 5 {
		t.Fatalf("expired range kept: largest=%d count=%d", parsed.Largest, parsed.Count)
	}
	if c.rx.acceptable(1) {
		t.Fatal("expired packet number is still acceptable")
	}
}

func decodeAckFrame(t *testing.T, encoded []byte) wire.AckFrame {
	t.Helper()
	decoder := wire.Decoder{}
	decoder.Reset(encoded)
	if !decoder.Next() {
		t.Fatal("no frame in ack payload")
	}
	frame := decoder.Frame()
	if frame.Type != wire.FrameTypeAck {
		t.Fatalf("frame type %d, want ack", frame.Type)
	}
	var parsed wire.AckFrame
	if err := wire.ParseAckBody(&parsed, frame.Body); err != nil {
		t.Fatalf("parse ack: %v", err)
	}
	return parsed
}

func TestRTTSampling(t *testing.T) {
	var estimator rttEstimator
	if got := estimator.pto(); got != initialRTT+maxAckDelay {
		t.Fatalf("unsampled pto %v", got)
	}
	estimator.sample(120*time.Millisecond, 10*time.Millisecond)
	if !estimator.sampled || estimator.smoothed != 120*time.Millisecond || estimator.min != 120*time.Millisecond {
		t.Fatalf("first sample did not initialize: %+v", estimator)
	}
	if estimator.rttvar != 60*time.Millisecond {
		t.Fatalf("first rttvar %v", estimator.rttvar)
	}
	estimator.sample(100*time.Millisecond, 0)
	if estimator.min != 100*time.Millisecond {
		t.Fatalf("min rtt %v", estimator.min)
	}
	if estimator.smoothed != (7*120*time.Millisecond+100*time.Millisecond)/8 {
		t.Fatalf("smoothed rtt %v", estimator.smoothed)
	}
	before := estimator.smoothed
	estimator.sample(105*time.Millisecond, 20*time.Millisecond)
	if estimator.latest != 105*time.Millisecond {
		t.Fatalf("ack delay subtracted below min rtt: latest %v", estimator.latest)
	}
	estimator.sample(300*time.Millisecond, 20*time.Millisecond)
	if estimator.latest != 280*time.Millisecond {
		t.Fatalf("ack delay not subtracted: latest %v", estimator.latest)
	}
	smoothed := estimator.smoothed
	estimator.sample(10*time.Second, 0)
	if estimator.latest > maxRTTSampleFactor*smoothed {
		t.Fatalf("sample not capped: latest %v smoothed %v", estimator.latest, smoothed)
	}
	smoothed = estimator.smoothed
	estimator.sample(2*time.Second, 100*time.Millisecond)
	if estimator.latest != maxRTTSampleFactor*smoothed {
		t.Fatalf("large sample not capped: latest %v smoothed %v", estimator.latest, smoothed)
	}
	smoothed = estimator.smoothed
	estimator.sample(smoothed+50*time.Millisecond, 100*time.Millisecond)
	if estimator.latest != smoothed+maxAckDelay {
		t.Fatalf("ack delay not capped to maxAckDelay: latest %v smoothed %v", estimator.latest, smoothed)
	}
	if estimator.rto() != estimator.smoothed+max(4*estimator.rttvar, timerGranularity) {
		t.Fatalf("rto %v", estimator.rto())
	}
	_ = before
}

func TestPeerAckSamplesRTTAndClearsProbes(t *testing.T) {
	unit := newRecoveryUnit(t, Dependencies{}, Config{})
	c := unit.conn
	now := time.Unix(1700000000, 0)
	c.trackSentPacket(sentMeta{packetNumber: 0, size: 100, ackEliciting: true}, now)
	c.probes = 3
	c.probeSince = now.Add(-time.Second)
	ack := ackFrameOf(0)
	c.handlePeerAck(ack, now.Add(50*time.Millisecond))
	if !c.rtt.sampled || c.rtt.smoothed != 50*time.Millisecond {
		t.Fatalf("first rtt sample not applied: %+v", c.rtt)
	}
	c.trackSentPacket(sentMeta{packetNumber: 1, size: 100, ackEliciting: true}, now.Add(40*time.Millisecond))
	ack = ackFrameOf(1)
	ack.Delay = uint64((10 * time.Millisecond) / time.Microsecond)
	c.handlePeerAck(ack, now.Add(110*time.Millisecond))
	if c.rtt.latest != 60*time.Millisecond {
		t.Fatalf("ack delay not removed from the sample: %+v", c.rtt)
	}
	if c.probes != 0 || !c.probeSince.IsZero() {
		t.Fatalf("probes not reset: %d %v", c.probes, c.probeSince)
	}
	if c.inFlight.len() != 0 || c.statsBytesInFlight.Load() != 0 {
		t.Fatalf("packet still in flight: %d", c.inFlight.len())
	}
	before := c.rtt.smoothed
	c.trackSentPacket(sentMeta{packetNumber: 2, size: 100, ackEliciting: true}, now.Add(200*time.Millisecond))
	ack = ackFrameOf(2)
	ack.Delay = uint64(time.Second / time.Microsecond)
	c.handlePeerAck(ack, now.Add(300*time.Millisecond))
	if c.rtt.latest != 75*time.Millisecond {
		t.Fatalf("ack delay was not truncated: latest %v smoothed %v", c.rtt.latest, before)
	}
}

func TestLossDetectionThresholds(t *testing.T) {
	unit := newRecoveryUnit(t, Dependencies{}, Config{})
	c := unit.conn
	now := time.Unix(1700000000, 0)
	c.rtt.sampled = true
	c.rtt.smoothed = 20 * time.Millisecond
	c.rtt.rttvar = 5 * time.Millisecond
	for packetNumber := range 4 {
		c.trackSentPacket(sentMeta{packetNumber: uint64(packetNumber), size: 100, ackEliciting: true}, now)
	}
	c.handlePeerAck(ackFrameOf(3), now.Add(5*time.Millisecond))
	if c.statsPacketsLost.Load() != 1 {
		t.Fatalf("packet threshold lost %d packets, want 1", c.statsPacketsLost.Load())
	}
	if c.inFlight.len() != 2 {
		t.Fatalf("in flight %d, want 2 (pn 1,2)", c.inFlight.len())
	}
	for _, packet := range c.inFlight.packets {
		if packet.packetNumber == 0 {
			t.Fatal("pn 0 was not declared lost")
		}
	}

	later := now.Add(5*time.Millisecond + lossDelay(c.rtt))
	c.handlePeerAck(ackFrameOf(3), later)
	if c.inFlight.len() != 0 {
		t.Fatalf("time threshold lost %d packets", 2-c.inFlight.len())
	}

	unit = newRecoveryUnit(t, Dependencies{}, Config{})
	c = unit.conn
	c.rtt.sampled = true
	c.rtt.smoothed = 20 * time.Millisecond
	c.rtt.rttvar = 5 * time.Millisecond
	c.trackSentPacket(sentMeta{packetNumber: 5, size: 100, ackEliciting: true}, now)
	c.handlePeerAck(ackFrameOf(4), now.Add(10*time.Second))
	if c.inFlight.len() != 1 || c.statsPacketsLost.Load() != 0 {
		t.Fatalf("packet at largestAcked was declared lost: inFlight=%d lost=%d", c.inFlight.len(), c.statsPacketsLost.Load())
	}
}

func TestReorderThresholdAdaptsAndDecays(t *testing.T) {
	unit := newRecoveryUnit(t, Dependencies{}, Config{})
	c := unit.conn
	now := time.Unix(1700000000, 0)
	c.rtt.sampled = true
	c.rtt.smoothed = 20 * time.Millisecond
	c.rtt.rttvar = 5 * time.Millisecond
	if got := c.reorderThreshold(); got != packetThreshold {
		t.Fatalf("initial threshold %d", got)
	}
	for packetNumber := range 6 {
		c.trackSentPacket(sentMeta{packetNumber: uint64(packetNumber), size: 100, ackEliciting: true}, now)
	}
	c.handlePeerAck(ackFrameOf(5), now.Add(time.Millisecond))
	if c.statsPacketsLost.Load() != 3 {
		t.Fatalf("expected losses before spurious ack: %d", c.statsPacketsLost.Load())
	}
	late := now.Add(2 * time.Millisecond)
	c.handlePeerAck(ackFrameOf(5, wire.PNRange{Start: 5, End: 5}, wire.PNRange{Start: 0, End: 0}), late)
	if c.statsSpuriousLosses.Load() != 1 {
		t.Fatalf("spurious losses %d, want 1", c.statsSpuriousLosses.Load())
	}
	if c.reorderShift != 1 || c.reorderThreshold() != packetThreshold*2 {
		t.Fatalf("threshold not enlarged: shift=%d threshold=%d", c.reorderShift, c.reorderThreshold())
	}
	decayAt := late.Add(max(reorderDecayRounds*c.rtt.smoothed, reorderDecayFloor))
	c.reorderDecay(decayAt)
	if c.reorderShift != 0 || c.reorderThreshold() != packetThreshold {
		t.Fatalf("threshold did not decay: shift=%d", c.reorderShift)
	}
}

func TestPTOBackoffAndProbeSilence(t *testing.T) {
	var newPathCalls int
	unit := newRecoveryUnit(t, Dependencies{
		NewPath: func() (net.PacketConn, net.Addr, error) {
			newPathCalls++
			return newMockPacketConn(nil, nil), unitRemoteAddr(), nil
		},
	}, Config{})
	c := unit.conn
	now := time.Unix(1700000000, 0)
	c.trackSentPacket(sentMeta{packetNumber: 0, size: 100, ackEliciting: true}, now)
	pto := c.rtt.pto()
	if pto != initialRTT+maxAckDelay {
		t.Fatalf("pto %v", pto)
	}
	if got := c.ptoDeadline(); got != now.Add(pto) {
		t.Fatalf("pto deadline %v, want %v", got, now.Add(pto))
	}
	for probes := 1; probes <= maxProbeBackoff+2; probes++ {
		c.probes = probes
		c.probeSince = now
		var want time.Time
		if probes <= maxProbeBackoff {
			want = now.Add(pto << probes)
		} else {
			want = now.Add((pto << maxProbeBackoff) * time.Duration(probes-maxProbeBackoff+1))
		}
		limit := c.probeSince.Add(c.probeSilence())
		if limit.Before(want) {
			want = limit
		}
		if got := c.ptoDeadline(); !got.Equal(want) {
			t.Fatalf("probes %d: deadline %v, want %v", probes, got, want)
		}
	}

	c.rtt.sampled = true
	c.rtt.smoothed = 50 * time.Millisecond
	c.rtt.rttvar = 5 * time.Millisecond
	c.probes = 0
	wantSilence := min(max(c.rtt.pto()<<probeSilenceBackoff, minProbeSilence), c.config.IdleTimeout/3)
	if silence := c.probeSilence(); silence != wantSilence {
		t.Fatalf("probe silence %v, want %v", silence, wantSilence)
	}
	c.deps.NewPath = nil
	if silence := c.probeSilence(); silence != wantSilence {
		t.Fatalf("probe silence without a path factory %v, want %v", silence, wantSilence)
	}
	// A 600ms mobile path gets several probe round trips instead of dying
	// while its first probes are still in flight.
	c.rtt = rttEstimator{
		smoothed: 600 * time.Millisecond,
		latest:   600 * time.Millisecond,
		min:      600 * time.Millisecond,
		rttvar:   150 * time.Millisecond,
		sampled:  true,
	}
	if silence := c.probeSilence(); silence < 2*c.rtt.smoothed || silence != min(c.config.IdleTimeout/3, c.rtt.pto()<<probeSilenceBackoff) {
		t.Fatalf("probe silence on a 600ms path is %v", silence)
	}
	// A path whose RTT was reset still owns a round trip.
	c.rtt = rttEstimator{}
	if silence := c.probeSilence(); silence < 2*600*time.Millisecond {
		t.Fatalf("probe silence without samples is %v", silence)
	}
	c.config.IdleTimeout = 3 * time.Second
	if got := c.probeSilence(); got != time.Second {
		t.Fatalf("probe silence capped by idle timeout: %v", got)
	}
	_ = newPathCalls
}

func unitRemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 3100}
}

func TestPTODeadlineAdvancesPastMaxBackoff(t *testing.T) {
	unit := newRecoveryUnit(t, Dependencies{}, Config{})
	c := unit.conn
	now := time.Unix(1700000000, 0)
	c.trackSentPacket(sentMeta{packetNumber: 0, size: 100, ackEliciting: true}, now)
	c.rtt = rttEstimator{smoothed: time.Millisecond, latest: time.Millisecond, min: time.Millisecond, sampled: true}
	pto := c.rtt.pto()
	if pto<<maxProbeBackoff >= c.probeSilence() {
		t.Fatalf("test path pto %v does not exercise the silence floor", pto)
	}
	var previous time.Time
	for probes := maxProbeBackoff; probes <= maxProbeBackoff+2; probes++ {
		c.probes = probes
		c.probeSince = now.Add(time.Millisecond)
		want := now.Add((pto << maxProbeBackoff) * time.Duration(probes-maxProbeBackoff+1))
		if got := c.ptoDeadline(); !got.Equal(want) {
			t.Fatalf("probes %d: deadline %v, want %v", probes, got, want)
		}
		if !previous.IsZero() && !want.After(previous) {
			t.Fatalf("probes %d: deadline did not advance", probes)
		}
		previous = want
	}
}

func TestPTOProbeDoesNotDeclareLoss(t *testing.T) {
	unit := newRecoveryUnit(t, Dependencies{}, Config{})
	c := unit.conn
	now := time.Unix(1700000000, 0)
	stream := c.allocateStream(now)
	if _, err := stream.Write(testStreamPayload(4000)); err != nil {
		t.Fatal(err)
	}
	packets, metas := sealStreamPackets(t, unit, stream, now, 3)
	if len(packets) < 2 {
		t.Fatalf("only %d packets built", len(packets))
	}
	if c.inFlight.len() != len(metas) {
		t.Fatalf("in flight %d, want %d", c.inFlight.len(), len(metas))
	}
	if err := c.ptoProbe(now.Add(time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if c.statsPTOProbes.Load() != 1 {
		t.Fatalf("pto probes %d", c.statsPTOProbes.Load())
	}
	if c.probes != 1 || !c.pingPending {
		t.Fatalf("probe state: probes=%d ping=%v", c.probes, c.pingPending)
	}
	if c.inFlight.len() != len(metas) {
		t.Fatalf("pto probe declared a packet lost: in flight %d, want %d", c.inFlight.len(), len(metas))
	}
	if c.statsPacketsLost.Load() != 0 {
		t.Fatalf("pto probe declared %d losses", c.statsPacketsLost.Load())
	}
	stream.mu.Lock()
	retransmit := len(stream.retransmit)
	stream.mu.Unlock()
	if retransmit != 0 {
		t.Fatalf("pto probe queued %d ranges for retransmission", retransmit)
	}
	silence := c.probeSilence()
	if err := c.ptoProbe(now.Add(silence + time.Millisecond)); err != ErrProbeTimeout {
		t.Fatalf("probe timeout error %v", err)
	}
	c.probes = 1
	c.probeSince = now.Add(time.Millisecond)
	largest := metas[len(metas)-1].packetNumber
	c.handlePeerAck(ackFrameOf(largest, wire.PNRange{Start: metas[0].packetNumber, End: largest}), now.Add(2*time.Millisecond))
	if c.inFlight.len() != 0 || c.probes != 0 || c.statsPacketsLost.Load() != 0 || c.statsSpuriousLosses.Load() != 0 {
		t.Fatalf("late ack after probe: inFlight=%d probes=%d lost=%d spurious=%d",
			c.inFlight.len(), c.probes, c.statsPacketsLost.Load(), c.statsSpuriousLosses.Load())
	}
}

func TestSpuriousLossIsForgivenOnAck(t *testing.T) {
	unit := newRecoveryUnit(t, Dependencies{}, Config{MTU: defaultIPv4MTU})
	c := unit.conn
	now := time.Unix(1700000000, 0)
	c.rtt.sampled = true
	c.rtt.smoothed = 10 * time.Millisecond
	c.rtt.rttvar = 2 * time.Millisecond
	stream := c.allocateStream(now)
	if _, err := stream.Write(testStreamPayload(6000)); err != nil {
		t.Fatal(err)
	}
	_, metas := sealStreamPackets(t, unit, stream, now, 6)
	if len(metas) < 4 {
		t.Fatalf("only %d packets", len(metas))
	}
	largest := metas[len(metas)-1].packetNumber
	frame := ackFrameOf(largest)
	c.handlePeerAck(frame, now.Add(time.Millisecond))
	stream.mu.Lock()
	lost := len(stream.retransmit) > 0
	stream.mu.Unlock()
	if !lost {
		t.Fatal("lost range was not queued")
	}
	frame = ackFrameOf(largest, wire.PNRange{Start: largest, End: largest}, wire.PNRange{Start: metas[0].packetNumber, End: metas[1].packetNumber})
	c.handlePeerAck(frame, now.Add(2*time.Millisecond))
	stream.mu.Lock()
	pending := len(stream.retransmit)
	stream.mu.Unlock()
	if pending != 0 {
		t.Fatalf("acked lost range still queued: %d", pending)
	}
}

func TestStreamRetransmitContentAndChunkRelease(t *testing.T) {
	unit := newRecoveryUnit(t, Dependencies{}, Config{MTU: defaultIPv4MTU})
	c := unit.conn
	now := time.Unix(1700000000, 0)
	c.rtt.sampled = true
	c.rtt.smoothed = 20 * time.Millisecond
	c.rtt.rttvar = 5 * time.Millisecond
	payload := testStreamPayload(5000)
	stream := c.allocateStream(now)
	if _, err := stream.Write(payload); err != nil {
		t.Fatal(err)
	}
	packets, metas := sealStreamPackets(t, unit, stream, now, 10)
	if len(metas) != 4 {
		t.Fatalf("built %d packets for %d bytes", len(metas), len(payload))
	}
	original := decodeOutputPackets(t, unit, packets[:1])
	firstFrame := original[0].frames[0].stream
	if firstFrame.Offset != 0 || len(firstFrame.Data) == 0 {
		t.Fatalf("unexpected first frame %+v", firstFrame)
	}

	last := metas[len(metas)-1].packetNumber
	ranges := []wire.PNRange{{Start: metas[1].packetNumber, End: last}}
	c.handlePeerAck(ackFrameOf(last, ranges...), now.Add(time.Millisecond))
	if c.statsPacketsLost.Load() != 1 {
		t.Fatalf("packet 0 not declared lost: %d", c.statsPacketsLost.Load())
	}
	stream.mu.Lock()
	ackedOffset := stream.ackedOffset
	stream.mu.Unlock()
	if ackedOffset != 0 {
		t.Fatalf("chunks before the lost range were released: ackedOffset %d", ackedOffset)
	}

	retransmitPackets, retransmitMetas := sealStreamPackets(t, unit, stream, now.Add(2*time.Millisecond), 1)
	if len(retransmitMetas) != 1 {
		t.Fatalf("retransmit built %d packets", len(retransmitMetas))
	}
	if retransmitMetas[0].packetNumber != metas[len(metas)-1].packetNumber+1 {
		t.Fatalf("retransmit reused packet number %d", retransmitMetas[0].packetNumber)
	}
	decoded := decodeOutputPackets(t, unit, retransmitPackets)
	retransmitted := decoded[0].frames[0].stream
	if retransmitted.Offset != firstFrame.Offset {
		t.Fatalf("retransmit offset %d, want %d", retransmitted.Offset, firstFrame.Offset)
	}
	if !bytes.Equal(retransmitted.Data, firstFrame.Data) {
		t.Fatal("retransmitted stream data differs from the original")
	}
	if c.statsFramesRetransmitted.Load() == 0 {
		t.Fatal("retransmitted frame was not counted")
	}

	c.handlePeerAck(ackFrameOf(retransmitMetas[0].packetNumber), now.Add(3*time.Millisecond))
	stream.mu.Lock()
	ackedOffset = stream.ackedOffset
	sendOffset := stream.sendOffset
	chunks := len(stream.sendChunks)
	stream.mu.Unlock()
	if ackedOffset != sendOffset {
		t.Fatalf("ackedOffset %d did not advance to sendOffset %d", ackedOffset, sendOffset)
	}
	if chunks != 0 {
		t.Fatalf("chunks not released: %d left", chunks)
	}
}

func TestControlFramesRetransmitted(t *testing.T) {
	unit := newRecoveryUnit(t, Dependencies{}, Config{})
	c := unit.conn
	now := time.Unix(1700000000, 0)
	c.rtt.sampled = true
	c.rtt.smoothed = 20 * time.Millisecond
	c.rtt.rttvar = 5 * time.Millisecond
	c.maxDataPending = 8192
	builder := newPacketBuilder(c, c.path.Load())
	builder.now = now
	builder.allowNewData = true
	c.collectStreamFrames(builder, now)
	builder.sealCurrent()
	if len(builder.metas) != 1 || len(builder.metas[0].controls) != 1 {
		t.Fatalf("control frame not tracked: %+v", builder.metas)
	}
	control := builder.metas[0].controls[0]
	packetNumber := builder.metas[0].packetNumber
	c.trackSentPacket(sentMeta{packetNumber: packetNumber + 1, size: 100, ackEliciting: true}, now)
	c.handlePeerAck(ackFrameOf(packetNumber+1), now.Add(time.Second))
	if len(c.controlRetransmit) != 1 {
		t.Fatalf("control retransmit queue %d, want 1", len(c.controlRetransmit))
	}
	if !bytes.Equal(c.controlRetransmit[0], control) {
		t.Fatal("control frame bytes changed in the retransmit queue")
	}
	rebuild := newPacketBuilder(c, c.path.Load())
	rebuild.now = now.Add(time.Second)
	c.collectRetransmitControls(rebuild)
	rebuild.sealCurrent()
	if len(rebuild.metas) != 1 || len(rebuild.metas[0].controls) != 1 {
		t.Fatalf("control frame not retransmitted: %+v", rebuild.metas)
	}
	if !bytes.Equal(rebuild.metas[0].controls[0], control) {
		t.Fatal("retransmitted control frame differs")
	}
	if len(c.controlRetransmit) != 0 {
		t.Fatalf("control retransmit queue not drained: %d", len(c.controlRetransmit))
	}
	if c.statsFramesRetransmitted.Load() != 1 {
		t.Fatalf("control retransmit count %d", c.statsFramesRetransmitted.Load())
	}
}

func TestUnsentPacketsRequeuedWithFreshPacketNumber(t *testing.T) {
	unit := newRecoveryUnit(t, Dependencies{}, Config{})
	c := unit.conn
	now := time.Unix(1700000000, 0)
	stream := c.allocateStream(now)
	payload := testStreamPayload(3000)
	if _, err := stream.Write(payload); err != nil {
		t.Fatal(err)
	}
	packets, metas := sealStreamPackets(t, unit, stream, now, 1)
	if len(packets) != 1 {
		t.Fatalf("built %d packets", len(packets))
	}
	if c.inFlight.len() != 1 {
		t.Fatal("packet was not tracked at seal time")
	}
	sentRange := metas[0].ranges[0]
	batch := writeBatch{path: c.path.Load(), packets: packets, sent: metas}
	c.handleWriteResult(writeResult{batch: batch, written: 0, err: nil}, now.Add(time.Millisecond))
	if c.closing {
		t.Fatal("partial write closed the connection")
	}
	if c.statsPartialWrites.Load() != 1 {
		t.Fatalf("partial writes %d", c.statsPartialWrites.Load())
	}
	if c.inFlight.len() != 0 {
		t.Fatalf("unsent packet still in flight: %d", c.inFlight.len())
	}
	stream.mu.Lock()
	retransmit := append([]streamRange(nil), stream.retransmit...)
	stream.mu.Unlock()
	if len(retransmit) == 0 {
		t.Fatal("unsent packet ranges were not requeued")
	}
	if retransmit[0].offset != sentRange.offset || retransmit[0].length != sentRange.length {
		t.Fatalf("range requeued with different bounds: %+v vs %+v", retransmit[0], sentRange)
	}
	resentPackets, resentMetas := sealStreamPackets(t, unit, stream, now.Add(2*time.Millisecond), 1)
	if len(resentMetas) != 1 {
		t.Fatalf("resent %d packets", len(resentMetas))
	}
	if resentMetas[0].packetNumber != metas[0].packetNumber+1 {
		t.Fatalf("unsent packet number reused: %d", resentMetas[0].packetNumber)
	}
	decoded := decodeOutputPackets(t, unit, resentPackets)
	if decoded[0].frames[0].stream.Offset != 0 {
		t.Fatalf("resent data at offset %d", decoded[0].frames[0].stream.Offset)
	}
	c.handlePeerAck(ackFrameOf(resentMetas[0].packetNumber), now.Add(3*time.Millisecond))
	stream.mu.Lock()
	ackedOffset := stream.ackedOffset
	stream.mu.Unlock()
	if ackedOffset == 0 {
		t.Fatal("resent packet ack did not advance the stream")
	}
}

func TestCongestionControlIntegration(t *testing.T) {
	unit := newRecoveryUnit(t, Dependencies{}, Config{MTU: defaultIPv4MTU})
	c := unit.conn
	now := time.Unix(1700000000, 0)
	initialWindow := uint64(initialCongestionWindowPackets * int(c.mtu.Load()))
	if got := uint64(c.cc.GetCongestionWindow()); got != initialWindow {
		t.Fatalf("initial congestion window %d, want %d", got, initialWindow)
	}
	cwnd := uint64(c.cc.GetCongestionWindow())
	packets := int(cwnd/1200) + 2
	for packetNumber := range packets {
		c.trackSentPacket(sentMeta{packetNumber: uint64(packetNumber), size: 1200, ackEliciting: true}, now)
	}
	if c.cc.CanSend(c.inFlight.bytes) {
		t.Fatalf("can send above the congestion window: %d/%d", c.inFlight.bytes, cwnd)
	}
	if c.statsBytesInFlight.Load() != uint64(packets*1200) {
		t.Fatalf("bytes in flight %d, want %d", c.statsBytesInFlight.Load(), packets*1200)
	}
	if c.statsCongestionWindow.Load() != cwnd {
		t.Fatalf("congestion window stat %d, want %d", c.statsCongestionWindow.Load(), cwnd)
	}
	ranges := []wire.PNRange{{Start: 0, End: uint64(packets - 1)}}
	c.handlePeerAck(ackFrameOf(uint64(packets-1), ranges...), now.Add(10*time.Millisecond))
	if c.inFlight.len() != 0 {
		t.Fatalf("in flight after full ack: %d", c.inFlight.len())
	}
	if uint64(c.cc.GetCongestionWindow()) <= cwnd {
		t.Fatalf("window did not grow on ack: %d", c.cc.GetCongestionWindow())
	}
	before := uint64(c.cc.GetCongestionWindow())
	c.trackSentPacket(sentMeta{packetNumber: 1000, size: 1200, ackEliciting: true}, now.Add(20*time.Millisecond))
	c.trackSentPacket(sentMeta{packetNumber: 1001, size: 1200, ackEliciting: true}, now.Add(20*time.Millisecond))
	c.handlePeerAck(ackFrameOf(1001), now.Add(time.Second))
	if c.statsPacketsLost.Load() == 0 {
		t.Fatal("packet was not declared lost")
	}
	if c.statsPacketsLost.Load() == 0 || c.inFlight.len() != 0 {
		t.Fatalf("loss tracking failed: lost=%d inFlight=%d", c.statsPacketsLost.Load(), c.inFlight.len())
	}
	_ = before
	if wait := c.cc.PacingWait(now.Add(10 * time.Second)); wait != 0 {
		t.Fatalf("pacing wait after quiescence: %v", wait)
	}
	c.pingPending = false
	c.trackSentPacket(sentMeta{packetNumber: 1002, size: 1200, ackEliciting: true}, now.Add(2*time.Second))
	c.flush(now.Add(10 * time.Second))
	if !c.appLimited {
		t.Fatal("app limited not entered with an idle send queue")
	}
}

func TestSentRangeRebuildDoesNotCorrupt(t *testing.T) {
	unit := newRecoveryUnit(t, Dependencies{}, Config{})
	stream := unit.conn.allocateStream(time.Unix(1700000000, 0))
	stream.mu.Lock()
	defer stream.mu.Unlock()
	stream.addSentRangeLocked(0, 100)
	stream.addSentRangeLocked(200, 100)
	stream.addSentRangeLocked(400, 100)
	stream.addSentRangeLocked(140, 50)
	want := []sendRange{{offset: 0, length: 100}, {offset: 140, length: 50}, {offset: 200, length: 100}, {offset: 400, length: 100}}
	if !equalSendRanges(stream.sentRanges, want) {
		t.Fatalf("insert in the middle corrupted sent ranges: %+v", stream.sentRanges)
	}
	stream.addSentRangeLocked(220, 30)
	want = []sendRange{{offset: 0, length: 100}, {offset: 140, length: 50}, {offset: 200, length: 100}, {offset: 400, length: 100}}
	if !equalSendRanges(stream.sentRanges, want) {
		t.Fatalf("overlapping insert corrupted sent ranges: %+v", stream.sentRanges)
	}
	stream.removeSentRangeLocked(160, 60)
	want = []sendRange{{offset: 0, length: 100}, {offset: 140, length: 20}, {offset: 220, length: 80}, {offset: 400, length: 100}}
	if !equalSendRanges(stream.sentRanges, want) {
		t.Fatalf("split removal corrupted sent ranges: %+v", stream.sentRanges)
	}
	stream.retransmit = []streamRange{
		{streamID: 0, offset: 0, length: 100},
		{streamID: 0, offset: 200, length: 100},
		{streamID: 0, offset: 400, length: 100},
	}
	stream.removeRetransmitLocked(50, 180)
	wantRetransmit := []streamRange{
		{streamID: 0, offset: 0, length: 50},
		{streamID: 0, offset: 230, length: 70},
		{streamID: 0, offset: 400, length: 100},
	}
	if len(stream.retransmit) != len(wantRetransmit) {
		t.Fatalf("split retransmit removal: %+v", stream.retransmit)
	}
	for index := range wantRetransmit {
		if stream.retransmit[index] != wantRetransmit[index] {
			t.Fatalf("split retransmit removal: %+v", stream.retransmit)
		}
	}
}

func equalSendRanges(got, want []sendRange) bool {
	if len(got) != len(want) {
		return false
	}
	for index := range want {
		if got[index] != want[index] {
			return false
		}
	}
	return true
}

func TestProbeTimeoutVirtualClock(t *testing.T) {
	testLeakCheck(t)
	clientClock, clientVirtual := newVirtualClock()
	pair := setupPair(t, setupOptions{
		clientDeps: Dependencies{Clock: clientClock},
	})
	mock := newMockPacketConn(pair.clientSocket.LocalAddr(), pair.serverAddr)
	if err := pair.client.SetPath(mock, pair.serverAddr); err != nil {
		t.Fatal(err)
	}
	if err := pair.client.Ping(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return len(mock.written()) >= 1
	}, "probe ping was not written")
	for range 40 {
		if pair.client.Context().Err() != nil {
			break
		}
		clientVirtual.Advance(500 * time.Millisecond)
		time.Sleep(5 * time.Millisecond)
	}
	cause := waitHandlerClosed(t, pair.clientHandler, 2*time.Second)
	if !errors.Is(cause, ErrProbeTimeout) {
		t.Fatalf("unexpected close cause: %v", cause)
	}
	if !IsNormalClose(cause) {
		t.Fatal("probe timeout was not classified as a normal close")
	}
	if pair.client.Stats().PTOProbes == 0 {
		t.Fatal("no PTO probe was sent before the timeout")
	}
}

func TestBatchBoundaryKeepsAllSentData(t *testing.T) {
	unit := newRecoveryUnit(t, Dependencies{}, Config{})
	c := unit.conn
	now := time.Unix(1700000000, 0)
	stream := c.allocateStream(now)
	if _, err := stream.Write(testStreamPayload(64 * 1024)); err != nil {
		t.Fatal(err)
	}
	builder := newPacketBuilder(c, c.path.Load())
	builder.now = now
	builder.allowNewData = true
	builder.maxPackets = 2
	for range 20 {
		if !stream.tryAppendStreamFrame(builder) {
			break
		}
	}
	if len(builder.payload) != 0 {
		if !builder.sealCurrent() {
			t.Fatal("buffered payload could not be sealed within the batch bound")
		}
	}
	if len(builder.packets) > 2 {
		t.Fatalf("builder produced %d packets, bound is 2", len(builder.packets))
	}
	decoded := decodeOutputPackets(t, unit, builder.packets)
	total := 0
	for _, packet := range decoded {
		for _, frame := range packet.frames {
			if frame.frameType == wire.FrameTypeStream {
				total += len(frame.stream.Data)
			}
		}
	}
	stream.mu.Lock()
	sentOffset := stream.sentOffset
	ranges := append([]sendRange(nil), stream.sentRanges...)
	stream.mu.Unlock()
	if uint64(total) != sentOffset {
		t.Fatalf("sentOffset %d but %d bytes were sealed into packets (ranges %+v)", sentOffset, total, ranges)
	}
}
