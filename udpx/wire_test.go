package udpx

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

func decodeFrames(payload []byte) ([]struct {
	Type byte
	Body []byte
}, error,
) {
	var frames []struct {
		Type byte
		Body []byte
	}
	for len(payload) > 0 {
		if len(payload) < frameHeaderLen {
			return nil, errShortFrame
		}
		frameType := payload[0]
		length := int(binary.BigEndian.Uint16(payload[1:3]))
		if len(payload) < frameHeaderLen+length {
			return nil, errShortFrame
		}
		frames = append(frames, struct {
			Type byte
			Body []byte
		}{frameType, payload[frameHeaderLen : frameHeaderLen+length]})
		payload = payload[frameHeaderLen+length:]
	}
	return frames, nil
}

func parseAckFrameOf(frame []byte) (ack, error) {
	return parseAckFrame(frame[frameHeaderLen:])
}

func TestFrameRoundTrip(t *testing.T) {
	payload := appendPingFrame(nil)
	payload = appendCloseFrame(payload, closeCodeIdleTimeout)
	payload = appendMaxDataFrame(payload, 1<<30)
	payload = appendMaxStreamDataFrame(payload, 7, 1<<29)
	payload = appendMaxStreamsFrame(payload, 4096)
	payload = appendStreamHeader(payload, 3, 1<<20, true, 5)
	payload = append(payload, "hello"...)
	payload = appendResetStreamFrame(payload, 9, 1<<21)
	payload = appendDatagramHeader(payload, 12, 1, 2, 3)
	payload = append(payload, "abc"...)
	payload = appendPaddingFrame(payload, 4)

	frames, err := decodeFrames(payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 9 {
		t.Fatalf("%d frames", len(frames))
	}
	if frames[0].Type != frameTypePing || len(frames[0].Body) != 0 {
		t.Fatal("ping")
	}
	if frames[1].Type != frameTypeClose || len(frames[1].Body) != 1 || closeCode(frames[1].Body[0]) != closeCodeIdleTimeout {
		t.Fatal("close")
	}
	if frames[2].Type != frameTypeMaxData || binary.BigEndian.Uint64(frames[2].Body) != 1<<30 {
		t.Fatal("max data")
	}
	if frames[3].Type != frameTypeMaxStreamData {
		t.Fatal("max stream data")
	}
	if binary.BigEndian.Uint32(frames[3].Body) != 7 || binary.BigEndian.Uint64(frames[3].Body[4:]) != 1<<29 {
		t.Fatal("max stream data body")
	}
	if frames[4].Type != frameTypeMaxStreams || binary.BigEndian.Uint32(frames[4].Body) != 4096 {
		t.Fatal("max streams")
	}
	stream := parseStreamFrame(frames[5].Type, frames[5].Body)
	if stream.streamID != 3 || stream.offset != 1<<20 || !stream.fin || string(stream.data) != "hello" {
		t.Fatal("stream")
	}
	reset := parseResetStream(frames[6].Body)
	if reset.streamID != 9 || reset.finalOffset != 1<<21 {
		t.Fatal("reset")
	}
	datagram := parseDatagram(frames[7].Body)
	if datagram.message != 12 || datagram.index != 1 || datagram.total != 2 || string(datagram.data) != "abc" {
		t.Fatal("datagram")
	}
	if frames[8].Type != frameTypePadding || len(frames[8].Body) != 4 {
		t.Fatal("padding")
	}
}

func TestFinFlagDoesNotHideTheType(t *testing.T) {
	payload := appendStreamHeader(nil, 1, 0, true, 0)
	if payload[0]&frameTypeMask != frameTypeStream {
		t.Fatal("fin changed the frame type")
	}
	if payload[0]&frameFlagFin == 0 {
		t.Fatal("fin was not set")
	}
}

func TestStreamFrameTooLargeForTheLengthField(t *testing.T) {
	if len(appendStreamHeader(nil, 1, 0, false, 0xffff)) != streamHeaderLen {
		t.Fatal("header length changed")
	}
}

func FuzzFrame(f *testing.F) {
	f.Add(appendPingFrame(nil))
	f.Add(appendCloseFrame(nil, closeCodeNormal))
	f.Add(ack{largest: 4, count: 1, ranges: [maxAckRanges]pnRange{{start: 1, end: 4}}}.appendTo(nil))
	f.Add(appendStreamHeader(nil, 1, 2, true, 3))
	f.Add(appendResetStreamFrame(nil, 3, 4))
	f.Add(appendDatagramHeader(nil, 2, 0, 1, 2))
	f.Add(appendPaddingFrame(nil, 8))
	f.Fuzz(func(t *testing.T, payload []byte) {
		frames, err := decodeFrames(payload)
		if err != nil {
			return
		}
		for _, frame := range frames {
			switch frame.Type & frameTypeMask {
			case frameTypeAck:
				_, _ = parseAckFrame(frame.Body)
			case frameTypeStream:
				if len(frame.Body) < 12 {
					continue
				}
				stream := parseStreamFrame(frame.Type, frame.Body)
				_ = len(stream.data)
			case frameTypeResetStream:
				if len(frame.Body) < 13 {
					continue
				}
				_ = parseResetStream(frame.Body)
			case frameTypeDatagram:
				if len(frame.Body) < 6 {
					continue
				}
				_ = parseDatagram(frame.Body)
			}
		}
	})
}

func TestHeaderRoundTrip(t *testing.T) {
	original := header{ConnectionID: connectionID{1, 2, 3, 4, 5, 6, 7, 8}, Type: packetTypeData, PacketNumber: 42}
	packet := original.appendTo(nil)
	if len(packet) != headerLen {
		t.Fatalf("header of %d bytes", len(packet))
	}
	parsed, err := parseHeader(packet)
	if err != nil {
		t.Fatal(err)
	}
	if parsed != original {
		t.Fatal("the header changed")
	}
}

func TestParseHeaderRejects(t *testing.T) {
	for _, packet := range [][]byte{
		nil,
		make([]byte, headerLen-1),
		append(append(make([]byte, connectionIDLen), packetReservedMask), make([]byte, packetNumberLen)...),
		append(append(make([]byte, connectionIDLen), 3), make([]byte, packetNumberLen)...),
	} {
		if _, err := parseHeader(packet); err == nil {
			t.Fatalf("parsed a packet of %d bytes", len(packet))
		}
	}
}

func TestSealOpen(t *testing.T) {
	key := make([]byte, keyLen)
	cipher, err := newPacketCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	h := header{ConnectionID: connectionID{9}, Type: packetTypeData, PacketNumber: 7}
	payload := appendPingFrame(nil)
	packet := h.appendTo(make([]byte, 0, headerLen+len(payload)+tagLen))
	packet = append(packet, payload...)
	packet = append(packet, make([]byte, tagLen)...)
	cipher.seal(packet, headerLen, h.PacketNumber)

	decrypted, err := cipher.open(packet, h)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decrypted, payload) {
		t.Fatal("the payload changed")
	}
}

func TestOpenTampered(t *testing.T) {
	key := make([]byte, keyLen)
	cipher, err := newPacketCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	h := header{ConnectionID: connectionID{9}, Type: packetTypeData, PacketNumber: 7}
	payload := appendPingFrame(nil)
	packet := h.appendTo(make([]byte, 0, headerLen+len(payload)+tagLen))
	packet = append(packet, payload...)
	packet = append(packet, make([]byte, tagLen)...)
	cipher.seal(packet, headerLen, h.PacketNumber)

	tampered := bytes.Clone(packet)
	tampered[headerLen] ^= 0xff
	if _, openErr := cipher.open(tampered, h); openErr == nil {
		t.Fatal("a tampered payload opened")
	}
	truncated := packet[:headerLen+tagLen-1]
	if _, openErr := cipher.open(truncated, h); openErr == nil {
		t.Fatal("a truncated packet opened")
	}
	other, err := newPacketCipher(bytes.Repeat([]byte{1}, keyLen))
	if err != nil {
		t.Fatal(err)
	}
	if _, openErr := other.open(packet, h); openErr == nil {
		t.Fatal("a packet opened with another key")
	}
}

func TestAckFrameRoundTrip(t *testing.T) {
	original := ack{largest: 100, delay: 5 * time.Millisecond, count: 4}
	original.ranges[0] = pnRange{start: 90, end: 100}
	original.ranges[1] = pnRange{start: 88, end: 88}
	original.ranges[2] = pnRange{start: 2, end: 4}
	original.ranges[3] = pnRange{start: 0, end: 0}
	parsed, err := parseAckFrame(original.appendTo(nil)[frameHeaderLen:])
	if err != nil {
		t.Fatal(err)
	}
	if parsed.largest != original.largest || parsed.delay != original.delay || parsed.count != original.count {
		t.Fatal("the acknowledgement changed")
	}
	for index := range original.count {
		if parsed.ranges[index] != original.ranges[index] {
			t.Fatalf("range %d changed", index)
		}
	}
}

func TestAckFrameIsCompact(t *testing.T) {
	single := ack{largest: 4, count: 1, ranges: [maxAckRanges]pnRange{{start: 1, end: 4}}}
	if frame := single.appendTo(nil); len(frame) != frameHeaderLen+4 {
		t.Fatalf("a single range acknowledgement takes %d bytes", len(frame))
	}
	pair := ack{largest: 9, count: 2, ranges: [maxAckRanges]pnRange{{start: 6, end: 9}, {start: 1, end: 4}}}
	if frame := pair.appendTo(nil); len(frame) != frameHeaderLen+6 {
		t.Fatalf("two ranges take %d bytes", len(frame))
	}
}

func TestAckDelayIsNeverNegative(t *testing.T) {
	now := time.Now()
	var ranges pnRanges
	ranges.add(1, now)
	scheduler := ackScheduler{ranges: ranges, largestAt: now, pending: true}
	frame := scheduler.pack(now.Add(-10*time.Microsecond), time.Second)
	if frame == nil {
		t.Fatal("no acknowledgement was packed")
	}
	parsed, err := parseAckFrame(frame[frameHeaderLen:])
	if err != nil {
		t.Fatal(err)
	}
	if parsed.delay != 0 {
		t.Fatalf("a negative delay was packed as %v", parsed.delay)
	}
}

func TestAckParseClampsOversizedDelay(t *testing.T) {
	var body []byte
	for _, value := range []uint64{9, uint64(ackDelayLimit/time.Microsecond) + 1, 0, 1} {
		body = appendVarint(body, value)
	}
	parsed, err := parseAckFrame(body)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.delay != ackDelayLimit {
		t.Fatalf("an oversized delay was parsed as %v", parsed.delay)
	}
}

func TestAckRangesRetire(t *testing.T) {
	now := time.Now()
	var scheduler ackScheduler
	for _, packetNumber := range []uint64{0, 1, 2, 10, 11, 12} {
		scheduler.received(packetNumber, now)
	}
	first, err := parseAckFrame(scheduler.pack(now, 100*time.Millisecond)[frameHeaderLen:])
	if err != nil {
		t.Fatal(err)
	}
	if first.count != 2 {
		t.Fatalf("%d ranges before the lifetime expired", first.count)
	}
	later := now.Add(200 * time.Millisecond)
	scheduler.received(20, later)
	second, err := parseAckFrame(scheduler.pack(later, 100*time.Millisecond)[frameHeaderLen:])
	if err != nil {
		t.Fatal(err)
	}
	if second.count != 1 || second.largest != 20 {
		t.Fatalf("%d ranges up to %d after the lifetime expired", second.count, second.largest)
	}
}

func TestAckRangeLifetimeFollowsThePath(t *testing.T) {
	s := &sender{}
	s.rtt.sampled = true
	s.rtt.smoothed = 3 * time.Millisecond
	s.rtt.rttvar = 1500 * time.Microsecond
	lifetime := s.ackRangeLifetime()
	if lifetime >= time.Second {
		t.Fatalf("a low latency path keeps ranges for %v", lifetime)
	}
	if lifetime < 3*time.Millisecond {
		t.Fatalf("ranges retire before a single round trip: %v", lifetime)
	}
}

func TestAcknowledgementKeepsTheNewestRanges(t *testing.T) {
	now := time.Now()
	var ranges pnRanges
	for pn := uint64(0); pn <= 2*receivedRangeLimit; pn += 2 {
		ranges.add(pn, now)
	}
	if len(ranges.ranges) != receivedRangeLimit {
		t.Fatalf("%d ranges are kept", len(ranges.ranges))
	}
	scheduler := ackScheduler{ranges: ranges, largestAt: now, pending: true}
	parsed, err := parseAckFrame(scheduler.pack(now, time.Second)[frameHeaderLen:])
	if err != nil {
		t.Fatal(err)
	}
	if parsed.count != maxAckRanges {
		t.Fatalf("%d ranges were packed", parsed.count)
	}
	lowest := parsed.ranges[parsed.count-1].start
	if lowest <= ranges.lowest {
		t.Fatalf("the packed ranges start at %d, not above the retired packets below %d", lowest, ranges.lowest)
	}
}

func TestRTTSampleAbsorbsSpikes(t *testing.T) {
	var estimator rttEstimator
	estimator.sample(20*time.Millisecond, 0)
	smoothed := estimator.smoothed
	estimator.sample(3*time.Second, 0)
	if estimator.smoothed >= 2*smoothed {
		t.Fatalf("a single sample moved the smoothed rtt from %v to %v", smoothed, estimator.smoothed)
	}
	if estimator.latest > maxRTTSampleFactor*smoothed {
		t.Fatalf("the spike was kept as the latest rtt of %v", estimator.latest)
	}
	if pto := estimator.pto(); pto > 10*smoothed {
		t.Fatalf("a single spike moved the pto to %v", pto)
	}
}

func TestAckRangesDoNotPileUp(t *testing.T) {
	s := &sender{}
	s.rtt.sampled = true
	s.rtt.smoothed = 20 * time.Millisecond
	s.rtt.rttvar = 2 * time.Millisecond
	lifetime := s.ackRangeLifetime()
	start := time.Now()
	var scheduler ackScheduler
	var totalRanges, frames int
	for step := range 2000 {
		now := start.Add(time.Duration(step) * time.Millisecond)
		if step%100 != 99 {
			scheduler.received(uint64(step), now)
		}
		frame := scheduler.pack(now, lifetime)
		if frame == nil {
			continue
		}
		parsed, err := parseAckFrame(frame[frameHeaderLen:])
		if err != nil {
			t.Fatal(err)
		}
		totalRanges += parsed.count
		frames++
	}
	if frames == 0 {
		t.Fatal("no acknowledgement was packed")
	}
	if average := float64(totalRanges) / float64(frames); average > 4 {
		t.Fatalf("%.2f ranges per acknowledgement pile up", average)
	}
}

func TestAckParseRejects(t *testing.T) {
	body := func(values ...uint64) []byte {
		var encoded []byte
		for _, value := range values {
			encoded = appendVarint(encoded, value)
		}
		return encoded
	}
	for _, encoded := range [][]byte{
		nil,
		body(9),
		body(9, 0),
		body(9, 0, 0),
		body(9, 0, maxAckRanges, 1),
		body(9, 0, 0, 0),
		body(9, 0, 0, 11),
		body(9, 0, 1, 4),
		body(9, 0, 1, 4, 1),
		body(9, 0, 1, 4, 5, 1),
		body(9, 0, 1, 4, 1, 4),
		body(9, 0, 1, 4, 1, 5),
	} {
		if _, err := parseAckFrame(encoded); err == nil {
			t.Fatalf("parsed an acknowledgement of %d bytes: %v", len(encoded), encoded)
		}
	}
}

func FuzzAckRoundTrip(f *testing.F) {
	f.Add(uint64(0x5555), uint64(64))
	f.Add(uint64(1), uint64(3))
	f.Fuzz(func(t *testing.T, pattern uint64, packets uint64) {
		now := time.Now()
		var ranges pnRanges
		for pn := uint64(0); pn < packets && pn < 1024; pn++ {
			if pattern>>(pn%64)&1 == 1 {
				ranges.add(pn, now)
			}
		}
		scheduler := ackScheduler{ranges: ranges, largestAt: now, pending: true}
		frame := scheduler.pack(now, time.Second)
		if frame == nil {
			return
		}
		parsed, err := parseAckFrame(frame[frameHeaderLen:])
		if err != nil {
			t.Fatal(err)
		}
		if parsed.count != len(ranges.ranges) || parsed.largest != ranges.ranges[0].end {
			t.Fatalf("parsed %d ranges up to %d, packed %d up to %d",
				parsed.count, parsed.largest, len(ranges.ranges), ranges.ranges[0].end)
		}
		for index := range parsed.count {
			if parsed.ranges[index] != ranges.ranges[index].pnRange {
				t.Fatalf("range %d changed", index)
			}
		}
	})
}

func FuzzParseAck(f *testing.F) {
	f.Add(appendVarint(appendVarint(appendVarint(appendVarint(nil, 9), 0), 0), 4))
	f.Add(ack{largest: 9, delay: 1000, count: 2, ranges: [maxAckRanges]pnRange{{start: 6, end: 9}, {start: 1, end: 4}}}.appendTo(nil)[frameHeaderLen:])
	f.Fuzz(func(t *testing.T, body []byte) {
		parsed, err := parseAckFrame(body)
		if err != nil {
			return
		}
		if parsed.count == 0 || parsed.count > maxAckRanges {
			t.Fatalf("%d ranges", parsed.count)
		}
		for index := range parsed.count {
			if parsed.ranges[index].start > parsed.ranges[index].end {
				t.Fatal("an empty range was parsed")
			}
			if index > 0 && parsed.ranges[index].end >= parsed.ranges[index-1].start {
				t.Fatal("overlapping ranges were parsed")
			}
		}
	})
}
