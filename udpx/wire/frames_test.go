package wire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"testing"
)

func decodeFrames(t *testing.T, payload []byte) []Frame {
	t.Helper()
	var decoder Decoder
	decoder.Reset(payload)
	var frames []Frame
	for decoder.Next() {
		frames = append(frames, decoder.Frame())
	}
	if err := decoder.Err(); err != nil {
		t.Fatal(err)
	}
	return frames
}

func appendAckOK(t *testing.T, dst []byte, ack *AckFrame) []byte {
	t.Helper()
	out, err := AppendAck(dst, ack)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func appendStreamOK(t *testing.T, dst []byte, frame StreamFrame) []byte {
	t.Helper()
	out, err := AppendStream(dst, frame)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func appendDatagramOK(t *testing.T, dst []byte, frame DatagramFrame) []byte {
	t.Helper()
	out, err := AppendDatagram(dst, frame)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestFrameGolden(t *testing.T) {
	cases := []struct {
		name    string
		frame   Frame
		encoded []byte
	}{
		{"ping", Frame{Type: FrameTypePing}, []byte{0x01, 0x00}},
		{"padding", Frame{Type: FrameTypePadding, Body: make([]byte, 3)}, []byte{0x00, 0x03, 0, 0, 0}},
		{"connection close", Frame{Type: FrameTypeConnectionClose, Body: []byte{0x01, 0x02, 'h', 'i'}}, []byte{0x02, 0x04, 0x01, 0x02, 'h', 'i'}},
		{"ack single range", Frame{Type: FrameTypeAck, Body: []byte{0x04, 0x00, 0x01, 0x04}}, []byte{0x03, 0x04, 0x04, 0x00, 0x01, 0x04}},
		{"ack two ranges", Frame{Type: FrameTypeAck, Body: []byte{0x09, 0x00, 0x02, 0x04, 0x00, 0x03}}, []byte{0x03, 0x06, 0x09, 0x00, 0x02, 0x04, 0x00, 0x03}},
		{"stream fin", Frame{Type: FrameTypeStream, Flags: FrameFlagStreamFin, Body: []byte{0x03, 0x50, 0x00, 'h', 'i'}}, []byte{0x14, 0x05, 0x03, 0x50, 0x00, 'h', 'i'}},
		{"stream empty fin", Frame{Type: FrameTypeStream, Flags: FrameFlagStreamFin, Body: []byte{0x01, 0x00}}, []byte{0x14, 0x02, 0x01, 0x00}},
		{"max data", Frame{Type: FrameTypeMaxData, Body: []byte{0x40, 0xff}}, []byte{0x05, 0x02, 0x40, 0xff}},
		{"max stream data", Frame{Type: FrameTypeMaxStreamData, Body: []byte{0x07, 0xa0, 0x00, 0x00, 0x00}}, []byte{0x06, 0x05, 0x07, 0xa0, 0x00, 0x00, 0x00}},
		{"reset stream", Frame{Type: FrameTypeResetStream, Body: []byte{0x09, 0x80, 0x20, 0x00, 0x00, 0x00}}, []byte{0x07, 0x06, 0x09, 0x80, 0x20, 0x00, 0x00, 0x00}},
		{"datagram", Frame{Type: FrameTypeDatagram, Body: []byte{0x0c, 0x01, 0x02, 'a', 'b', 'c'}}, []byte{0x08, 0x06, 0x0c, 0x01, 0x02, 'a', 'b', 'c'}},
		{"max streams", Frame{Type: FrameTypeMaxStreams, Body: []byte{0x50, 0x00}}, []byte{0x09, 0x02, 0x50, 0x00}},
		{"path challenge", Frame{Type: FrameTypePathChallenge, Body: []byte{1, 2, 3, 4, 5, 6, 7, 8}}, []byte{0x0a, 0x08, 1, 2, 3, 4, 5, 6, 7, 8}},
		{"path response", Frame{Type: FrameTypePathResponse, Body: []byte{1, 2, 3, 4, 5, 6, 7, 8}}, []byte{0x0b, 0x08, 1, 2, 3, 4, 5, 6, 7, 8}},
	}
	for _, tc := range cases {
		encoded, err := AppendFrame(nil, tc.frame)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if !bytes.Equal(encoded, tc.encoded) {
			t.Fatalf("%s: encoded %x, want %x", tc.name, encoded, tc.encoded)
		}
		frames := decodeFrames(t, encoded)
		if len(frames) != 1 {
			t.Fatalf("%s: decoded %d frames", tc.name, len(frames))
		}
		if frames[0].Type != tc.frame.Type || frames[0].Flags != tc.frame.Flags || !bytes.Equal(frames[0].Body, tc.frame.Body) {
			t.Fatalf("%s: decoded %+v, want %+v", tc.name, frames[0], tc.frame)
		}
	}
}

func TestFrameEncodersMatchRawFrames(t *testing.T) {
	closeFrame := ConnectionCloseFrame{ErrorCode: ErrorCodeIdleTimeout, Reason: "idle"}
	encodedClose := AppendConnectionClose(nil, closeFrame)
	frames := decodeFrames(t, encodedClose)
	if len(frames) != 1 || frames[0].Type != FrameTypeConnectionClose {
		t.Fatalf("close frame: %+v", frames)
	}
	parsedClose, err := ParseConnectionCloseBody(frames[0].Body)
	if err != nil || parsedClose != closeFrame {
		t.Fatalf("close %+v, %v", parsedClose, err)
	}

	ack := AckFrame{Largest: 9, Count: 2}
	ack.Ranges[0] = PNRange{Start: 6, End: 9}
	ack.Ranges[1] = PNRange{Start: 1, End: 4}
	encodedAck := appendAckOK(t, nil, &ack)
	if !bytes.Equal(encodedAck, []byte{0x03, 0x06, 0x09, 0x00, 0x02, 0x04, 0x00, 0x03}) {
		t.Fatalf("ack encoded as %x", encodedAck)
	}

	stream := StreamFrame{StreamID: 3, Offset: 4096, Fin: true, Data: []byte("hi")}
	encodedStream := appendStreamOK(t, nil, stream)
	if !bytes.Equal(encodedStream, []byte{0x14, 0x05, 0x03, 0x50, 0x00, 'h', 'i'}) {
		t.Fatalf("stream encoded as %x", encodedStream)
	}

	if got := AppendMaxData(nil, 255); !bytes.Equal(got, []byte{0x05, 0x02, 0x40, 0xff}) {
		t.Fatalf("max data encoded as %x", got)
	}
	if got := AppendMaxStreamData(nil, 7, 1<<29); !bytes.Equal(got, []byte{0x06, 0x05, 0x07, 0xa0, 0x00, 0x00, 0x00}) {
		t.Fatalf("max stream data encoded as %x", got)
	}
	if got := AppendMaxStreams(nil, 4096); !bytes.Equal(got, []byte{0x09, 0x02, 0x50, 0x00}) {
		t.Fatalf("max streams encoded as %x", got)
	}
	if got := AppendResetStream(nil, ResetStreamFrame{StreamID: 9, FinalOffset: 1 << 21}); !bytes.Equal(got, []byte{0x07, 0x06, 0x09, 0x80, 0x20, 0x00, 0x00, 0x00}) {
		t.Fatalf("reset stream encoded as %x", got)
	}
	if got := AppendPathChallenge(nil, 0x0102030405060708); !bytes.Equal(got, []byte{0x0a, 0x08, 1, 2, 3, 4, 5, 6, 7, 8}) {
		t.Fatalf("path challenge encoded as %x", got)
	}
	if got := AppendPathResponse(nil, 0x0102030405060708); !bytes.Equal(got, []byte{0x0b, 0x08, 1, 2, 3, 4, 5, 6, 7, 8}) {
		t.Fatalf("path response encoded as %x", got)
	}
	encodedPadding := AppendPadding(nil, 4)
	if !bytes.Equal(encodedPadding, []byte{0x00, 0x04, 0, 0, 0, 0}) {
		t.Fatalf("padding encoded as %x", encodedPadding)
	}
	if !bytes.Equal(AppendPing(nil), []byte{0x01, 0x00}) {
		t.Fatalf("ping encoded as %x", AppendPing(nil))
	}
}

func TestFrameRoundTrip(t *testing.T) {
	ack := AckFrame{Largest: 100, Delay: 5000, Count: 4}
	ack.Ranges[0] = PNRange{Start: 90, End: 100}
	ack.Ranges[1] = PNRange{Start: 88, End: 88}
	ack.Ranges[2] = PNRange{Start: 2, End: 4}
	ack.Ranges[3] = PNRange{Start: 0, End: 0}

	var payload []byte
	payload = AppendPing(payload)
	payload = AppendConnectionClose(payload, ConnectionCloseFrame{ErrorCode: ErrorCodeProtocolError, Reason: "bad"})
	payload = appendAckOK(t, payload, &ack)
	payload = appendStreamOK(t, payload, StreamFrame{StreamID: 7, Offset: 1 << 20, Fin: true, Data: []byte("hello")})
	payload = appendStreamOK(t, payload, StreamFrame{StreamID: 7, Offset: 1<<20 + 5, Fin: true})
	payload = AppendMaxData(payload, 1<<30)
	payload = AppendMaxStreamData(payload, 7, 1<<29)
	payload = AppendMaxStreams(payload, 4096)
	payload = AppendResetStream(payload, ResetStreamFrame{StreamID: 9, FinalOffset: 1 << 21, ErrorCode: ErrorCodeStreamReset})
	payload = appendDatagramOK(t, payload, DatagramFrame{MessageID: 12, Index: 1, Total: 2, Data: []byte("abc")})
	payload = AppendPathChallenge(payload, 0x1111)
	payload = AppendPathResponse(payload, 0x1111)
	payload = AppendPadding(payload, 4)

	frames := decodeFrames(t, payload)
	if len(frames) != 13 {
		t.Fatalf("decoded %d frames", len(frames))
	}
	if frames[0].Type != FrameTypePing {
		t.Fatal("ping")
	}
	parsedClose, err := ParseConnectionCloseBody(frames[1].Body)
	if err != nil || parsedClose.ErrorCode != ErrorCodeProtocolError || parsedClose.Reason != "bad" {
		t.Fatalf("close %+v, %v", parsedClose, err)
	}
	var parsedAck AckFrame
	if err = ParseAckBody(&parsedAck, frames[2].Body); err != nil {
		t.Fatal(err)
	}
	if parsedAck.Largest != ack.Largest || parsedAck.Delay != ack.Delay || parsedAck.Count != ack.Count {
		t.Fatalf("ack changed: %+v", parsedAck)
	}
	for index := range ack.Count {
		if parsedAck.Ranges[index] != ack.Ranges[index] {
			t.Fatalf("ack range %d changed", index)
		}
	}
	fin := frames[3].Flags&FrameFlagStreamFin != 0
	stream, err := ParseStreamBody(frames[3].Body, fin)
	if err != nil || stream.StreamID != 7 || stream.Offset != 1<<20 || !stream.Fin || string(stream.Data) != "hello" {
		t.Fatalf("stream %+v, %v", stream, err)
	}
	emptyFin, err := ParseStreamBody(frames[4].Body, frames[4].Flags&FrameFlagStreamFin != 0)
	if err != nil || emptyFin.StreamID != 7 || emptyFin.Offset != 1<<20+5 || !emptyFin.Fin || len(emptyFin.Data) != 0 {
		t.Fatalf("empty fin stream %+v, %v", emptyFin, err)
	}
	limit, err := ParseMaxDataBody(frames[5].Body)
	if err != nil || limit != 1<<30 {
		t.Fatalf("max data %d, %v", limit, err)
	}
	streamID, streamLimit, err := ParseMaxStreamDataBody(frames[6].Body)
	if err != nil || streamID != 7 || streamLimit != 1<<29 {
		t.Fatalf("max stream data %d %d, %v", streamID, streamLimit, err)
	}
	streams, err := ParseMaxStreamsBody(frames[7].Body)
	if err != nil || streams != 4096 {
		t.Fatalf("max streams %d, %v", streams, err)
	}
	reset, err := ParseResetStreamBody(frames[8].Body)
	if err != nil || reset.StreamID != 9 || reset.FinalOffset != 1<<21 || reset.ErrorCode != ErrorCodeStreamReset {
		t.Fatalf("reset stream %+v, %v", reset, err)
	}
	datagram, err := ParseDatagramBody(frames[9].Body)
	if err != nil || datagram.MessageID != 12 || datagram.Index != 1 || datagram.Total != 2 || string(datagram.Data) != "abc" {
		t.Fatalf("datagram %+v, %v", datagram, err)
	}
	challenge, err := ParsePathTokenBody(frames[10].Body)
	if err != nil || challenge != 0x1111 {
		t.Fatalf("path challenge %x, %v", challenge, err)
	}
	response, err := ParsePathTokenBody(frames[11].Body)
	if err != nil || response != 0x1111 {
		t.Fatalf("path response %x, %v", response, err)
	}
}

func TestDecoderSkipsUnknownFrames(t *testing.T) {
	payload := []byte{0x0e, 0x02, 0xde, 0xad, 0x01, 0x00}
	frames := decodeFrames(t, payload)
	if len(frames) != 2 {
		t.Fatalf("decoded %d frames", len(frames))
	}
	if frames[0].Type != FrameType(14) || !bytes.Equal(frames[0].Body, []byte{0xde, 0xad}) {
		t.Fatalf("unknown frame %+v", frames[0])
	}
	if spec := FrameInfo(frames[0].Type); spec.Known || spec.AckEliciting || spec.Retransmittable {
		t.Fatalf("unknown frame spec %+v", spec)
	}
	if frames[1].Type != FrameTypePing {
		t.Fatal("the frame after an unknown frame was lost")
	}
}

func TestDecoderIgnoresUnknownFlags(t *testing.T) {
	streamFinWithExtraFlags, err := AppendFrame(nil, Frame{
		Type:  FrameTypeStream,
		Flags: 0x0f,
		Body:  []byte{0x01, 0x00, 'x'},
	})
	if err != nil {
		t.Fatal(err)
	}
	frames := decodeFrames(t, streamFinWithExtraFlags)
	if len(frames) != 1 || frames[0].Flags != 0x0f {
		t.Fatalf("frames %+v", frames)
	}
	stream, err := ParseStreamBody(frames[0].Body, frames[0].Flags&FrameFlagStreamFin != 0)
	if err != nil || !stream.Fin || string(stream.Data) != "x" {
		t.Fatalf("stream %+v, %v", stream, err)
	}
}

func TestDecoderErrors(t *testing.T) {
	cases := []struct {
		name    string
		payload []byte
		err     error
	}{
		{"type without length", []byte{0x01}, ErrShortFrame},
		{"truncated length varint", []byte{0x01, 0x40}, ErrShortFrame},
		{"truncated body", []byte{0x01, 0x05, 0x00}, ErrShortFrame},
		{"length header larger than body", []byte{0x00, 0x80, 0x00, 0x00, 0x05, 0x00}, ErrShortFrame},
	}
	for _, tc := range cases {
		var decoder Decoder
		decoder.Reset(tc.payload)
		for decoder.Next() {
		}
		if !errors.Is(decoder.Err(), tc.err) {
			t.Fatalf("%s: error %v, want %v", tc.name, decoder.Err(), tc.err)
		}
	}
}

func TestDecoderFrameLimit(t *testing.T) {
	payload := bytes.Repeat([]byte{0x01, 0x00}, MaxFramesPerPacket+1)
	var decoder Decoder
	decoder.Reset(payload)
	frames := 0
	for decoder.Next() {
		frames++
	}
	if !errors.Is(decoder.Err(), ErrTooManyFrames) {
		t.Fatalf("error %v", decoder.Err())
	}
	if frames != MaxFramesPerPacket {
		t.Fatalf("decoded %d frames", frames)
	}
	var relaxed Decoder
	payload = payload[:len(payload)-2]
	relaxed.Reset(payload)
	for relaxed.Next() {
		frames++
	}
	if relaxed.Err() != nil {
		t.Fatal(relaxed.Err())
	}
}

func TestDecoderAcceptsNonMinimalFrameLength(t *testing.T) {
	frames := decodeFrames(t, []byte{0x01, 0x40, 0x00})
	if len(frames) != 1 || frames[0].Type != FrameTypePing || len(frames[0].Body) != 0 {
		t.Fatalf("frames %+v", frames)
	}
	frames = decodeFrames(t, []byte{0x14, 0x80, 0x00, 0x00, 0x02, 0x01, 0x00})
	if len(frames) != 1 || frames[0].Type != FrameTypeStream || frames[0].Flags&FrameFlagStreamFin == 0 {
		t.Fatalf("frames %+v", frames)
	}
	stream, err := ParseStreamBody(frames[0].Body, true)
	if err != nil || stream.StreamID != 1 || stream.Offset != 0 {
		t.Fatalf("stream %+v, %v", stream, err)
	}
}

func TestDecoderReset(t *testing.T) {
	var decoder Decoder
	decoder.Reset([]byte{0x01, 0x00})
	if !decoder.Next() || decoder.Frame().Type != FrameTypePing {
		t.Fatal("first payload")
	}
	if decoder.Next() {
		t.Fatal("out of range frame")
	}
	decoder.Reset([]byte{0x01, 0x00, 0x01, 0x00})
	count := 0
	for decoder.Next() {
		if decoder.Frame().Type != FrameTypePing {
			t.Fatal("unexpected frame")
		}
		count++
	}
	if count != 2 || decoder.Err() != nil {
		t.Fatalf("decoded %d frames, error %v", count, decoder.Err())
	}
}

func TestDecoderZeroAllocation(t *testing.T) {
	payload := appendStreamOK(t, nil, StreamFrame{StreamID: 1, Offset: 0, Data: make([]byte, 1024)})
	var decoder Decoder
	allocs := testing.AllocsPerRun(100, func() {
		decoder.Reset(payload)
		for decoder.Next() {
			_ = len(decoder.Frame().Body)
		}
		if decoder.Err() != nil {
			t.Fatal(decoder.Err())
		}
	})
	if allocs != 0 {
		t.Fatalf("decoding allocated %.1f times per payload", allocs)
	}
}

func TestAppendFrameRejects(t *testing.T) {
	if _, err := AppendFrame(nil, Frame{Type: 16}); !errors.Is(err, ErrFrameType) {
		t.Fatal(err)
	}
	if _, err := AppendFrame(nil, Frame{Type: FrameTypePing, Flags: 0x10}); !errors.Is(err, ErrFrameFlags) {
		t.Fatal(err)
	}
}

func TestAckFrameGoldenCompact(t *testing.T) {
	single := AckFrame{Largest: 4, Count: 1}
	single.Ranges[0] = PNRange{Start: 1, End: 4}
	encoded := appendAckOK(t, nil, &single)
	if len(encoded) != 1+1+4 {
		t.Fatalf("single range acknowledgement takes %d bytes", len(encoded))
	}
	pair := AckFrame{Largest: 9, Count: 2}
	pair.Ranges[0] = PNRange{Start: 6, End: 9}
	pair.Ranges[1] = PNRange{Start: 1, End: 4}
	encoded = appendAckOK(t, nil, &pair)
	if len(encoded) != 1+1+6 {
		t.Fatalf("two range acknowledgement takes %d bytes", len(encoded))
	}
}

func TestAckFrameMaxRanges(t *testing.T) {
	ack := AckFrame{Count: MaxAckRanges, Largest: 3*(MaxAckRanges-1) + 1}
	for index := range MaxAckRanges {
		start := uint64(3 * (MaxAckRanges - 1 - index))
		ack.Ranges[index] = PNRange{Start: start, End: start + 1}
	}
	encoded := appendAckOK(t, nil, &ack)
	frames := decodeFrames(t, encoded)
	if len(frames) != 1 {
		t.Fatalf("decoded %d frames", len(frames))
	}
	var parsed AckFrame
	if err := ParseAckBody(&parsed, frames[0].Body); err != nil {
		t.Fatal(err)
	}
	if parsed.Count != MaxAckRanges || parsed.Largest != ack.Largest {
		t.Fatalf("parsed %d ranges up to %d", parsed.Count, parsed.Largest)
	}
	for index := range MaxAckRanges {
		if parsed.Ranges[index] != ack.Ranges[index] {
			t.Fatalf("range %d changed", index)
		}
	}
	ack.Count = MaxAckRanges + 1
	if _, err := AppendAck(nil, &ack); !errors.Is(err, ErrInvalidAckFrame) {
		t.Fatal(err)
	}
}

func TestAckFrameDelaySaturates(t *testing.T) {
	ack := AckFrame{Largest: 0, Delay: math.MaxUint64, Count: 1}
	ack.Ranges[0] = PNRange{Start: 0, End: 0}
	encoded := appendAckOK(t, nil, &ack)
	frames := decodeFrames(t, encoded)
	var parsed AckFrame
	if err := ParseAckBody(&parsed, frames[0].Body); err != nil {
		t.Fatal(err)
	}
	if parsed.Delay != MaxVarint {
		t.Fatalf("oversized delay encoding parsed as %d", parsed.Delay)
	}
}

func TestAckFrameAppendRejects(t *testing.T) {
	valid := AckFrame{Largest: 4, Count: 1}
	valid.Ranges[0] = PNRange{Start: 1, End: 4}
	cases := []struct {
		name   string
		mutate func(*AckFrame)
	}{
		{"count zero", func(a *AckFrame) { a.Count = 0 }},
		{"count above max", func(a *AckFrame) { a.Count = MaxAckRanges + 1 }},
		{"largest mismatch", func(a *AckFrame) { a.Largest = 5 }},
		{"empty range", func(a *AckFrame) { a.Ranges[0] = PNRange{Start: 4, End: 3} }},
		{"largest above varint", func(a *AckFrame) {
			a.Largest = MaxVarint + 1
			a.Ranges[0] = PNRange{Start: a.Largest, End: a.Largest}
		}},
		{"ranges overlap", func(a *AckFrame) {
			a.Count = 2
			a.Ranges[0] = PNRange{Start: 3, End: 4}
			a.Ranges[1] = PNRange{Start: 2, End: 3}
		}},
		{"ranges out of order", func(a *AckFrame) {
			a.Count = 2
			a.Largest = 2
			a.Ranges[0] = PNRange{Start: 1, End: 2}
			a.Ranges[1] = PNRange{Start: 8, End: 10}
		}},
	}
	for _, tc := range cases {
		ack := valid
		ack.Ranges = [MaxAckRanges]PNRange{}
		ack.Ranges[0] = valid.Ranges[0]
		tc.mutate(&ack)
		_, err := AppendAck(nil, &ack)
		if err == nil {
			t.Fatalf("%s: appended", tc.name)
		}
	}
}

func TestParseAckBodyRejects(t *testing.T) {
	body := func(values ...uint64) []byte {
		var encoded []byte
		for _, value := range values {
			encoded = AppendVarint(encoded, value)
		}
		return encoded
	}
	for _, encoded := range [][]byte{
		nil,
		body(9),
		body(9, 0),
		body(9, 0, 1),
		body(9, 0, 0, 1),
		body(9, 0, MaxAckRanges+1, 1),
		body(9, 0, 1, 0),
		body(9, 0, 1, 11),
		body(9, 0, 2, 4),
		body(9, 0, 2, 4, 1),
		body(9, 0, 2, 4, 5, 1),
		body(9, 0, 2, 4, 1, 5),
		body(9, 0, 1, 4, 0),
		append(body(9, 0, 1, 4), 0),
	} {
		var parsed AckFrame
		if err := ParseAckBody(&parsed, encoded); !errors.Is(err, ErrInvalidAckFrame) {
			t.Fatalf("parsed an acknowledgement of %d bytes: %x", len(encoded), encoded)
		}
	}
}

func TestStreamFrameBounds(t *testing.T) {
	if _, err := AppendStream(nil, StreamFrame{StreamID: MaxVarint + 1}); !errors.Is(err, ErrValueOutOfRange) {
		t.Fatal(err)
	}
	if _, err := AppendStream(nil, StreamFrame{Offset: MaxVarint, Data: []byte{1}}); !errors.Is(err, ErrStreamOffsetOverflow) {
		t.Fatal(err)
	}
	if _, err := AppendStream(nil, StreamFrame{Offset: math.MaxUint64}); !errors.Is(err, ErrStreamOffsetOverflow) {
		t.Fatal(err)
	}
	encoded := appendStreamOK(t, nil, StreamFrame{StreamID: MaxVarint, Offset: MaxVarint, Data: nil})
	frames := decodeFrames(t, encoded)
	stream, err := ParseStreamBody(frames[0].Body, false)
	if err != nil || stream.StreamID != MaxVarint || stream.Offset != MaxVarint || len(stream.Data) != 0 {
		t.Fatalf("stream %+v, %v", stream, err)
	}
	var body []byte
	body = AppendVarint(body, 1)
	body = AppendVarint(body, MaxVarint)
	body = append(body, 1)
	if _, err := ParseStreamBody(body, false); !errors.Is(err, ErrStreamOffsetOverflow) {
		t.Fatal(err)
	}
	for _, encoded := range [][]byte{nil, {0x01}, {0x01, 0x40}} {
		if _, err := ParseStreamBody(encoded, false); !errors.Is(err, ErrInvalidFrameBody) {
			t.Fatalf("stream body %x: %v", encoded, err)
		}
	}
}

func TestDatagramFrameBounds(t *testing.T) {
	frame := DatagramFrame{MessageID: 1, Index: 0, Total: 1, Data: []byte("x")}
	encoded := appendDatagramOK(t, nil, frame)
	frames := decodeFrames(t, encoded)
	parsed, err := ParseDatagramBody(frames[0].Body)
	if err != nil || parsed.MessageID != 1 || parsed.Index != 0 || parsed.Total != 1 || string(parsed.Data) != "x" {
		t.Fatalf("datagram %+v, %v", parsed, err)
	}
	invalid := []DatagramFrame{
		{MessageID: math.MaxUint32 + 1, Total: 1},
		{MessageID: 1, Total: 0},
		{MessageID: 1, Index: 2, Total: 2},
		{MessageID: 1, Index: 1, Total: 1},
		{MessageID: 1, Total: 1, Data: make([]byte, MaxDatagramSize+1)},
	}
	for _, frame := range invalid {
		if _, err := AppendDatagram(nil, frame); !errors.Is(err, ErrInvalidDatagramFrame) {
			t.Fatalf("appended invalid datagram %+v", frame)
		}
	}
	large := DatagramFrame{MessageID: math.MaxUint32, Total: 1, Data: make([]byte, MaxDatagramSize)}
	encoded = appendDatagramOK(t, nil, large)
	frames = decodeFrames(t, encoded)
	parsed, err = ParseDatagramBody(frames[0].Body)
	if err != nil || len(parsed.Data) != MaxDatagramSize {
		t.Fatalf("large datagram %d bytes, %v", len(parsed.Data), err)
	}
	for _, bad := range [][]byte{
		nil,
		{0x01},
		{0x01, 0x00},
		{0x01, 0x00, 0x00},
		{0x01, 0x01, 0x01},
		{0x01, 0x02, 0x01},
	} {
		if _, err := ParseDatagramBody(bad); !errors.Is(err, ErrInvalidDatagramFrame) {
			t.Fatalf("parsed datagram body %x", bad)
		}
	}
	var tooLargeBody []byte
	tooLargeBody = AppendVarint(tooLargeBody, 1)
	tooLargeBody = append(tooLargeBody, 0, 1)
	tooLargeBody = append(tooLargeBody, make([]byte, MaxDatagramSize+1)...)
	if _, err := ParseDatagramBody(tooLargeBody); !errors.Is(err, ErrInvalidDatagramFrame) {
		t.Fatal(err)
	}
	var bigID []byte
	bigID = AppendVarint(bigID, math.MaxUint32+1)
	bigID = append(bigID, 0, 1)
	if _, err := ParseDatagramBody(bigID); !errors.Is(err, ErrInvalidDatagramFrame) {
		t.Fatal(err)
	}
}

func TestConnectionCloseBody(t *testing.T) {
	for _, frame := range []ConnectionCloseFrame{
		{ErrorCode: ErrorCodeNormal},
		{ErrorCode: ErrorCodeIdleTimeout, Reason: "idle"},
		{ErrorCode: MaxVarint, Reason: string(bytes.Repeat([]byte("x"), 100))},
	} {
		encoded := AppendConnectionClose(nil, frame)
		frames := decodeFrames(t, encoded)
		parsed, err := ParseConnectionCloseBody(frames[0].Body)
		if err != nil || parsed != frame {
			t.Fatalf("close %+v, %v", parsed, err)
		}
	}
	bad := [][]byte{
		nil,
		{0x01},
		{0x01, 0x05, 'h', 'i'},
		{0x01, 0x02, 'h', 'i', 'x'},
		{0x01, 0x40},
	}
	for _, body := range bad {
		if _, err := ParseConnectionCloseBody(body); !errors.Is(err, ErrInvalidFrameBody) {
			t.Fatalf("parsed close body %x", body)
		}
	}
	var nonMinimal []byte
	nonMinimal = AppendVarint(nonMinimal, ErrorCodeNormal)
	nonMinimal = append(nonMinimal, 0x40, 0x01, 'h')
	parsed, err := ParseConnectionCloseBody(nonMinimal)
	if err != nil || parsed.Reason != "h" {
		t.Fatalf("non-minimal close %+v, %v", parsed, err)
	}
}

func TestFixedVarintFrames(t *testing.T) {
	if _, err := ParseMaxDataBody(nil); !errors.Is(err, ErrInvalidFrameBody) {
		t.Fatal(err)
	}
	if _, err := ParseMaxDataBody([]byte{0x01, 0x02}); !errors.Is(err, ErrInvalidFrameBody) {
		t.Fatal(err)
	}
	if _, _, err := ParseMaxStreamDataBody([]byte{0x01}); !errors.Is(err, ErrInvalidFrameBody) {
		t.Fatal(err)
	}
	if _, _, err := ParseMaxStreamDataBody([]byte{0x40}); !errors.Is(err, ErrInvalidFrameBody) {
		t.Fatal(err)
	}
	if _, _, err := ParseMaxStreamDataBody([]byte{0x01, 0x02, 0x03}); !errors.Is(err, ErrInvalidFrameBody) {
		t.Fatal(err)
	}
	if _, err := ParseResetStreamBody([]byte{0x01, 0x02}); !errors.Is(err, ErrInvalidFrameBody) {
		t.Fatal(err)
	}
	if _, err := ParseMaxStreamsBody([]byte{0x01, 0x00}); !errors.Is(err, ErrInvalidFrameBody) {
		t.Fatal(err)
	}
	for _, length := range []int{0, 7, 9} {
		if _, err := ParsePathTokenBody(make([]byte, length)); !errors.Is(err, ErrInvalidFrameBody) {
			t.Fatalf("token of %d bytes", length)
		}
	}
	if _, err := ParsePathTokenBody([]byte{0, 0, 0, 0, 0, 0, 0, 1}); err != nil {
		t.Fatal(err)
	}
	token := binary.BigEndian.Uint64([]byte{0, 0, 0, 0, 0, 0, 0, 1})
	if token != 1 {
		t.Fatal("network byte order token")
	}
}

func TestFrameSpecs(t *testing.T) {
	cases := []struct {
		frameType       FrameType
		name            string
		ackEliciting    bool
		retransmittable bool
	}{
		{FrameTypePadding, "padding", false, false},
		{FrameTypePing, "ping", true, false},
		{FrameTypeConnectionClose, "connection_close", false, false},
		{FrameTypeAck, "ack", false, false},
		{FrameTypeStream, "stream", true, true},
		{FrameTypeMaxData, "max_data", true, true},
		{FrameTypeMaxStreamData, "max_stream_data", true, true},
		{FrameTypeResetStream, "reset_stream", true, true},
		{FrameTypeDatagram, "datagram", true, false},
		{FrameTypeMaxStreams, "max_streams", true, true},
		{FrameTypePathChallenge, "path_challenge", true, false},
		{FrameTypePathResponse, "path_response", true, false},
		{FrameTypeRepair, "repair", true, false},
		{FrameTypeFECFeedback, "fec_feedback", false, false},
	}
	for _, tc := range cases {
		spec := FrameInfo(tc.frameType)
		if !spec.Known || spec.Name != tc.name || spec.AckEliciting != tc.ackEliciting || spec.Retransmittable != tc.retransmittable {
			t.Fatalf("type %d spec %+v", tc.frameType, spec)
		}
	}
	for frameType := FrameType(14); frameType < 16; frameType++ {
		if spec := FrameInfo(frameType); spec.Known {
			t.Fatalf("reserved type %d known as %s", frameType, spec.Name)
		}
	}
	if spec := FrameInfo(FrameType(0xf4)); spec != FrameInfo(FrameTypeStream) {
		t.Fatal("FrameInfo did not mask the type to four bits")
	}
}

func TestFrameFlagsRoundTrip(t *testing.T) {
	for flags := uint8(0); flags < 16; flags++ {
		encoded, err := AppendFrame(nil, Frame{Type: FrameType(14), Flags: flags, Body: []byte{1}})
		if err != nil {
			t.Fatal(err)
		}
		frames := decodeFrames(t, encoded)
		if len(frames) != 1 || frames[0].Type != 14 || frames[0].Flags != flags {
			t.Fatalf("flags %d became %+v", flags, frames)
		}
	}
}
