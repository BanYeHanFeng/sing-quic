package trace

import (
	"time"

	"github.com/sagernet/sing-quic/udpx/wire"
)

type Frame struct {
	FrameType     string  `json:"frame_type"`
	Length        int     `json:"length"`
	StreamID      uint64  `json:"stream_id,omitempty"`
	Offset        uint64  `json:"offset,omitempty"`
	Fin           bool    `json:"fin,omitempty"`
	Maximum       uint64  `json:"maximum,omitempty"`
	Bidirectional bool    `json:"-"`
	ErrorCode     uint64  `json:"error_code,omitempty"`
	FinalSize     uint64  `json:"final_size,omitempty"`
	AckDelay      float64 `json:"ack_delay,omitempty"`
	RangesStart   uint16  `json:"-"`
	RangesCount   uint16  `json:"-"`
	Datagram      bool    `json:"-"`
	MessageID     uint64  `json:"message_id,omitempty"`
	Index         int     `json:"index,omitempty"`
	Total         int     `json:"total,omitempty"`
}

func (f Frame) AppendTraceJSON(dst []byte) []byte {
	return f.appendTraceJSON(dst, nil)
}

func (f Frame) appendTraceJSON(dst []byte, ranges [][2]uint64) []byte {
	dst = append(dst, '{')
	dst = appendStringField(dst, false, "frame_type", f.FrameType)
	dst = appendIntField(dst, true, "length", f.Length)
	if f.StreamID != 0 {
		dst = appendUintField(dst, true, "stream_id", f.StreamID)
	}
	if f.Offset != 0 {
		dst = appendUintField(dst, true, "offset", f.Offset)
	}
	if f.Fin {
		dst = appendBoolField(dst, true, "fin", true)
	}
	if f.Maximum != 0 {
		dst = appendUintField(dst, true, "maximum", f.Maximum)
	}
	if f.Bidirectional {
		dst = appendStringField(dst, true, "stream_type", "bidirectional")
	}
	if f.ErrorCode != 0 {
		dst = appendUintField(dst, true, "error_code", f.ErrorCode)
	}
	if f.FinalSize != 0 {
		dst = appendUintField(dst, true, "final_size", f.FinalSize)
	}
	if f.AckDelay != 0 {
		dst = appendFloatField(dst, true, "ack_delay", f.AckDelay)
	}
	if f.RangesCount > 0 && int(f.RangesStart)+int(f.RangesCount) <= len(ranges) {
		acked := ranges[f.RangesStart : int(f.RangesStart)+int(f.RangesCount)]
		dst = appendKey(dst, true, "acked_ranges")
		dst = append(dst, '[')
		for index, span := range acked {
			if index > 0 {
				dst = append(dst, ',')
			}
			dst = append(dst, '[')
			dst = appendUintRaw(dst, span[0])
			dst = append(dst, ',')
			dst = appendUintRaw(dst, span[1])
			dst = append(dst, ']')
		}
		dst = append(dst, ']')
	}
	if f.Datagram {
		dst = appendUintField(dst, true, "message_id", f.MessageID)
		dst = appendIntField(dst, true, "index", f.Index)
		dst = appendIntField(dst, true, "total", f.Total)
	}
	return append(dst, '}')
}

func appendUintRaw(dst []byte, value uint64) []byte {
	if value == 0 {
		return append(dst, '0')
	}
	var buffer [20]byte
	index := len(buffer)
	for value > 0 {
		index--
		buffer[index] = byte('0' + value%10)
		value /= 10
	}
	return append(dst, buffer[index:]...)
}

func DecodeFrames(payload []byte) ([]Frame, [][2]uint64) {
	if len(payload) == 0 {
		return nil, nil
	}
	var decoder wire.Decoder
	decoder.Reset(payload)
	var frames []Frame
	var ranges [][2]uint64
	for decoder.Next() {
		frames, ranges = AppendFrame(frames, ranges, decoder.Frame())
	}
	return frames, ranges
}

func AppendFrame(frames []Frame, ranges [][2]uint64, frame wire.Frame) ([]Frame, [][2]uint64) {
	if frames == nil {
		frames = make([]Frame, 0, 1)
	}
	traced := DecodeFrame(frame)
	if traced.RangesCount > 0 {
		traced.RangesStart = uint16(len(ranges))
		ranges = append(ranges, ackRangesOf(frame)...)
	}
	return append(frames, traced), ranges
}

func ackRangesOf(frame wire.Frame) [][2]uint64 {
	var parsed wire.AckFrame
	if err := wire.ParseAckBody(&parsed, frame.Body); err != nil {
		return nil
	}
	ranges := make([][2]uint64, 0, parsed.Count)
	for index := range parsed.Count {
		span := parsed.Ranges[index]
		ranges = append(ranges, [2]uint64{span.Start, span.End})
	}
	return ranges
}

func DecodeFrame(frame wire.Frame) Frame {
	info := wire.FrameInfo(frame.Type)
	traced := Frame{FrameType: info.Name, Length: len(frame.Body)}
	if !info.Known {
		traced.FrameType = "unknown"
		return traced
	}
	switch frame.Type {
	case wire.FrameTypeConnectionClose:
		parsed, err := wire.ParseConnectionCloseBody(frame.Body)
		if err == nil {
			traced.ErrorCode = parsed.ErrorCode
		}
	case wire.FrameTypeAck:
		var parsed wire.AckFrame
		if err := wire.ParseAckBody(&parsed, frame.Body); err == nil {
			traced.AckDelay = asMillis(time.Duration(parsed.Delay) * time.Microsecond)
			traced.RangesCount = uint16(parsed.Count)
		}
	case wire.FrameTypeStream:
		parsed, err := wire.ParseStreamBody(frame.Body, frame.Flags&wire.FrameFlagStreamFin != 0)
		if err == nil {
			traced.StreamID = parsed.StreamID
			traced.Offset = parsed.Offset
			traced.Length = len(parsed.Data)
			traced.Fin = parsed.Fin
		}
	case wire.FrameTypeMaxData:
		limit, err := wire.ParseMaxDataBody(frame.Body)
		if err == nil {
			traced.Maximum = limit
		}
	case wire.FrameTypeMaxStreamData:
		streamID, limit, err := wire.ParseMaxStreamDataBody(frame.Body)
		if err == nil {
			traced.StreamID = streamID
			traced.Maximum = limit
		}
	case wire.FrameTypeResetStream:
		parsed, err := wire.ParseResetStreamBody(frame.Body)
		if err == nil {
			traced.StreamID = parsed.StreamID
			traced.FinalSize = parsed.FinalOffset
			traced.ErrorCode = parsed.ErrorCode
		}
	case wire.FrameTypeDatagram:
		parsed, err := wire.ParseDatagramBody(frame.Body)
		if err == nil {
			traced.Datagram = true
			traced.MessageID = parsed.MessageID
			traced.Index = int(parsed.Index)
			traced.Total = int(parsed.Total)
			traced.Length = len(parsed.Data)
		}
	case wire.FrameTypeMaxStreams:
		limit, err := wire.ParseMaxStreamsBody(frame.Body)
		if err == nil {
			traced.Maximum = limit
			traced.Bidirectional = true
		}
	}
	return traced
}
