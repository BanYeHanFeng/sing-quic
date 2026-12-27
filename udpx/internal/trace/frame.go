package trace

import (
	"time"

	"github.com/sagernet/sing-quic/udpx/wire"
)

type Frame struct {
	FrameType     string      `json:"frame_type"`
	Length        int         `json:"length"`
	StreamID      uint64      `json:"stream_id,omitempty"`
	Offset        uint64      `json:"offset,omitempty"`
	Fin           bool        `json:"fin,omitempty"`
	Maximum       uint64      `json:"maximum,omitempty"`
	Bidirectional bool        `json:"bidirectional,omitempty"`
	ErrorCode     uint64      `json:"error_code,omitempty"`
	FinalSize     uint64      `json:"final_size,omitempty"`
	AckDelay      float64     `json:"ack_delay,omitempty"`
	AckedRanges   [][2]uint64 `json:"acked_ranges,omitempty"`
	Datagram      bool        `json:"-"`
	MessageID     uint64      `json:"message_id,omitempty"`
	Index         int         `json:"index,omitempty"`
	Total         int         `json:"total,omitempty"`
	RepairSeed    uint32      `json:"repair_seed,omitempty"`
	RepairMask    uint64      `json:"repair_mask,omitempty"`
	FeedbackLoss  float64     `json:"feedback_loss,omitempty"`
}

func asMillis(duration time.Duration) float64 {
	return float64(duration) / float64(time.Millisecond)
}

func DecodeFrames(payload []byte) []Frame {
	if len(payload) == 0 {
		return nil
	}
	var decoder wire.Decoder
	decoder.Reset(payload)
	var frames []Frame
	for decoder.Next() {
		frames = AppendFrame(frames, decoder.Frame())
	}
	return frames
}

func AppendFrame(frames []Frame, frame wire.Frame) []Frame {
	if frames == nil {
		frames = make([]Frame, 0, 1)
	}
	return append(frames, DecodeFrame(frame))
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
			traced.AckedRanges = make([][2]uint64, parsed.Count)
			for index := range parsed.Count {
				span := parsed.Ranges[index]
				traced.AckedRanges[index] = [2]uint64{span.Start, span.End}
			}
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
	case wire.FrameTypeRepair:
		parsed, err := wire.ParseRepairBody(frame.Body)
		if err == nil {
			traced.RepairSeed = parsed.Seed
			traced.RepairMask = parsed.Mask
			traced.Length = len(parsed.Data)
		}
	case wire.FrameTypeFECFeedback:
		loss, err := wire.ParseFECFeedbackBody(frame.Body)
		if err == nil {
			traced.FeedbackLoss = float64(loss) / 65535
		}
	}
	return traced
}
