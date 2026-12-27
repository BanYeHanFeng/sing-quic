package wire

import "errors"

type FrameType uint8

const (
	FrameTypePadding FrameType = iota
	FrameTypePing
	FrameTypeConnectionClose
	FrameTypeAck
	FrameTypeStream
	FrameTypeMaxData
	FrameTypeMaxStreamData
	FrameTypeResetStream
	FrameTypeDatagram
	FrameTypeMaxStreams
	FrameTypePathChallenge
	FrameTypePathResponse
	FrameTypeRepair
	FrameTypeFECFeedback
)

const (
	FrameTypeMask            = 0x0f
	FrameFlagsShift          = 4
	FrameFlagStreamFin uint8 = 1 << 0
	MaxFramesPerPacket       = 1024
	MaxAckRanges             = 64
	MaxDatagramSize          = 65535
)

var (
	ErrShortFrame           = errors.New("udpx: frame is truncated")
	ErrTooManyFrames        = errors.New("udpx: too many frames in packet")
	ErrFrameFlags           = errors.New("udpx: frame flags out of range")
	ErrFrameType            = errors.New("udpx: frame type out of range")
	ErrValueOutOfRange      = errors.New("udpx: value out of range")
	ErrInvalidAckFrame      = errors.New("udpx: invalid acknowledgement frame")
	ErrStreamOffsetOverflow = errors.New("udpx: stream offset overflow")
	ErrInvalidDatagramFrame = errors.New("udpx: invalid datagram frame")
	ErrInvalidFrameBody     = errors.New("udpx: invalid frame body")
)

type Frame struct {
	Type  FrameType
	Flags uint8
	Body  []byte
}

type FrameSpec struct {
	Known           bool
	Name            string
	AckEliciting    bool
	Retransmittable bool
}

var frameSpecs = [16]FrameSpec{
	FrameTypePadding:         {Known: true, Name: "padding"},
	FrameTypePing:            {Known: true, Name: "ping", AckEliciting: true},
	FrameTypeConnectionClose: {Known: true, Name: "connection_close"},
	FrameTypeAck:             {Known: true, Name: "ack"},
	FrameTypeStream:          {Known: true, Name: "stream", AckEliciting: true, Retransmittable: true},
	FrameTypeMaxData:         {Known: true, Name: "max_data", AckEliciting: true, Retransmittable: true},
	FrameTypeMaxStreamData:   {Known: true, Name: "max_stream_data", AckEliciting: true, Retransmittable: true},
	FrameTypeResetStream:     {Known: true, Name: "reset_stream", AckEliciting: true, Retransmittable: true},
	FrameTypeDatagram:        {Known: true, Name: "datagram", AckEliciting: true},
	FrameTypeMaxStreams:      {Known: true, Name: "max_streams", AckEliciting: true, Retransmittable: true},
	FrameTypePathChallenge:   {Known: true, Name: "path_challenge", AckEliciting: true},
	FrameTypePathResponse:    {Known: true, Name: "path_response", AckEliciting: true},
	FrameTypeRepair:          {Known: true, Name: "repair", AckEliciting: true},
	FrameTypeFECFeedback:     {Known: true, Name: "fec_feedback"},
}

func FrameInfo(frameType FrameType) FrameSpec {
	return frameSpecs[frameType&FrameTypeMask]
}

type Decoder struct {
	src    []byte
	frame  Frame
	frames int
	err    error
}

func (d *Decoder) Reset(payload []byte) {
	d.src = payload
	d.frame = Frame{}
	d.frames = 0
	d.err = nil
}

func (d *Decoder) Next() bool {
	if d.err != nil {
		return false
	}
	if len(d.src) == 0 {
		return false
	}
	if d.frames >= MaxFramesPerPacket {
		d.err = ErrTooManyFrames
		return false
	}
	raw := d.src[0]
	length, varintBytes, err := ParseVarint(d.src[1:])
	if err != nil {
		d.err = ErrShortFrame
		return false
	}
	start := 1 + varintBytes
	if length > uint64(len(d.src)-start) {
		d.err = ErrShortFrame
		return false
	}
	end := start + int(length)
	d.frame = Frame{
		Type:  FrameType(raw & FrameTypeMask),
		Flags: raw >> FrameFlagsShift,
		Body:  d.src[start:end],
	}
	d.src = d.src[end:]
	d.frames++
	return true
}

func (d *Decoder) Frame() Frame {
	return d.frame
}

func (d *Decoder) Err() error {
	return d.err
}
