package wire

import (
	"encoding/binary"
	"math"
)

func AppendFrame(dst []byte, frame Frame) ([]byte, error) {
	if frame.Type > FrameTypeMask {
		return dst, ErrFrameType
	}
	if frame.Flags > 0x0f {
		return dst, ErrFrameFlags
	}
	return appendTypedFrame(dst, frame.Type, frame.Flags, frame.Body), nil
}

func appendTypedFrame(dst []byte, frameType FrameType, flags uint8, body []byte) []byte {
	return append(appendFramePrefix(dst, frameType, flags, uint64(len(body))), body...)
}

func appendFramePrefix(dst []byte, frameType FrameType, flags uint8, bodyLen uint64) []byte {
	dst = append(dst, byte(frameType)|flags<<FrameFlagsShift)
	return AppendVarint(dst, bodyLen)
}

func AppendPadding(dst []byte, bodyLen int) []byte {
	if bodyLen < 0 {
		bodyLen = 0
	}
	dst = appendFramePrefix(dst, FrameTypePadding, 0, uint64(bodyLen))
	for range bodyLen {
		dst = append(dst, 0)
	}
	return dst
}

func AppendPing(dst []byte) []byte {
	return appendFramePrefix(dst, FrameTypePing, 0, 0)
}

type ConnectionCloseFrame struct {
	ErrorCode uint64
	Reason    string
}

func AppendConnectionClose(dst []byte, frame ConnectionCloseFrame) []byte {
	bodyLen := uint64(varintLen(frame.ErrorCode) + varintLen(uint64(len(frame.Reason))) + len(frame.Reason))
	dst = appendFramePrefix(dst, FrameTypeConnectionClose, 0, bodyLen)
	dst = AppendVarint(dst, frame.ErrorCode)
	dst = AppendVarint(dst, uint64(len(frame.Reason)))
	return append(dst, frame.Reason...)
}

func ParseConnectionCloseBody(body []byte) (ConnectionCloseFrame, error) {
	errorCode, offset, err := ParseVarint(body)
	if err != nil {
		return ConnectionCloseFrame{}, ErrInvalidFrameBody
	}
	reasonLen, n, err := ParseVarint(body[offset:])
	if err != nil {
		return ConnectionCloseFrame{}, ErrInvalidFrameBody
	}
	offset += n
	if reasonLen != uint64(len(body)-offset) {
		return ConnectionCloseFrame{}, ErrInvalidFrameBody
	}
	return ConnectionCloseFrame{
		ErrorCode: errorCode,
		Reason:    string(body[offset:]),
	}, nil
}

type PNRange struct {
	Start uint64
	End   uint64
}

type AckFrame struct {
	Largest uint64
	Delay   uint64
	Ranges  [MaxAckRanges]PNRange
	Count   int
}

func AppendAck(dst []byte, frame *AckFrame) ([]byte, error) {
	if frame.Count < 1 || frame.Count > MaxAckRanges {
		return dst, ErrInvalidAckFrame
	}
	if frame.Ranges[0].End != frame.Largest {
		return dst, ErrInvalidAckFrame
	}
	if frame.Largest > MaxVarint {
		return dst, ErrValueOutOfRange
	}
	delay := frame.Delay
	if delay > MaxVarint {
		delay = MaxVarint
	}
	firstRange := frame.Ranges[0].End - frame.Ranges[0].Start + 1
	if firstRange > MaxVarint {
		return dst, ErrInvalidAckFrame
	}
	bodyLen := uint64(varintLen(frame.Largest) + varintLen(delay) + varintLen(uint64(frame.Count)) + varintLen(firstRange))
	for index := range frame.Count {
		current := frame.Ranges[index]
		if current.Start > current.End {
			return dst, ErrInvalidAckFrame
		}
		if index == 0 {
			continue
		}
		previous := frame.Ranges[index-1]
		if current.End+1 >= previous.Start {
			return dst, ErrInvalidAckFrame
		}
		bodyLen += uint64(varintLen(previous.Start-current.End-2) + varintLen(current.End-current.Start))
	}
	dst = appendFramePrefix(dst, FrameTypeAck, 0, bodyLen)
	dst = AppendVarint(dst, frame.Largest)
	dst = AppendVarint(dst, delay)
	dst = AppendVarint(dst, uint64(frame.Count))
	dst = AppendVarint(dst, firstRange)
	for index := 1; index < frame.Count; index++ {
		previous, current := frame.Ranges[index-1], frame.Ranges[index]
		dst = AppendVarint(dst, previous.Start-current.End-2)
		dst = AppendVarint(dst, current.End-current.Start)
	}
	return dst, nil
}

func ParseAckBody(frame *AckFrame, body []byte) error {
	largest, offset, err := ParseVarint(body)
	if err != nil {
		return ErrInvalidAckFrame
	}
	delay, n, err := ParseVarint(body[offset:])
	if err != nil {
		return ErrInvalidAckFrame
	}
	offset += n
	count, n, err := ParseVarint(body[offset:])
	if err != nil {
		return ErrInvalidAckFrame
	}
	offset += n
	if count < 1 || count > MaxAckRanges {
		return ErrInvalidAckFrame
	}
	first, n, err := ParseVarint(body[offset:])
	if err != nil {
		return ErrInvalidAckFrame
	}
	offset += n
	if first == 0 || first-1 > largest {
		return ErrInvalidAckFrame
	}
	frame.Largest = largest
	frame.Delay = delay
	frame.Count = int(count)
	frame.Ranges[0] = PNRange{Start: largest - (first - 1), End: largest}
	for index := 1; index < frame.Count; index++ {
		gap, n, err := ParseVarint(body[offset:])
		if err != nil {
			return ErrInvalidAckFrame
		}
		offset += n
		size, n, err := ParseVarint(body[offset:])
		if err != nil {
			return ErrInvalidAckFrame
		}
		offset += n
		previous := frame.Ranges[index-1]
		if gap+2 > previous.Start {
			return ErrInvalidAckFrame
		}
		end := previous.Start - gap - 2
		if size > end {
			return ErrInvalidAckFrame
		}
		frame.Ranges[index] = PNRange{Start: end - size, End: end}
	}
	if offset != len(body) {
		return ErrInvalidAckFrame
	}
	return nil
}

type StreamFrame struct {
	StreamID uint64
	Offset   uint64
	Fin      bool
	Data     []byte
}

func AppendStream(dst []byte, frame StreamFrame) ([]byte, error) {
	if frame.StreamID > MaxVarint {
		return dst, ErrValueOutOfRange
	}
	if frame.Offset > MaxVarint || uint64(len(frame.Data)) > MaxVarint-frame.Offset {
		return dst, ErrStreamOffsetOverflow
	}
	var flags uint8
	if frame.Fin {
		flags = FrameFlagStreamFin
	}
	bodyLen := uint64(varintLen(frame.StreamID) + varintLen(frame.Offset) + len(frame.Data))
	dst = appendFramePrefix(dst, FrameTypeStream, flags, bodyLen)
	dst = AppendVarint(dst, frame.StreamID)
	dst = AppendVarint(dst, frame.Offset)
	return append(dst, frame.Data...), nil
}

func ParseStreamBody(body []byte, fin bool) (StreamFrame, error) {
	streamID, offset, err := ParseVarint(body)
	if err != nil {
		return StreamFrame{}, ErrInvalidFrameBody
	}
	streamOffset, n, err := ParseVarint(body[offset:])
	if err != nil {
		return StreamFrame{}, ErrInvalidFrameBody
	}
	offset += n
	data := body[offset:]
	if uint64(len(data)) > MaxVarint-streamOffset {
		return StreamFrame{}, ErrStreamOffsetOverflow
	}
	return StreamFrame{
		StreamID: streamID,
		Offset:   streamOffset,
		Fin:      fin,
		Data:     data,
	}, nil
}

func AppendMaxData(dst []byte, limit uint64) []byte {
	return appendVarintFrame(dst, FrameTypeMaxData, limit)
}

func ParseMaxDataBody(body []byte) (uint64, error) {
	return parseSingleVarintBody(body)
}

func AppendMaxStreamData(dst []byte, streamID, limit uint64) []byte {
	bodyLen := uint64(varintLen(streamID) + varintLen(limit))
	dst = appendFramePrefix(dst, FrameTypeMaxStreamData, 0, bodyLen)
	dst = AppendVarint(dst, streamID)
	return AppendVarint(dst, limit)
}

func ParseMaxStreamDataBody(body []byte) (streamID, limit uint64, err error) {
	streamID, offset, err := ParseVarint(body)
	if err != nil {
		return 0, 0, ErrInvalidFrameBody
	}
	limit, n, err := ParseVarint(body[offset:])
	if err != nil || offset+n != len(body) {
		return 0, 0, ErrInvalidFrameBody
	}
	return streamID, limit, nil
}

type ResetStreamFrame struct {
	StreamID    uint64
	FinalOffset uint64
	ErrorCode   uint64
}

func AppendResetStream(dst []byte, frame ResetStreamFrame) []byte {
	bodyLen := uint64(varintLen(frame.StreamID) + varintLen(frame.FinalOffset) + varintLen(frame.ErrorCode))
	dst = appendFramePrefix(dst, FrameTypeResetStream, 0, bodyLen)
	dst = AppendVarint(dst, frame.StreamID)
	dst = AppendVarint(dst, frame.FinalOffset)
	return AppendVarint(dst, frame.ErrorCode)
}

func ParseResetStreamBody(body []byte) (ResetStreamFrame, error) {
	streamID, offset, err := ParseVarint(body)
	if err != nil {
		return ResetStreamFrame{}, ErrInvalidFrameBody
	}
	finalOffset, n, err := ParseVarint(body[offset:])
	if err != nil {
		return ResetStreamFrame{}, ErrInvalidFrameBody
	}
	offset += n
	errorCode, n, err := ParseVarint(body[offset:])
	if err != nil || offset+n != len(body) {
		return ResetStreamFrame{}, ErrInvalidFrameBody
	}
	return ResetStreamFrame{StreamID: streamID, FinalOffset: finalOffset, ErrorCode: errorCode}, nil
}

type DatagramFrame struct {
	MessageID uint64
	Index     uint8
	Total     uint8
	Data      []byte
}

func AppendDatagram(dst []byte, frame DatagramFrame) ([]byte, error) {
	if frame.MessageID > math.MaxUint32 {
		return dst, ErrInvalidDatagramFrame
	}
	if len(frame.Data) > MaxDatagramSize {
		return dst, ErrInvalidDatagramFrame
	}
	if frame.Total == 0 || frame.Index >= frame.Total {
		return dst, ErrInvalidDatagramFrame
	}
	if frame.Total == 1 && frame.Index != 0 {
		return dst, ErrInvalidDatagramFrame
	}
	bodyLen := uint64(varintLen(frame.MessageID) + 2 + len(frame.Data))
	dst = appendFramePrefix(dst, FrameTypeDatagram, 0, bodyLen)
	dst = AppendVarint(dst, frame.MessageID)
	dst = append(dst, frame.Index, frame.Total)
	return append(dst, frame.Data...), nil
}

func ParseDatagramBody(body []byte) (DatagramFrame, error) {
	messageID, offset, err := ParseVarint(body)
	if err != nil {
		return DatagramFrame{}, ErrInvalidDatagramFrame
	}
	if messageID > math.MaxUint32 {
		return DatagramFrame{}, ErrInvalidDatagramFrame
	}
	if len(body)-offset < 2 {
		return DatagramFrame{}, ErrInvalidDatagramFrame
	}
	index := body[offset]
	total := body[offset+1]
	data := body[offset+2:]
	if total == 0 || index >= total || total == 1 && index != 0 {
		return DatagramFrame{}, ErrInvalidDatagramFrame
	}
	if len(data) > MaxDatagramSize {
		return DatagramFrame{}, ErrInvalidDatagramFrame
	}
	return DatagramFrame{MessageID: messageID, Index: index, Total: total, Data: data}, nil
}

func AppendMaxStreams(dst []byte, limit uint64) []byte {
	return appendVarintFrame(dst, FrameTypeMaxStreams, limit)
}

func ParseMaxStreamsBody(body []byte) (uint64, error) {
	return parseSingleVarintBody(body)
}

func AppendPathChallenge(dst []byte, token uint64) []byte {
	return appendPathToken(dst, FrameTypePathChallenge, token)
}

func AppendPathResponse(dst []byte, token uint64) []byte {
	return appendPathToken(dst, FrameTypePathResponse, token)
}

func ParsePathTokenBody(body []byte) (uint64, error) {
	if len(body) != 8 {
		return 0, ErrInvalidFrameBody
	}
	return binary.BigEndian.Uint64(body), nil
}

func appendPathToken(dst []byte, frameType FrameType, token uint64) []byte {
	return binary.BigEndian.AppendUint64(appendFramePrefix(dst, frameType, 0, 8), token)
}

func appendVarintFrame(dst []byte, frameType FrameType, value uint64) []byte {
	dst = appendFramePrefix(dst, frameType, 0, uint64(varintLen(value)))
	return AppendVarint(dst, value)
}

func parseSingleVarintBody(body []byte) (uint64, error) {
	value, n, err := ParseVarint(body)
	if err != nil || n != len(body) {
		return 0, ErrInvalidFrameBody
	}
	return value, nil
}

const (
	ErrorCodeNormal           uint64 = 0
	ErrorCodeIdleTimeout      uint64 = 1
	ErrorCodeProtocolError    uint64 = 2
	ErrorCodeFlowControlError uint64 = 3
	ErrorCodeStreamReset      uint64 = 4
	ErrorCodeInternalError    uint64 = 5
)
