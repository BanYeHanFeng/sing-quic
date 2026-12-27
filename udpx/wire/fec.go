package wire

import (
	"encoding/binary"
	"errors"
)

const (
	repairFrameHeaderLen = 12
	fecFeedbackBodyLen   = 2
)

var (
	ErrInvalidRepairFrame = errors.New("udpx: invalid repair frame")
	ErrInvalidFECFeedback = errors.New("udpx: invalid fec feedback frame")
)

type RepairFrame struct {
	Seed uint32
	Mask uint64
	Data []byte
}

func AppendRepair(dst []byte, frame RepairFrame) []byte {
	bodyLen := uint64(repairFrameHeaderLen + len(frame.Data))
	dst = appendFramePrefix(dst, FrameTypeRepair, 0, bodyLen)
	dst = binary.BigEndian.AppendUint32(dst, frame.Seed)
	dst = binary.BigEndian.AppendUint64(dst, frame.Mask)
	return append(dst, frame.Data...)
}

func ParseRepairBody(body []byte) (RepairFrame, error) {
	if len(body) < repairFrameHeaderLen {
		return RepairFrame{}, ErrInvalidRepairFrame
	}
	return RepairFrame{
		Seed: binary.BigEndian.Uint32(body),
		Mask: binary.BigEndian.Uint64(body[4:12]),
		Data: body[12:],
	}, nil
}

func AppendFECFeedback(dst []byte, loss uint16) []byte {
	dst = appendFramePrefix(dst, FrameTypeFECFeedback, 0, fecFeedbackBodyLen)
	return binary.BigEndian.AppendUint16(dst, loss)
}

func ParseFECFeedbackBody(body []byte) (uint16, error) {
	if len(body) != fecFeedbackBodyLen {
		return 0, ErrInvalidFECFeedback
	}
	return binary.BigEndian.Uint16(body), nil
}
