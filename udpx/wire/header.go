package wire

import (
	"encoding/binary"
	"errors"
	"math"
)

const (
	Version            = 1
	MaxCIDLen          = 8
	MaxPacketNumberLen = 4
	MinPacketNumberLen = 1
)

var (
	ErrShortPacket            = errors.New("udpx: packet is shorter than its header")
	ErrReservedFlags          = errors.New("udpx: reserved header flags set")
	ErrInvalidCIDLength       = errors.New("udpx: invalid connection ID length")
	ErrInvalidPacketNumberLen = errors.New("udpx: invalid packet number length")
	ErrPacketNumberOverflow   = errors.New("udpx: packet number does not fit its length")
	ErrInvalidHandshakeType   = errors.New("udpx: invalid handshake message type")
	ErrUnsupportedVersion     = errors.New("udpx: unsupported wire version")
	ErrNotLongHeader          = errors.New("udpx: packet is not a long header")
	ErrNotShortHeader         = errors.New("udpx: packet is not a short header")
)

const (
	shortHeaderBit         = 0x80
	shortFlagsCIDShift     = 5
	shortFlagsPNShift      = 3
	cidLengthCodeMask      = 0x3
	cidLengthReserved      = 0x3
	shortFlagsReservedMask = 0x07
	longFlagsTypeMask      = 0x1f
)

type CID struct {
	Bytes [MaxCIDLen]byte
	Len   uint8
}

func NewCID(b []byte) (CID, error) {
	switch len(b) {
	case 0, 4, MaxCIDLen:
	default:
		return CID{}, ErrInvalidCIDLength
	}
	var cid CID
	copy(cid.Bytes[:], b)
	cid.Len = uint8(len(b))
	return cid, nil
}

func (c CID) BytesSlice() []byte {
	return c.Bytes[:c.Len]
}

func cidCode(c CID) (byte, error) {
	switch c.Len {
	case 0:
		return 0, nil
	case 4:
		return 1, nil
	case MaxCIDLen:
		return 2, nil
	default:
		return 0, ErrInvalidCIDLength
	}
}

func cidLenOfCode(code byte) (int, error) {
	switch code {
	case 0:
		return 0, nil
	case 1:
		return 4, nil
	case 2:
		return MaxCIDLen, nil
	default:
		return 0, ErrInvalidCIDLength
	}
}

type ShortHeader struct {
	CID          CID
	PNLength     uint8
	PacketNumber uint64
}

func AppendShortHeader(dst []byte, h ShortHeader) ([]byte, error) {
	code, err := cidCode(h.CID)
	if err != nil {
		return dst, err
	}
	if h.PNLength < MinPacketNumberLen || h.PNLength > MaxPacketNumberLen {
		return dst, ErrInvalidPacketNumberLen
	}
	if h.PNLength < 8 && h.PacketNumber >= uint64(1)<<(h.PNLength*8) {
		return dst, ErrPacketNumberOverflow
	}
	flags := byte(code)<<shortFlagsCIDShift | byte(h.PNLength-1)<<shortFlagsPNShift
	dst = append(dst, flags)
	dst = append(dst, h.CID.Bytes[:h.CID.Len]...)
	for shift := int(h.PNLength-1) * 8; shift >= 0; shift -= 8 {
		dst = append(dst, byte(h.PacketNumber>>shift))
	}
	return dst, nil
}

func ParseShortHeader(packet []byte) (ShortHeader, int, error) {
	if len(packet) == 0 {
		return ShortHeader{}, 0, ErrShortPacket
	}
	flags := packet[0]
	if flags&shortHeaderBit != 0 {
		return ShortHeader{}, 0, ErrNotShortHeader
	}
	if flags&shortFlagsReservedMask != 0 {
		return ShortHeader{}, 0, ErrReservedFlags
	}
	cidLen, err := cidLenOfCode((flags >> shortFlagsCIDShift) & cidLengthCodeMask)
	if err != nil {
		return ShortHeader{}, 0, err
	}
	pnLen := (flags >> shortFlagsPNShift & 0x3) + 1
	headerLen := 1 + cidLen + int(pnLen)
	if len(packet) < headerLen {
		return ShortHeader{}, 0, ErrShortPacket
	}
	h := ShortHeader{PNLength: pnLen}
	h.CID.Len = uint8(cidLen)
	copy(h.CID.Bytes[:], packet[1:1+cidLen])
	truncated := packet[1+cidLen : headerLen]
	var pn uint64
	for _, b := range truncated {
		pn = pn<<8 | uint64(b)
	}
	h.PacketNumber = pn
	return h, headerLen, nil
}

type HandshakeType uint8

const (
	HandshakeClientHello HandshakeType = 0
	HandshakeServerHello HandshakeType = 1
	// HandshakeSessionReset is a stateless hint: the sender holds no session
	// for the echoed connection ID. It carries no body.
	HandshakeSessionReset HandshakeType = 2
	// HandshakePathProbe and HandshakePathProbeResponse form a stateless echo
	// used by the client to measure loss on candidate sockets without
	// touching the session: the server copies the nonce back to the source
	// address. It carries no connection ID.
	HandshakePathProbe         HandshakeType = 3
	HandshakePathProbeResponse HandshakeType = 4

	maxHandshakeType = HandshakePathProbeResponse
)

type LongHeader struct {
	Type    HandshakeType
	Version uint16
	CID     CID
}

func AppendSessionReset(dst []byte, cid CID) ([]byte, error) {
	return AppendLongHeader(dst, LongHeader{
		Type:    HandshakeSessionReset,
		Version: Version,
		CID:     cid,
	})
}

func AppendLongHeader(dst []byte, h LongHeader) ([]byte, error) {
	if h.Type > maxHandshakeType {
		return dst, ErrInvalidHandshakeType
	}
	code, err := cidCode(h.CID)
	if err != nil {
		return dst, err
	}
	flags := byte(shortHeaderBit) | byte(code)<<shortFlagsCIDShift | byte(h.Type)&longFlagsTypeMask
	dst = append(dst, flags)
	dst = binary.BigEndian.AppendUint16(dst, h.Version)
	dst = append(dst, h.CID.Bytes[:h.CID.Len]...)
	return dst, nil
}

func ParseLongHeader(packet []byte) (LongHeader, int, error) {
	if len(packet) < 1 {
		return LongHeader{}, 0, ErrShortPacket
	}
	flags := packet[0]
	if flags&shortHeaderBit == 0 {
		return LongHeader{}, 0, ErrNotLongHeader
	}
	messageType := flags & longFlagsTypeMask
	if messageType > byte(maxHandshakeType) {
		return LongHeader{}, 0, ErrInvalidHandshakeType
	}
	cidLen, err := cidLenOfCode((flags >> shortFlagsCIDShift) & cidLengthCodeMask)
	if err != nil {
		return LongHeader{}, 0, err
	}
	headerLen := 1 + 2 + cidLen
	if len(packet) < headerLen {
		return LongHeader{}, 0, ErrShortPacket
	}
	h := LongHeader{
		Type:    HandshakeType(messageType),
		Version: binary.BigEndian.Uint16(packet[1:3]),
	}
	if h.Version != Version {
		return LongHeader{}, 0, ErrUnsupportedVersion
	}
	h.CID.Len = uint8(cidLen)
	copy(h.CID.Bytes[:], packet[3:headerLen])
	return h, headerLen, nil
}

func SelectPacketNumberLength(pn, largestAcked uint64) uint8 {
	if pn <= largestAcked {
		return MinPacketNumberLen
	}
	delta := pn - largestAcked
	for length := uint8(1); length < MaxPacketNumberLen; length++ {
		if delta < uint64(1)<<(length*8-1) {
			return length
		}
	}
	return MaxPacketNumberLen
}

// value using the largest packet number received so far (RFC 9000 A.3).
func ReconstructPacketNumber(largest uint64, largestValid bool, truncated uint64, pnLen uint8) (uint64, error) {
	if pnLen < MinPacketNumberLen || pnLen > MaxPacketNumberLen {
		return 0, ErrInvalidPacketNumberLen
	}
	bits := int(pnLen) * 8
	if truncated >= uint64(1)<<bits {
		return 0, ErrPacketNumberOverflow
	}
	if !largestValid || largest == math.MaxUint64 {
		return truncated, nil
	}
	expected := largest + 1
	window := uint64(1) << bits
	half := window / 2
	mask := window - 1
	candidate := expected&^mask | truncated
	if candidate+half <= expected && candidate < uint64(1)<<62-window {
		return candidate + window, nil
	}
	if candidate > expected && candidate-expected > half && candidate >= window {
		return candidate - window, nil
	}
	return candidate, nil
}

type PacketNumberTracker struct {
	largest uint64
	valid   bool
}

func (t *PacketNumberTracker) Reset() {
	t.largest = 0
	t.valid = false
}

func (t *PacketNumberTracker) Largest() (uint64, bool) {
	return t.largest, t.valid
}

func (t *PacketNumberTracker) Update(pn uint64) {
	if !t.valid || pn > t.largest {
		t.largest = pn
		t.valid = true
	}
}

func (t *PacketNumberTracker) Reconstruct(truncated uint64, pnLen uint8) (uint64, error) {
	return ReconstructPacketNumber(t.largest, t.valid, truncated, pnLen)
}
