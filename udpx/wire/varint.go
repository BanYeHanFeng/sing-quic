package wire

import "errors"

const (
	MaxVarint    = 1<<62 - 1
	varintMaxLen = 8
)

var ErrVarintTruncated = errors.New("udpx: truncated varint")

func AppendVarint(dst []byte, value uint64) []byte {
	if value > MaxVarint {
		value = MaxVarint
	}
	switch {
	case value <= 0x3f:
		return append(dst, byte(value))
	case value <= 0x3fff:
		return append(dst, byte(value>>8)|0x40, byte(value))
	case value <= 0x3fffffff:
		return append(dst, byte(value>>24)|0x80, byte(value>>16), byte(value>>8), byte(value))
	default:
		return append(dst, byte(value>>56)|0xc0, byte(value>>48), byte(value>>40), byte(value>>32),
			byte(value>>24), byte(value>>16), byte(value>>8), byte(value))
	}
}

func ParseVarint(src []byte) (uint64, int, error) {
	if len(src) == 0 {
		return 0, 0, ErrVarintTruncated
	}
	length := 1 << (src[0] >> 6)
	if len(src) < length {
		return 0, 0, ErrVarintTruncated
	}
	value := uint64(src[0] & 0x3f)
	for _, b := range src[1:length] {
		value = value<<8 | uint64(b)
	}
	return value, length, nil
}

func varintLen(value uint64) int {
	switch {
	case value <= 0x3f:
		return 1
	case value <= 0x3fff:
		return 2
	case value <= 0x3fffffff:
		return 4
	default:
		return 8
	}
}
