package wire

import (
	"encoding/binary"
	"errors"
)

const (
	PathProbeNonceLen = 8
	PathProbeSize     = 64
)

var ErrInvalidPathProbe = errors.New("udpx: invalid path probe")

// AppendPathProbe builds a fixed-size stateless probe packet. The server
// echoes a probe back as a response carrying the same nonce, so a smaller
// request never turns into a larger reply.
func AppendPathProbe(dst []byte, nonce uint64, response bool) ([]byte, error) {
	probeType := HandshakePathProbe
	if response {
		probeType = HandshakePathProbeResponse
	}
	dst, err := AppendLongHeader(dst, LongHeader{Type: probeType, Version: Version})
	if err != nil {
		return dst, err
	}
	dst = binary.BigEndian.AppendUint64(dst, nonce)
	for len(dst) < PathProbeSize {
		dst = append(dst, 0)
	}
	return dst, nil
}

func ParsePathProbe(packet []byte) (nonce uint64, response bool, err error) {
	header, headerLen, err := ParseLongHeader(packet)
	if err != nil {
		return 0, false, err
	}
	switch header.Type {
	case HandshakePathProbe:
	case HandshakePathProbeResponse:
		response = true
	default:
		return 0, false, ErrInvalidPathProbe
	}
	if header.CID.Len != 0 || len(packet) != PathProbeSize || headerLen+PathProbeNonceLen > len(packet) {
		return 0, false, ErrInvalidPathProbe
	}
	nonce = binary.BigEndian.Uint64(packet[headerLen : headerLen+PathProbeNonceLen])
	return nonce, response, nil
}
