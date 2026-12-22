package faketcp

import (
	"encoding/binary"
	"net/netip"
)

const (
	tcpFlagFIN             uint8 = 0x01
	tcpFlagSYN             uint8 = 0x02
	tcpFlagRST             uint8 = 0x04
	tcpFlagPSH             uint8 = 0x08
	tcpFlagACK             uint8 = 0x10
	tcpOptionEOL                 = 0
	tcpOptionNOP                 = 1
	tcpOptionMSS                 = 2
	tcpOptionWindowScale         = 3
	tcpOptionSACKPermitted       = 4
	tcpOptionTimestamp           = 8
	ipv4MinimumLen               = 20
	ipv6MinimumLen               = 40
	tcpMinimumLen                = 20
	ipv4HeaderLen                = 20
	ipv6HeaderLen                = 40
	tcpHeaderLen                 = 20
	ipProtocolTCP                = 6
	ipv4DFFlag                   = 0x4000
	ipv6TrafficClass             = 0
)

type segmentTimestamp struct {
	enabled bool
	value   uint32
	echo    uint32
}

type segmentHeader struct {
	ttl       uint8
	ipID      uint16
	window    uint16
	options   []byte
	timestamp segmentTimestamp
}

type segment struct {
	src       netip.AddrPort
	dst       netip.AddrPort
	seq       uint32
	ack       uint32
	flags     uint8
	window    uint16
	ttl       uint8
	ipID      uint16
	options   []byte
	tsPresent bool
	tsVal     uint32
	tsEcho    uint32
	payload   []byte
}

func checksumAdd(sum uint32, data []byte) uint32 {
	for len(data) >= 8 {
		word := binary.BigEndian.Uint64(data)
		sum += uint32(word>>48) + uint32(word>>32)&0xffff + uint32(word>>16)&0xffff + uint32(word)&0xffff
		data = data[8:]
	}
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data))
		data = data[2:]
	}
	if len(data) == 1 {
		sum += uint32(data[0]) << 8
	}
	return sum
}

func checksumFinish(sum uint32) uint16 {
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return ^uint16(sum)
}

func pseudoHeaderSum(src, dst netip.Addr, transportLen int) uint32 {
	src = src.Unmap()
	dst = dst.Unmap()
	if src.Is4() {
		var pseudo [12]byte
		copy(pseudo[0:4], src.AsSlice())
		copy(pseudo[4:8], dst.AsSlice())
		pseudo[9] = ipProtocolTCP
		binary.BigEndian.PutUint16(pseudo[10:12], uint16(transportLen))
		return checksumAdd(0, pseudo[:])
	}
	var pseudo [40]byte
	copy(pseudo[0:16], src.AsSlice())
	copy(pseudo[16:32], dst.AsSlice())
	binary.BigEndian.PutUint32(pseudo[32:36], uint32(transportLen))
	pseudo[39] = ipProtocolTCP
	return checksumAdd(0, pseudo[:])
}

func buildSegment(
	src netip.AddrPort,
	dst netip.AddrPort,
	seq uint32,
	ack uint32,
	flags uint8,
	header segmentHeader,
	payload []byte,
) []byte {
	srcAddr := src.Addr().Unmap()
	dstAddr := dst.Addr().Unmap()
	if !srcAddr.IsValid() || !dstAddr.IsValid() || srcAddr.Is4() != dstAddr.Is4() {
		return nil
	}
	ipHeaderLen := ipv4HeaderLen
	if !srcAddr.Is4() {
		ipHeaderLen = ipv6HeaderLen
	}
	tcpLen := tcpHeaderLen + len(header.options) + len(payload)
	frame := make([]byte, ipHeaderLen+tcpLen)
	built, ok := buildSegmentHeader(frame, src, dst, seq, ack, flags, header, payload)
	if !ok {
		return nil
	}
	copy(frame[len(built):], payload)
	return frame
}

func buildSegmentHeader(
	header []byte,
	src netip.AddrPort,
	dst netip.AddrPort,
	seq uint32,
	ack uint32,
	flags uint8,
	spec segmentHeader,
	payload []byte,
) ([]byte, bool) {
	srcAddr := src.Addr().Unmap()
	dstAddr := dst.Addr().Unmap()
	if !srcAddr.IsValid() || !dstAddr.IsValid() || srcAddr.Is4() != dstAddr.Is4() {
		return nil, false
	}
	ipHeaderLen := ipv4HeaderLen
	if !srcAddr.Is4() {
		ipHeaderLen = ipv6HeaderLen
	}
	optionLen := len(spec.options)
	if spec.timestamp.enabled {
		optionLen += tcpTimestampOptionLen
	}
	tcpHeaderWithOptions := tcpHeaderLen + optionLen
	headerLen := ipHeaderLen + tcpHeaderWithOptions
	if len(header) < headerLen {
		return nil, false
	}
	frame := header[:headerLen]
	tcpLen := tcpHeaderWithOptions + len(payload)
	ip := frame[:ipHeaderLen]
	if srcAddr.Is4() {
		ip[0] = 0x45
		ip[1] = 0
		binary.BigEndian.PutUint16(ip[2:4], uint16(headerLen+len(payload)))
		binary.BigEndian.PutUint16(ip[4:6], spec.ipID)
		binary.BigEndian.PutUint16(ip[6:8], ipv4DFFlag)
		ip[8] = spec.ttl
		ip[9] = ipProtocolTCP
		binary.BigEndian.PutUint16(ip[10:12], 0)
		copy(ip[12:16], srcAddr.AsSlice())
		copy(ip[16:20], dstAddr.AsSlice())
		binary.BigEndian.PutUint16(ip[10:12], checksumFinish(checksumAdd(0, ip)))
	} else {
		ip[0] = 0x60 | ipv6TrafficClass<<4
		clear(ip[1:4])
		binary.BigEndian.PutUint16(ip[4:6], uint16(tcpLen))
		ip[6] = ipProtocolTCP
		ip[7] = spec.ttl
		copy(ip[8:24], srcAddr.AsSlice())
		copy(ip[24:40], dstAddr.AsSlice())
	}

	tcp := frame[ipHeaderLen:]
	binary.BigEndian.PutUint16(tcp[0:2], src.Port())
	binary.BigEndian.PutUint16(tcp[2:4], dst.Port())
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = uint8(tcpHeaderWithOptions/4) << 4
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], spec.window)
	binary.BigEndian.PutUint16(tcp[16:18], 0)
	binary.BigEndian.PutUint16(tcp[18:20], 0)
	copy(tcp[tcpHeaderLen:], spec.options)
	if spec.timestamp.enabled {
		timestamp := tcp[tcpHeaderLen+len(spec.options):]
		timestamp[0] = tcpOptionNOP
		timestamp[1] = tcpOptionNOP
		timestamp[2] = tcpOptionTimestamp
		timestamp[3] = 10
		binary.BigEndian.PutUint32(timestamp[4:8], spec.timestamp.value)
		binary.BigEndian.PutUint32(timestamp[8:12], spec.timestamp.echo)
	}
	sum := pseudoHeaderSum(srcAddr, dstAddr, tcpLen)
	sum = checksumAdd(sum, tcp)
	sum = checksumAdd(sum, payload)
	binary.BigEndian.PutUint16(tcp[16:18], checksumFinish(sum))
	return frame, true
}

func parseSegment(packet []byte) (segment, bool) {
	if len(packet) < ipv4MinimumLen {
		return segment{}, false
	}
	switch packet[0] >> 4 {
	case 4:
		return parseSegmentIPv4(packet)
	case 6:
		return parseSegmentIPv6(packet)
	default:
		return segment{}, false
	}
}

func parseSegmentIPv4(packet []byte) (segment, bool) {
	ipHeaderLen := int(packet[0]&0x0f) * 4
	if ipHeaderLen < ipv4MinimumLen || len(packet) < ipHeaderLen+tcpMinimumLen {
		return segment{}, false
	}
	totalLen := int(binary.BigEndian.Uint16(packet[2:4]))
	if totalLen < ipHeaderLen+tcpMinimumLen || totalLen > len(packet) {
		return segment{}, false
	}
	if packet[9] != ipProtocolTCP {
		return segment{}, false
	}
	if binary.BigEndian.Uint16(packet[6:8])&0x1fff != 0 {
		return segment{}, false
	}
	srcAddr := netip.AddrFrom4([4]byte(packet[12:16]))
	dstAddr := netip.AddrFrom4([4]byte(packet[16:20]))
	return parseTCP(packet[ipHeaderLen:totalLen], srcAddr, dstAddr, packet[8], binary.BigEndian.Uint16(packet[4:6]))
}

func parseSegmentIPv6(packet []byte) (segment, bool) {
	if len(packet) < ipv6MinimumLen+tcpMinimumLen {
		return segment{}, false
	}
	if packet[6] != ipProtocolTCP {
		return segment{}, false
	}
	payloadLen := int(binary.BigEndian.Uint16(packet[4:6]))
	totalLen := ipv6HeaderLen + payloadLen
	if payloadLen < tcpMinimumLen || totalLen > len(packet) {
		return segment{}, false
	}
	srcAddr := netip.AddrFrom16([16]byte(packet[8:24]))
	dstAddr := netip.AddrFrom16([16]byte(packet[24:40]))
	return parseTCP(packet[ipv6HeaderLen:totalLen], srcAddr, dstAddr, packet[7], 0)
}

func parseTCP(tcp []byte, srcAddr, dstAddr netip.Addr, ttl uint8, ipID uint16) (segment, bool) {
	srcPort := binary.BigEndian.Uint16(tcp[0:2])
	dstPort := binary.BigEndian.Uint16(tcp[2:4])
	dataOffset := int(tcp[12]>>4) * 4
	if dataOffset < tcpMinimumLen || dataOffset > len(tcp) {
		return segment{}, false
	}
	options := tcp[tcpMinimumLen:dataOffset]
	tsVal, tsEcho, tsPresent := parseTimestampOption(options)
	return segment{
		src:       netip.AddrPortFrom(srcAddr, srcPort),
		dst:       netip.AddrPortFrom(dstAddr, dstPort),
		seq:       binary.BigEndian.Uint32(tcp[4:8]),
		ack:       binary.BigEndian.Uint32(tcp[8:12]),
		flags:     tcp[13],
		window:    binary.BigEndian.Uint16(tcp[14:16]),
		ttl:       ttl,
		ipID:      ipID,
		options:   options,
		tsPresent: tsPresent,
		tsVal:     tsVal,
		tsEcho:    tsEcho,
		payload:   tcp[dataOffset:],
	}, true
}

type sequenceState struct {
	next uint32
}

func (s *sequenceState) advance(seq uint32, length int) {
	next := seq + uint32(length)
	if int32(next-s.next) > 0 {
		s.next = next
	}
}
