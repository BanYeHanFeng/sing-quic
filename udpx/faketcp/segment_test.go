package faketcp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestSegmentRoundTrip(t *testing.T) {
	t.Parallel()
	src := netip.MustParseAddrPort("192.0.2.1:20000")
	dst := netip.MustParseAddrPort("198.51.100.2:1080")
	payload := []byte("hello faketcp")
	frame := buildSegment(src, dst, 0x12345678, 0x9abcdef0, tcpFlagACK|tcpFlagPSH, nil, payload)
	if len(frame) != ipv4HeaderLen+tcpHeaderLen+len(payload) {
		t.Fatalf("unexpected frame length %d", len(frame))
	}
	if frame[0] != 0x45 || frame[8] != defaultTTL || frame[9] != ipProtocolTCP {
		t.Fatalf("unexpected IPv4 header: %x", frame[:ipv4HeaderLen])
	}
	if checksumFinish(checksumAdd(0, frame[:ipv4HeaderLen])) != 0 {
		t.Fatal("invalid IPv4 checksum")
	}
	tcp := frame[ipv4HeaderLen:]
	sum := checksumAdd(pseudoHeaderSum(src.Addr(), dst.Addr(), len(tcp)), tcp)
	if checksumFinish(sum) != 0 {
		t.Fatal("invalid TCP checksum")
	}
	parsed, ok := parseSegment(frame)
	if !ok {
		t.Fatal("failed to parse built segment")
	}
	if parsed.src != src || parsed.dst != dst {
		t.Fatalf("unexpected endpoints %v -> %v", parsed.src, parsed.dst)
	}
	if parsed.seq != 0x12345678 || parsed.ack != 0x9abcdef0 {
		t.Fatalf("unexpected sequence %x/%x", parsed.seq, parsed.ack)
	}
	if parsed.flags != tcpFlagACK|tcpFlagPSH {
		t.Fatalf("unexpected flags %x", parsed.flags)
	}
	if !bytes.Equal(parsed.payload, payload) {
		t.Fatalf("unexpected payload %q", parsed.payload)
	}
}

func TestSegmentRoundTripIPv6(t *testing.T) {
	t.Parallel()
	src := netip.MustParseAddrPort("[2001:db8::1]:20000")
	dst := netip.MustParseAddrPort("[2001:db8::2]:1080")
	payload := []byte("hello faketcp v6")
	frame := buildSegment(src, dst, 0x12345678, 0x9abcdef0, tcpFlagACK|tcpFlagPSH, nil, payload)
	if len(frame) != ipv6HeaderLen+tcpHeaderLen+len(payload) {
		t.Fatalf("unexpected frame length %d", len(frame))
	}
	if frame[0]>>4 != 6 || frame[6] != ipProtocolTCP || frame[7] != defaultTTL {
		t.Fatalf("unexpected IPv6 header: %x", frame[:ipv6HeaderLen])
	}
	if int(binary.BigEndian.Uint16(frame[4:6])) != tcpHeaderLen+len(payload) {
		t.Fatalf("unexpected payload length %d", binary.BigEndian.Uint16(frame[4:6]))
	}
	tcp := frame[ipv6HeaderLen:]
	sum := checksumAdd(pseudoHeaderSum(src.Addr(), dst.Addr(), len(tcp)), tcp)
	if checksumFinish(sum) != 0 {
		t.Fatal("invalid TCP checksum")
	}
	parsed, ok := parseSegment(frame)
	if !ok {
		t.Fatal("failed to parse built IPv6 segment")
	}
	if parsed.src != src || parsed.dst != dst {
		t.Fatalf("unexpected endpoints %v -> %v", parsed.src, parsed.dst)
	}
	if parsed.seq != 0x12345678 || parsed.ack != 0x9abcdef0 {
		t.Fatalf("unexpected sequence %x/%x", parsed.seq, parsed.ack)
	}
	if !bytes.Equal(parsed.payload, payload) {
		t.Fatalf("unexpected payload %q", parsed.payload)
	}
}

func TestBuildSegmentRejectsMixedFamily(t *testing.T) {
	t.Parallel()
	if frame := buildSegment(
		netip.MustParseAddrPort("192.0.2.1:20000"),
		netip.MustParseAddrPort("[2001:db8::2]:1080"),
		0, 0, tcpFlagACK, nil, nil,
	); frame != nil {
		t.Fatal("mixed family segment must be rejected")
	}
}

func TestSegmentHandshakeOptions(t *testing.T) {
	t.Parallel()
	src := netip.MustParseAddrPort("192.0.2.10:40000")
	dst := netip.MustParseAddrPort("192.0.2.20:443")
	frame := buildSegment(src, dst, 1000, 0, tcpFlagSYN, handshakeOptions, nil)
	parsed, ok := parseSegment(frame)
	if !ok {
		t.Fatal("failed to parse SYN")
	}
	dataOffset := int(frame[ipv4HeaderLen+12] >> 4)
	if dataOffset != (tcpHeaderLen+len(handshakeOptions))/4 {
		t.Fatalf("unexpected data offset %d", dataOffset)
	}
	if len(handshakeOptions)%4 != 0 || len(handshakeOptions) == 0 {
		t.Fatalf("handshake options must be 4-byte aligned, got %d", len(handshakeOptions))
	}
	if parsed.flags != tcpFlagSYN || len(parsed.payload) != 0 {
		t.Fatalf("unexpected SYN segment %+v", parsed)
	}
}

func TestSegmentRejectsMalformed(t *testing.T) {
	t.Parallel()
	for name, packet := range map[string][]byte{
		"short":            make([]byte, 10),
		"bad version":      {0x65, 0, 0, 20},
		"bad ihl":          {0x44, 0, 0, 20},
		"truncated total":  {0x45, 0, 0, 100, 0, 0, 0, 0, 64, 6, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8},
		"wrong protocol":   {0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8},
		"truncated header": {0x45, 0, 0, 39, 0, 0, 0, 0, 64, 6, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8},
		"short ipv6": {
			0x60, 0, 0, 0, 0, 20, 6, 64,
			0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
			0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
		},
		"ipv6 wrong next header": func() []byte {
			frame := buildSegment(
				netip.MustParseAddrPort("[2001:db8::1]:20000"),
				netip.MustParseAddrPort("[2001:db8::2]:1080"),
				1, 2, tcpFlagACK, nil, nil,
			)
			frame[6] = 44
			return frame
		}(),
		"ipv6 truncated payload": func() []byte {
			frame := buildSegment(
				netip.MustParseAddrPort("[2001:db8::1]:20000"),
				netip.MustParseAddrPort("[2001:db8::2]:1080"),
				1, 2, tcpFlagACK, nil, []byte("payload"),
			)
			return frame[:len(frame)-1]
		}(),
	} {
		if _, ok := parseSegment(packet); ok {
			t.Errorf("%s: accepted malformed packet", name)
		}
	}
}

func TestSequenceStateWrapAround(t *testing.T) {
	t.Parallel()
	var state sequenceState
	state.next = 0xfffffffe
	state.advance(0xfffffffe, 10)
	if state.next != 8 {
		t.Fatalf("expected wrapped next sequence 8, got %d", state.next)
	}
	state.advance(0xffffff00, 10)
	if state.next != 8 {
		t.Fatalf("late segment moved next sequence to %d", state.next)
	}
	state.advance(3, 10)
	if state.next != 13 {
		t.Fatalf("expected next sequence 13, got %d", state.next)
	}
}

func TestPacketQueueDeadline(t *testing.T) {
	t.Parallel()
	queue := newPacketQueue(2)
	queue.setDeadline(time.Now().Add(10 * time.Millisecond))
	_, _, err := queue.read(make([]byte, 16))
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected deadline error, got %v", err)
	}
	if !queue.push(receivedPacket{data: []byte("first")}) {
		t.Fatal("failed to push packet")
	}
	if !queue.push(receivedPacket{data: []byte("second")}) {
		t.Fatal("failed to push second packet")
	}
	if queue.push(receivedPacket{data: []byte("third")}) {
		t.Fatal("queue accepted packet over limit")
	}
	buffer := make([]byte, 16)
	n, _, err := queue.read(buffer)
	if err != nil || string(buffer[:n]) != "first" {
		t.Fatalf("unexpected read result %q %v", buffer[:n], err)
	}
	queue.setError(os.ErrClosed)
	if queue.push(receivedPacket{data: []byte("fourth")}) {
		t.Fatal("queue accepted packet after error")
	}
	n, _, err = queue.read(buffer)
	if err != nil || string(buffer[:n]) != "second" {
		t.Fatalf("expected queued packet before error, got %q %v", buffer[:n], err)
	}
	_, _, err = queue.read(buffer)
	if !errors.Is(err, os.ErrClosed) {
		t.Fatalf("expected closed error, got %v", err)
	}
}

func BenchmarkBuildSegmentHeader(b *testing.B) {
	src := netip.MustParseAddrPort("192.0.2.1:12345")
	dst := netip.MustParseAddrPort("198.51.100.2:443")
	payload := make([]byte, 1400)
	header := make([]byte, maxSegmentHeaderLen)
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	for range b.N {
		if _, ok := buildSegmentHeader(header, src, dst, 1, 2, tcpFlagACK|tcpFlagPSH, nil, payload); !ok {
			b.Fatal("build failed")
		}
	}
}

func BenchmarkParseSegment(b *testing.B) {
	segment := buildSegment(
		netip.MustParseAddrPort("192.0.2.1:12345"),
		netip.MustParseAddrPort("198.51.100.2:443"),
		1, 2, tcpFlagACK|tcpFlagPSH, nil, make([]byte, 1400),
	)
	b.ReportAllocs()
	b.SetBytes(int64(len(segment)))
	for range b.N {
		if _, ok := parseSegment(segment); !ok {
			b.Fatal("parse failed")
		}
	}
}

func TestSegmentHeaderReuseChecksum(t *testing.T) {
	t.Parallel()
	for _, endpoints := range [][2]netip.AddrPort{
		{netip.MustParseAddrPort("192.0.2.1:20000"), netip.MustParseAddrPort("198.51.100.2:1080")},
		{netip.MustParseAddrPort("[2001:db8::1]:20000"), netip.MustParseAddrPort("[2001:db8::2]:1080")},
	} {
		src, dst := endpoints[0], endpoints[1]
		ipHeaderLen := ipv4HeaderLen
		if !src.Addr().Is4() {
			ipHeaderLen = ipv6HeaderLen
		}
		buffer := bytes.Repeat([]byte{0xaa}, maxSegmentHeaderLen)
		for round := range 4 {
			payload := []byte("reused header buffer payload")
			frame, ok := buildSegmentHeader(buffer, src, dst, uint32(1000+round), 2000, tcpFlagACK|tcpFlagPSH, handshakeOptions, payload)
			if !ok {
				t.Fatal("build failed")
			}
			if src.Addr().Is4() {
				if checksumFinish(checksumAdd(0, frame[:ipHeaderLen])) != 0 {
					t.Fatalf("round %d: invalid IPv4 header checksum", round)
				}
				if frame[1] != 0 {
					t.Fatalf("round %d: stale IPv4 DSCP/ECN %#x", round, frame[1])
				}
			} else if !bytes.Equal(frame[1:4], []byte{0, 0, 0}) {
				t.Fatalf("round %d: stale IPv6 traffic class/flow label %x", round, frame[1:4])
			}
			tcp := frame[ipHeaderLen : ipHeaderLen+tcpHeaderLen+len(handshakeOptions)]
			if binary.BigEndian.Uint16(tcp[18:20]) != 0 {
				t.Fatalf("round %d: stale TCP urgent pointer", round)
			}
			sum := checksumAdd(pseudoHeaderSum(src.Addr(), dst.Addr(), len(tcp)+len(payload)), tcp)
			sum = checksumAdd(sum, payload)
			if checksumFinish(sum) != 0 {
				t.Fatalf("round %d: invalid TCP checksum", round)
			}
		}
	}
}
