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
	frame := buildSegment(src, dst, 0x12345678, 0x9abcdef0, tcpFlagACK|tcpFlagPSH, segmentHeader{ttl: 64, ipID: 0x1234, window: 0x4321}, payload)
	if len(frame) != ipv4HeaderLen+tcpHeaderLen+len(payload) {
		t.Fatalf("unexpected frame length %d", len(frame))
	}
	if frame[0] != 0x45 || frame[8] != 64 || frame[9] != ipProtocolTCP {
		t.Fatalf("unexpected IPv4 header: %x", frame[:ipv4HeaderLen])
	}
	if binary.BigEndian.Uint16(frame[4:6]) != 0x1234 {
		t.Fatalf("unexpected IPv4 identification %x", frame[4:6])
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
	if parsed.window != 0x4321 || parsed.ttl != 64 || parsed.ipID != 0x1234 {
		t.Fatalf("unexpected header fields %+v", parsed)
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
	frame := buildSegment(src, dst, 0x12345678, 0x9abcdef0, tcpFlagACK|tcpFlagPSH, segmentHeader{ttl: 128, window: 0x1234}, payload)
	if len(frame) != ipv6HeaderLen+tcpHeaderLen+len(payload) {
		t.Fatalf("unexpected frame length %d", len(frame))
	}
	if frame[0]>>4 != 6 || frame[6] != ipProtocolTCP || frame[7] != 128 {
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
		0, 0, tcpFlagACK, segmentHeader{}, nil,
	); frame != nil {
		t.Fatal("mixed family segment must be rejected")
	}
}

func TestSegmentHandshakeOptions(t *testing.T) {
	t.Parallel()
	src := netip.MustParseAddrPort("192.0.2.10:40000")
	dst := netip.MustParseAddrPort("192.0.2.20:443")
	options := clientSynOptions(1460)
	if len(options)%4 != 0 || len(options) == 0 {
		t.Fatalf("handshake options must be 4-byte aligned, got %d", len(options))
	}
	frame := buildSegment(src, dst, 1000, 0, tcpFlagSYN, segmentHeader{ttl: clientTTL, window: synWindow, options: options}, nil)
	parsed, ok := parseSegment(frame)
	if !ok {
		t.Fatal("failed to parse SYN")
	}
	dataOffset := int(frame[ipv4HeaderLen+12] >> 4)
	if dataOffset != (tcpHeaderLen+len(options))/4 {
		t.Fatalf("unexpected data offset %d", dataOffset)
	}
	if parsed.flags != tcpFlagSYN || len(parsed.payload) != 0 {
		t.Fatalf("unexpected SYN segment %+v", parsed)
	}
	offer := parseSynOptions(parsed.options)
	if offer.scale != clientWindowScale || !offer.sack {
		t.Fatalf("client offer %+v", offer)
	}
	serverOptions := serverSynOptions(1460, offer)
	if len(serverOptions)%4 != 0 {
		t.Fatalf("server options must be aligned, got %d", len(serverOptions))
	}
	serverOffer := parseSynOptions(serverOptions)
	if serverOffer.scale != serverWindowScale || !serverOffer.sack {
		t.Fatalf("server offer %+v", serverOffer)
	}
	plain := parseSynOptions(serverSynOptions(1460, synOffer{scale: -1}))
	if plain.scale != -1 || plain.sack {
		t.Fatalf("server echoed options it was not offered: %+v", plain)
	}
}

func TestFingerprintProfiles(t *testing.T) {
	t.Parallel()
	client := newTCPWindow(clientStackProfile, 0x12345678)
	client.negotiate(parseSynOptions(serverSynOptions(1460, synOffer{scale: clientWindowScale, sack: true})))
	syn := client.nextHeader(tcpFlagSYN, false, clientSynOptions(1460))
	if syn.ttl != clientTTL || syn.window != synWindow {
		t.Fatalf("client SYN header %+v", syn)
	}
	first := client.nextHeader(tcpFlagACK|tcpFlagPSH, false, nil)
	if first.ttl != clientTTL || first.ipID != syn.ipID+1 {
		t.Fatalf("client data header %+v after %+v", first, syn)
	}
	if first.window != uint16(clientWindow>>clientWindowScale) {
		t.Fatalf("client window field %d, want %d", first.window, uint16(clientWindow>>clientWindowScale))
	}
	client.arrived(clientWindow / 2)
	grown := client.nextHeader(tcpFlagACK, false, nil)
	grownSize := min(2*clientWindow, clientMaxWindow)
	free := grownSize - min(clientWindow/2, grownSize/4)
	if grown.window != uint16(free>>clientWindowScale) {
		t.Fatalf("client window did not grow: %d", grown.window)
	}
	server := newTCPWindow(serverStackProfile, 0x87654321)
	server.negotiate(parseSynOptions(clientSynOptions(1460)))
	synAck := server.nextHeader(tcpFlagSYN|tcpFlagACK, true, serverSynOptions(1460, synOffer{scale: clientWindowScale, sack: true}))
	if synAck.ttl != serverTTL || synAck.window != synWindow || synAck.ipID != 0 {
		t.Fatalf("server SYN-ACK header %+v", synAck)
	}
	serverData := server.nextHeader(tcpFlagACK|tcpFlagPSH, true, nil)
	if serverData.ttl != serverTTL || serverData.ipID == 0 || serverData.window != uint16(serverWindow>>serverWindowScale) {
		t.Fatalf("server data header %+v", serverData)
	}
	unscaled := newTCPWindow(clientStackProfile, 1)
	unscaled.negotiate(synOffer{scale: -1})
	if field := unscaled.nextHeader(tcpFlagACK, false, nil).window; field != 0xffff {
		t.Fatalf("unscaled window field %d", field)
	}
}

func TestSynToken(t *testing.T) {
	t.Parallel()
	key := []byte("0123456789abcdef0123456789abcdef")
	at := time.Unix(6000*synTokenMinute, 0)
	token := NewSynToken(key, at, 0xbeef)
	if uint16(token>>16) != 0xbeef {
		t.Fatalf("token lost its nonce: %x", token)
	}
	if !VerifySynToken(key, token, at) {
		t.Fatal("token did not verify at its own minute")
	}
	if !VerifySynToken(key, token, at.Add(2*synTokenMinute*time.Second)) {
		t.Fatal("token did not survive the allowed clock skew")
	}
	if VerifySynToken(key, token, at.Add(3*synTokenMinute*time.Second)) {
		t.Fatal("token verified beyond the allowed clock skew")
	}
	if VerifySynToken([]byte("another key, another key, another"), token, at) {
		t.Fatal("token verified under another key")
	}
	if VerifySynToken(key, token^0x10000, at) {
		t.Fatal("token verified with a different nonce")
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
				1, 2, tcpFlagACK, segmentHeader{}, nil,
			)
			frame[6] = 44
			return frame
		}(),
		"ipv6 truncated payload": func() []byte {
			frame := buildSegment(
				netip.MustParseAddrPort("[2001:db8::1]:20000"),
				netip.MustParseAddrPort("[2001:db8::2]:1080"),
				1, 2, tcpFlagACK, segmentHeader{}, []byte("payload"),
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
		if _, ok := buildSegmentHeader(header, src, dst, 1, 2, tcpFlagACK|tcpFlagPSH, segmentHeader{ttl: 64, window: synWindow}, payload); !ok {
			b.Fatal("build failed")
		}
	}
}

func BenchmarkParseSegment(b *testing.B) {
	segment := buildSegment(
		netip.MustParseAddrPort("192.0.2.1:12345"),
		netip.MustParseAddrPort("198.51.100.2:443"),
		1, 2, tcpFlagACK|tcpFlagPSH, segmentHeader{ttl: 64, window: synWindow}, make([]byte, 1400),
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
			options := clientSynOptions(1460)
			frame, ok := buildSegmentHeader(buffer, src, dst, uint32(1000+round), 2000, tcpFlagACK|tcpFlagPSH, segmentHeader{ttl: clientTTL, window: synWindow, options: options}, payload)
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
			tcp := frame[ipHeaderLen : ipHeaderLen+tcpHeaderLen+len(clientSynOptions(1460))]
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

func TestSegmentPayloadLimit(t *testing.T) {
	t.Parallel()
	for _, testCase := range []struct {
		addr    netip.Addr
		pathMTU int
		want    int
	}{
		{netip.MustParseAddr("192.0.2.1"), 1500, 1460},
		{netip.MustParseAddr("2001:db8::1"), 1500, 1440},
		{netip.MustParseAddr("192.0.2.1"), 1420, 1380},
		{netip.MustParseAddr("2001:db8::1"), 1420, 1360},
		{netip.MustParseAddr("192.0.2.1"), 500, 1460},
		{netip.MustParseAddr("2001:db8::1"), 65536, 1440},
	} {
		if got := segmentPayloadLimit(testCase.addr, testCase.pathMTU); got != testCase.want {
			t.Fatalf("segmentPayloadLimit(%s, %d) = %d, want %d", testCase.addr, testCase.pathMTU, got, testCase.want)
		}
	}
	if got := maxSegmentPayloadFor(netip.MustParseAddr("192.0.2.1")); got != 1460 {
		t.Fatalf("default IPv4 segment payload %d, want 1460", got)
	}
	if got := maxSegmentPayloadFor(netip.MustParseAddr("2001:db8::1")); got != 1440 {
		t.Fatalf("default IPv6 segment payload %d, want 1440", got)
	}
}
