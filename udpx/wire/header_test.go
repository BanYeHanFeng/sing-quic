package wire

import (
	"bytes"
	"errors"
	"math"
	"testing"
)

func TestCID(t *testing.T) {
	for _, length := range []int{0, 4, 8} {
		input := make([]byte, length)
		for index := range input {
			input[index] = byte(index + 1)
		}
		cid, err := NewCID(input)
		if err != nil {
			t.Fatal(err)
		}
		if int(cid.Len) != length || !bytes.Equal(cid.BytesSlice(), input) {
			t.Fatalf("connection id of %d bytes changed: %+v", length, cid)
		}
	}
	for _, length := range []int{1, 2, 3, 5, 6, 7, 9} {
		if _, err := NewCID(make([]byte, length)); !errors.Is(err, ErrInvalidCIDLength) {
			t.Fatalf("%d byte connection id: %v", length, err)
		}
	}
	if (CID{Len: 4}) == (CID{Len: 8}) {
		t.Fatal("connection ids of different lengths compare equal")
	}
}

func TestShortHeaderGolden(t *testing.T) {
	cases := []struct {
		name    string
		header  ShortHeader
		encoded []byte
	}{
		{
			name:    "no cid one byte pn",
			header:  ShortHeader{PNLength: 1, PacketNumber: 7},
			encoded: []byte{0x00, 0x07},
		},
		{
			name: "four byte cid two byte pn",
			header: ShortHeader{
				CID:          CID{Bytes: [8]byte{1, 2, 3, 4}, Len: 4},
				PNLength:     2,
				PacketNumber: 0x0102,
			},
			encoded: []byte{0x28, 1, 2, 3, 4, 0x01, 0x02},
		},
		{
			name: "eight byte cid four byte pn",
			header: ShortHeader{
				CID:          CID{Bytes: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}, Len: 8},
				PNLength:     4,
				PacketNumber: 0x01020304,
			},
			encoded: []byte{0x58, 1, 2, 3, 4, 5, 6, 7, 8, 0x01, 0x02, 0x03, 0x04},
		},
		{
			name: "eight byte cid three byte pn",
			header: ShortHeader{
				CID:          CID{Bytes: [8]byte{0xff}, Len: 8},
				PNLength:     3,
				PacketNumber: 0xabcdef,
			},
			encoded: []byte{0x50, 0xff, 0, 0, 0, 0, 0, 0, 0, 0xab, 0xcd, 0xef},
		},
	}
	for _, tc := range cases {
		encoded, err := AppendShortHeader(nil, tc.header)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if !bytes.Equal(encoded, tc.encoded) {
			t.Fatalf("%s: encoded %x, want %x", tc.name, encoded, tc.encoded)
		}
		parsed, headerLen, err := ParseShortHeader(encoded)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if headerLen != len(tc.encoded) {
			t.Fatalf("%s: header length %d, want %d", tc.name, headerLen, len(tc.encoded))
		}
		if parsed != tc.header {
			t.Fatalf("%s: parsed %+v, want %+v", tc.name, parsed, tc.header)
		}
	}
}

func TestShortHeaderRejects(t *testing.T) {
	valid := []byte{0x58, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 1}
	cases := []struct {
		name   string
		packet []byte
		err    error
	}{
		{"empty", nil, ErrShortPacket},
		{"long header bit", append([]byte{0x80}, valid[1:]...), ErrNotShortHeader},
		{"reserved low bits", append([]byte{0x59}, valid[1:]...), ErrReservedFlags},
		{"reserved cid code", append([]byte{0x78}, valid[1:]...), ErrInvalidCIDLength},
		{"truncated cid", valid[:5], ErrShortPacket},
		{"truncated pn", valid[:len(valid)-1], ErrShortPacket},
	}
	for _, tc := range cases {
		if _, _, err := ParseShortHeader(tc.packet); !errors.Is(err, tc.err) {
			t.Fatalf("%s: error %v, want %v", tc.name, err, tc.err)
		}
	}
}

func TestAppendShortHeaderRejects(t *testing.T) {
	if _, err := AppendShortHeader(nil, ShortHeader{CID: CID{Len: 3}, PNLength: 1}); !errors.Is(err, ErrInvalidCIDLength) {
		t.Fatal(err)
	}
	if _, err := AppendShortHeader(nil, ShortHeader{PNLength: 0}); !errors.Is(err, ErrInvalidPacketNumberLen) {
		t.Fatal(err)
	}
	if _, err := AppendShortHeader(nil, ShortHeader{PNLength: 5}); !errors.Is(err, ErrInvalidPacketNumberLen) {
		t.Fatal(err)
	}
	if _, err := AppendShortHeader(nil, ShortHeader{PNLength: 1, PacketNumber: 0x100}); !errors.Is(err, ErrPacketNumberOverflow) {
		t.Fatal(err)
	}
	for length := uint8(1); length <= 4; length++ {
		maximum := uint64(1)<<(length*8) - 1
		encoded, err := AppendShortHeader(nil, ShortHeader{PNLength: length, PacketNumber: maximum})
		if err != nil {
			t.Fatal(err)
		}
		parsed, _, err := ParseShortHeader(encoded)
		if err != nil {
			t.Fatal(err)
		}
		if parsed.PacketNumber != maximum {
			t.Fatalf("%d byte pn of %x parsed as %x", length, maximum, parsed.PacketNumber)
		}
	}
}

func TestLongHeaderGolden(t *testing.T) {
	cases := []struct {
		name    string
		header  LongHeader
		encoded []byte
	}{
		{
			name:    "client hello eight byte cid",
			header:  LongHeader{Type: HandshakeClientHello, Version: Version, CID: CID{Bytes: [8]byte{0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8}, Len: 8}},
			encoded: []byte{0xc0, 0x00, 0x01, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8},
		},
		{
			name:    "server hello four byte cid",
			header:  LongHeader{Type: HandshakeServerHello, Version: Version, CID: CID{Bytes: [8]byte{1, 2, 3, 4}, Len: 4}},
			encoded: []byte{0xa1, 0x00, 0x01, 1, 2, 3, 4},
		},
		{
			name:    "client hello no cid",
			header:  LongHeader{Type: HandshakeClientHello, Version: Version},
			encoded: []byte{0x80, 0x00, 0x01},
		},
		{
			name:    "session reset eight byte cid",
			header:  LongHeader{Type: HandshakeSessionReset, Version: Version, CID: CID{Bytes: [8]byte{0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8}, Len: 8}},
			encoded: []byte{0xc2, 0x00, 0x01, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8},
		},
	}
	for _, tc := range cases {
		encoded, err := AppendLongHeader(nil, tc.header)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if !bytes.Equal(encoded, tc.encoded) {
			t.Fatalf("%s: encoded %x, want %x", tc.name, encoded, tc.encoded)
		}
		parsed, headerLen, err := ParseLongHeader(encoded)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if headerLen != len(tc.encoded) {
			t.Fatalf("%s: header length %d, want %d", tc.name, headerLen, len(tc.encoded))
		}
		if parsed != tc.header {
			t.Fatalf("%s: parsed %+v, want %+v", tc.name, parsed, tc.header)
		}
	}
}

func TestLongHeaderRejects(t *testing.T) {
	valid := []byte{0xc0, 0x00, 0x02, 1, 2, 3, 4, 5, 6, 7, 8}
	cases := []struct {
		name   string
		packet []byte
		err    error
	}{
		{"empty", nil, ErrShortPacket},
		{"short header bit", append([]byte{0x40}, valid[1:]...), ErrNotLongHeader},
		{"reserved type", append([]byte{0xc5}, valid[1:]...), ErrInvalidHandshakeType},
		{"reserved type high", append([]byte{0xdf}, valid[1:]...), ErrInvalidHandshakeType},
		{"reserved cid code", append([]byte{0xe0}, valid[1:]...), ErrInvalidCIDLength},
		{"truncated version", valid[:2], ErrShortPacket},
		{"truncated cid", valid[:7], ErrShortPacket},
		{"unsupported version", []byte{0xc0, 0x00, 0x02, 1, 2, 3, 4, 5, 6, 7, 8}, ErrUnsupportedVersion},
		{"version 0", []byte{0xc0, 0x00, 0x00, 1, 2, 3, 4, 5, 6, 7, 8}, ErrUnsupportedVersion},
	}
	for _, tc := range cases {
		if _, _, err := ParseLongHeader(tc.packet); !errors.Is(err, tc.err) {
			t.Fatalf("%s: error %v, want %v", tc.name, err, tc.err)
		}
	}
	if _, err := AppendLongHeader(nil, LongHeader{Type: 5}); !errors.Is(err, ErrInvalidHandshakeType) {
		t.Fatal(err)
	}
	reset, err := AppendSessionReset(nil, CID{Bytes: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}, Len: 8})
	if err != nil {
		t.Fatal(err)
	}
	parsed, headerLen, err := ParseLongHeader(reset)
	if err != nil {
		t.Fatal(err)
	}
	if headerLen != len(reset) || parsed.Type != HandshakeSessionReset || parsed.CID.Len != 8 {
		t.Fatalf("session reset parsed as %+v (%d of %d bytes)", parsed, headerLen, len(reset))
	}
	if _, err := AppendLongHeader(nil, LongHeader{Type: HandshakeClientHello, Version: Version}); err != nil {
		t.Fatal(err)
	}
}

func TestReconstructPacketNumber(t *testing.T) {
	cases := []struct {
		name         string
		largest      uint64
		largestValid bool
		truncated    uint64
		pnLen        uint8
		want         uint64
	}{
		{"rfc example", 0xa82f30ea, true, 0x9b32, 2, 0xa82f9b32},
		{"first packet", 0, false, 0, 1, 0},
		{"first packet nonzero", 0, false, 0xab, 1, 0xab},
		{"sequential", 100, true, 101, 1, 101},
		{"duplicate", 100, true, 100, 1, 100},
		{"wrap forward", 0xfe, true, 0x01, 1, 0x101},
		{"wrap backward", 0x100, true, 0xff, 1, 0xff},
		{"reordered", 0x1000, true, 0xfff, 2, 0xfff},
	}
	for _, tc := range cases {
		got, err := ReconstructPacketNumber(tc.largest, tc.largestValid, tc.truncated, tc.pnLen)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got != tc.want {
			t.Fatalf("%s: reconstructed %#x, want %#x", tc.name, got, tc.want)
		}
	}
	twoByteForward, err := ReconstructPacketNumber(0x10fff, true, 0x1100, 2)
	if err != nil {
		t.Fatal(err)
	}
	if twoByteForward != 0x11100 {
		t.Fatalf("reconstructed %#x, want %#x", twoByteForward, uint64(0x11100))
	}
	fourByte := uint64(0x100000000) + 7
	reconstructed, err := ReconstructPacketNumber(0xffffffff+5, true, fourByte&0xffffffff, 4)
	if err != nil {
		t.Fatal(err)
	}
	if reconstructed != fourByte {
		t.Fatalf("reconstructed %#x, want %#x", reconstructed, fourByte)
	}
}

func TestReconstructPacketNumberRejects(t *testing.T) {
	if _, err := ReconstructPacketNumber(0, true, 0, 0); !errors.Is(err, ErrInvalidPacketNumberLen) {
		t.Fatal(err)
	}
	if _, err := ReconstructPacketNumber(0, true, 0, 5); !errors.Is(err, ErrInvalidPacketNumberLen) {
		t.Fatal(err)
	}
	if _, err := ReconstructPacketNumber(0, true, 0x100, 1); !errors.Is(err, ErrPacketNumberOverflow) {
		t.Fatal(err)
	}
	if _, err := ReconstructPacketNumber(math.MaxUint64, true, 5, 1); err != nil {
		t.Fatal(err)
	}
}

func TestPacketNumberTracker(t *testing.T) {
	var tracker PacketNumberTracker
	if _, valid := tracker.Largest(); valid {
		t.Fatal("a fresh tracker has a largest packet number")
	}
	pn, err := tracker.Reconstruct(5, 1)
	if err != nil || pn != 5 {
		t.Fatalf("first reconstructed packet number %d, %v", pn, err)
	}
	tracker.Update(5)
	tracker.Update(3)
	if largest, valid := tracker.Largest(); !valid || largest != 5 {
		t.Fatalf("largest %d, %v", largest, valid)
	}
	pn, err = tracker.Reconstruct(6, 1)
	if err != nil || pn != 6 {
		t.Fatalf("reconstructed %d, %v", pn, err)
	}
	tracker.Update(0xfe)
	pn, err = tracker.Reconstruct(0x02, 1)
	if err != nil || pn != 0x102 {
		t.Fatalf("wrapped packet number %d, %v", pn, err)
	}
	tracker.Reset()
	if _, valid := tracker.Largest(); valid {
		t.Fatal("reset tracker still has a largest packet number")
	}
}

func TestSelectPacketNumberLength(t *testing.T) {
	cases := []struct {
		pn, largestAcked uint64
		want             uint8
	}{
		{0, 0, 1},
		{1, 0, 1},
		{127, 0, 1},
		{128, 0, 2},
		{32767, 0, 2},
		{32768, 0, 3},
		{1<<23 - 1, 0, 3},
		{1 << 23, 0, 4},
		{math.MaxUint64, 0, 4},
		{1000, 900, 1},
		{1000, 999, 1},
		{1000, 1000, 1},
		{1000, 0, 2},
	}
	for _, tc := range cases {
		if got := SelectPacketNumberLength(tc.pn, tc.largestAcked); got != tc.want {
			t.Fatalf("SelectPacketNumberLength(%d, %d) = %d, want %d", tc.pn, tc.largestAcked, got, tc.want)
		}
	}
}
