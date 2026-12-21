package wire

import (
	"bytes"
	"errors"
	"testing"
)

func TestVarintGolden(t *testing.T) {
	cases := []struct {
		value   uint64
		encoded []byte
	}{
		{0, []byte{0x00}},
		{1, []byte{0x01}},
		{0x3f, []byte{0x3f}},
		{0x40, []byte{0x40, 0x40}},
		{0x3fff, []byte{0x7f, 0xff}},
		{0x4000, []byte{0x80, 0x00, 0x40, 0x00}},
		{0x3fffffff, []byte{0xbf, 0xff, 0xff, 0xff}},
		{0x40000000, []byte{0xc0, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00}},
		{MaxVarint, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}},
	}
	for _, tc := range cases {
		encoded := AppendVarint(nil, tc.value)
		if !bytes.Equal(encoded, tc.encoded) {
			t.Fatalf("value %d encoded as %x, want %x", tc.value, encoded, tc.encoded)
		}
		if len(encoded) != varintLen(tc.value) {
			t.Fatalf("varintLen(%d) = %d, encoded %d bytes", tc.value, varintLen(tc.value), len(encoded))
		}
		value, n, err := ParseVarint(encoded)
		if err != nil {
			t.Fatal(err)
		}
		if value != tc.value || n != len(encoded) {
			t.Fatalf("parsed (%d, %d), want (%d, %d)", value, n, tc.value, len(encoded))
		}
	}
}

func TestVarintSaturatesAboveMax(t *testing.T) {
	if encoded := AppendVarint(nil, MaxVarint+1); !bytes.Equal(encoded, AppendVarint(nil, MaxVarint)) {
		t.Fatalf("value above MaxVarint encoded as %x", encoded)
	}
}

func TestVarintAcceptsNonMinimal(t *testing.T) {
	cases := []struct {
		encoded []byte
		value   uint64
	}{
		{[]byte{0x40, 0x00}, 0},
		{[]byte{0x80, 0x00, 0x00, 0x01}, 1},
		{[]byte{0xc0, 0, 0, 0, 0, 0, 0, 0x3f}, 0x3f},
	}
	for _, tc := range cases {
		value, n, err := ParseVarint(tc.encoded)
		if err != nil {
			t.Fatal(err)
		}
		if value != tc.value || n != len(tc.encoded) {
			t.Fatalf("non-minimal %x parsed as (%d, %d), want (%d, %d)", tc.encoded, value, n, tc.value, len(tc.encoded))
		}
	}
}

func TestVarintTruncated(t *testing.T) {
	for _, encoded := range [][]byte{
		nil,
		{},
		{0x40},
		{0x80, 0x00, 0x01},
		{0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
	} {
		if _, _, err := ParseVarint(encoded); !errors.Is(err, ErrVarintTruncated) {
			t.Fatalf("%x: error %v", encoded, err)
		}
	}
}
