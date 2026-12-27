package wire

import (
	"bytes"
	"errors"
	"testing"
)

func TestPathProbeRoundTrip(t *testing.T) {
	for _, response := range []bool{false, true} {
		encoded, err := AppendPathProbe(nil, 0x0102030405060708, response)
		if err != nil {
			t.Fatal(err)
		}
		if len(encoded) != PathProbeSize {
			t.Fatalf("probe size %d, want %d", len(encoded), PathProbeSize)
		}
		nonce, parsedResponse, err := ParsePathProbe(encoded)
		if err != nil {
			t.Fatal(err)
		}
		if nonce != 0x0102030405060708 || parsedResponse != response {
			t.Fatalf("parsed nonce %x response %v", nonce, parsedResponse)
		}
	}
}

func TestPathProbeRejects(t *testing.T) {
	probe, err := AppendPathProbe(nil, 7, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ParsePathProbe(probe[:len(probe)-1]); !errors.Is(err, ErrInvalidPathProbe) {
		t.Fatalf("truncated probe: %v", err)
	}
	if _, _, err := ParsePathProbe(append(bytes.Clone(probe), 0)); !errors.Is(err, ErrInvalidPathProbe) {
		t.Fatalf("oversized probe: %v", err)
	}
	hello, err := AppendLongHeader(nil, LongHeader{Type: HandshakeClientHello, Version: Version})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ParsePathProbe(append(hello, make([]byte, PathProbeSize-len(hello))...)); !errors.Is(err, ErrInvalidPathProbe) {
		t.Fatalf("non-probe long header: %v", err)
	}
	withCID, err := AppendLongHeader(nil, LongHeader{Type: HandshakePathProbe, Version: Version, CID: CID{Bytes: [8]byte{1, 2, 3, 4}, Len: 4}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ParsePathProbe(append(withCID, make([]byte, PathProbeSize-len(withCID))...)); !errors.Is(err, ErrInvalidPathProbe) {
		t.Fatalf("probe with cid: %v", err)
	}
}
