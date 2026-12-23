package wire

import (
	"bytes"
	"testing"
)

func TestRepairFrameRoundTrip(t *testing.T) {
	frame := RepairFrame{
		Seed: 0x01020304,
		Mask: 0x8000000000000015,
		Data: []byte{0xde, 0xad, 0xbe, 0xef},
	}
	encoded := AppendRepair(nil, frame)
	decoded := decodeFrames(t, encoded)
	if len(decoded) != 1 || decoded[0].Type != FrameTypeRepair || decoded[0].Flags != 0 {
		t.Fatalf("decoded frames %+v", decoded)
	}
	body := decoded[0].Body
	if len(body) != 12+len(frame.Data) {
		t.Fatalf("repair body length %d", len(body))
	}
	parsed, err := ParseRepairBody(body)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Seed != frame.Seed || parsed.Mask != frame.Mask || !bytes.Equal(parsed.Data, frame.Data) {
		t.Fatalf("parsed repair frame %+v", parsed)
	}
	if _, err := ParseRepairBody(body[:11]); err == nil {
		t.Fatal("short repair body was accepted")
	}
	empty, err := ParseRepairBody(make([]byte, 12))
	if err != nil || empty.Seed != 0 || empty.Mask != 0 || len(empty.Data) != 0 {
		t.Fatalf("empty repair body %+v %v", empty, err)
	}
}

func TestFECFeedbackRoundTrip(t *testing.T) {
	encoded := AppendFECFeedback(nil, 0xabcd)
	if !bytes.Equal(encoded, []byte{0x0d, 0x02, 0xab, 0xcd}) {
		t.Fatalf("encoded feedback %x", encoded)
	}
	decoded := decodeFrames(t, encoded)
	if len(decoded) != 1 || decoded[0].Type != FrameTypeFECFeedback {
		t.Fatalf("decoded frames %+v", decoded)
	}
	loss, err := ParseFECFeedbackBody(decoded[0].Body)
	if err != nil || loss != 0xabcd {
		t.Fatalf("parsed feedback %#x %v", loss, err)
	}
	if _, err := ParseFECFeedbackBody([]byte{0x01}); err == nil {
		t.Fatal("short feedback body was accepted")
	}
	if _, err := ParseFECFeedbackBody([]byte{0x01, 0x02, 0x03}); err == nil {
		t.Fatal("long feedback body was accepted")
	}
}
