package trace

import (
	"testing"

	"github.com/sagernet/sing-quic/udpx/wire"
)

func TestDecodeFrames(t *testing.T) {
	payload := wire.AppendPing(nil)
	payload = wire.AppendPadding(payload, 8)
	payload, err := wire.AppendStream(payload, wire.StreamFrame{StreamID: 5, Offset: 100, Fin: true, Data: []byte("hello")})
	if err != nil {
		t.Fatal(err)
	}
	payload, err = wire.AppendDatagram(payload, wire.DatagramFrame{MessageID: 9, Index: 1, Total: 3, Data: []byte("abc")})
	if err != nil {
		t.Fatal(err)
	}
	ack := wire.AckFrame{Largest: 10, Delay: 2000, Count: 2}
	ack.Ranges[0] = wire.PNRange{Start: 9, End: 10}
	ack.Ranges[1] = wire.PNRange{Start: 5, End: 6}
	payload, err = wire.AppendAck(payload, &ack)
	if err != nil {
		t.Fatal(err)
	}
	payload = wire.AppendMaxData(payload, 1024)
	payload = wire.AppendMaxStreamData(payload, 4, 2048)
	payload = wire.AppendResetStream(payload, wire.ResetStreamFrame{StreamID: 4, FinalOffset: 500, ErrorCode: 3})
	payload = wire.AppendMaxStreams(payload, 256)
	payload = wire.AppendConnectionClose(payload, wire.ConnectionCloseFrame{ErrorCode: 2, Reason: "boom"})
	payload = append(payload, 14, 3, 1, 2, 3)

	frames := DecodeFrames(payload)
	if len(frames) != 11 {
		t.Fatalf("decoded %d frames: %+v", len(frames), frames)
	}
	if frames[0].FrameType != "ping" || frames[0].Length != 0 {
		t.Fatalf("ping frame: %+v", frames[0])
	}
	if frames[1].FrameType != "padding" || frames[1].Length != 8 {
		t.Fatalf("padding frame: %+v", frames[1])
	}
	if frames[2].FrameType != "stream" || frames[2].StreamID != 5 || frames[2].Offset != 100 ||
		frames[2].Length != 5 || !frames[2].Fin {
		t.Fatalf("stream frame: %+v", frames[2])
	}
	if frames[3].FrameType != "datagram" || !frames[3].Datagram || frames[3].MessageID != 9 ||
		frames[3].Index != 1 || frames[3].Total != 3 || frames[3].Length != 3 {
		t.Fatalf("datagram frame: %+v", frames[3])
	}
	if frames[4].FrameType != "ack" || frames[4].AckDelay != 2 || len(frames[4].AckedRanges) != 2 {
		t.Fatalf("ack frame: %+v", frames[4])
	}
	if frames[4].AckedRanges[0] != [2]uint64{9, 10} || frames[4].AckedRanges[1] != [2]uint64{5, 6} {
		t.Fatalf("ack ranges: %v", frames[4].AckedRanges)
	}
	if frames[5].FrameType != "max_data" || frames[5].Maximum != 1024 {
		t.Fatalf("max data frame: %+v", frames[5])
	}
	if frames[6].FrameType != "max_stream_data" || frames[6].StreamID != 4 || frames[6].Maximum != 2048 {
		t.Fatalf("max stream data frame: %+v", frames[6])
	}
	if frames[7].FrameType != "reset_stream" || frames[7].StreamID != 4 || frames[7].FinalSize != 500 || frames[7].ErrorCode != 3 {
		t.Fatalf("reset stream frame: %+v", frames[7])
	}
	if frames[8].FrameType != "max_streams" || frames[8].Maximum != 256 || !frames[8].Bidirectional {
		t.Fatalf("max streams frame: %+v", frames[8])
	}
	if frames[9].FrameType != "connection_close" || frames[9].ErrorCode != 2 {
		t.Fatalf("connection close frame: %+v", frames[9])
	}
	if frames[10].FrameType != "unknown" || frames[10].Length != 3 {
		t.Fatalf("unknown frame: %+v", frames[10])
	}
}

func TestDecodeFramesEmpty(t *testing.T) {
	frames := DecodeFrames(nil)
	if frames != nil {
		t.Fatalf("decoded %v from an empty payload", frames)
	}
}

func TestAppendFrameMatchesDecodeFrames(t *testing.T) {
	payload, err := wire.AppendStream(nil, wire.StreamFrame{StreamID: 1, Offset: 0, Data: []byte("abc")})
	if err != nil {
		t.Fatal(err)
	}
	ack := wire.AckFrame{Largest: 3, Count: 1}
	ack.Ranges[0] = wire.PNRange{Start: 1, End: 3}
	payload, err = wire.AppendAck(payload, &ack)
	if err != nil {
		t.Fatal(err)
	}
	decoded := DecodeFrames(payload)
	var decoder wire.Decoder
	decoder.Reset(payload)
	var frames []Frame
	for decoder.Next() {
		frames = AppendFrame(frames, decoder.Frame())
	}
	if len(frames) != len(decoded) {
		t.Fatalf("AppendFrame decoded %v, DecodeFrames %v", frames, decoded)
	}
	for index := range frames {
		if frames[index].FrameType != decoded[index].FrameType || frames[index].StreamID != decoded[index].StreamID ||
			len(frames[index].AckedRanges) != len(decoded[index].AckedRanges) {
			t.Fatalf("frame %d differs: %+v vs %+v", index, frames[index], decoded[index])
		}
	}
	if frames[1].AckedRanges[0] != decoded[1].AckedRanges[0] {
		t.Fatalf("ranges differ: %v vs %v", frames[1].AckedRanges, decoded[1].AckedRanges)
	}
}

func TestDecodeFECFrames(t *testing.T) {
	payload := wire.AppendRepair(nil, wire.RepairFrame{Seed: 0x12345678, Mask: 0x8000000000000015, Data: []byte{1, 2, 3}})
	payload = wire.AppendFECFeedback(payload, 0x8000)
	frames := DecodeFrames(payload)
	if len(frames) != 2 {
		t.Fatalf("decoded %d frames: %+v", len(frames), frames)
	}
	if frames[0].FrameType != "repair" || frames[0].RepairSeed != 0x12345678 ||
		frames[0].RepairMask != 0x8000000000000015 || frames[0].Length != 3 {
		t.Fatalf("repair frame: %+v", frames[0])
	}
	if frames[1].FrameType != "fec_feedback" || frames[1].FeedbackLoss < 0.4999 || frames[1].FeedbackLoss > 0.5001 {
		t.Fatalf("feedback frame: %+v", frames[1])
	}
}
