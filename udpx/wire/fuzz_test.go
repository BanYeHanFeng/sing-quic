package wire

import (
	"errors"
	"testing"
)

func FuzzParseHeader(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x00, 0x07})
	f.Add([]byte{0x28, 1, 2, 3, 4, 0x01, 0x02})
	f.Add([]byte{0x58, 1, 2, 3, 4, 5, 6, 7, 8, 0x01, 0x02, 0x03, 0x04})
	f.Add([]byte{0xc0, 0x00, 0x02, 1, 2, 3, 4, 5, 6, 7, 8})
	f.Add([]byte{0xa1, 0x00, 0x02, 1, 2, 3, 4})
	f.Fuzz(func(t *testing.T, packet []byte) {
		if len(packet) > 0 && packet[0]&shortHeaderBit != 0 {
			header, headerLen, err := ParseLongHeader(packet)
			if err != nil {
				return
			}
			if headerLen <= 0 || headerLen > len(packet) {
				t.Fatalf("long header length %d for %d bytes", headerLen, len(packet))
			}
			encoded, err := AppendLongHeader(nil, header)
			if err != nil {
				t.Fatal(err)
			}
			reparsed, reparsedLen, err := ParseLongHeader(encoded)
			if err != nil {
				t.Fatalf("re-encoded long header %x: %v", encoded, err)
			}
			if reparsed != header || reparsedLen != headerLen {
				t.Fatalf("long header %+v became %+v", header, reparsed)
			}
			return
		}
		header, headerLen, err := ParseShortHeader(packet)
		if err != nil {
			return
		}
		if headerLen <= 0 || headerLen > len(packet) {
			t.Fatalf("short header length %d for %d bytes", headerLen, len(packet))
		}
		encoded, err := AppendShortHeader(nil, header)
		if err != nil {
			t.Fatal(err)
		}
		reparsed, reparsedLen, err := ParseShortHeader(encoded)
		if err != nil {
			t.Fatalf("re-encoded short header %x: %v", encoded, err)
		}
		if reparsed != header || reparsedLen != headerLen {
			t.Fatalf("short header %+v became %+v", header, reparsed)
		}
		full, err := ReconstructPacketNumber(header.PacketNumber, true, header.PacketNumber, header.PNLength)
		if err != nil {
			t.Fatal(err)
		}
		if full < header.PacketNumber {
			t.Fatalf("reconstruction %d below truncated %d", full, header.PacketNumber)
		}
	})
}

func FuzzFrames(f *testing.F) {
	f.Add([]byte{0x01, 0x00})
	f.Add(AppendConnectionClose(nil, ConnectionCloseFrame{ErrorCode: 1, Reason: "x"}))
	ack := AckFrame{Largest: 9, Count: 2}
	ack.Ranges[0] = PNRange{Start: 6, End: 9}
	ack.Ranges[1] = PNRange{Start: 1, End: 4}
	ackFrame, _ := AppendAck(nil, &ack)
	f.Add(ackFrame)
	stream, _ := AppendStream(nil, StreamFrame{StreamID: 1, Offset: 2, Fin: true, Data: []byte("abc")})
	f.Add(stream)
	f.Add(AppendResetStream(nil, ResetStreamFrame{StreamID: 3, FinalOffset: 4}))
	datagram, _ := AppendDatagram(nil, DatagramFrame{MessageID: 2, Index: 0, Total: 1, Data: []byte("x")})
	f.Add(datagram)
	f.Add(AppendPadding(nil, 8))
	f.Add([]byte{0x0d, 0x02, 0xde, 0xad, 0x01, 0x00})
	f.Fuzz(func(t *testing.T, payload []byte) {
		var decoder Decoder
		decoder.Reset(payload)
		frames := 0
		for decoder.Next() {
			frames++
			if frames > MaxFramesPerPacket {
				t.Fatalf("decoded more than %d frames", MaxFramesPerPacket)
			}
			frame := decoder.Frame()
			if len(frame.Body) > len(payload) {
				t.Fatalf("frame body of %d bytes from %d byte payload", len(frame.Body), len(payload))
			}
			switch frame.Type {
			case FrameTypeConnectionClose:
				parsed, err := ParseConnectionCloseBody(frame.Body)
				if err == nil && parsed.Reason != string(frame.Body[len(frame.Body)-len(parsed.Reason):]) {
					t.Fatal("close reason is not a body slice")
				}
			case FrameTypeAck:
				var parsed AckFrame
				if err := ParseAckBody(&parsed, frame.Body); err == nil {
					if parsed.Count < 1 || parsed.Count > MaxAckRanges {
						t.Fatalf("%d ranges", parsed.Count)
					}
					for index := range parsed.Count {
						if parsed.Ranges[index].Start > parsed.Ranges[index].End {
							t.Fatal("an empty range was parsed")
						}
						if index > 0 && parsed.Ranges[index].End >= parsed.Ranges[index-1].Start {
							t.Fatal("overlapping ranges were parsed")
						}
					}
				}
			case FrameTypeStream:
				fin := frame.Flags&FrameFlagStreamFin != 0
				parsed, err := ParseStreamBody(frame.Body, fin)
				if err == nil && parsed.Offset+uint64(len(parsed.Data)) > MaxVarint {
					t.Fatalf("stream offset %d plus %d bytes overflows", parsed.Offset, len(parsed.Data))
				}
			case FrameTypeMaxData, FrameTypeMaxStreams:
				_, _ = ParseMaxDataBody(frame.Body)
				_, _ = ParseMaxStreamsBody(frame.Body)
			case FrameTypeMaxStreamData:
				streamID, _, err := ParseMaxStreamDataBody(frame.Body)
				if err == nil && streamID > MaxVarint {
					t.Fatal("stream id above varint")
				}
			case FrameTypeResetStream:
				_, _ = ParseResetStreamBody(frame.Body)
			case FrameTypeDatagram:
				parsed, err := ParseDatagramBody(frame.Body)
				if err == nil {
					if parsed.Total == 0 || parsed.Index >= parsed.Total {
						t.Fatal("invalid datagram fragment was accepted")
					}
					if len(parsed.Data) > MaxDatagramSize {
						t.Fatalf("datagram of %d bytes was accepted", len(parsed.Data))
					}
				}
			case FrameTypePathChallenge, FrameTypePathResponse:
				if _, err := ParsePathTokenBody(frame.Body); err == nil && len(frame.Body) != 8 {
					t.Fatal("path token of a length other than 8 was accepted")
				}
			}
		}
		if err := decoder.Err(); err != nil {
			if !errors.Is(err, ErrShortFrame) && !errors.Is(err, ErrTooManyFrames) {
				t.Fatalf("unexpected decode error %v", err)
			}
		}
	})
}

func FuzzCipherOpen(f *testing.F) {
	key := testKey(9)
	f.Add([]byte{}, uint64(0), []byte{})
	f.Add([]byte{0x58, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0x2a}, uint64(7), []byte("payload"))
	cipher, err := NewCipher(key, SuiteChaCha20Poly1305)
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte{0x00, 0x07}, uint64(7), []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17})
	f.Fuzz(func(t *testing.T, header []byte, packetNumber uint64, ciphertext []byte) {
		opened, err := cipher.Open(nil, header, packetNumber, ciphertext)
		if err == nil {
			t.Fatalf("arbitrary ciphertext authenticated: %x", opened)
		}
		if !errors.Is(err, ErrAuthentication) {
			t.Fatalf("unexpected error %v", err)
		}
		if len(opened) != 0 {
			t.Fatalf("failed Open returned %d bytes", len(opened))
		}
	})
}

func FuzzVarint(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x00})
	f.Add([]byte{0x40, 0x40})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, encoded []byte) {
		value, n, err := ParseVarint(encoded)
		if err != nil {
			if !errors.Is(err, ErrVarintTruncated) {
				t.Fatalf("unexpected error %v", err)
			}
			return
		}
		if n < 1 || n > varintMaxLen || n > len(encoded) {
			t.Fatalf("varint consumed %d bytes from %d", n, len(encoded))
		}
		if value > MaxVarint {
			t.Fatalf("varint decoded %d", value)
		}
		reencoded := AppendVarint(nil, value)
		if len(reencoded) > n {
			t.Fatalf("minimal encoding %x longer than original %d bytes", reencoded, n)
		}
		reparsed, reparsedLen, err := ParseVarint(reencoded)
		if err != nil || reparsed != value || reparsedLen != len(reencoded) {
			t.Fatalf("re-encoded varint %x parsed as %d (%d bytes), %v", reencoded, reparsed, reparsedLen, err)
		}
		if reparsedLen > n {
			t.Fatal("re-encoded varint is longer")
		}
	})
}

func FuzzReconstructPacketNumber(f *testing.F) {
	f.Add(uint64(0xa82f30ea), uint64(0x9b32), uint8(2))
	f.Add(uint64(0xfe), uint64(0x01), uint8(1))
	f.Add(uint64(0), uint64(0), uint8(4))
	f.Fuzz(func(t *testing.T, largest, truncated uint64, pnLen uint8) {
		if pnLen > 4 {
			pnLen &= 3
		}
		if pnLen == 0 {
			pnLen = 1
		}
		reconstructed, err := ReconstructPacketNumber(largest, true, truncated, pnLen)
		if err != nil {
			return
		}
		mask := uint64(1)<<(pnLen*8) - 1
		if reconstructed&mask != truncated&mask {
			t.Fatalf("reconstructed %#x does not carry %#x", reconstructed, truncated&mask)
		}
	})
}
