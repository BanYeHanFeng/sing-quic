package wire

import (
	"testing"
)

func benchmarkCipher(b *testing.B, suite Suite) *Cipher {
	b.Helper()
	cipher, err := NewCipher(testKey(5), suite)
	if err != nil {
		b.Fatal(err)
	}
	return cipher
}

func BenchmarkSeal(b *testing.B) {
	header := []byte{0x58, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0x2a}
	payload := make([]byte, 1200)
	dst := make([]byte, 0, len(header)+len(payload)+TagLen)
	for _, suite := range []struct {
		name  string
		suite Suite
	}{
		{"ChaCha20Poly1305", SuiteChaCha20Poly1305},
		{"AES256GCM", SuiteAES256GCM},
	} {
		b.Run(suite.name, func(b *testing.B) {
			cipher := benchmarkCipher(b, suite.suite)
			b.ReportAllocs()
			b.SetBytes(int64(len(payload)))
			for b.Loop() {
				dst = cipher.Seal(dst[:0], header, 42, payload)
			}
			_ = dst
		})
	}
}

func BenchmarkOpen(b *testing.B) {
	header := []byte{0x58, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0x2a}
	payload := make([]byte, 1200)
	dst := make([]byte, 0, len(payload))
	for _, suite := range []struct {
		name  string
		suite Suite
	}{
		{"ChaCha20Poly1305", SuiteChaCha20Poly1305},
		{"AES256GCM", SuiteAES256GCM},
	} {
		b.Run(suite.name, func(b *testing.B) {
			cipher := benchmarkCipher(b, suite.suite)
			sealed := cipher.Seal(nil, header, 42, payload)
			b.ReportAllocs()
			b.SetBytes(int64(len(payload)))
			for b.Loop() {
				opened, err := cipher.Open(dst[:0], header, 42, sealed)
				if err != nil {
					b.Fatal(err)
				}
				dst = opened
			}
			_ = dst
		})
	}
}

func BenchmarkEncodeStreamFrame(b *testing.B) {
	data := make([]byte, 1200)
	frame := StreamFrame{StreamID: 4, Offset: 1 << 20, Data: data}
	dst := make([]byte, 0, 1400)
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		encoded, err := AppendStream(dst[:0], frame)
		if err != nil {
			b.Fatal(err)
		}
		dst = encoded
	}
	_ = dst
}

func BenchmarkEncodeAckFrame(b *testing.B) {
	ack := AckFrame{Largest: 1000, Delay: 2500, Count: 4}
	ack.Ranges[0] = PNRange{Start: 990, End: 1000}
	ack.Ranges[1] = PNRange{Start: 980, End: 985}
	ack.Ranges[2] = PNRange{Start: 100, End: 200}
	ack.Ranges[3] = PNRange{Start: 0, End: 50}
	dst := make([]byte, 0, 128)
	b.ReportAllocs()
	for b.Loop() {
		encoded, err := AppendAck(dst[:0], &ack)
		if err != nil {
			b.Fatal(err)
		}
		dst = encoded
	}
	_ = dst
}

func BenchmarkDecodeFrames(b *testing.B) {
	ack := AckFrame{Largest: 1000, Delay: 2500, Count: 4}
	ack.Ranges[0] = PNRange{Start: 990, End: 1000}
	ack.Ranges[1] = PNRange{Start: 980, End: 985}
	ack.Ranges[2] = PNRange{Start: 100, End: 200}
	ack.Ranges[3] = PNRange{Start: 0, End: 50}
	payload, err := AppendAck(nil, &ack)
	if err != nil {
		b.Fatal(err)
	}
	payload, err = AppendStream(payload, StreamFrame{StreamID: 4, Offset: 1 << 20, Data: make([]byte, 1200)})
	if err != nil {
		b.Fatal(err)
	}
	payload = AppendPing(payload)
	var decoder Decoder
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	for b.Loop() {
		decoder.Reset(payload)
		for decoder.Next() {
			_ = decoder.Frame().Type
		}
		if decoder.Err() != nil {
			b.Fatal(decoder.Err())
		}
	}
}

func BenchmarkParseAckBody(b *testing.B) {
	ack := AckFrame{Largest: 1000, Delay: 2500, Count: 4}
	ack.Ranges[0] = PNRange{Start: 990, End: 1000}
	ack.Ranges[1] = PNRange{Start: 980, End: 985}
	ack.Ranges[2] = PNRange{Start: 100, End: 200}
	ack.Ranges[3] = PNRange{Start: 0, End: 50}
	payload, err := AppendAck(nil, &ack)
	if err != nil {
		b.Fatal(err)
	}
	body := payload[2:]
	var parsed AckFrame
	b.ReportAllocs()
	for b.Loop() {
		if err := ParseAckBody(&parsed, body); err != nil {
			b.Fatal(err)
		}
	}
}
