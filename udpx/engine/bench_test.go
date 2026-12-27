package engine

import (
	"context"
	"io"
	"sync/atomic"
	"testing"
	"time"
)

const benchTransferSize = 4 << 20

func benchWaitBytes(b *testing.B, received *atomic.Int64, target int64) {
	b.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for received.Load() < target {
		if time.Now().After(deadline) {
			b.Fatal("transfer did not complete")
		}
		time.Sleep(200 * time.Microsecond)
	}
}

func BenchmarkStreamUpload(b *testing.B) {
	var received atomic.Int64
	pair := setupPair(b, setupOptions{
		serverOnStream: func(_ *Conn, stream *Stream) {
			buffer := make([]byte, 256<<10)
			for {
				n, err := stream.Read(buffer)
				if n > 0 {
					received.Add(int64(n))
				}
				if err != nil {
					return
				}
			}
		},
	})
	stream, err := pair.client.OpenStream(context.Background())
	if err != nil {
		b.Fatal(err)
	}
	buffer := make([]byte, 256<<10)
	b.SetBytes(benchTransferSize)
	b.ResetTimer()
	var target int64
	for i := 0; i < b.N; i++ {
		target += benchTransferSize
		for remaining := benchTransferSize; remaining > 0; {
			chunk := min(len(buffer), remaining)
			if _, err := stream.Write(buffer[:chunk]); err != nil {
				b.Fatal(err)
			}
			remaining -= chunk
		}
		benchWaitBytes(b, &received, target)
	}
	b.StopTimer()
}

func BenchmarkStreamDownload(b *testing.B) {
	pair := setupPair(b, setupOptions{
		serverOnStream: func(_ *Conn, stream *Stream) {
			header := make([]byte, 8)
			buffer := make([]byte, 256<<10)
			for {
				if _, err := io.ReadFull(stream, header); err != nil {
					return
				}
				for remaining := benchTransferSize; remaining > 0; {
					chunk := min(len(buffer), remaining)
					n, err := stream.Write(buffer[:chunk])
					if err != nil {
						return
					}
					remaining -= n
				}
			}
		},
	})
	stream, err := pair.client.OpenStream(context.Background())
	if err != nil {
		b.Fatal(err)
	}
	buffer := make([]byte, 256<<10)
	header := make([]byte, 8)
	b.SetBytes(benchTransferSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := stream.Write(header); err != nil {
			b.Fatal(err)
		}
		for remaining := benchTransferSize; remaining > 0; {
			n, err := stream.Read(buffer[:min(len(buffer), remaining)])
			if err != nil {
				b.Fatal(err)
			}
			remaining -= n
		}
	}
	b.StopTimer()
}
