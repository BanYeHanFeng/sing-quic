package tuic

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

func TestUDPPacketConnReadPacketEmptyDatagrams(t *testing.T) {
	t.Parallel()

	for _, useStream := range []bool{false, true} {
		name := "datagram"
		if useStream {
			name = "stream"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			conn := newUDPPacketConn(t.Context(), nil, useStream, true, func() {})
			defer conn.Close()

			destinations := []M.Socksaddr{
				M.ParseSocksaddr("1.1.1.1:53"),
				M.ParseSocksaddr("2.2.2.2:53"),
				M.ParseSocksaddr("3.3.3.3:53"),
				M.ParseSocksaddr("4.4.4.4:53"),
			}
			payloads := [][]byte{
				nil,
				[]byte("A"),
				nil,
				[]byte("B"),
			}

			for i := range payloads {
				src := allocMessage()
				src.sessionID = 1
				src.packetID = uint16(i + 1)
				src.fragmentTotal = 1
				src.destination = destinations[i]
				src.data = buf.As(payloads[i]).ToOwned()
				wire := src.pack()
				src.releaseMessage()

				decoded := allocMessage()
				var err error
				if useStream {
					err = readUDPMessage(decoded, bytes.NewReader(wire.Bytes()[2:]))
				} else {
					err = decodeUDPMessage(decoded, wire.Bytes()[2:])
				}
				if err != nil {
					wire.Release()
					decoded.releaseMessage()
					t.Fatalf("packet %d: decode failed: %v", i, err)
				}
				if !useStream {
					decoded.data = decoded.data.ToOwned()
				}
				wire.Release()
				conn.inputPacket(decoded)
			}

			for i := range payloads {
				buffer := buf.NewSize(64)
				buffer.Resize(8, 0)
				dest, err := conn.ReadPacket(buffer)
				if err != nil {
					buffer.Release()
					t.Fatalf("packet %d: unexpected ReadPacket error: %v", i, err)
				}
				if dest != destinations[i] {
					buffer.Release()
					t.Fatalf("packet %d: destination = %v, want %v", i, dest, destinations[i])
				}
				if start := buffer.Start(); start != 8 {
					buffer.Release()
					t.Fatalf("packet %d: start = %d, want 8", i, start)
				}
				if got := string(buffer.Bytes()); got != string(payloads[i]) {
					buffer.Release()
					t.Fatalf("packet %d: payload = %q, want %q", i, got, payloads[i])
				}
				buffer.Release()
			}

			fullMsg := allocMessage()
			fullMsg.sessionID = 1
			fullMsg.fragmentTotal = 1
			fullMsg.destination = destinations[0]
			fullMsg.data = buf.As([]byte("C")).ToOwned()
			conn.inputPacket(fullMsg)

			fullBuf := buf.NewSize(4)
			_, _ = fullBuf.Write([]byte("1234"))
			_, err := conn.ReadPacket(fullBuf)
			fullBuf.Release()
			if !errors.Is(err, io.ErrShortBuffer) {
				t.Fatalf("full buffer ReadPacket error = %v, want io.ErrShortBuffer", err)
			}
		})
	}
}
