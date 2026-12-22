//go:build linux

package faketcp

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/udpx/engine"
	"github.com/sagernet/sing-quic/udpx/handshake"
	"github.com/sagernet/sing-quic/udpx/udpio"
)

const (
	benchTransportPayload = 1400
	benchDownloadSize     = 4 << 20
)

func requireBenchRawSocket(b *testing.B) {
	b.Helper()
	if os.Geteuid() != 0 {
		b.Skip("faketcp benchmarks require root")
	}
}

func waitBenchBytes(b *testing.B, counter *atomic.Int64, target int64) {
	b.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for counter.Load() < target {
		if time.Now().After(deadline) {
			b.Fatal("transfer did not complete")
		}
		time.Sleep(200 * time.Microsecond)
	}
}

func pickFreePortB(b *testing.B) uint16 {
	b.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("pick free port: %v", err)
	}
	port := uint16(conn.LocalAddr().(*net.UDPAddr).Port)
	_ = conn.Close()
	return port
}

//nolint:paralleltest // raw socket benchmarks share process-wide port state
func BenchmarkTransportFakeTCP(b *testing.B) {
	requireBenchRawSocket(b)
	for _, batch := range []int{1, 4, 16, 64} {
		b.Run(strconv.Itoa(batch), func(b *testing.B) {
			benchmarkTransport(b, batch)
		})
	}
}

func benchmarkTransport(b *testing.B, batch int) {
	serverPort := pickFreePortB(b)
	listenerConn, err := Listen(ListenOptions{
		ListenAddr: netip.MustParseAddr("127.0.0.1"),
		Port:       serverPort,
	})
	if err != nil {
		b.Fatalf("listen: %v", err)
	}
	defer listenerConn.Close()
	listener := listenerConn.(*Listener)
	listener.ignoreReset.Store(true)

	dialed, err := Dial(context.Background(), ClientOptions{
		Server:        netip.MustParseAddrPort("127.0.0.1:" + strconv.Itoa(int(serverPort))),
		Local:         netip.MustParseAddr("127.0.0.1"),
		SourcePortMin: 21000,
		SourcePortMax: 21099,
	})
	if err != nil {
		b.Fatalf("dial: %v", err)
	}
	defer dialed.Close()
	client := dialed.(*clientConn)
	client.ignoreReset.Store(true)

	payload := make([]byte, benchTransportPayload)
	if _, err = client.WriteTo(payload, listener.LocalAddr()); err != nil {
		b.Fatalf("handshake write: %v", err)
	}
	packet, err := listener.ReadPacket()
	if err != nil {
		b.Fatalf("listener read: %v", err)
	}
	packet.Release()

	var received atomic.Int64
	drainDone := make(chan struct{})
	progress := make(chan struct{}, 1)
	go func() {
		defer close(drainDone)
		for {
			packet, readErr := listener.ReadPacket()
			if readErr != nil {
				return
			}
			received.Add(int64(len(packet.Data)))
			packet.Release()
			select {
			case progress <- struct{}{}:
			default:
			}
		}
	}()

	packets := make([]udpio.Packet, batch)
	remoteAddr := client.RemoteAddr()
	for index := range packets {
		packets[index] = udpio.Packet{Data: payload, Addr: remoteAddr}
	}
	batchBytes := int64(batch * benchTransportPayload)
	b.SetBytes(batchBytes)
	b.ReportAllocs()
	b.ResetTimer()
	var sent int64
	for range b.N {
		for sent-received.Load() > 2*batchBytes {
			select {
			case <-progress:
			case <-time.After(time.Second):
			}
		}
		written, writeErr := client.WritePackets(packets)
		if writeErr != nil {
			b.Fatalf("write: %v", writeErr)
		}
		if written != len(packets) {
			b.Fatalf("short write %d", written)
		}
		sent += batchBytes
	}
	b.StopTimer()
	waitBenchBytes(b, &received, sent)
	_ = client.Close()
	_ = listenerConn.Close()
	<-drainDone
}

type benchHandler struct {
	serve   bool
	streams chan *engine.Stream
}

func (h *benchHandler) OnDatagram(*engine.Conn, []byte) {}
func (h *benchHandler) OnStream(_ *engine.Conn, stream *engine.Stream) {
	if h.serve {
		go serveBenchDownload(stream)
		return
	}
	h.streams <- stream
}
func (h *benchHandler) OnClose(*engine.Conn, error) {}

type benchVerifier struct {
	credential handshake.Credential
}

func (v benchVerifier) Lookup(keyID [handshake.KeyIDLen]byte) (handshake.Credential, bool) {
	if keyID != v.credential.KeyID() {
		return handshake.Credential{}, false
	}
	return v.credential, true
}

func serveBenchDownload(stream *engine.Stream) {
	header := make([]byte, 8)
	buffer := make([]byte, 256<<10)
	for {
		if _, err := io.ReadFull(stream, header); err != nil {
			return
		}
		for remaining := benchDownloadSize; remaining > 0; {
			n, err := stream.Write(buffer[:min(len(buffer), remaining)])
			if err != nil {
				return
			}
			remaining -= n
		}
	}
}

func benchmarkDownload(b *testing.B, newPair func(credential handshake.Credential) *engine.Conn) {
	b.Helper()
	credential := handshake.NewCredential("benchmark password")
	client := newPair(credential)
	defer client.CloseWithError(nil)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := client.OpenStream(ctx)
	if err != nil {
		b.Fatalf("open stream: %v", err)
	}
	buffer := make([]byte, 256<<10)
	header := make([]byte, 8)
	b.SetBytes(benchDownloadSize)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err = stream.Write(header); err != nil {
			b.Fatalf("request: %v", err)
		}
		for remaining := benchDownloadSize; remaining > 0; {
			n, readErr := stream.Read(buffer[:min(len(buffer), remaining)])
			if readErr != nil {
				b.Fatalf("read: %v", readErr)
			}
			remaining -= n
		}
	}
	b.StopTimer()
}

//nolint:paralleltest // benchmarks share process-wide state
func BenchmarkDownloadUDP(b *testing.B) {
	benchmarkDownload(b, func(credential handshake.Credential) *engine.Conn {
		serverSocket, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			b.Fatalf("listen: %v", err)
		}
		b.Cleanup(func() { _ = serverSocket.Close() })
		listener, err := engine.Listen(serverSocket, nil, benchVerifier{credential: credential}, engine.Config{MTU: 1452}, engine.Dependencies{
			NewHandler: func(*engine.Conn) engine.Handler { return &benchHandler{serve: true} },
		})
		if err != nil {
			b.Fatalf("engine listen: %v", err)
		}
		b.Cleanup(func() { _ = listener.Close() })
		clientSocket, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			b.Fatalf("client socket: %v", err)
		}
		b.Cleanup(func() { _ = clientSocket.Close() })
		client, err := engine.Dial(context.Background(), clientSocket, nil, serverSocket.LocalAddr(), credential, engine.Config{MTU: 1452}, engine.Dependencies{
			NewHandler: func(*engine.Conn) engine.Handler { return &benchHandler{streams: make(chan *engine.Stream, 8)} },
		})
		if err != nil {
			b.Fatalf("engine dial: %v", err)
		}
		return client
	})
}

//nolint:paralleltest // raw socket benchmarks share process-wide port state
func BenchmarkDownloadFakeTCP(b *testing.B) {
	requireBenchRawSocket(b)
	benchmarkDownload(b, func(credential handshake.Credential) *engine.Conn {
		serverPort := pickFreePortB(b)
		listenerConn, err := Listen(ListenOptions{
			ListenAddr: netip.MustParseAddr("127.0.0.1"),
			Port:       serverPort,
		})
		if err != nil {
			b.Fatalf("listen: %v", err)
		}
		listenerConn.(*Listener).ignoreReset.Store(true)
		b.Cleanup(func() { _ = listenerConn.Close() })
		udpxListener, err := engine.Listen(listenerConn, nil, benchVerifier{credential: credential}, engine.Config{MTU: 1452}, engine.Dependencies{
			NewHandler: func(*engine.Conn) engine.Handler { return &benchHandler{serve: true} },
		})
		if err != nil {
			b.Fatalf("engine listen: %v", err)
		}
		b.Cleanup(func() { _ = udpxListener.Close() })
		fakeClient, err := Dial(context.Background(), ClientOptions{
			Server:        netip.MustParseAddrPort("127.0.0.1:" + strconv.Itoa(int(serverPort))),
			Local:         netip.MustParseAddr("127.0.0.1"),
			SourcePortMin: 21100,
			SourcePortMax: 21199,
		})
		if err != nil {
			b.Fatalf("dial: %v", err)
		}
		fakeClient.(*clientConn).ignoreReset.Store(true)
		b.Cleanup(func() { _ = fakeClient.Close() })
		client, err := engine.Dial(context.Background(), fakeClient, nil, fakeClient.(*clientConn).RemoteAddr(), credential, engine.Config{MTU: 1452}, engine.Dependencies{
			NewHandler: func(*engine.Conn) engine.Handler { return &benchHandler{streams: make(chan *engine.Stream, 8)} },
		})
		if err != nil {
			b.Fatalf("engine dial: %v", err)
		}
		return client
	})
}
