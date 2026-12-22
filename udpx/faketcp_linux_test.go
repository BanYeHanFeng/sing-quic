//go:build linux

package udpx

import (
	"net"
	"net/netip"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/internal/leakcheck"
	"github.com/sagernet/sing-quic/udpx/faketcp"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

func pickFreeFakeTCPPort(t *testing.T) uint16 {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(conn.LocalAddr().(*net.UDPAddr).Port)
	_ = conn.Close()
	return port
}

//nolint:paralleltest // raw socket tests share process-wide port state
func TestServiceAndClientOverFakeTCP(t *testing.T) {
	leakcheck.Check(t)
	if os.Geteuid() != 0 {
		t.Skip("fake TCP requires root")
	}
	port := pickFreeFakeTCPPort(t)
	ctx := testContext(t, 30*time.Second)
	handler := newTestHandler()
	service, err := NewService[int](ServiceOptions{
		Context: ctx,
		Handler: handler,
	})
	if err != nil {
		t.Fatal(err)
	}
	service.UpdateUsers([]UserEntry[int]{{User: 0, Password: "password"}})
	listenerConn, err := faketcp.Listen(faketcp.ListenOptions{
		ListenAddr: netip.MustParseAddr("127.0.0.1"),
		Port:       port,
		Admit:      service.AdmitSyn,
	})
	if err != nil {
		t.Skipf("fake TCP is unavailable: %v", err)
	}
	faketcp.IgnoreReset(listenerConn, true)
	if err = service.Start(listenerConn, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = service.Close()
		_ = listenerConn.Close()
	})
	server := M.ParseSocksaddrHostPort("127.0.0.1", port)
	client, err := NewClient(ClientOptions{
		Context:       ctx,
		Dialer:        testDialer{server: server},
		ServerAddress: server,
		Password:      "password",
		FakeTCP: &FakeTCPOptions{
			SourcePortMin: 21100,
			SourcePortMax: 21119,
			WrapSocket: func(conn net.PacketConn) (net.PacketConn, error) {
				faketcp.IgnoreReset(conn, true)
				return conn, nil
			},
		},
		Uplink:   TransportFakeTCP,
		Downlink: TransportFakeTCP,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = client.CloseWithError(nil)
	})

	conn, err := client.DialConn(ctx, M.ParseSocksaddr("example.com:80"))
	if err != nil {
		t.Fatalf("dial stream over fake TCP: %v", err)
	}
	defer conn.Close()
	if _, err = conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	serverConn := handler.connection(t, ctx)
	if serverConn.destination.String() != "example.com:80" {
		t.Fatalf("the service was asked for %v", serverConn.destination)
	}
	readTestPayload(t, serverConn.conn, 4)
	if _, err = serverConn.conn.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	readTestPayload(t, conn, 4)

	packetConn, err := client.ListenPacket(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer packetConn.Close()
	destination := M.ParseSocksaddr("1.1.1.1:53")
	if _, err = packetConn.WriteTo([]byte("query"), destination); err != nil {
		t.Fatal(err)
	}
	serverPacket := handler.packetConnection(t, ctx)
	request := buf.New()
	defer request.Release()
	source, err := serverPacket.conn.ReadPacket(request)
	if err != nil {
		t.Fatal(err)
	}
	if string(request.Bytes()) != "query" {
		t.Fatalf("the query arrived as %q", request.Bytes())
	}
	answer := buf.NewSize(6)
	answer.Write([]byte("answer"))
	if err = serverPacket.conn.WritePacket(answer, source); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 1024)
	n, _, err := packetConn.ReadFrom(response)
	if err != nil {
		t.Fatal(err)
	}
	if string(response[:n]) != "answer" {
		t.Fatalf("the answer arrived as %q", response[:n])
	}
}

//nolint:paralleltest // raw socket tests share process-wide port state
func TestServiceAndClientOverSplitTransports(t *testing.T) {
	leakcheck.Check(t)
	if os.Geteuid() != 0 {
		t.Skip("fake TCP requires root")
	}
	cases := []struct {
		name     string
		uplink   TransportKind
		downlink TransportKind
	}{
		{name: "udp uplink fake_tcp downlink", uplink: TransportUDP, downlink: TransportFakeTCP},
		{name: "fake_tcp uplink udp downlink", uplink: TransportFakeTCP, downlink: TransportUDP},
	}
	for index, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			port := pickFreeFakeTCPPort(t)
			serverAddress := M.ParseSocksaddrHostPort("127.0.0.1", port)
			udpConn, err := net.ListenPacket("udp", "127.0.0.1:"+strconv.Itoa(int(port)))
			if err != nil {
				t.Fatalf("listen udp: %v", err)
			}
			defer udpConn.Close()
			ctx := testContext(t, 30*time.Second)
			handler := newTestHandler()
			service, err := NewService[int](ServiceOptions{
				Context: ctx,
				Handler: handler,
			})
			if err != nil {
				t.Fatal(err)
			}
			service.UpdateUsers([]UserEntry[int]{{User: 0, Password: "password"}})
			fakeListener, err := faketcp.Listen(faketcp.ListenOptions{
				ListenAddr: netip.MustParseAddr("127.0.0.1"),
				Port:       port,
				Admit:      service.AdmitSyn,
			})
			if err != nil {
				t.Skipf("fake TCP is unavailable: %v", err)
			}
			faketcp.IgnoreReset(fakeListener, true)
			recvSocket := udpConn
			sendSocket := net.PacketConn(fakeListener)
			if testCase.uplink == TransportFakeTCP {
				recvSocket = fakeListener
				sendSocket = udpConn
			}
			if err = service.Start(recvSocket, sendSocket); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_ = service.Close()
				_ = fakeListener.Close()
			})
			portMin := uint16(21120 + index*40)
			portMax := portMin + 19
			client, err := NewClient(ClientOptions{
				Context:       ctx,
				Dialer:        testDialer{server: serverAddress},
				ServerAddress: serverAddress,
				Password:      "password",
				Uplink:        testCase.uplink,
				Downlink:      testCase.downlink,
				FakeTCP: &FakeTCPOptions{
					SourcePortMin: portMin,
					SourcePortMax: portMax,
					WrapSocket: func(conn net.PacketConn) (net.PacketConn, error) {
						faketcp.IgnoreReset(conn, true)
						return conn, nil
					},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_ = client.CloseWithError(nil)
			})

			conn, err := client.DialConn(ctx, M.ParseSocksaddr("example.com:80"))
			if err != nil {
				t.Fatalf("dial stream over split transports: %v", err)
			}
			if _, err = conn.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			serverConn := handler.connection(t, ctx)
			readTestPayload(t, serverConn.conn, 4)
			if _, err = serverConn.conn.Write([]byte("pong")); err != nil {
				t.Fatal(err)
			}
			readTestPayload(t, conn, 4)
			_ = conn.Close()

			packetConn, err := client.ListenPacket(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer packetConn.Close()
			destination := M.ParseSocksaddr("1.1.1.1:53")
			if _, err = packetConn.WriteTo([]byte("query"), destination); err != nil {
				t.Fatal(err)
			}
			serverPacket := handler.packetConnection(t, ctx)
			request := buf.New()
			defer request.Release()
			source, err := serverPacket.conn.ReadPacket(request)
			if err != nil {
				t.Fatal(err)
			}
			if string(request.Bytes()) != "query" {
				t.Fatalf("the query arrived as %q", request.Bytes())
			}
			answer := buf.NewSize(6)
			answer.Write([]byte("answer"))
			if err = serverPacket.conn.WritePacket(answer, source); err != nil {
				t.Fatal(err)
			}
			response := make([]byte, 1024)
			n, _, err := packetConn.ReadFrom(response)
			if err != nil {
				t.Fatal(err)
			}
			if string(response[:n]) != "answer" {
				t.Fatalf("the answer arrived as %q", response[:n])
			}

			// A network change migrates both directions onto fresh transports.
			client.Reset()
			deadline := time.Now().Add(3 * time.Second)
			for {
				client.access.Lock()
				current := client.session
				client.access.Unlock()
				if current != nil && current.conn.Stats().PathSwitches >= 1 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("client did not migrate to a new path")
				}
				time.Sleep(10 * time.Millisecond)
			}
			if _, err = packetConn.WriteTo([]byte("migrated"), destination); err != nil {
				t.Fatal(err)
			}
			request.Reset()
			source, err = serverPacket.conn.ReadPacket(request)
			if err != nil {
				t.Fatal(err)
			}
			if string(request.Bytes()) != "migrated" {
				t.Fatalf("the query after migration arrived as %q", request.Bytes())
			}
			answer2 := buf.NewSize(6)
			answer2.Write([]byte("reply2"))
			if err = serverPacket.conn.WritePacket(answer2, source); err != nil {
				t.Fatal(err)
			}
			n, _, err = packetConn.ReadFrom(response)
			if err != nil {
				t.Fatal(err)
			}
			if string(response[:n]) != "reply2" {
				t.Fatalf("the answer after migration arrived as %q", response[:n])
			}
		})
	}
}
