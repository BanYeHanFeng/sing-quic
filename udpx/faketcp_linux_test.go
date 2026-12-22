//go:build linux

package udpx

import (
	"net"
	"net/netip"
	"os"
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
	if err = service.Start(listenerConn); err != nil {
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
		TransportOptions: TransportOptions{
			FakeTCP: &FakeTCPOptions{
				SourcePortMin: 21100,
				SourcePortMax: 21119,
				WrapSocket: func(conn net.PacketConn) (net.PacketConn, error) {
					faketcp.IgnoreReset(conn, true)
					return conn, nil
				},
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
