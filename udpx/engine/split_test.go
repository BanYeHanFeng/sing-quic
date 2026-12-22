package engine

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/udpx/handshake"
)

type fixedDestPacketConn struct {
	net.PacketConn
	target net.Addr
}

func (c *fixedDestPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return c.PacketConn.WriteTo(p, c.target)
}

func TestSplitPathKeepsReplyAddressPerTransport(t *testing.T) {
	testLeakCheck(t)
	credential := handshake.NewCredential("udpx engine split test")
	serverRecv := listenUDP(t)
	serverSend := listenUDP(t)
	clientSendInner := listenUDP(t)
	clientRecvInner := listenUDP(t)
	clientSend := &fixedDestPacketConn{PacketConn: clientSendInner, target: serverRecv.LocalAddr()}
	clientRecv := &fixedDestPacketConn{PacketConn: clientRecvInner, target: serverSend.LocalAddr()}
	if sameAddr(clientSendInner.LocalAddr(), clientRecvInner.LocalAddr()) {
		t.Fatal("client transports share an address")
	}

	serverReady := make(chan serverCreated, 1)
	serverDeps := Dependencies{
		NewHandler: func(conn *Conn) Handler {
			handler := newTestHandler()
			serverReady <- serverCreated{conn: conn, handler: handler}
			return handler
		},
	}
	listener, err := Listen(serverRecv, serverSend, handshake.NewMemoryVerifier(credential), Config{}, serverDeps)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = listener.Close()
	})

	clientHandler := newTestHandler()
	clientDeps := Dependencies{
		NewHandler: func(*Conn) Handler { return clientHandler },
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := Dial(ctx, clientSend, clientRecv, serverSend.LocalAddr(), credential, Config{}, clientDeps)
	if err != nil {
		t.Fatal(err)
	}
	var created serverCreated
	select {
	case created = <-serverReady:
	case <-time.After(3 * time.Second):
		t.Fatal("server did not create the connection")
	}
	server := created.conn
	t.Cleanup(func() {
		_ = client.CloseWithError(net.ErrClosed)
		waitChanClosed(client.Done(), 2*time.Second)
		waitChanClosed(server.Done(), 2*time.Second)
	})
	if !sameAddr(server.RemoteAddr(), clientRecvInner.LocalAddr()) {
		t.Fatalf("server reply address %v, want %v", server.RemoteAddr(), clientRecvInner.LocalAddr())
	}

	if err = client.Ping(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return client.Stats().AcksReceived >= 1
	}, "client did not receive an ack over the downlink transport")
	if !sameAddr(server.RemoteAddr(), clientRecvInner.LocalAddr()) {
		t.Fatalf("uplink traffic moved the reply address to %v", server.RemoteAddr())
	}

	if err = server.Ping(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return client.Stats().PingsReceived >= 1
	}, "client did not receive the server ping over the downlink transport")
	waitFor(t, 2*time.Second, func() bool {
		return server.Stats().AcksReceived >= 1
	}, "server did not receive the ack over the uplink transport")
	if !sameAddr(server.RemoteAddr(), clientRecvInner.LocalAddr()) {
		t.Fatalf("uplink traffic moved the reply address to %v", server.RemoteAddr())
	}
}
