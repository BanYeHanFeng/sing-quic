package udpx

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestMTUCacheRemembersPerAddress(t *testing.T) {
	cache := NewMTUCache()
	phone := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 1234}
	moved := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 4321}
	cache.store(phone, 0)
	if remembered := cache.load(phone); remembered != 0 {
		t.Fatalf("the smallest mtu was remembered as %d", remembered)
	}
	cache.store(phone, 1352)
	if remembered := cache.load(moved); remembered != 1352 {
		t.Fatalf("the same address on another port loaded %d", remembered)
	}
	if remembered := cache.load(&net.UDPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 1234}); remembered != 0 {
		t.Fatalf("another peer loaded %d", remembered)
	}
}

func TestMTUProbeRaisesTheSize(t *testing.T) {
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, peers := testListen(t, listenerConn, credential, Options{})
	defer listener.Close()
	link := newSimulatedLink(t, listenerConn.LocalAddr(), linkOptions{})
	ctx := testContext(t, 20*time.Second)
	client := testDial(t, ctx, udpConn(t), link.clientAddr(), credential, Options{})
	defer client.CloseWithError(nil)
	server := testAccept(t, ctx, peers)
	stream, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			if _, writeErr := stream.Write(testPayload(64 * 1024)); writeErr != nil {
				return
			}
		}
	}()
	go func() {
		_, _ = io.Copy(io.Discard, stream)
	}()
	go func() {
		for {
			if _, writeErr := accepted.Write(testPayload(64 * 1024)); writeErr != nil {
				return
			}
		}
	}()
	go func() {
		_, _ = io.Copy(io.Discard, accepted)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if link.largestFromClient() == mtuIPv4 && link.largestFromServer() == mtuIPv4 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("largest packets: %d from the client, %d from the server", link.largestFromClient(), link.largestFromServer())
}

// 配置了 MTU 就按它发包，既不探测也不超出。
func TestMTUStaysAtTheConfiguredSize(t *testing.T) {
	const mtu = 1352
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, peers := testListen(t, listenerConn, credential, Options{MTU: mtu})
	defer listener.Close()
	link := newSimulatedLink(t, listenerConn.LocalAddr(), linkOptions{})
	ctx := testContext(t, 20*time.Second)
	client := testDial(t, ctx, udpConn(t), link.clientAddr(), credential, Options{MTU: mtu})
	defer client.CloseWithError(nil)
	server := testAccept(t, ctx, peers)
	stream, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	payload := testPayload(256 * 1024)
	go func() {
		_, _ = stream.Write(payload)
		_ = stream.CloseWrite()
	}()
	go func() {
		_, _ = accepted.Write(payload)
		_ = accepted.CloseWrite()
	}()
	read, err := readExactly(accepted, len(payload))
	if err != nil {
		t.Fatal(err)
	}
	requirePayload(t, read, payload)
	read, err = readExactly(stream, len(payload))
	if err != nil {
		t.Fatal(err)
	}
	requirePayload(t, read, payload)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if link.largestFromClient() == mtu && link.largestFromServer() == mtu {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("largest packets: %d from the client, %d from the server", link.largestFromClient(), link.largestFromServer())
}

// 上一条会话确证过的 MTU，下一条会话一次往返就能用上，不必再从最小值逐级试。
func TestMTURememberedAcrossSessions(t *testing.T) {
	const limit = 1352
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, _ := testListen(t, listenerConn, credential, Options{MTU: mtuIPv4})
	defer listener.Close()
	link := newSimulatedLink(t, listenerConn.LocalAddr(), linkOptions{maxSize: limit})
	cache := NewMTUCache()
	reach := func() time.Duration {
		t.Helper()
		ctx := testContext(t, 20*time.Second)
		start := time.Now()
		link.resetLargest()
		client := testDial(t, ctx, udpConn(t), link.clientAddr(), credential, Options{MTUCache: cache})
		defer client.CloseWithError(nil)
		deadline := time.Now().Add(10 * time.Second)
		for link.largestFromClient() < limit {
			if time.Now().After(deadline) {
				t.Fatal("no packet of the size the path takes was sent")
			}
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(300 * time.Millisecond)
		return time.Since(start)
	}
	first := reach()
	if first < 900*time.Millisecond {
		t.Fatalf("the first session reached %d bytes after %v without a remembered mtu", limit, first)
	}
	second := reach()
	if second > 500*time.Millisecond {
		t.Fatalf("the second session needed %v to reach %d bytes", second, limit)
	}
}

// 换路径之后，配置好的 MTU 仍然是它，不会被悄悄改回最小值。
func TestMTUSurvivesMigration(t *testing.T) {
	const mtu = 1352
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, peers := testListen(t, listenerConn, credential, Options{MTU: mtu})
	defer listener.Close()
	link := newSimulatedLink(t, listenerConn.LocalAddr(), linkOptions{})
	ctx := testContext(t, 20*time.Second)
	migrated := udpConn(t)
	client := testDial(t, ctx, udpConn(t), link.clientAddr(), credential, Options{
		MTU: mtu,
		NewPath: func() (net.PacketConn, net.Addr, error) {
			return migrated, link.clientAddr(), nil
		},
	})
	defer client.CloseWithError(nil)
	server := testAccept(t, ctx, peers)
	transfer := func() {
		t.Helper()
		stream, err := client.OpenStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		accepted, err := server.AcceptStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		payload := testPayload(128 * 1024)
		go func() {
			_, _ = stream.Write(payload)
			_ = stream.CloseWrite()
		}()
		go func() {
			_, _ = accepted.Write(payload)
			_ = accepted.CloseWrite()
		}()
		read, err := readExactly(accepted, len(payload))
		if err != nil {
			t.Fatal(err)
		}
		requirePayload(t, read, payload)
		read, err = readExactly(stream, len(payload))
		if err != nil {
			t.Fatal(err)
		}
		requirePayload(t, read, payload)
		_ = stream.Close()
		_ = accepted.Close()
	}
	transfer()
	client.Repath()
	waitPath(t, client.Conn, migrated)
	link.resetLargest()
	transfer()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if link.largestFromClient() == mtu && link.largestFromServer() == mtu {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("largest packets after the migration: %d from the client, %d from the server", link.largestFromClient(), link.largestFromServer())
}
