//go:build linux

package faketcp

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/udpx/udpio"
)

//nolint:paralleltest // source ports are process-wide state
func TestSourcePortAllocation(t *testing.T) {
	low, high := uint16(45100), uint16(45101)
	first, err := allocateSourcePort(low, high)
	if err != nil {
		t.Fatalf("first allocation: %v", err)
	}
	second, err := allocateSourcePort(low, high)
	if err != nil {
		t.Fatalf("second allocation: %v", err)
	}
	if first == second || first < low || first > high || second < low || second > high {
		t.Fatalf("unexpected ports %d and %d", first, second)
	}
	if _, err = allocateSourcePort(low, high); err == nil {
		t.Fatal("allocated a port beyond the range")
	}
	releaseSourcePort(first)
	reused, err := allocateSourcePort(low, high)
	if err != nil || reused != first {
		t.Fatalf("released port was not reused: %d %v", reused, err)
	}
	releaseSourcePort(first)
	releaseSourcePort(second)
	for _, rangeCase := range [][2]uint16{{0, 100}, {100, 0}, {200, 100}} {
		if _, err = allocateSourcePort(rangeCase[0], rangeCase[1]); err == nil {
			t.Fatalf("accepted invalid range %d-%d", rangeCase[0], rangeCase[1])
		}
	}
}

//nolint:paralleltest // raw socket tests share process-wide port state
func TestConcurrentListenerWrites(t *testing.T) {
	requireRoot(t)
	serverPort := pickFreePort(t)
	listenerConn, err := Listen(ListenOptions{
		ListenAddr: netip.MustParseAddr("127.0.0.1"),
		Port:       serverPort,
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listenerConn.Close()
	listener := listenerConn.(*Listener)
	listener.ignoreReset.Store(true)

	const (
		clientCount = 3
		batchSize   = 8
		payloadLen  = 1024
	)
	remoteAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(serverPort)}
	clients := make([]*clientConn, 0, clientCount)
	for index := range clientCount {
		portMin := uint16(23000 + index*10)
		client, dialErr := Dial(context.Background(), ClientOptions{
			Server:        netip.MustParseAddrPort("127.0.0.1:" + strconv.Itoa(int(serverPort))),
			Local:         netip.MustParseAddr("127.0.0.1"),
			SourcePortMin: portMin,
			SourcePortMax: portMin + 9,
		})
		if dialErr != nil {
			t.Fatalf("dial %d: %v", index, dialErr)
		}
		defer client.Close()
		conn := client.(*clientConn)
		conn.ignoreReset.Store(true)
		if _, writeErr := conn.WriteTo([]byte("hello"), remoteAddr); writeErr != nil {
			t.Fatalf("client %d handshake: %v", index, writeErr)
		}
		clients = append(clients, conn)
	}

	serverSources := make(map[int]*net.UDPAddr, clientCount)
	buffer := make([]byte, payloadLen)
	for len(serverSources) < clientCount {
		_ = listenerConn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, source, readErr := listenerConn.ReadFrom(buffer)
		if readErr != nil {
			t.Fatalf("listener handshake read: %v", readErr)
		}
		udpSource := source.(*net.UDPAddr)
		serverSources[udpSource.Port] = udpSource
	}

	var group sync.WaitGroup
	writeErrs := make(chan error, clientCount)
	for index := range clientCount {
		group.Add(1)
		go func(index int) {
			defer group.Done()
			localPort := clients[index].LocalAddr().(*net.UDPAddr).Port
			source := serverSources[localPort]
			if source == nil {
				writeErrs <- fmt.Errorf("client %d has no listener stream", index)
				return
			}
			packets := make([]udpio.Packet, batchSize)
			for packetIndex := range packets {
				payload := make([]byte, payloadLen)
				copy(payload, fmt.Sprintf("client=%d packet=%d ", index, packetIndex))
				packets[packetIndex] = udpio.Packet{Data: payload, Addr: source}
			}
			written, writeErr := listenerConn.(*Listener).WritePackets(packets)
			if writeErr != nil {
				writeErrs <- writeErr
				return
			}
			if written != batchSize {
				writeErrs <- fmt.Errorf("client %d wrote %d of %d packets", index, written, batchSize)
			}
		}(index)
	}
	group.Wait()
	close(writeErrs)
	for writeErr := range writeErrs {
		t.Fatal(writeErr)
	}

	received := make(map[int]int, clientCount)
	for index := range clientCount {
		for remaining := batchSize; remaining > 0; {
			_ = clients[index].SetReadDeadline(time.Now().Add(5 * time.Second))
			n, _, readErr := clients[index].ReadFrom(buffer)
			if readErr != nil {
				t.Fatalf("client %d read: %v", index, readErr)
			}
			if !strings.HasPrefix(string(buffer[:n]), fmt.Sprintf("client=%d packet=", index)) {
				t.Fatalf("client %d got foreign payload %q", index, buffer[:n])
			}
			remaining--
			received[index]++
		}
	}
	for index := range clientCount {
		if received[index] != batchSize {
			t.Fatalf("client %d received %d packets", index, received[index])
		}
	}
}
