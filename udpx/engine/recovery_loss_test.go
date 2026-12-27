package engine

import (
	"bytes"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type proxyAction int

const (
	proxyForward proxyAction = iota
	proxyDrop
	proxyHold
)

type proxyFilter func(packet []byte, index int) proxyAction

type lossyProxy struct {
	front      *net.UDPConn
	back       *net.UDPConn
	serverAddr *net.UDPAddr
	mu         sync.Mutex
	clientAddr *net.UDPAddr
	toServer   proxyFilter
	toClient   proxyFilter
	wg         sync.WaitGroup
}

func newLossyProxy(t *testing.T, serverAddr net.Addr) *lossyProxy {
	t.Helper()
	front, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	back, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		front.Close()
		t.Fatal(err)
	}
	serverUDP, ok := serverAddr.(*net.UDPAddr)
	if !ok {
		front.Close()
		back.Close()
		t.Fatalf("server address is not UDP: %T", serverAddr)
	}
	proxy := &lossyProxy{front: front, back: back, serverAddr: serverUDP}
	proxy.wg.Add(2)
	go proxy.loopFromClient()
	go proxy.loopFromServer()
	t.Cleanup(func() {
		front.Close()
		back.Close()
		proxy.wg.Wait()
	})
	return proxy
}

func (p *lossyProxy) setToServerFilter(filter proxyFilter) {
	p.mu.Lock()
	p.toServer = filter
	p.mu.Unlock()
}

func (p *lossyProxy) setToClientFilter(filter proxyFilter) {
	p.mu.Lock()
	p.toClient = filter
	p.mu.Unlock()
}

func (p *lossyProxy) setClient(addr *net.UDPAddr) {
	p.mu.Lock()
	p.clientAddr = addr
	p.mu.Unlock()
}

func (p *lossyProxy) loopFromClient() {
	defer p.wg.Done()
	buffer := make([]byte, 65536)
	var pending [][]byte
	index := 0
	for {
		n, addr, err := p.front.ReadFromUDP(buffer)
		if err != nil {
			return
		}
		p.setClient(addr)
		packet := append([]byte(nil), buffer[:n]...)
		p.mu.Lock()
		filter := p.toServer
		p.mu.Unlock()
		action := proxyForward
		if filter != nil {
			action = filter(packet, index)
		}
		index++
		switch action {
		case proxyDrop:
			continue
		case proxyHold:
			pending = append(pending, packet)
			continue
		}
		_, _ = p.back.WriteToUDP(packet, p.serverAddr)
		for len(pending) > 0 {
			_, _ = p.back.WriteToUDP(pending[0], p.serverAddr)
			pending = pending[1:]
		}
	}
}

func (p *lossyProxy) loopFromServer() {
	defer p.wg.Done()
	buffer := make([]byte, 65536)
	var pending [][]byte
	index := 0
	for {
		n, _, err := p.back.ReadFromUDP(buffer)
		if err != nil {
			return
		}
		p.mu.Lock()
		clientAddr := p.clientAddr
		filter := p.toClient
		p.mu.Unlock()
		if clientAddr == nil {
			continue
		}
		packet := append([]byte(nil), buffer[:n]...)
		action := proxyForward
		if filter != nil {
			action = filter(packet, index)
		}
		index++
		switch action {
		case proxyDrop:
			continue
		case proxyHold:
			pending = append(pending, packet)
			continue
		}
		_, _ = p.front.WriteToUDP(packet, clientAddr)
		for len(pending) > 0 {
			_, _ = p.front.WriteToUDP(pending[0], clientAddr)
			pending = pending[1:]
		}
	}
}

func TestStreamOverLossyPath(t *testing.T) {
	testLeakCheck(t)
	var proxy *lossyProxy
	pair := setupStreamPair(t, setupOptions{
		clientConfig: Config{MTU: minMTU},
		serverConfig: Config{MTU: minMTU},
		clientRemote: func(server net.Addr) net.Addr {
			proxy = newLossyProxy(t, server)
			return proxy.front.LocalAddr()
		},
	})
	proxy.setToServerFilter(func(packet []byte, index int) proxyAction {
		if index >= 5 && index%6 == 0 {
			return proxyDrop
		}
		return proxyForward
	})
	payload := testStreamPayload(48 * 1024)
	client := pair.open(t)
	writeDone := make(chan error, 1)
	go func() {
		if _, err := client.Write(payload); err != nil {
			writeDone <- err
			return
		}
		writeDone <- client.CloseWrite()
	}()
	server := pair.acceptServer(t)
	received := readFull(t, server, len(payload), 15*time.Second)
	if !bytes.Equal(received, payload) {
		t.Fatal("stream data corrupted over the lossy path")
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool {
		stats := pair.client.Stats()
		return stats.PacketsLost > 0 && stats.FramesRetransmitted > 0
	}, "packet loss was not detected and repaired")
	if pair.client.Context().Err() != nil || pair.server.Context().Err() != nil {
		t.Fatal("connection closed during loss recovery")
	}
}

func TestAckLossRecoveryThroughPTO(t *testing.T) {
	testLeakCheck(t)
	var proxy *lossyProxy
	pair := setupStreamPair(t, setupOptions{
		clientConfig: Config{MTU: minMTU},
		serverConfig: Config{MTU: minMTU},
		clientRemote: func(server net.Addr) net.Addr {
			proxy = newLossyProxy(t, server)
			return proxy.front.LocalAddr()
		},
	})
	var dropped atomic.Int32
	proxy.setToClientFilter(func(packet []byte, index int) proxyAction {
		if dropped.Add(1) <= 2 {
			return proxyDrop
		}
		return proxyForward
	})
	payload := testStreamPayload(8 * 1024)
	client := pair.open(t)
	writeDone := make(chan error, 1)
	go func() {
		if _, err := client.Write(payload); err != nil {
			writeDone <- err
			return
		}
		writeDone <- client.CloseWrite()
	}()
	server := pair.acceptServer(t)
	received := readFull(t, server, len(payload), 15*time.Second)
	if !bytes.Equal(received, payload) {
		t.Fatal("stream data corrupted after ack loss")
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool {
		return pair.client.Stats().PTOProbes > 0
	}, "ack loss did not trigger a PTO probe")
	stats := pair.client.Stats()
	if stats.PacketsLost != 0 || stats.FramesRetransmitted != 0 || stats.SpuriousLosses != 0 {
		t.Fatalf("lost ACKs were treated as data loss: lost=%d retransmitted=%d spurious=%d",
			stats.PacketsLost, stats.FramesRetransmitted, stats.SpuriousLosses)
	}
	if pair.client.Context().Err() != nil {
		t.Fatal("connection closed during ack loss")
	}
}

func TestReorderingDoesNotRetransmitExcessively(t *testing.T) {
	testLeakCheck(t)
	var proxy *lossyProxy
	pair := setupStreamPair(t, setupOptions{
		clientConfig: Config{MTU: minMTU},
		serverConfig: Config{MTU: minMTU},
		clientRemote: func(server net.Addr) net.Addr {
			proxy = newLossyProxy(t, server)
			return proxy.front.LocalAddr()
		},
	})
	proxy.setToServerFilter(func(packet []byte, index int) proxyAction {
		if index > 4 && index%10 == 5 {
			return proxyHold
		}
		return proxyForward
	})
	payload := testStreamPayload(32 * 1024)
	client := pair.open(t)
	writeDone := make(chan error, 1)
	go func() {
		if _, err := client.Write(payload); err != nil {
			writeDone <- err
			return
		}
		writeDone <- client.CloseWrite()
	}()
	server := pair.acceptServer(t)
	received := readFull(t, server, len(payload), 15*time.Second)
	if !bytes.Equal(received, payload) {
		t.Fatal("stream data corrupted over the reordering path")
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	if lost := pair.client.Stats().PacketsLost; lost > 1 {
		t.Fatalf("reordering caused %d losses", lost)
	}
}
