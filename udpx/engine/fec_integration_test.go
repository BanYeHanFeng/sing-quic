package engine

import (
	"bytes"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestFECRecoversStreamLoss(t *testing.T) {
	testLeakCheck(t)
	var proxy *lossyProxy
	var dropped atomic.Int32
	pair := setupStreamPair(t, setupOptions{
		clientConfig: Config{MTU: minMTU, FEC: FECConfig{Enabled: true}},
		serverConfig: Config{MTU: minMTU, FEC: FECConfig{Enabled: true}},
		clientRemote: func(server net.Addr) net.Addr {
			proxy = newLossyProxy(t, server)
			return proxy.front.LocalAddr()
		},
	})
	proxy.setToServerFilter(func(packet []byte, index int) proxyAction {
		if index >= 12 && index%6 == 0 {
			dropped.Add(1)
			return proxyDrop
		}
		return proxyForward
	})
	payload := testStreamPayload(240 * 1024)
	client := pair.open(t)
	writeDone := make(chan error, 1)
	go func() {
		const piece = 1200
		for offset := 0; offset < len(payload); offset += piece {
			end := min(offset+piece, len(payload))
			if _, err := client.Write(payload[offset:end]); err != nil {
				writeDone <- err
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		writeDone <- client.CloseWrite()
	}()
	server := pair.acceptServer(t)
	received := readFull(t, server, len(payload), 15*time.Second)
	if !bytes.Equal(received, payload) {
		t.Fatal("stream payload corrupted over lossy path")
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	clientStats := pair.client.Stats()
	serverStats := pair.server.Stats()
	if clientStats.FECRepairsSent == 0 || clientStats.FECFeedbacksReceived == 0 {
		t.Fatalf("sender did not run fec: %+v", clientStats)
	}
	if serverStats.FECRepairsReceived == 0 || serverStats.FECRecovered == 0 {
		t.Fatalf("receiver did not recover packets: %+v", serverStats)
	}
	if pair.client.Context().Err() != nil || pair.server.Context().Err() != nil {
		t.Fatal("connection closed during fec recovery")
	}
	if clientStats.WriteErrors != 0 || clientStats.MessageTooLong != 0 || serverStats.WriteErrors != 0 || serverStats.MessageTooLong != 0 {
		t.Fatalf("fec packets failed to write: client=%+v server=%+v", clientStats, serverStats)
	}
	t.Logf("dropped=%d repairs=%d recovered=%d feedbacks=%d",
		dropped.Load(), clientStats.FECRepairsSent, serverStats.FECRecovered, clientStats.FECFeedbacksReceived)
}

func TestFECRecoversDatagramLoss(t *testing.T) {
	testLeakCheck(t)
	var proxy *lossyProxy
	var dropped atomic.Int32
	received := make(chan []byte, 512)
	pair := setupPair(t, setupOptions{
		clientConfig: Config{MTU: minMTU, FEC: FECConfig{Enabled: true}},
		serverConfig: Config{MTU: minMTU, FEC: FECConfig{Enabled: true}},
		serverOnDatagram: func(_ *Conn, data []byte) {
			received <- append([]byte(nil), data...)
		},
		clientRemote: func(server net.Addr) net.Addr {
			proxy = newLossyProxy(t, server)
			return proxy.front.LocalAddr()
		},
	})
	proxy.setToServerFilter(func(packet []byte, index int) proxyAction {
		if index >= 12 && index%5 == 0 {
			dropped.Add(1)
			return proxyDrop
		}
		return proxyForward
	})
	const total = 160
	go func() {
		for i := range total {
			message := make([]byte, 240)
			message[0] = byte(i)
			message[1] = byte(i >> 8)
			if err := pair.client.SendDatagram(message); err != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	deadline := time.After(5 * time.Second)
	count := 0
	for {
		select {
		case <-received:
			count++
		case <-time.After(250 * time.Millisecond):
			goto done
		case <-deadline:
			goto done
		}
	}
done:
	clientStats := pair.client.Stats()
	serverStats := pair.server.Stats()
	if serverStats.FECRecovered == 0 {
		t.Fatalf("no datagrams recovered by fec: received=%d dropped=%d client=%+v server=%+v", count, dropped.Load(), clientStats, serverStats)
	}
	if clientStats.FECRepairsSent == 0 {
		t.Fatalf("no repair packets sent: %+v", clientStats)
	}
	if count == 0 {
		t.Fatal("no datagrams arrived")
	}
	t.Logf("dropped=%d received=%d recovered=%d repairs=%d", dropped.Load(), count, serverStats.FECRecovered, clientStats.FECRepairsSent)
}

func TestFECIdleOnCleanPath(t *testing.T) {
	testLeakCheck(t)
	pair := setupStreamPair(t, setupOptions{
		clientConfig: Config{MTU: minMTU, FEC: FECConfig{Enabled: true}},
		serverConfig: Config{MTU: minMTU, FEC: FECConfig{Enabled: true}},
	})
	payload := testStreamPayload(96 * 1024)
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
	received := readFull(t, server, len(payload), 10*time.Second)
	if !bytes.Equal(received, payload) {
		t.Fatal("payload mismatch")
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	time.Sleep(250 * time.Millisecond)
	if stats := pair.client.Stats(); stats.FECRepairsSent != 0 || stats.FECRepairBytesSent != 0 {
		t.Fatalf("clean path produced repairs: %+v", stats)
	}
	if stats := pair.server.Stats(); stats.FECRecovered != 0 {
		t.Fatalf("clean path recovered symbols: %+v", stats)
	}
}
