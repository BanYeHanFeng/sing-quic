package udpx

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"
)

func TestTransferUnderLoss(t *testing.T) {
	skipInShort(t)
	for _, loss := range []float64{0.01, 0.05, 0.20} {
		t.Run(testName(loss), func(t *testing.T) {
			credential := NewCredential("password")
			listenerConn := udpConn(t)
			listener, peers := testListen(t, listenerConn, credential, Config{MTU: mtuIPv4}, Dependencies{})
			defer listener.Close()
			link := newSimulatedLink(t, listenerConn.LocalAddr(), linkOptions{loss: loss, lossReturn: loss})

			ctx := testContext(t, 60*time.Second)
			client := testDial(t, ctx, udpConn(t), link.clientAddr(), credential, Config{MTU: mtuIPv4}, Dependencies{})
			defer client.CloseWithError(nil)
			server := testAccept(t, ctx, peers)

			payload := testPayload(256 * 1024)
			stream, err := client.OpenStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			go func() {
				if _, writeErr := stream.Write(payload); writeErr != nil {
					t.Errorf("write: %v", writeErr)
					return
				}
				if closeErr := stream.CloseWrite(); closeErr != nil {
					t.Errorf("close write: %v", closeErr)
				}
			}()

			accepted, err := server.AcceptStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			read, err := readExactly(accepted, len(payload))
			if err != nil {
				t.Fatalf("read %d of %d bytes: %v", len(read), len(payload), err)
			}
			requirePayload(t, read, payload)
		})
	}
}

func testName(loss float64) string {
	switch loss {
	case 0.01:
		return "loss-1%"
	case 0.05:
		return "loss-5%"
	default:
		return "loss-20%"
	}
}

func TestStreamOverALossyCapacityPath(t *testing.T) {
	skipInShort(t)
	if testing.Short() {
		t.Skip("a path with a capacity takes its time")
	}
	const capacity = 12.5 * 1024 * 1024
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, peers := testListen(t, listenerConn, credential, Config{MTU: mtuIPv4}, Dependencies{})
	defer listener.Close()
	link := newSimulatedLink(t, listenerConn.LocalAddr(), linkOptions{
		loss:       0.05,
		lossReturn: 0.05,
		delay:      100 * time.Millisecond,
		jitter:     2 * time.Millisecond,
		rate:       capacity,
	})

	ctx := testContext(t, 60*time.Second)
	client := testDial(t, ctx, udpConn(t), link.clientAddr(), credential, Config{MTU: mtuIPv4}, Dependencies{})
	defer client.CloseWithError(nil)
	server := testAccept(t, ctx, peers)
	stream, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	payload := testPayload(2*streamWindow + 4096)
	start := time.Now()
	go func() {
		if _, writeErr := stream.Write(payload); writeErr != nil {
			t.Errorf("write: %v", writeErr)
		}
	}()
	accepted, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	read, err := readExactly(accepted, len(payload))
	if err != nil {
		t.Fatalf("read %d of %d bytes: %v", len(read), len(payload), err)
	}
	requirePayload(t, read, payload)
	elapsed := time.Since(start)
	if rate := float64(len(payload)) / elapsed.Seconds(); rate < capacity/8 {
		t.Fatalf("%.2f MiB/s over a path of %.2f MiB/s", rate/1024/1024, capacity/1024/1024)
	}
}

func TestDownloadOverUplinkLoss(t *testing.T) {
	skipInShort(t)
	if testing.Short() {
		t.Skip("a path that loses most of one direction takes its time")
	}
	const payloadSize = 256 * 1024
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, peers := testListen(t, listenerConn, credential, Config{MTU: mtuIPv4}, Dependencies{})
	defer listener.Close()
	link := newSimulatedLink(t, listenerConn.LocalAddr(), linkOptions{
		loss:       0.4,
		lossReturn: 0,
		delay:      100 * time.Millisecond,
	})

	ctx := testContext(t, 120*time.Second)
	client := testDial(t, ctx, udpConn(t), link.clientAddr(), credential, Config{MTU: mtuIPv4}, Dependencies{})
	defer client.CloseWithError(nil)
	server := testAccept(t, ctx, peers)
	defer server.CloseWithError(nil)

	payload := testPayload(payloadSize)
	go func() {
		stream, acceptErr := server.AcceptStream(ctx)
		if acceptErr != nil {
			t.Errorf("accept the download: %v", acceptErr)
			return
		}
		var request [1]byte
		if _, readErr := io.ReadFull(stream, request[:]); readErr != nil {
			t.Errorf("read the request: %v", readErr)
			return
		}
		if _, writeErr := stream.Write(payload); writeErr != nil {
			t.Errorf("download: %v", writeErr)
			return
		}
		if closeErr := stream.CloseWrite(); closeErr != nil {
			t.Errorf("close the download: %v", closeErr)
		}
	}()
	start := time.Now()
	stream, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = stream.Write([]byte{'q'}); err != nil {
		t.Fatal(err)
	}
	read, err := readToEnd(stream, len(payload))
	if err != nil {
		t.Fatalf("the download stopped after %d of %d bytes: %v", len(read), len(payload), err)
	}
	requirePayload(t, read, payload)
	t.Logf("%d KiB in %v", payloadSize/1024, time.Since(start).Round(time.Millisecond))
}

func TestStreamOverABufferedPath(t *testing.T) {
	skipInShort(t)
	if testing.Short() {
		t.Skip("a path with a buffer takes its time")
	}
	const capacity = 400 * 1024
	const payloadSize = 2 * 1024 * 1024
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, peers := testListen(t, listenerConn, credential, Config{MTU: mtuIPv4}, Dependencies{})
	defer listener.Close()
	link := newSimulatedLink(t, listenerConn.LocalAddr(), linkOptions{
		loss:       0.006,
		lossReturn: 0.006,
		delay:      33 * time.Millisecond,
		jitter:     2 * time.Millisecond,
		rate:       capacity,
		queueLimit: 25 * 1024,
	})
	ctx := testContext(t, 300*time.Second)
	client := testDial(t, ctx, udpConn(t), link.clientAddr(), credential, Config{MTU: mtuIPv4}, Dependencies{})
	defer client.CloseWithError(nil)
	server := testAccept(t, ctx, peers)
	payload := testPayload(payloadSize)
	start := time.Now()
	go func() {
		stream, acceptErr := server.AcceptStream(ctx)
		if acceptErr != nil {
			t.Errorf("accept the download: %v", acceptErr)
			return
		}
		var request [1]byte
		if _, readErr := io.ReadFull(stream, request[:]); readErr != nil {
			t.Errorf("read the request: %v", readErr)
			return
		}
		if _, writeErr := stream.Write(payload); writeErr != nil {
			t.Errorf("download: %v", writeErr)
		}
	}()
	stream, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = stream.Write([]byte{'q'}); err != nil {
		t.Fatal(err)
	}
	read, err := readExactly(stream, len(payload))
	if err != nil {
		t.Fatalf("read %d of %d bytes: %v", len(read), len(payload), err)
	}
	requirePayload(t, read, payload)
	elapsed := time.Since(start)
	rate := float64(len(payload)) / elapsed.Seconds()
	if rate < capacity/2 {
		t.Fatalf("%.2f KiB/s over a path of %d KiB/s", rate/1024, capacity/1024)
	}
	t.Logf("%.2f KiB/s over a path of %d KiB/s", rate/1024, capacity/1024)
}

func TestTransferOverSimulatedPath(t *testing.T) {
	skipInShort(t)
	const payloadSize = 512 * 1024
	const datagramCount = 32
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, peers := testListen(t, listenerConn, credential, Config{MTU: mtuIPv4}, Dependencies{})
	defer listener.Close()
	link := newSimulatedLink(t, listenerConn.LocalAddr(), linkOptions{
		loss:       0.02,
		lossReturn: 0.02,
		duplicate:  0.02,
		delay:      100 * time.Millisecond,
		jitter:     30 * time.Millisecond,
	})

	ctx := testContext(t, 240*time.Second)
	client := testDial(t, ctx, udpConn(t), link.clientAddr(), credential, Config{MTU: mtuIPv4}, Dependencies{})
	defer client.CloseWithError(nil)
	server := testAccept(t, ctx, peers)
	defer server.CloseWithError(nil)

	upload := testPayload(payloadSize)
	download := otherPayload(payloadSize)
	datagramPayload := testPayload(2 * (mtuIPv4 - headerLen - tagLen - datagramHeaderLen))
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 2 {
			stream, acceptErr := server.AcceptStream(ctx)
			if acceptErr != nil {
				t.Errorf("accept: %v", acceptErr)
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				var tag [1]byte
				if _, readErr := io.ReadFull(stream, tag[:]); readErr != nil {
					t.Errorf("read the direction: %v", readErr)
					return
				}
				if tag[0] == 'd' {
					if _, writeErr := stream.Write(download); writeErr != nil {
						t.Errorf("download: %v", writeErr)
					}
					_ = stream.CloseWrite()
					return
				}
				read, readErr := readToEnd(stream, len(upload))
				if readErr != nil {
					t.Errorf("the upload stopped after %d bytes: %v", len(read), readErr)
					return
				}
				requirePayload(t, read, upload)
			}()
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		stream, openErr := client.OpenStream(ctx)
		if openErr != nil {
			t.Errorf("open the upload: %v", openErr)
			return
		}
		if _, writeErr := stream.Write(append([]byte{'u'}, upload...)); writeErr != nil {
			t.Errorf("upload: %v", writeErr)
			return
		}
		if closeErr := stream.CloseWrite(); closeErr != nil {
			t.Errorf("close the upload: %v", closeErr)
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		stream, openErr := client.OpenStream(ctx)
		if openErr != nil {
			t.Errorf("open the download: %v", openErr)
			return
		}
		if _, writeErr := stream.Write([]byte{'d'}); writeErr != nil {
			t.Errorf("request the download: %v", writeErr)
			return
		}
		read, readErr := readToEnd(stream, len(download))
		if readErr != nil {
			t.Errorf("the download stopped after %d bytes: %v", len(read), readErr)
			return
		}
		requirePayload(t, read, download)
	}()

	datagramCtx, stopDatagrams := context.WithCancel(ctx)
	arrivedDatagrams := make(chan int, 1)
	go func() {
		arrived := 0
		for {
			datagram, receiveErr := server.ReceiveDatagram(datagramCtx)
			if receiveErr != nil {
				arrivedDatagrams <- arrived
				return
			}
			if !bytes.Equal(datagram, datagramPayload) {
				t.Errorf("a datagram of %d bytes changed on the way", len(datagram))
				arrivedDatagrams <- arrived
				return
			}
			arrived++
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		for index := 0; index < datagramCount; index++ {
			if sendErr := client.SendDatagram(datagramPayload); sendErr != nil {
				t.Errorf("datagram %d: %v", index, sendErr)
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()

	waitGroup(t, &wg, 120*time.Second)
	time.Sleep(time.Second)
	stopDatagrams()
	arrived := <-arrivedDatagrams
	if arrived == 0 {
		t.Error("not one datagram arrived")
	}
	if arrived > datagramCount {
		t.Errorf("%d datagrams arrived of %d sent", arrived, datagramCount)
	}
}

func TestStreamBothDirectionsBlocked(t *testing.T) {
	skipInShort(t)
	client, server, _ := testSetup(t, Config{}, Config{})
	ctx := testContext(t, 120*time.Second)
	for round := range 8 {
		stream, err := client.OpenStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, err = stream.Write([]byte{0})
		if err != nil {
			t.Fatal(err)
		}
		accepted, err := server.AcceptStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if read, readErr := readExactly(accepted, 1); readErr != nil || read[0] != 0 {
			t.Fatalf("round %d: the first byte is %v, %v", round, read, readErr)
		}
		payload := testPayload(2*streamWindow + 4096)
		written := make(chan error, 1)
		go func() {
			_, writeErr := stream.Write(payload)
			written <- writeErr
		}()
		readStarted := make(chan struct{})
		go func() {
			close(readStarted)
			_, _ = stream.Read(make([]byte, 1024))
		}()
		<-readStarted
		time.Sleep(20 * time.Millisecond)
		if read, readErr := readExactly(accepted, len(payload)); readErr != nil {
			t.Fatalf("round %d: the peer read %d bytes: %v", round, len(read), readErr)
		}
		select {
		case err = <-written:
			if err != nil {
				t.Fatalf("round %d: the write ended with %v", round, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("round %d: the writer waited for credit that arrived", round)
		}
		_ = stream.Close()
		_ = accepted.Close()
	}
}

func TestAssociationEndsUnderLoad(t *testing.T) {
	skipInShort(t)
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, peers := testListen(t, listenerConn, credential, Config{MTU: mtuIPv4}, Dependencies{})
	defer listener.Close()
	link := newSimulatedLink(t, listenerConn.LocalAddr(), linkOptions{delay: 20 * time.Millisecond})

	ctx := testContext(t, 60*time.Second)
	client := testDial(t, ctx, udpConn(t), link.clientAddr(), credential, Config{MTU: mtuIPv4}, Dependencies{})
	defer client.CloseWithError(nil)
	server := testAccept(t, ctx, peers)

	stream, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	writeDone := make(chan error, 1)
	go func() {
		_, writeErr := stream.Write(testPayload(2*streamWindow + 4096))
		writeDone <- writeErr
	}()
	accepted, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = accepted.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	err = server.CloseWithError(nil)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-writeDone:
		if err == nil {
			t.Fatal("the write finished after the connection ended")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the write waited for a connection that ended")
	}
	waitDone(t, client.Context(), 30*time.Second)
	if _, err = accepted.Read(make([]byte, 1)); err == nil {
		t.Fatal("a stream of an ended connection still reads")
	}
	if _, err = stream.Write([]byte("more")); err == nil {
		t.Fatal("a stream of an ended connection still writes")
	}
}

func TestProbeRetransmitsWithoutAFlood(t *testing.T) {
	skipInShort(t)
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, peers := testListen(t, listenerConn, credential, Config{MTU: mtuIPv4}, Dependencies{})
	defer listener.Close()
	link := newSimulatedLink(t, listenerConn.LocalAddr(), linkOptions{})
	ctx := testContext(t, 30*time.Second)
	client := testDial(t, ctx, udpConn(t), link.clientAddr(), credential, Config{MTU: mtuIPv4}, Dependencies{})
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
	readAll(t, accepted, len(mustWrite(t, stream, testPayload(32*1024))))

	link.setLoss(1)
	payload := testPayload(8 * 1024)
	mustWrite(t, stream, payload)
	before := link.sentFromClient.Load()
	time.Sleep(2 * time.Second)
	if sent := link.sentFromClient.Load() - before; sent > 64 {
		t.Fatalf("%d packets were sent in two seconds of silence", sent)
	}

	link.setLoss(0)
	readAll(t, accepted, len(payload))
}

func TestIdleTimeoutSparesActiveStreams(t *testing.T) {
	client, server, _ := testSetup(t, Config{IdleTimeout: 200 * time.Millisecond}, Config{IdleTimeout: 200 * time.Millisecond})
	ctx := testContext(t, 10*time.Second)
	stream, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-client.Context().Done():
		t.Fatalf("the client ended with %v", context.Cause(client.Context()))
	case <-time.After(time.Second):
	}
	_ = accepted.Close()
	_ = stream.Close()
	waitDone(t, client.Context(), 3*time.Second)
	if cause := context.Cause(client.Context()); !errors.Is(cause, ErrIdleTimeout) {
		t.Fatalf("the client ended with %v", cause)
	}
}

func TestSilentPeerEndsTheConnection(t *testing.T) {
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	listener, peers := testListen(t, listenerConn, credential, Config{MTU: mtuIPv4, IdleTimeout: 300 * time.Millisecond}, Dependencies{})
	defer listener.Close()
	link := newSimulatedLink(t, listenerConn.LocalAddr(), linkOptions{})
	ctx := testContext(t, 30*time.Second)
	client := testDial(t, ctx, udpConn(t), link.clientAddr(), credential, Config{MTU: mtuIPv4, IdleTimeout: 300 * time.Millisecond}, Dependencies{})
	server := testAccept(t, ctx, peers)
	stream, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, accepted, len(mustWrite(t, stream, testPayload(4096))))

	link.setLoss(1)
	start := time.Now()
	waitDone(t, client.Context(), 3*time.Second)
	if cause := context.Cause(client.Context()); !errors.Is(cause, ErrProbeTimeout) {
		t.Fatalf("the client ended with %v", cause)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("the client waited %v for a silent peer", elapsed)
	}
	_ = server.CloseWithError(nil)
}

func TestReorderThresholdGrowsWithSpuriousLosses(t *testing.T) {
	var s sender
	now := time.Unix(0, 0)
	if threshold := s.reorderThreshold(); threshold != packetThreshold {
		t.Fatalf("the threshold started at %d", threshold)
	}
	s.noteLost(10)
	s.noteAcked(now, []pnRange{{start: 0, end: 9}})
	if threshold := s.reorderThreshold(); threshold != packetThreshold {
		t.Fatalf("a real loss moved the threshold to %d", threshold)
	}
	s.noteAcked(now, []pnRange{{start: 10, end: 12}})
	if threshold := s.reorderThreshold(); threshold != packetThreshold<<1 {
		t.Fatalf("a spurious loss moved the threshold to %d", threshold)
	}
	for range 10 {
		s.noteLost(20)
		s.noteAcked(now, []pnRange{{start: 20, end: 20}})
	}
	if threshold := s.reorderThreshold(); threshold != packetThreshold<<maxReorderShift {
		t.Fatalf("the threshold grew to %d", threshold)
	}
	packet := &sentPacket{packetNumber: 5, sentAt: now}
	if trigger := lostTrigger(packet, now, 8, 0, time.Hour, s.reorderThreshold()); trigger != "" {
		t.Fatalf("a packet three behind the largest acknowledged was declared lost by %s", trigger)
	}
	if trigger := lostTrigger(packet, now, 8, 0, time.Hour, packetThreshold); trigger != "reordering_threshold" {
		t.Fatalf("the base threshold declared it %q", trigger)
	}
	s.rtt.smoothed = 15 * time.Millisecond
	quiet := max(reorderDecayRounds*s.rtt.smoothed, reorderDecayFloor)
	s.reorderDecay(now.Add(quiet - time.Millisecond))
	if threshold := s.reorderThreshold(); threshold != packetThreshold<<maxReorderShift {
		t.Fatalf("the threshold fell to %d before the quiet rounds passed", threshold)
	}
	s.reorderDecay(now.Add(quiet))
	if threshold := s.reorderThreshold(); threshold != packetThreshold<<(maxReorderShift-1) {
		t.Fatalf("the threshold stayed at %d after the quiet rounds", threshold)
	}
}

func TestLossBelowTheLowestAcknowledgedRangeWaits(t *testing.T) {
	now := time.Unix(0, 0)
	packet := &sentPacket{packetNumber: 10, sentAt: now}
	if trigger := lostTrigger(packet, now, 20, 15, time.Hour, packetThreshold); trigger != "" {
		t.Fatalf("a packet below the packed ranges was declared lost by %s", trigger)
	}
	if trigger := lostTrigger(packet, now, 20, 10, time.Hour, packetThreshold); trigger != "reordering_threshold" {
		t.Fatalf("a packet inside the packed ranges was declared %q", trigger)
	}
	if trigger := lostTrigger(packet, now.Add(2*time.Hour), 20, 15, time.Hour, packetThreshold); trigger != "time_threshold" {
		t.Fatalf("a packet below the packed ranges was declared %q", trigger)
	}
}
