package engine

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/udpx/handshake"
	"github.com/sagernet/sing-quic/udpx/udpio"
	"github.com/sagernet/sing-quic/udpx/wire"
)

func datagramPayload(size int) []byte {
	payload := make([]byte, size)
	for index := range payload {
		payload[index] = byte(index*131 + index/257)
	}
	return payload
}

func TestDatagramRoundTrip(t *testing.T) {
	testLeakCheck(t)
	received := make(chan []byte, 16)
	pair := setupPair(t, setupOptions{
		serverOnDatagram: func(_ *Conn, data []byte) {
			received <- append([]byte(nil), data...)
		},
	})
	cases := []struct {
		name string
		size int
	}{
		{"empty", 0},
		{"single_fragment", 512},
		{"multi_fragment", 8192},
		{"max_size", wire.MaxDatagramSize},
	}
	totalBytes := 0
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payload := datagramPayload(tc.size)
			if err := pair.client.SendDatagram(payload); err != nil {
				t.Fatal(err)
			}
			select {
			case got := <-received:
				if !bytes.Equal(got, payload) {
					t.Fatalf("payload mismatch: got %d bytes, want %d", len(got), len(payload))
				}
			case <-time.After(10 * time.Second):
				t.Fatal("datagram was not received")
			}
		})
		totalBytes += tc.size
	}
	clientStats := pair.client.Stats()
	if clientStats.DatagramsSent != 4 || clientStats.DatagramBytesSent != uint64(totalBytes) {
		t.Fatalf("unexpected client datagram stats: %+v", clientStats)
	}
	if clientStats.DatagramFramesSent <= 4 {
		t.Fatalf("large datagrams were not fragmented: %d frames", clientStats.DatagramFramesSent)
	}
	serverStats := pair.server.Stats()
	if serverStats.DatagramsReceived != 4 || serverStats.DatagramBytesRecv != uint64(totalBytes) {
		t.Fatalf("unexpected server datagram stats: %+v", serverStats)
	}
	waitFor(t, 2*time.Second, func() bool {
		return pair.client.Stats().AcksReceived >= 1
	}, "datagram frames did not elicit an acknowledgement")
}

func TestDatagramOversizedSendRejected(t *testing.T) {
	testLeakCheck(t)
	unit := newDatagramUnitConn(t, newTestHandler())
	err := unit.conn.SendDatagram(make([]byte, wire.MaxDatagramSize+1))
	if !errors.Is(err, ErrDatagramTooLarge) {
		t.Fatalf("unexpected error for oversized datagram: %v", err)
	}
	if got := unit.conn.Stats().DatagramsSendDropped; got != 0 {
		t.Fatalf("oversized datagram was counted as dropped: %d", got)
	}
	if err := unit.conn.Ping(); err != nil {
		t.Fatal(err)
	}
}

func TestDatagramFrameBoundary(t *testing.T) {
	for _, room := range []int{0, 3, 10, 100, 1150, 1400} {
		for _, messageID := range []uint64{0, 1, 63, 64, 16383, 16384, math.MaxUint32} {
			maxData := maxDatagramDataLen(room, messageID)
			if maxData < 0 {
				if datagramFrameOverhead(messageID, 0) <= room {
					t.Fatalf("room %d id %d: reported no fit for header size %d", room, messageID, datagramFrameOverhead(messageID, 0))
				}
				continue
			}
			if datagramFrameOverhead(messageID, maxData) > room {
				t.Fatalf("room %d id %d: max data %d does not fit", room, messageID, maxData)
			}
			if datagramFrameOverhead(messageID, maxData+1) <= room {
				t.Fatalf("room %d id %d: max data %d is not maximal", room, messageID, maxData)
			}
		}
	}
}

func TestDatagramFragmentPlanBoundary(t *testing.T) {
	testLeakCheck(t)
	unit := newDatagramUnitConn(t, newTestHandler())
	payload := datagramPayload(3000)
	if err := unit.conn.SendDatagram(payload); err != nil {
		t.Fatal(err)
	}
	frames := waitDatagramFrames(t, unit, 1)
	if len(frames) < 2 {
		t.Fatalf("expected a fragmented datagram, got %d frames", len(frames))
	}
	fragSize := len(frames[0].Data)
	if fragSize < 1 {
		t.Fatal("empty fragment")
	}
	reassembled := make([]byte, 0, len(payload))
	total := int(frames[0].Total)
	for index, frame := range frames {
		if frame.Index != uint8(index) || int(frame.Total) != total {
			t.Fatalf("unexpected fragment %d of %d (frame %+v)", frame.Index, frame.Total, frame)
		}
		if index < len(frames)-1 && len(frame.Data) != fragSize {
			t.Fatalf("fragment %d has %d bytes, want %d", index, len(frame.Data), fragSize)
		}
		reassembled = append(reassembled, frame.Data...)
	}
	if total != len(frames) || !bytes.Equal(reassembled, payload) {
		t.Fatalf("fragment plan does not reconstruct the payload: total=%d frames=%d", total, len(frames))
	}

	unit.socket.resetWrites()
	if err := unit.conn.SendDatagram(payload[:fragSize]); err != nil {
		t.Fatal(err)
	}
	frames = waitDatagramFrames(t, unit, 1)
	if len(frames) != 1 || frames[0].Total != 1 || frames[0].Index != 0 {
		t.Fatalf("boundary datagram was split: %+v", frames)
	}

	unit.socket.resetWrites()
	if err := unit.conn.SendDatagram(payload[:fragSize+1]); err != nil {
		t.Fatal(err)
	}
	frames = waitDatagramFrames(t, unit, 2)
	if len(frames) != 2 || frames[0].Total != 2 || frames[1].Index != 1 || frames[1].Total != 2 {
		t.Fatalf("boundary datagram was not split in two: %+v", frames)
	}
}

func TestDatagramMTUFragmentRecompute(t *testing.T) {
	testLeakCheck(t)
	unit := newDatagramUnitConn(t, newTestHandler())
	payload := datagramPayload(6000)
	unit.conn.mtu.Store(1452)

	if err := unit.conn.SendDatagram(payload); err != nil {
		t.Fatal(err)
	}
	baseline := waitDatagramFrames(t, unit, 1)
	baselineFrames := len(baseline)

	unit.conn.mtu.Store(1200)
	if err := unit.conn.SendDatagram(payload); err != nil {
		t.Fatal(err)
	}
	frames := waitDatagramFrames(t, unit, baselineFrames+baselineFrames+1)
	groups := groupDatagramFrames(frames)
	if len(groups) != 2 {
		t.Fatalf("expected two messages, got %d", len(groups))
	}
	increased := false
	for _, group := range groups {
		if len(group) > baselineFrames {
			increased = true
		}
	}
	if !increased {
		t.Fatalf("smaller MTU did not increase the fragment count (%d frames per message)", baselineFrames)
	}

	unit.socket.resetWrites()
	unit.conn.mtu.Store(1452)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseWrite := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseWrite)
	writeStarted := make(chan struct{})
	var startOnce sync.Once
	unit.socket.setWriteFn(func(packets []udpio.Packet) (int, error) {
		startOnce.Do(func() { close(writeStarted) })
		<-release
		return len(packets), nil
	})
	if err := unit.conn.Ping(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-writeStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("write did not start")
	}
	if err := unit.conn.SendDatagram(payload); err != nil {
		t.Fatal(err)
	}
	unit.conn.mtu.Store(1200)
	writtenBefore := len(unit.socket.written())
	releaseWrite()
	waitDatagramFrames(t, unit, baselineFrames+1)
	recent := unit.socket.written()[writtenBefore:]
	if len(recent) == 0 {
		t.Fatal("no packet was written after the MTU change")
	}
	for _, raw := range recent {
		if len(raw) > 1200 {
			t.Fatalf("packet of %d bytes exceeds the reduced MTU", len(raw))
		}
	}
	recentFrames := collectDatagramFrames(t, unit.decrypt, recent)
	if len(recentFrames) <= baselineFrames {
		t.Fatalf("queued datagram was fragmented with the old MTU: %d frames", len(recentFrames))
	}
}

func TestDatagramSendQueueFull(t *testing.T) {
	t.Run("count", func(t *testing.T) {
		testLeakCheck(t)
		unit := newDatagramUnitConn(t, newTestHandler())
		release, _ := blockWrites(t, unit)
		accepted, drops := fillDatagramQueue(t, unit, datagramSendQueueCount+8, 1)
		if accepted != datagramSendQueueCount || drops < 1 {
			t.Fatalf("count limit: accepted=%d drops=%d, want %d/1", accepted, drops, datagramSendQueueCount)
		}
		if got := unit.conn.Stats().DatagramsSendDropped; got != uint64(drops) {
			t.Fatalf("recorded %d send drops, want %d", got, drops)
		}
		release()
	})
	t.Run("bytes", func(t *testing.T) {
		testLeakCheck(t)
		unit := newDatagramUnitConn(t, newTestHandler())
		release, _ := blockWrites(t, unit)
		payload := make([]byte, wire.MaxDatagramSize)
		accepted, drops := fillDatagramQueue(t, unit, datagramSendQueueBytes/wire.MaxDatagramSize+4, len(payload))
		expected := datagramSendQueueBytes / wire.MaxDatagramSize
		if accepted != expected || drops < 1 {
			t.Fatalf("byte limit: accepted=%d drops=%d, want %d/1", accepted, drops, expected)
		}
		if err := unit.conn.SendDatagram(payload); !errors.Is(err, ErrDatagramQueueFull) {
			t.Fatalf("unexpected error when queue is full: %v", err)
		}
		release()
	})
}

func TestDatagramLossDoesNotRetransmit(t *testing.T) {
	testLeakCheck(t)
	received := make(chan []byte, 4)
	pair := setupPair(t, setupOptions{
		serverOnDatagram: func(_ *Conn, data []byte) {
			received <- append([]byte(nil), data...)
		},
	})
	mock := newMockPacketConn(pair.clientSocket.LocalAddr(), pair.serverAddr)
	mock.setWriteFn(func(packets []udpio.Packet) (int, error) {
		return len(packets), nil
	})
	if err := pair.client.SetPath(mock, nil, pair.serverAddr); err != nil {
		t.Fatal(err)
	}
	if err := pair.client.SendDatagram(datagramPayload(6000)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		return pair.client.Stats().DatagramsSent == 1
	}, "datagram was not flushed")
	frames := pair.client.Stats().DatagramFramesSent
	if frames < 2 {
		t.Fatalf("expected a fragmented datagram, got %d frames", frames)
	}
	if err := pair.client.Ping(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if got := pair.client.Stats().DatagramFramesSent; got != frames {
		t.Fatalf("datagram frames were retransmitted: %d -> %d", frames, got)
	}
	if got := pair.server.Stats().DatagramsReceived; got != 0 {
		t.Fatalf("datagram arrived over a lossy path: %d", got)
	}
	select {
	case got := <-received:
		t.Fatalf("received unexpected datagram of %d bytes", len(got))
	default:
	}
}

func TestDatagramProtocolErrorClosesConnection(t *testing.T) {
	testLeakCheck(t)
	pair := setupPair(t, setupOptions{})
	body := wire.AppendVarint(nil, 7)
	body = append(body, 0, 0)
	payload := []byte{byte(wire.FrameTypeDatagram), byte(len(body))}
	payload = append(payload, body...)
	injectClientPacket(t, pair, payload)
	cause := waitHandlerClosed(t, pair.serverHandler, 2*time.Second)
	if !errors.Is(cause, ErrProtocolError) {
		t.Fatalf("unexpected close cause for invalid datagram frame: %v", cause)
	}
	if pair.server.Stats().ProtocolErrors < 1 {
		t.Fatal("protocol error was not recorded")
	}
}

func TestDatagramReassemblyTimeoutVirtualClock(t *testing.T) {
	testLeakCheck(t)
	serverClock, serverVirtual := newVirtualClock()
	pair := setupPair(t, setupOptions{
		serverConfig: Config{IdleTimeout: 30 * time.Second},
		clientConfig: Config{MTU: minMTU},
		serverDeps:   Dependencies{Clock: serverClock},
	})
	frameBytes, err := wire.AppendDatagram(nil, wire.DatagramFrame{
		MessageID: 42,
		Index:     0,
		Total:     2,
		Data:      []byte("fragment"),
	})
	if err != nil {
		t.Fatal(err)
	}
	injectClientPacket(t, pair, frameBytes)
	waitFor(t, 3*time.Second, func() bool {
		return pair.server.Stats().DatagramFramesRecv >= 1
	}, "fragment was not received")
	if got := pair.server.Stats().DatagramsReceived; got != 0 {
		t.Fatalf("partial datagram was delivered: %d", got)
	}
	if got := pair.server.Stats().DatagramsRecvDropped; got != 0 {
		t.Fatalf("partial datagram was dropped before timeout: %d", got)
	}
	serverVirtual.Advance(5 * time.Second)
	waitFor(t, 3*time.Second, func() bool {
		return pair.server.Stats().DatagramsRecvDropped >= 1
	}, "partial datagram did not expire")
	if got := pair.server.Stats().DatagramsReceived; got != 0 {
		t.Fatalf("expired datagram was delivered: %d", got)
	}
	if pair.server.Context().Err() != nil {
		t.Fatal("datagram timeout closed the connection")
	}
}

func TestDatagramReassemblerOutOfOrderAndDuplicate(t *testing.T) {
	var reassembler datagramReassembler
	reassembler.reset()
	now := time.Unix(1700000000, 0)
	parts := [][]byte{[]byte("aaa"), []byte("bbb"), []byte("ccc")}
	feed := func(index int) datagramFeedResult {
		return reassembler.feed(&wire.DatagramFrame{
			MessageID: 9,
			Index:     uint8(index),
			Total:     3,
			Data:      parts[index],
		}, now)
	}
	if result := feed(2); result.outcome != datagramFragmentCached {
		t.Fatalf("unexpected outcome for first fragment: %d", result.outcome)
	}
	if result := feed(0); result.outcome != datagramFragmentCached {
		t.Fatalf("unexpected outcome for second fragment: %d", result.outcome)
	}
	bytesBefore := reassembler.bytes
	if result := feed(0); result.outcome != datagramDroppedDuplicate {
		t.Fatalf("duplicate fragment was accepted: %d", result.outcome)
	}
	if reassembler.bytes != bytesBefore {
		t.Fatalf("duplicate fragment changed the byte count: %d -> %d", bytesBefore, reassembler.bytes)
	}
	result := feed(1)
	if result.outcome != datagramCompleted || string(result.data) != "aaabbbccc" {
		t.Fatalf("unexpected reassembly result: %+v", result)
	}
	if reassembler.bytes != 0 || len(reassembler.entries) != 0 {
		t.Fatalf("reassembly state was not released: bytes=%d entries=%d", reassembler.bytes, len(reassembler.entries))
	}
}

func TestDatagramReassemblerTotalMismatch(t *testing.T) {
	var reassembler datagramReassembler
	reassembler.reset()
	now := time.Unix(1700000000, 0)
	first := reassembler.feed(&wire.DatagramFrame{MessageID: 1, Index: 0, Total: 2, Data: []byte("ab")}, now)
	if first.outcome != datagramFragmentCached {
		t.Fatalf("unexpected outcome: %d", first.outcome)
	}
	mismatch := reassembler.feed(&wire.DatagramFrame{MessageID: 1, Index: 0, Total: 3, Data: []byte("ab")}, now)
	if mismatch.outcome != datagramDroppedMismatch {
		t.Fatalf("total mismatch was accepted: %d", mismatch.outcome)
	}
	if len(reassembler.entries) != 1 || reassembler.bytes != 2 {
		t.Fatalf("mismatched fragment changed reassembly state: entries=%d bytes=%d", len(reassembler.entries), reassembler.bytes)
	}
}

func TestDatagramReassemblerTimeout(t *testing.T) {
	var reassembler datagramReassembler
	reassembler.reset()
	now := time.Unix(1700000000, 0)
	result := reassembler.feed(&wire.DatagramFrame{MessageID: 3, Index: 0, Total: 2, Data: []byte("abc")}, now)
	if result.outcome != datagramFragmentCached {
		t.Fatalf("unexpected outcome: %d", result.outcome)
	}
	if deadline := reassembler.deadline(); !deadline.Equal(now.Add(datagramReassemblyTimeout)) {
		t.Fatalf("unexpected deadline %v", deadline)
	}
	if expired := reassembler.expire(now.Add(datagramReassemblyTimeout - time.Millisecond)); len(expired) != 0 {
		t.Fatalf("message expired early: %v", expired)
	}
	expired := reassembler.expire(now.Add(datagramReassemblyTimeout))
	if len(expired) != 1 || expired[0] != 3 {
		t.Fatalf("unexpected expired messages %v", expired)
	}
	if reassembler.bytes != 0 || len(reassembler.entries) != 0 || !reassembler.deadline().IsZero() {
		t.Fatalf("expired message was not released")
	}
}

func TestDatagramReassemblerLimits(t *testing.T) {
	t.Run("count", func(t *testing.T) {
		var reassembler datagramReassembler
		reassembler.reset()
		now := time.Unix(1700000000, 0)
		var evicted []uint32
		for id := uint32(1); id <= datagramReassemblyCount+1; id++ {
			result := reassembler.feed(&wire.DatagramFrame{MessageID: uint64(id), Index: 0, Total: 2, Data: []byte{byte(id)}}, now)
			if result.outcome != datagramFragmentCached {
				t.Fatalf("unexpected outcome %d for message %d", result.outcome, id)
			}
			evicted = append(evicted, result.evicted...)
		}
		if len(reassembler.entries) != datagramReassemblyCount {
			t.Fatalf("entry count %d exceeds the limit", len(reassembler.entries))
		}
		if len(evicted) != 1 || evicted[0] != 1 {
			t.Fatalf("oldest message was not evicted: %v", evicted)
		}
	})
	t.Run("bytes", func(t *testing.T) {
		var reassembler datagramReassembler
		reassembler.reset()
		now := time.Unix(1700000000, 0)
		var evicted []uint32
		chunk := make([]byte, 20000)
		for id := uint32(1); id <= 16; id++ {
			result := reassembler.feed(&wire.DatagramFrame{MessageID: uint64(id), Index: 0, Total: 2, Data: chunk}, now)
			if result.outcome != datagramFragmentCached {
				t.Fatalf("unexpected outcome %d for message %d", result.outcome, id)
			}
			evicted = append(evicted, result.evicted...)
		}
		if reassembler.bytes > datagramReassemblyBytes {
			t.Fatalf("reassembly bytes %d exceed the limit", reassembler.bytes)
		}
		if len(evicted) != 3 || evicted[0] != 1 || evicted[1] != 2 || evicted[2] != 3 {
			t.Fatalf("oldest messages were not evicted on the byte limit: %v", evicted)
		}
	})
}

func TestDatagramReassemblerTooLarge(t *testing.T) {
	var reassembler datagramReassembler
	reassembler.reset()
	now := time.Unix(1700000000, 0)
	chunk := make([]byte, 40000)
	first := reassembler.feed(&wire.DatagramFrame{MessageID: 5, Index: 0, Total: 2, Data: chunk}, now)
	if first.outcome != datagramFragmentCached {
		t.Fatalf("unexpected outcome: %d", first.outcome)
	}
	second := reassembler.feed(&wire.DatagramFrame{MessageID: 5, Index: 1, Total: 2, Data: chunk}, now)
	if second.outcome != datagramDroppedTooLarge {
		t.Fatalf("oversized reassembly was accepted: %d", second.outcome)
	}
	if reassembler.bytes != 0 || len(reassembler.entries) != 0 {
		t.Fatalf("oversized message was not released: bytes=%d entries=%d", reassembler.bytes, len(reassembler.entries))
	}
}

func TestDatagramReassemblerSingleAndMaxSize(t *testing.T) {
	var reassembler datagramReassembler
	reassembler.reset()
	now := time.Unix(1700000000, 0)
	source := []byte("single")
	result := reassembler.feed(&wire.DatagramFrame{MessageID: 1, Index: 0, Total: 1, Data: source}, now)
	if result.outcome != datagramCompleted || string(result.data) != "single" {
		t.Fatalf("unexpected single fragment result: %+v", result)
	}
	source[0] = 'X'
	if string(result.data) != "single" {
		t.Fatal("completed datagram aliases the input buffer")
	}
	chunkSize := wire.MaxDatagramSize / 3
	payload := make([]byte, 0, wire.MaxDatagramSize)
	var completed []byte
	for index := 0; index < 3; index++ {
		size := chunkSize
		if index == 2 {
			size = wire.MaxDatagramSize - chunkSize*2
		}
		chunk := datagramPayload(size)
		payload = append(payload, chunk...)
		result = reassembler.feed(&wire.DatagramFrame{MessageID: 2, Index: uint8(index), Total: 3, Data: chunk}, now)
		if index < 2 && result.outcome != datagramFragmentCached {
			t.Fatalf("unexpected outcome at %d: %d", index, result.outcome)
		}
		completed = result.data
	}
	if result.outcome != datagramCompleted || len(completed) != wire.MaxDatagramSize || !bytes.Equal(completed, payload) {
		t.Fatalf("max size reassembly failed: outcome=%d size=%d", result.outcome, len(completed))
	}
}

func TestDatagramWithStreamInterleaved(t *testing.T) {
	testLeakCheck(t)
	const streamSize = 512 * 1024
	streams := make(chan *Stream, 1)
	datagrams := make(chan []byte, 64)
	pair := setupPair(t, setupOptions{
		serverOnStream: func(_ *Conn, stream *Stream) {
			streams <- stream
		},
		serverOnDatagram: func(_ *Conn, data []byte) {
			select {
			case datagrams <- append([]byte(nil), data...):
			default:
			}
		},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	clientStream, err := pair.client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	streamPayload := datagramPayload(streamSize)
	writeDone := make(chan error, 1)
	go func() {
		_, writeErr := clientStream.Write(streamPayload)
		if writeErr == nil {
			writeErr = clientStream.CloseWrite()
		}
		writeDone <- writeErr
	}()
	var serverStream *Stream
	select {
	case serverStream = <-streams:
	case <-time.After(5 * time.Second):
		t.Fatal("stream was not accepted")
	}
	readDone := make(chan []byte, 1)
	readErr := make(chan error, 1)
	go func() {
		buffer := make([]byte, streamSize)
		if _, err := io.ReadFull(serverStream, buffer); err != nil {
			readErr <- err
			return
		}
		readDone <- buffer
	}()
	accepted := 0
	for index := 0; index < 32; index++ {
		sendErr := pair.client.SendDatagram(datagramPayload(1000))
		if sendErr == nil {
			accepted++
		} else if !errors.Is(sendErr, ErrDatagramQueueFull) {
			t.Fatalf("send datagram: %v", sendErr)
		}
	}
	if err := <-writeDone; err != nil {
		t.Fatalf("stream write: %v", err)
	}
	select {
	case received := <-readDone:
		if !bytes.Equal(received, streamPayload) {
			t.Fatal("stream payload mismatch")
		}
	case err := <-readErr:
		t.Fatalf("stream read: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("stream read timed out")
	}
	waitFor(t, 3*time.Second, func() bool {
		return len(datagrams) > 0
	}, "no datagram arrived while the stream was active")
	if accepted == 0 {
		t.Fatal("no datagram was accepted")
	}
	if pair.client.Context().Err() != nil || pair.server.Context().Err() != nil {
		t.Fatal("connection closed unexpectedly")
	}
}

func TestDatagramConcurrentBurst(t *testing.T) {
	testLeakCheck(t)
	var received atomic.Int64
	pair := setupPair(t, setupOptions{
		serverOnDatagram: func(_ *Conn, data []byte) {
			received.Add(1)
		},
	})
	const workers = 4
	const perWorker = 32
	var accepted atomic.Int64
	var waitGroup sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			payload := datagramPayload(1024)
			for index := 0; index < perWorker; index++ {
				err := pair.client.SendDatagram(payload)
				if err == nil {
					accepted.Add(1)
					continue
				}
				if !errors.Is(err, ErrDatagramQueueFull) {
					t.Errorf("send datagram: %v", err)
				}
			}
		}()
	}
	waitGroup.Wait()
	stats := pair.client.Stats()
	dropped := uint64(workers*perWorker) - uint64(accepted.Load())
	if stats.DatagramsSendDropped != dropped {
		t.Fatalf("send drops %d, want %d", stats.DatagramsSendDropped, dropped)
	}
	waitFor(t, 5*time.Second, func() bool {
		return received.Load() > 0
	}, "no datagram was received")
	time.Sleep(200 * time.Millisecond)
	if got := received.Load(); got > accepted.Load() {
		t.Fatalf("received %d datagrams but only %d were accepted", got, accepted.Load())
	}
	if stats := pair.server.Stats(); stats.DatagramsReceived > uint64(accepted.Load()) {
		t.Fatalf("server received %d datagrams but only %d were accepted", stats.DatagramsReceived, accepted.Load())
	}
}

type datagramUnitConn struct {
	conn    *Conn
	socket  *mockPacketConn
	decrypt *wire.Cipher
}

func newDatagramUnitConn(t *testing.T, handler Handler) *datagramUnitConn {
	t.Helper()
	sendKey := make([]byte, wire.KeyLen)
	for index := range sendKey {
		sendKey[index] = byte(index + 1)
	}
	sendCipher, err := wire.NewCipher(sendKey, wire.SuiteChaCha20Poly1305)
	if err != nil {
		t.Fatal(err)
	}
	decrypt, err := wire.NewCipher(sendKey, wire.SuiteChaCha20Poly1305)
	if err != nil {
		t.Fatal(err)
	}
	recvKey := make([]byte, wire.KeyLen)
	for index := range recvKey {
		recvKey[index] = byte(index + 2)
	}
	recvCipher, err := wire.NewCipher(recvKey, wire.SuiteChaCha20Poly1305)
	if err != nil {
		t.Fatal(err)
	}
	socket := newMockPacketConn(
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2000},
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 3000},
	)
	result := &handshake.Result{
		LocalID: wire.CID{Bytes: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}, Len: 8},
		PeerID:  wire.CID{Bytes: [8]byte{8, 7, 6, 5, 4, 3, 2, 1}, Len: 8},
		Send:    sendCipher,
		Recv:    recvCipher,
	}
	if handler == nil {
		handler = newTestHandler()
	}
	conn := newConn(buildPath(socket, nil, socket.remoteAddr, initialPathGeneration, true), result, Config{}, Dependencies{}, true, nil)
	conn.handler = handler
	conn.start()
	t.Cleanup(func() {
		conn.CloseWithError(net.ErrClosed)
		waitChanClosed(conn.Done(), 2*time.Second)
	})
	return &datagramUnitConn{conn: conn, socket: socket, decrypt: decrypt}
}

func blockWrites(t *testing.T, unit *datagramUnitConn) (release func(), writtenBefore int) {
	t.Helper()
	releaseCh := make(chan struct{})
	var once sync.Once
	release = func() { once.Do(func() { close(releaseCh) }) }
	t.Cleanup(release)
	writeStarted := make(chan struct{})
	var startOnce sync.Once
	unit.socket.setWriteFn(func(packets []udpio.Packet) (int, error) {
		startOnce.Do(func() { close(writeStarted) })
		<-releaseCh
		return len(packets), nil
	})
	if err := unit.conn.Ping(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-writeStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("write did not start")
	}
	return release, len(unit.socket.written())
}

func fillDatagramQueue(t *testing.T, unit *datagramUnitConn, attempts int, size int) (accepted int, drops int) {
	t.Helper()
	var payload []byte
	if size > 0 {
		payload = make([]byte, size)
	}
	for index := 0; index < attempts; index++ {
		err := unit.conn.SendDatagram(payload)
		if err == nil {
			accepted++
			continue
		}
		if !errors.Is(err, ErrDatagramQueueFull) {
			t.Fatalf("unexpected send error: %v", err)
		}
		drops++
	}
	return accepted, drops
}

func collectDatagramFrames(t *testing.T, cipher *wire.Cipher, packets [][]byte) []wire.DatagramFrame {
	t.Helper()
	var tracker wire.PacketNumberTracker
	frames := make([]wire.DatagramFrame, 0, 8)
	for _, raw := range packets {
		if len(raw) == 0 {
			continue
		}
		header, headerLen, err := wire.ParseShortHeader(raw)
		if err != nil {
			t.Fatalf("parse short header: %v", err)
		}
		packetNumber, err := tracker.Reconstruct(header.PacketNumber, header.PNLength)
		if err != nil {
			t.Fatalf("reconstruct packet number: %v", err)
		}
		payload, err := cipher.Open(nil, raw[:headerLen], packetNumber, raw[headerLen:])
		if err != nil {
			t.Fatalf("open packet %d: %v", packetNumber, err)
		}
		tracker.Update(packetNumber)
		decoder := wire.Decoder{}
		decoder.Reset(payload)
		for decoder.Next() {
			frame := decoder.Frame()
			if frame.Type != wire.FrameTypeDatagram {
				continue
			}
			parsed, err := wire.ParseDatagramBody(frame.Body)
			if err != nil {
				t.Fatalf("parse datagram body: %v", err)
			}
			frames = append(frames, parsed)
		}
		if err := decoder.Err(); err != nil {
			t.Fatalf("decode frames: %v", err)
		}
	}
	return frames
}

func waitDatagramFrames(t *testing.T, unit *datagramUnitConn, count int) []wire.DatagramFrame {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		frames := collectDatagramFrames(t, unit.decrypt, unit.socket.written())
		if len(frames) >= count {
			return frames
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected %d datagram frames, got %d", count, len(frames))
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func groupDatagramFrames(frames []wire.DatagramFrame) map[uint32][]wire.DatagramFrame {
	groups := make(map[uint32][]wire.DatagramFrame)
	for _, frame := range frames {
		id := uint32(frame.MessageID)
		groups[id] = append(groups[id], frame)
	}
	return groups
}

func injectClientPacket(t *testing.T, pair *testPair, payload []byte) {
	t.Helper()
	const packetNumber = uint64(1) << 20
	header, err := wire.AppendShortHeader(nil, wire.ShortHeader{
		CID:          pair.client.PeerID(),
		PNLength:     4,
		PacketNumber: packetNumber,
	})
	if err != nil {
		t.Fatal(err)
	}
	packet := pair.client.sendCipher.Load().Seal(header, header, packetNumber, payload)
	sender, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	if _, err = sender.WriteTo(packet, pair.serverSocket.LocalAddr()); err != nil {
		t.Fatal(err)
	}
}
