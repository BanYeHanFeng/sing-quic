package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/udpx/internal/trace"
	"github.com/sagernet/sing-quic/udpx/wire"
	"github.com/sagernet/sing/common/logger"
)

type tracedRecord struct {
	Time  float64 `json:"time"`
	Event string  `json:"event"`
	Line  []byte  `json:"-"`
}

func (r tracedRecord) decode(t *testing.T, value any) {
	t.Helper()
	err := json.Unmarshal(r.Line, value)
	if err != nil {
		t.Fatalf("parse event %s: %v", r.Event, err)
	}
}

func engineTraceFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var matches []string
	for _, entry := range entries {
		if entry.IsDir() || !trace.IsFile(entry.Name()) {
			continue
		}
		matches = append(matches, filepath.Join(dir, entry.Name()))
	}
	sort.Strings(matches)
	return matches
}

func readEngineTrace(t *testing.T, path string) []tracedRecord {
	t.Helper()
	content, err := trace.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(content), "\n")
	records := make([]tracedRecord, 0, len(lines))
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var record tracedRecord
		err = json.Unmarshal([]byte(line), &record)
		if err != nil {
			t.Fatalf("parse trace line %q: %v", line, err)
		}
		record.Line = []byte(line)
		records = append(records, record)
	}
	if len(records) < 2 {
		t.Fatalf("the trace file %s holds %d records", path, len(records))
	}
	return records
}

func traceEventNames(records []tracedRecord) map[string]int {
	names := make(map[string]int, len(records))
	for _, record := range records {
		names[record.Event]++
	}
	return names
}

func traceStartedOf(t *testing.T, records []tracedRecord) trace.TraceStarted {
	t.Helper()
	for _, record := range records {
		if record.Event != "udpx:trace_started" {
			continue
		}
		var started trace.TraceStarted
		record.decode(t, &started)
		return started
	}
	t.Fatalf("the trace has no udpx:trace_started event: %v", traceEventNames(records))
	return trace.TraceStarted{}
}

func tracePacketsOf(t *testing.T, records []tracedRecord, name string) []trace.Packet {
	t.Helper()
	var packets []trace.Packet
	for _, record := range records {
		if record.Event != name {
			continue
		}
		var packet trace.Packet
		record.decode(t, &packet)
		packets = append(packets, packet)
	}
	return packets
}

func requireTraceEvents(t *testing.T, records []tracedRecord, names ...string) {
	t.Helper()
	counts := traceEventNames(records)
	for _, name := range names {
		if counts[name] == 0 {
			t.Fatalf("the trace has no %s event, only %v", name, counts)
		}
	}
}

func TestTraceRecordsEngineConnection(t *testing.T) {
	testLeakCheck(t)
	dir := t.TempDir()
	traceDeps := Dependencies{Trace: TraceOptions{Path: dir}}
	received := make(chan []byte, 1)
	pair := setupStreamPair(t, setupOptions{
		serverDeps: traceDeps,
		clientDeps: traceDeps,
		serverOnDatagram: func(_ *Conn, data []byte) {
			select {
			case received <- append([]byte(nil), data...):
			default:
			}
		},
	})
	stream := pair.open(t)
	payload := testStreamPayload(8192)
	if _, err := stream.Write(payload); err != nil {
		t.Fatal(err)
	}
	accepted := pair.acceptServer(t)
	read := readFull(t, accepted, len(payload), 5*time.Second)
	if !bytes.Equal(read, payload) {
		t.Fatal("the stream payload arrived corrupted")
	}
	if _, err := accepted.Write([]byte("reply")); err != nil {
		t.Fatal(err)
	}
	read = readFull(t, stream, len("reply"), 5*time.Second)
	if string(read) != "reply" {
		t.Fatalf("the reply arrived as %q", read)
	}
	if err := pair.client.SendDatagram([]byte("query")); err != nil {
		t.Fatal(err)
	}
	select {
	case data := <-received:
		if string(data) != "query" {
			t.Fatalf("the datagram arrived as %q", data)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the datagram did not arrive")
	}
	if err := pair.client.CloseWithError(net.ErrClosed); err != nil {
		t.Fatal(err)
	}
	waitHandlerClosed(t, pair.clientHandler, 2*time.Second)
	waitHandlerClosed(t, pair.serverHandler, 2*time.Second)
	<-pair.client.Done()
	<-pair.server.Done()
	if err := pair.listener.Close(); err != nil {
		t.Fatal(err)
	}

	files := engineTraceFiles(t, dir)
	if len(files) != 3 {
		t.Fatalf("the trace directory holds %v", files)
	}
	var clientRecords, serverRecords, listenerRecords []tracedRecord
	for _, path := range files {
		records := readEngineTrace(t, path)
		started := traceStartedOf(t, records)
		if started.Format != "udpx-trace" || started.Version != trace.FormatVersion {
			t.Fatalf("the trace starts as %+v", started)
		}
		switch {
		case started.Role == "client":
			clientRecords = records
		case started.ID == "listener":
			listenerRecords = records
		default:
			serverRecords = records
		}
	}
	if clientRecords == nil || serverRecords == nil || listenerRecords == nil {
		t.Fatalf("the trace files are %v", files)
	}
	clientStarted := traceStartedOf(t, clientRecords)
	serverStarted := traceStartedOf(t, serverRecords)
	if clientStarted.ID != serverStarted.ID {
		t.Fatalf("the connection traces are grouped as %q and %q", clientStarted.ID, serverStarted.ID)
	}
	requireTraceEvents(t, listenerRecords, "udpx:listener_started", "udpx:listener_closed")
	requireTraceEvents(t, clientRecords,
		"transport:connection_started", "transport:packet_sent", "transport:packet_received",
		"recovery:metrics_updated", "transport:connection_closed", "stream:opened")
	requireTraceEvents(t, serverRecords,
		"transport:connection_started", "stream:accepted")
	var started trace.ConnectionStarted
	var closed trace.ConnectionClosed
	for _, record := range clientRecords {
		switch record.Event {
		case "transport:connection_started":
			record.decode(t, &started)
		case "transport:connection_closed":
			record.decode(t, &closed)
		}
		if record.Time < 0 || record.Time > time.Minute.Seconds()*1000 {
			t.Fatalf("the event %s is at %f ms", record.Event, record.Time)
		}
	}
	if started.Role != "client" || started.Version != wire.Version || started.MTU <= 0 {
		t.Fatalf("the connection is traced as %+v", started)
	}
	if closed.Trigger != "normal" || closed.Initiator != "local" {
		t.Fatalf("the close is traced as %+v", closed)
	}
	sentFrames := make(map[string]int)
	for _, packet := range tracePacketsOf(t, clientRecords, "transport:packet_sent") {
		for _, frame := range packet.Frames {
			sentFrames[frame.FrameType]++
		}
	}
	if sentFrames["stream"] == 0 || sentFrames["datagram"] == 0 {
		t.Fatalf("the client sent frames %v", sentFrames)
	}
	receivedFrames := make(map[string]int)
	for _, packet := range tracePacketsOf(t, serverRecords, "transport:packet_received") {
		if packet.Source == "" || packet.Length <= 0 {
			t.Fatalf("the received packet is traced as %+v", packet)
		}
		for _, frame := range packet.Frames {
			receivedFrames[frame.FrameType]++
		}
	}
	if receivedFrames["stream"] == 0 || receivedFrames["datagram"] == 0 {
		t.Fatalf("the server received frames %v", receivedFrames)
	}
	var metrics trace.Metrics
	foundMetrics := false
	for _, record := range clientRecords {
		if record.Event != "recovery:metrics_updated" {
			continue
		}
		record.decode(t, &metrics)
		foundMetrics = true
	}
	if !foundMetrics {
		t.Fatal("the client traced no metrics")
	}
	if metrics.CongestionWindow == 0 || metrics.PTO == 0 {
		t.Fatalf("the metrics are %+v", metrics)
	}
}

func TestTraceRecordsDroppedPackets(t *testing.T) {
	testLeakCheck(t)
	dir := t.TempDir()
	traceDeps := Dependencies{Trace: TraceOptions{Path: dir}}
	pair := setupStreamPair(t, setupOptions{
		serverDeps: traceDeps,
		clientDeps: traceDeps,
	})
	stream := pair.open(t)
	if _, err := stream.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	accepted := pair.acceptServer(t)
	readFull(t, accepted, 5, 5*time.Second)

	sender := listenUDP(t)
	packetNumber := pair.server.Stats().PacketsReceived + 1000
	header, err := wire.AppendShortHeader(nil, wire.ShortHeader{
		CID:          pair.server.LocalID(),
		PNLength:     4,
		PacketNumber: packetNumber,
	})
	if err != nil {
		t.Fatal(err)
	}
	forged := append(header, make([]byte, wire.TagLen+4)...)
	if _, err = sender.WriteTo(forged, pair.serverAddr); err != nil {
		t.Fatal(err)
	}
	stranger, err := wire.AppendShortHeader(nil, wire.ShortHeader{PNLength: 1, PacketNumber: 1})
	if err != nil {
		t.Fatal(err)
	}
	stranger = append(stranger, make([]byte, wire.TagLen+8)...)
	if _, err = sender.WriteTo(stranger, pair.clientSocket.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, func() bool {
		return pair.server.Stats().AuthFailures >= 1 && pair.client.Stats().UnknownCID >= 1
	}, fmt.Sprintf("the forged packets were not counted: server auth=%d client unknown_cid=%d",
		pair.server.Stats().AuthFailures, pair.client.Stats().UnknownCID))

	if err := pair.client.CloseWithError(net.ErrClosed); err != nil {
		t.Fatal(err)
	}
	waitHandlerClosed(t, pair.clientHandler, 2*time.Second)
	waitHandlerClosed(t, pair.serverHandler, 2*time.Second)
	<-pair.client.Done()
	<-pair.server.Done()
	if err := pair.listener.Close(); err != nil {
		t.Fatal(err)
	}

	dropped := make(map[string]int)
	for _, path := range engineTraceFiles(t, dir) {
		for _, record := range readEngineTrace(t, path) {
			if record.Event != "transport:packet_dropped" {
				continue
			}
			var event trace.PacketDropped
			record.decode(t, &event)
			dropped[event.Trigger]++
		}
	}
	if dropped["auth_failed"] == 0 || dropped["unknown_cid"] == 0 {
		t.Fatalf("the dropped packets are traced as %v", dropped)
	}
}

func TestTraceWriteResult(t *testing.T) {
	dir := t.TempDir()
	recorder := trace.New(TraceOptions{Path: dir}, "client", "0123456789abcdef", logger.NOP())
	if recorder == nil {
		t.Fatal("tracing did not start")
	}
	conn := &Conn{tracer: recorder}
	metas := []sentMeta{
		{packetNumber: 1, size: 1200, trace: []trace.Frame{{FrameType: "stream", Length: 1100}}},
		{packetNumber: 2, size: 1200, trace: []trace.Frame{{FrameType: "stream", Length: 1100}}},
		{packetNumber: 3, size: 1300, trace: []trace.Frame{{FrameType: "stream", Length: 1200}}},
	}
	conn.traceWriteResult(metas, 2, syscall.EMSGSIZE)
	conn.tracePacketLost(2, "reorder_threshold", 1200)
	conn.tracePTOProbe(2, 1)
	conn.traceMTUProbeFailed(1400, "message_too_long")
	conn.traceMTUReduced(1232, 1400)
	conn.traceDatagramDropped(4, 128, "send_queue_full")
	conn.traceDatagramRefragmented(5)
	conn.traceProbeTimeout("repath")
	conn.tracePathValidated(2)
	conn.traceStream("stream:opened", 4, "")
	recorder.Close()

	records := readEngineTrace(t, engineTraceFiles(t, dir)[0])
	names := traceEventNames(records)
	if names["transport:packet_sent"] != 2 || names["transport:packet_dropped"] != 1 {
		t.Fatalf("the write result is traced as %v", names)
	}
	for _, record := range records {
		if record.Event != "transport:packet_dropped" {
			continue
		}
		var dropped trace.PacketDropped
		record.decode(t, &dropped)
		if dropped.PacketNumber != 3 || dropped.Length != 1300 || dropped.Trigger != "message_too_long" {
			t.Fatalf("the dropped packet is traced as %+v", dropped)
		}
	}
	for _, name := range []string{
		"recovery:packet_lost", "recovery:pto_probe", "mtu:probe_failed", "mtu:reduced",
		"datagram:dropped", "datagram:refragmented", "recovery:probe_timeout", "recovery:path_validated",
		"stream:opened",
	} {
		if names[name] != 1 {
			t.Fatalf("the trace holds %d %s events", names[name], name)
		}
	}
}

func TestTraceDisabledZeroCost(t *testing.T) {
	conn := &Conn{}
	if conn.Tracing() {
		t.Fatal("the connection reports tracing enabled")
	}
	payload := wire.AppendPing(nil)
	metas := []sentMeta{{packetNumber: 1, size: 1200}}
	channelEvent := map[string]any{"channel": 1}
	allocations := testing.AllocsPerRun(100, func() {
		conn.tracePacketSent(1, 1200, nil)
		conn.tracePacketDropped(1, 1200, "replay")
		conn.tracePacketLost(1, "reorder_threshold", 1200)
		conn.tracePTOProbe(1, 1)
		conn.traceMetrics()
		conn.traceMTUProbe(1400, 1, false)
		conn.traceMTUProbeFailed(1400, "timeout")
		conn.traceMTUUpdated(1400)
		conn.traceMTUReduced(1232, 1400)
		conn.tracePathChanged(nil, "migration", 1)
		conn.traceRepath()
		conn.traceProbeTimeout("close")
		conn.tracePathValidated(1)
		conn.traceDatagramDropped(1, 100, "reassembly_limit")
		conn.traceDatagramRefragmented(2)
		conn.traceConnectionClosed(net.ErrClosed)
		conn.traceWriteResult(metas, 0, syscall.EMSGSIZE)
		conn.traceStream("stream:opened", 1, "")
		if frames := conn.traceFrames(payload); frames != nil {
			t.Fatal("frames were parsed for a disabled trace")
		}
		conn.Trace("udpx:channel", channelEvent)
	})
	if allocations != 0 {
		t.Fatalf("the disabled trace hooks allocate %v per call set", allocations)
	}
}

func benchmarkStreamUploadTrace(b *testing.B, options setupOptions) {
	var received atomic.Int64
	options.serverOnStream = func(_ *Conn, stream *Stream) {
		buffer := make([]byte, 256<<10)
		for {
			n, err := stream.Read(buffer)
			if n > 0 {
				received.Add(int64(n))
			}
			if err != nil {
				return
			}
		}
	}
	pair := setupPair(b, options)
	stream, err := pair.client.OpenStream(context.Background())
	if err != nil {
		b.Fatal(err)
	}
	buffer := make([]byte, 256<<10)
	b.SetBytes(benchTransferSize)
	b.ResetTimer()
	var target int64
	for i := 0; i < b.N; i++ {
		target += benchTransferSize
		for remaining := benchTransferSize; remaining > 0; {
			chunk := min(len(buffer), remaining)
			if _, err = stream.Write(buffer[:chunk]); err != nil {
				b.Fatal(err)
			}
			remaining -= chunk
		}
		benchWaitBytes(b, &received, target)
	}
	b.StopTimer()
}

func BenchmarkStreamUploadTraceOff(b *testing.B) {
	benchmarkStreamUploadTrace(b, setupOptions{})
}

func BenchmarkStreamUploadTraceOn(b *testing.B) {
	dir := b.TempDir()
	deps := Dependencies{Trace: TraceOptions{Path: dir}}
	benchmarkStreamUploadTrace(b, setupOptions{clientDeps: deps, serverDeps: deps})
}
