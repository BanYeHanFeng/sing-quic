package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/udpx/internal/trace"
	"github.com/sagernet/sing-quic/udpx/wire"
	"github.com/sagernet/sing/common/logger"

	"github.com/klauspost/compress/zstd"
)

type traceHeaderFile struct {
	QlogFormat  string `json:"qlog_format"`
	QlogVersion string `json:"qlog_version"`
	Trace       struct {
		VantagePoint struct {
			Type string `json:"type"`
		} `json:"vantage_point"`
		CommonFields struct {
			GroupID string `json:"group_id"`
		} `json:"common_fields"`
	} `json:"trace"`
}

type tracedRecord struct {
	Time float64         `json:"time"`
	Name string          `json:"name"`
	Data json.RawMessage `json:"data"`
}

type tracedPacketEvent struct {
	Header struct {
		PacketType   string `json:"packet_type"`
		PacketNumber uint64 `json:"packet_number"`
	} `json:"header"`
	Raw struct {
		Length int `json:"length"`
	} `json:"raw"`
	Frames []trace.Frame `json:"frames"`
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

func readEngineTrace(t *testing.T, path string) (traceHeaderFile, []tracedRecord) {
	t.Helper()
	compressed, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	decoder, err := zstd.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer decoder.Close()
	content, err := io.ReadAll(decoder)
	if err != nil {
		t.Fatalf("decompress %s: %v", path, err)
	}
	var chunks [][]byte
	for _, chunk := range bytes.Split(content, []byte{trace.RecordSeparator}) {
		if len(bytes.TrimSpace(chunk)) > 0 {
			chunks = append(chunks, chunk)
		}
	}
	if len(chunks) < 2 {
		t.Fatalf("the trace file %s holds %d records", path, len(chunks))
	}
	var header traceHeaderFile
	err = json.Unmarshal(chunks[0], &header)
	if err != nil {
		t.Fatalf("parse header of %s: %v", path, err)
	}
	records := make([]tracedRecord, 0, len(chunks)-1)
	for _, chunk := range chunks[1:] {
		var record tracedRecord
		err = json.Unmarshal(chunk, &record)
		if err != nil {
			t.Fatalf("parse record %q: %v", chunk, err)
		}
		records = append(records, record)
	}
	return header, records
}

func traceEventNames(records []tracedRecord) map[string]int {
	names := make(map[string]int, len(records))
	for _, record := range records {
		names[record.Name]++
	}
	return names
}

func tracePacketsOf(t *testing.T, records []tracedRecord, name string) []tracedPacketEvent {
	t.Helper()
	var packets []tracedPacketEvent
	for _, record := range records {
		if record.Name != name {
			continue
		}
		var packet tracedPacketEvent
		err := json.Unmarshal(record.Data, &packet)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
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

	files := engineTraceFiles(t, dir)
	if len(files) != 2 {
		t.Fatalf("the trace directory holds %v", files)
	}
	clientIndex := -1
	var headers [2]traceHeaderFile
	var records [2][]tracedRecord
	for index, path := range files {
		headers[index], records[index] = readEngineTrace(t, path)
		if headers[index].Trace.VantagePoint.Type == "client" {
			clientIndex = index
		}
	}
	if clientIndex < 0 {
		t.Fatalf("no client trace in %v", files)
	}
	serverIndex := 1 - clientIndex
	if headers[clientIndex].QlogFormat != "JSON-SEQ" || headers[clientIndex].QlogVersion != "0.3" {
		t.Fatalf("the trace declares %s %s", headers[clientIndex].QlogFormat, headers[clientIndex].QlogVersion)
	}
	if headers[clientIndex].Trace.CommonFields.GroupID != headers[serverIndex].Trace.CommonFields.GroupID {
		t.Fatalf("the traces are grouped as %q and %q", headers[clientIndex].Trace.CommonFields.GroupID, headers[serverIndex].Trace.CommonFields.GroupID)
	}
	requireTraceEvents(t, records[clientIndex],
		"transport:connection_started", "transport:packet_sent", "transport:packet_received",
		"recovery:metrics_updated", "transport:connection_closed")
	var started trace.ConnectionStarted
	var closed trace.ConnectionClosed
	for _, record := range records[clientIndex] {
		switch record.Name {
		case "transport:connection_started":
			if err := json.Unmarshal(record.Data, &started); err != nil {
				t.Fatal(err)
			}
		case "transport:connection_closed":
			if err := json.Unmarshal(record.Data, &closed); err != nil {
				t.Fatal(err)
			}
		}
		if record.Time < 0 || record.Time > time.Minute.Seconds()*1000 {
			t.Fatalf("the event %s is at %f ms", record.Name, record.Time)
		}
	}
	if started.Role != "client" || started.Version != wire.Version || started.MTU <= 0 {
		t.Fatalf("the connection is traced as %+v", started)
	}
	if closed.Trigger != "normal" || closed.Initiator != "local" {
		t.Fatalf("the close is traced as %+v", closed)
	}
	sentFrames := make(map[string]int)
	for _, packet := range tracePacketsOf(t, records[clientIndex], "transport:packet_sent") {
		for _, frame := range packet.Frames {
			sentFrames[frame.FrameType]++
		}
	}
	if sentFrames["stream"] == 0 || sentFrames["datagram"] == 0 {
		t.Fatalf("the client sent frames %v", sentFrames)
	}
	receivedFrames := make(map[string]int)
	for _, packet := range tracePacketsOf(t, records[serverIndex], "transport:packet_received") {
		for _, frame := range packet.Frames {
			receivedFrames[frame.FrameType]++
		}
	}
	if receivedFrames["stream"] == 0 || receivedFrames["datagram"] == 0 {
		t.Fatalf("the server received frames %v", receivedFrames)
	}
	var metrics trace.Metrics
	foundMetrics := false
	for _, record := range records[clientIndex] {
		if record.Name != "recovery:metrics_updated" {
			continue
		}
		if err := json.Unmarshal(record.Data, &metrics); err != nil {
			t.Fatal(err)
		}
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

	dropped := make(map[string]int)
	for _, path := range engineTraceFiles(t, dir) {
		_, records := readEngineTrace(t, path)
		for _, record := range records {
			if record.Name != "transport:packet_dropped" {
				continue
			}
			var event struct {
				Trigger string `json:"trigger"`
			}
			if err := json.Unmarshal(record.Data, &event); err != nil {
				t.Fatal(err)
			}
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
	conn.traceMTUProbeFailed(1400, "message_too_long")
	conn.traceMTUReduced(1232, 1400)
	conn.traceDatagramDropped(4, 128, "send_queue_full")
	conn.traceDatagramRefragmented(5)
	conn.traceProbeTimeout("repath")
	conn.tracePathValidated(2)
	recorder.Close()

	_, records := readEngineTrace(t, engineTraceFiles(t, dir)[0])
	names := traceEventNames(records)
	if names["transport:packet_sent"] != 2 || names["transport:packet_dropped"] != 1 {
		t.Fatalf("the write result is traced as %v", names)
	}
	for _, record := range records {
		if record.Name != "transport:packet_dropped" {
			continue
		}
		var dropped struct {
			Header struct {
				PacketNumber uint64 `json:"packet_number"`
			} `json:"header"`
			Raw struct {
				Length int `json:"length"`
			} `json:"raw"`
			Trigger string `json:"trigger"`
		}
		err := json.Unmarshal(record.Data, &dropped)
		if err != nil {
			t.Fatal(err)
		}
		if dropped.Header.PacketNumber != 3 || dropped.Raw.Length != 1300 || dropped.Trigger != "message_too_long" {
			t.Fatalf("the dropped packet is traced as %+v", dropped)
		}
	}
	for _, name := range []string{
		"recovery:packet_lost", "mtu:probe_failed", "mtu:reduced",
		"datagram:dropped", "datagram:refragmented", "recovery:probe_timeout", "recovery:path_validated",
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
		conn.tracePacketSent(1, 1200, nil, nil)
		conn.tracePacketDropped(1, 1200, "replay")
		conn.tracePacketLost(1, "reorder_threshold", 1200)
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
		if frames, ranges := conn.traceFrames(payload); frames != nil || ranges != nil {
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
