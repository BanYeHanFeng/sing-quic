package trace

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"

	"github.com/klauspost/compress/zstd"
)

type tracedRecord struct {
	Time float64         `json:"time"`
	Name string          `json:"name"`
	Data json.RawMessage `json:"data"`
}

func traceFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var matches []string
	for _, entry := range entries {
		if entry.IsDir() || !IsFile(entry.Name()) {
			continue
		}
		matches = append(matches, filepath.Join(dir, entry.Name()))
	}
	sort.Strings(matches)
	return matches
}

func readTrace(t *testing.T, path string) (fileHeader, []tracedRecord) {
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
	for _, chunk := range bytes.Split(content, []byte{RecordSeparator}) {
		if len(bytes.TrimSpace(chunk)) > 0 {
			chunks = append(chunks, chunk)
		}
	}
	if len(chunks) < 1 {
		t.Fatalf("trace file %s has no records", path)
	}
	var header fileHeader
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

func TestRecorderDisabledIsNil(t *testing.T) {
	recorder := New(Options{}, "client", "0123456789abcdef", logger.NOP())
	if recorder != nil {
		t.Fatal("an empty path enabled tracing")
	}
	recorder.Record("transport:packet_sent", Packet{PacketNumber: 1})
	if recorder.Enabled() {
		t.Fatal("the nil recorder reports enabled")
	}
	if recorder.Path() != "" {
		t.Fatal("the nil recorder reports a path")
	}
	recorder.Close()
	recorder.Close()
}

func TestRecorderWritesQLog(t *testing.T) {
	dir := t.TempDir()
	recorder := New(Options{Path: dir}, "client", "0123456789abcdef", logger.NOP())
	if recorder == nil {
		t.Fatal("tracing did not start")
	}
	frames := []Frame{
		{FrameType: "stream", Length: 100, StreamID: 0, Offset: 10, Fin: true},
		{FrameType: "datagram", Length: 20, Datagram: true, MessageID: 7, Index: 0, Total: 1},
		{FrameType: "ack", Length: 4, AckDelay: 1.5, RangesStart: 0, RangesCount: 1},
	}
	recorder.Record("transport:connection_started", ConnectionStarted{
		Role:        "client",
		LocalID:     "0123456789abcdef",
		PeerID:      "fedcba9876543210",
		Remote:      "127.0.0.1:1234",
		MTU:         1452,
		Version:     1,
		IdleTimeout: 30000,
	})
	recorder.Record("transport:packet_sent", Packet{PacketNumber: 1, Length: 1200, Frames: frames, AckRanges: [][2]uint64{{1, 3}}})
	recorder.Record("recovery:metrics_updated", Metrics{
		MinRTT:           1.5,
		SmoothedRTT:      2.5,
		CongestionWindow: 65536,
		BytesInFlight:    4096,
		PacketsInFlight:  3,
		PTO:              30,
		AtFullBandwidth:  true,
	})
	recorder.Record("recovery:packet_lost", PacketLost{PacketNumber: 1, Trigger: "reorder_threshold", Size: 1200})
	recorder.Record("mtu:probe", MTUProbe{Candidate: 1400, PacketNumber: 4})
	recorder.Record("mtu:probe_failed", MTUProbeFailed{Candidate: 1400, Reason: "timeout"})
	recorder.Record("mtu:updated", MTU{MTU: 1400})
	recorder.Record("recovery:path_changed", PathChanged{Remote: "127.0.0.1:1234", Reason: "migration", Generation: 2})
	recorder.Record("datagram:dropped", DatagramDropped{MessageID: 3, Reason: "reassembly_limit"})
	recorder.Record("transport:connection_closed", ConnectionClosed{
		Initiator: "local",
		Trigger:   "clean",
		Reason:    "use of closed network connection",
	})
	recorder.Record("udpx:channel", map[string]any{"channel": 1, "action": "opened"})
	recorder.Close()

	files := traceFiles(t, dir)
	if len(files) != 1 {
		t.Fatalf("the trace directory holds %v", files)
	}
	if !strings.HasPrefix(filepath.Base(files[0]), "client-0123456789abcdef-") {
		t.Fatalf("the trace file is named %s", filepath.Base(files[0]))
	}
	if !strings.HasSuffix(files[0], FileExt+CompressedExt) {
		t.Fatalf("the trace file is named %s", filepath.Base(files[0]))
	}
	header, records := readTrace(t, files[0])
	if header.QlogFormat != "JSON-SEQ" || header.QlogVersion != "0.3" {
		t.Fatalf("the trace declares %s %s", header.QlogFormat, header.QlogVersion)
	}
	if header.Trace.VantagePoint.Type != "client" {
		t.Fatalf("the vantage point is %q", header.Trace.VantagePoint.Type)
	}
	if header.Trace.CommonFields.GroupID != "0123456789abcdef" {
		t.Fatalf("the group id is %q", header.Trace.CommonFields.GroupID)
	}
	names := make(map[string]int, len(records))
	for _, record := range records {
		names[record.Name]++
		if record.Time < 0 || record.Time > time.Minute.Seconds()*1000 {
			t.Fatalf("the event %s is at %f ms", record.Name, record.Time)
		}
	}
	for _, name := range []string{
		"transport:connection_started", "transport:packet_sent", "recovery:metrics_updated",
		"recovery:packet_lost", "mtu:probe", "mtu:probe_failed", "mtu:updated",
		"recovery:path_changed", "datagram:dropped", "transport:connection_closed", "udpx:channel",
	} {
		if names[name] == 0 {
			t.Fatalf("the trace has no %s event, only %v", name, names)
		}
	}
	for _, record := range records {
		if record.Name != "transport:packet_sent" {
			continue
		}
		var packet struct {
			Header struct {
				PacketType   string `json:"packet_type"`
				PacketNumber uint64 `json:"packet_number"`
			} `json:"header"`
			Raw struct {
				Length int `json:"length"`
			} `json:"raw"`
			Frames []Frame `json:"frames"`
		}
		err := json.Unmarshal(record.Data, &packet)
		if err != nil {
			t.Fatal(err)
		}
		if packet.Header.PacketType != "1RTT" || packet.Header.PacketNumber != 1 || packet.Raw.Length != 1200 || len(packet.Frames) != 3 {
			t.Fatalf("the packet is traced as %+v", packet)
		}
		if packet.Frames[0].FrameType != "stream" || !packet.Frames[0].Fin || packet.Frames[0].Offset != 10 {
			t.Fatalf("the stream frame is traced as %+v", packet.Frames[0])
		}
		if packet.Frames[1].FrameType != "datagram" || packet.Frames[1].MessageID != 7 || packet.Frames[1].Total != 1 {
			t.Fatalf("the datagram frame is traced as %+v", packet.Frames[1])
		}
		if packet.Frames[2].FrameType != "ack" || packet.Frames[2].AckDelay != 1.5 {
			t.Fatalf("the ack frame is traced as %+v", packet.Frames[2])
		}
		if !bytes.Contains(record.Data, []byte(`"acked_ranges":[[1,3]]`)) {
			t.Fatalf("the ack frame ranges are traced as %s", record.Data)
		}
	}
	for _, record := range records {
		if record.Name != "transport:connection_started" {
			continue
		}
		var started ConnectionStarted
		err := json.Unmarshal(record.Data, &started)
		if err != nil {
			t.Fatal(err)
		}
		if started.Role != "client" || started.MTU != 1452 || started.Version != 1 {
			t.Fatalf("the connection is traced as %+v", started)
		}
	}
}

func TestRecorderConcurrentDirectoryBudget(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "old"+FileExt+CompressedExt)
	err := os.WriteFile(existing, make([]byte, 700<<10), 0o644)
	if err != nil {
		t.Fatal(err)
	}
	const connections = 8
	var wg sync.WaitGroup
	for index := range connections {
		wg.Add(1)
		go func() {
			defer wg.Done()
			recorder := New(Options{Path: dir, Capacity: 1}, "client", strings.Repeat("0", 16), logger.NOP())
			if recorder == nil {
				return
			}
			for eventIndex := range 8000 {
				recorder.Record("transport:packet_sent", Packet{
					PacketNumber: uint64(eventIndex),
					Length:       1200,
					Frames:       []Frame{{FrameType: "stream", StreamID: 4, Offset: uint64(eventIndex) * 100, Length: 100}},
				})
			}
			recorder.Close()
		}()
		_ = index
	}
	wg.Wait()
	var total int64
	for _, path := range traceFiles(t, dir) {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		total += info.Size()
	}
	if total > 1<<20+64<<10 {
		t.Fatalf("the trace directory grew to %d bytes", total)
	}
	if _, err = os.Stat(existing); err != nil {
		t.Fatalf("the pre-existing trace file disappeared: %v", err)
	}
}

func TestRecorderCapacityLimit(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "old"+FileExt+CompressedExt)
	err := os.WriteFile(existing, make([]byte, 1000<<10), 0o644)
	if err != nil {
		t.Fatal(err)
	}
	recorder := New(Options{Path: dir, Capacity: 1}, "client", "0123456789abcdef", logger.NOP())
	if recorder == nil {
		t.Fatal("tracing did not start")
	}
	frames := []Frame{{FrameType: "stream", StreamID: 4, Length: 1200}}
	for eventIndex := range 50000 {
		recorder.Record("transport:packet_sent", Packet{PacketNumber: uint64(eventIndex), Length: 1200, Frames: frames})
	}
	recorder.Close()
	files := traceFiles(t, dir)
	if len(files) < 2 {
		t.Fatalf("the trace directory holds %v", files)
	}
	var total int64
	stopped := 0
	for _, path := range files {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		total += info.Size()
		if path == existing {
			continue
		}
		_, records := readTrace(t, path)
		for _, record := range records {
			if record.Name == "udpx:trace_closed" {
				stopped++
			}
		}
	}
	if total > 1<<20+64<<10 {
		t.Fatalf("the trace directory grew to %d bytes", total)
	}
	if stopped == 0 {
		t.Fatal("the trace kept writing after the directory filled up")
	}
}

func TestRecorderCapacityCountsExistingFiles(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "old"+FileExt)
	err := os.WriteFile(existing, make([]byte, 900<<10), 0o644)
	if err != nil {
		t.Fatal(err)
	}
	recorder := New(Options{Path: dir, Capacity: 1}, "client", "0123456789abcdef", logger.NOP())
	if recorder == nil {
		t.Fatal("tracing did not start")
	}
	frames := []Frame{{FrameType: "stream", StreamID: 4, Length: 1200}}
	for eventIndex := range 50000 {
		recorder.Record("transport:packet_sent", Packet{PacketNumber: uint64(eventIndex), Length: 1200, Frames: frames})
	}
	recorder.Close()
	var total int64
	for _, path := range traceFiles(t, dir) {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		total += info.Size()
	}
	if total > 1<<20+64<<10 {
		t.Fatalf("the trace directory grew to %d bytes", total)
	}
}

func TestRecorderDroppedEvents(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "client-0123456789abcdef-20260101T000000.000000"+FileExt+CompressedExt)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	recorder := &Recorder{
		start:     time.Now(),
		path:      path,
		directory: acquireDirectory(dir, 1),
		logger:    logger.NOP(),
		events:    make(chan event, 1),
		done:      make(chan struct{}),
	}
	recorder.Record("transport:connection_started", ConnectionStarted{Role: "client"})
	recorder.Record("transport:connection_started", ConnectionStarted{Role: "client"})
	recorder.Record("transport:connection_started", ConnectionStarted{Role: "client"})
	go recorder.run(file, "client", "0123456789abcdef")
	recorder.Close()
	if got := recorder.dropped; got != 2 {
		t.Fatalf("the recorder dropped %d events", got)
	}
	_, records := readTrace(t, path)
	var closed Closed
	found := false
	for _, record := range records {
		if record.Name != "udpx:trace_closed" {
			continue
		}
		found = true
		err = json.Unmarshal(record.Data, &closed)
		if err != nil {
			t.Fatal(err)
		}
	}
	if !found {
		t.Fatal("the trace has no closing summary")
	}
	if closed.Dropped != 2 {
		t.Fatalf("the closing summary reports %d dropped events", closed.Dropped)
	}
}

type failingFile struct{}

func (failingFile) Write(p []byte) (int, error) {
	return 0, syscall.ENOSPC
}

func (failingFile) Close() error {
	return nil
}

func TestRecorderWriteFailureStopsWriting(t *testing.T) {
	recorder := &Recorder{start: time.Now(), logger: logger.NOP()}
	sink, err := newSink(recorder, failingFile{}, &directory{limit: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	sink.writeHeader("client", "0123456789abcdef")
	sink.flush()
	if sink.written != 0 {
		t.Fatalf("the sink counts %d bytes of a file that could not be written", sink.written)
	}
	if failure := sink.failure; failure == nil || !errors.Is(failure, syscall.ENOSPC) {
		t.Fatalf("the sink records %v as its failure", sink.failure)
	}
	if sink.put([]byte(`{"name":"late"}`)) {
		t.Fatal("the sink kept writing after a write failure")
	}
	dir := t.TempDir()
	recorder = &Recorder{
		start:     time.Now(),
		path:      filepath.Join(dir, "client-0123456789abcdef-20260101T000000.000000"+FileExt+CompressedExt),
		directory: acquireDirectory(dir, 1),
		logger:    logger.NOP(),
		events:    make(chan event, 4),
		done:      make(chan struct{}),
	}
	recorder.Record("transport:connection_started", ConnectionStarted{Role: "client"})
	go recorder.run(failingFile{}, "client", "0123456789abcdef")
	recorder.Close()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("the trace directory holds %v", entries)
	}
}

func TestNilRecorderZeroAlloc(t *testing.T) {
	var recorder *Recorder
	allocations := testing.AllocsPerRun(100, func() {
		if recorder != nil {
			recorder.Record("transport:packet_sent", Packet{PacketNumber: 1})
		}
	})
	if allocations != 0 {
		t.Fatalf("the disabled check allocates %v per call", allocations)
	}
}

func BenchmarkRecorderDisabled(b *testing.B) {
	options := Options{}
	var recorder *Recorder
	b.ReportAllocs()
	for range b.N {
		recorder = New(options, "client", "0123456789abcdef", logger.NOP())
		if recorder != nil {
			recorder.Record("transport:packet_sent", Packet{PacketNumber: 1})
		}
	}
}

func BenchmarkRecorderRecord(b *testing.B) {
	dir := b.TempDir()
	recorder := New(Options{Path: dir}, "client", "0123456789abcdef", logger.NOP())
	defer recorder.Close()
	packet := Packet{
		PacketNumber: 1,
		Length:       1200,
		Frames:       []Frame{{FrameType: "stream", StreamID: 4, Offset: 100, Length: 1100}},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		packet.PacketNumber++
		recorder.Record("transport:packet_sent", packet)
	}
}
