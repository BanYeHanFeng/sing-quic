package udpx

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sort"
	"syscall"
	"testing"
	"time"
)

type tracedRecord struct {
	Time float64         `json:"time"`
	Name string          `json:"name"`
	Data json.RawMessage `json:"data"`
}

func traceFiles(t *testing.T, dir string) []string {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dir, "*"+traceFileExt))
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(matches)
	return matches
}

func readTrace(t *testing.T, path string) (traceFileHeader, []tracedRecord) {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var chunks [][]byte
	for _, chunk := range bytes.Split(content, []byte{traceRecordSeparator}) {
		if len(bytes.TrimSpace(chunk)) > 0 {
			chunks = append(chunks, chunk)
		}
	}
	if len(chunks) < 2 {
		t.Fatalf("trace file %s has %d records", path, len(chunks))
	}
	var header traceFileHeader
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

func traceNames(records []tracedRecord) map[string]int {
	names := make(map[string]int)
	for _, record := range records {
		names[record.Name]++
	}
	return names
}

func tracePackets(t *testing.T, records []tracedRecord, eventName string) []tracePacket {
	t.Helper()
	var packets []tracePacket
	for _, record := range records {
		if record.Name != eventName {
			continue
		}
		var packet tracePacket
		err := json.Unmarshal(record.Data, &packet)
		if err != nil {
			t.Fatalf("parse %s: %v", eventName, err)
		}
		packets = append(packets, packet)
	}
	return packets
}

func requireTraces(t *testing.T, records []tracedRecord, names ...string) {
	t.Helper()
	counts := traceNames(records)
	for _, name := range names {
		if counts[name] == 0 {
			t.Fatalf("the trace has no %s event, only %v", name, counts)
		}
	}
}

// traceTransfer 在开启 trace 的两端之间来回传一轮数据，然后收尾。
func traceTransfer(t *testing.T, dir string, capacity int, size int) {
	t.Helper()
	options := Options{MTU: mtuIPv4, Trace: TraceOptions{Dir: dir, Capacity: capacity}}
	client, server, listener := testSetup(t, options, options)
	ctx := testContext(t, 60*time.Second)
	stream, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	payload := testPayload(size)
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
	if err = client.SendDatagram([]byte("query")); err != nil {
		t.Fatal(err)
	}
	datagram, err := server.ReceiveDatagram(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if string(datagram) != "query" {
		t.Fatalf("the datagram arrived as %q", datagram)
	}
	_ = stream.Close()
	_ = accepted.Close()
	_ = client.CloseWithError(nil)
	_ = server.CloseWithError(nil)
	_ = listener.Close()
}

func TestTraceWritesQLog(t *testing.T) {
	dir := t.TempDir()
	client, server, listener := testSetup(t, Options{MTU: mtuIPv4, Trace: TraceOptions{Dir: dir}}, Options{MTU: mtuIPv4, Trace: TraceOptions{Dir: dir}})
	ctx := testContext(t, 10*time.Second)
	stream, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	payload := testPayload(4096)
	_, err = stream.Write(payload)
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, accepted, len(payload))
	err = client.SendDatagram([]byte("query"))
	if err != nil {
		t.Fatal(err)
	}
	datagram, err := server.ReceiveDatagram(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if string(datagram) != "query" {
		t.Fatalf("the datagram arrived as %q", datagram)
	}
	_ = stream.Close()
	_ = accepted.Close()
	_ = client.CloseWithError(nil)
	_ = server.CloseWithError(nil)
	_ = listener.Close()

	clientHeader, clientRecords := readTrace(t, traceFiles(t, dir)[0])
	if clientHeader.QlogFormat != "JSON-SEQ" || clientHeader.QlogVersion != "0.3" {
		t.Fatalf("the client trace declares %s %s", clientHeader.QlogFormat, clientHeader.QlogVersion)
	}
	requireTraces(t, clientRecords, "transport:packet_sent", "transport:packet_received", "transport:connection_closed")
	sentFrames := make(map[string]int)
	for _, packet := range tracePackets(t, clientRecords, "transport:packet_sent") {
		for _, frame := range packet.Frames {
			sentFrames[frame.FrameType]++
		}
	}
	if sentFrames["stream"] == 0 || sentFrames["datagram"] == 0 {
		t.Fatalf("the client sent frames %v", sentFrames)
	}
	var closed traceConnectionClosed
	for _, record := range clientRecords {
		if record.Name == "transport:connection_closed" {
			err = json.Unmarshal(record.Data, &closed)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	if closed.Trigger != "clean" {
		t.Fatalf("the client closed with trigger %q", closed.Trigger)
	}
	for _, record := range clientRecords {
		if record.Time < 0 || record.Time > time.Minute.Seconds()*1000 {
			t.Fatalf("the event %s is at %f", record.Name, record.Time)
		}
	}
}

// 两条连接的 trace 属于同一组，视角分别是客户端与服务端。
func TestTraceGroupsBothVantagePoints(t *testing.T) {
	dir := t.TempDir()
	traceTransfer(t, dir, 0, 64*1024)
	var client, server *traceFileHeader
	for _, path := range traceFiles(t, dir) {
		header, _ := readTrace(t, path)
		switch header.Trace.VantagePoint.Type {
		case "client":
			client = &header
		case "server":
			server = &header
		}
	}
	if client == nil || server == nil {
		t.Fatalf("the directory holds %v", traceFiles(t, dir))
	}
	if client.Trace.CommonFields.GroupID != server.Trace.CommonFields.GroupID {
		t.Fatalf("the traces are grouped as %q and %q", client.Trace.CommonFields.GroupID, server.Trace.CommonFields.GroupID)
	}
}

// 目录里全部 qlog 的合计不超过上限：写满之后淘汰最旧的会话，保留最近的数据。
func TestTraceCapacityLimit(t *testing.T) {
	dir := t.TempDir()
	for range 3 {
		traceTransfer(t, dir, 1, 8<<20)
	}
	files := traceFiles(t, dir)
	if len(files) == 0 || len(files) > 2 {
		t.Fatalf("the trace directory holds %v", files)
	}
	var total int64
	for _, path := range files {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		total += info.Size()
	}
	if total > 1<<20+64<<10 {
		t.Fatalf("the trace directory grew to %d bytes", total)
	}
	if total < 1<<20-4096 {
		t.Fatalf("the trace directory holds only %d bytes, the quota was never reached", total)
	}
}

// 目录里已有的文件同样计入占用：上一个进程留下的旧 trace 先被淘汰。
func TestTraceQuotaSharedAcrossFiles(t *testing.T) {
	dir := t.TempDir()
	stale := filepath.Join(dir, "client-0000000000000000-20260101T000000.000000"+traceFileExt)
	err := os.WriteFile(stale, make([]byte, 400<<10), 0o644)
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	err = os.Chtimes(stale, old, old)
	if err != nil {
		t.Fatal(err)
	}
	traceTransfer(t, dir, 1, 8<<20)
	if _, err = os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("the stale trace file survived the quota: %v", err)
	}
	files := traceFiles(t, dir)
	if len(files) == 0 || len(files) > 2 {
		t.Fatalf("the trace directory holds %v, want the traces of this session", files)
	}
	var total int64
	for _, path := range files {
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

// 拥塞状态只在真正变化时记录，否则每个发送步都会写一条 old == new 的噪音。
func TestTraceCongestionStateOnlyOnChange(t *testing.T) {
	dir := t.TempDir()
	client, server, listener := testSetup(t, Options{Trace: TraceOptions{Dir: dir}}, Options{})
	ctx := testContext(t, 10*time.Second)
	stream, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	payload := testPayload(64 * 1024)
	_, err = stream.Write(payload)
	if err != nil {
		t.Fatal(err)
	}
	readAll(t, accepted, len(payload))
	_ = stream.Close()
	_ = accepted.Close()
	_ = client.CloseWithError(nil)
	_ = server.CloseWithError(nil)
	_ = listener.Close()

	_, records := readTrace(t, traceFiles(t, dir)[0])
	count := 0
	for _, record := range records {
		if record.Name != "recovery:congestion_state_updated" {
			continue
		}
		var state traceCongestionState
		err = json.Unmarshal(record.Data, &state)
		if err != nil {
			t.Fatal(err)
		}
		count++
		if state.Old == state.New {
			t.Fatalf("the congestion state was recorded twice as %q", state.New)
		}
	}
	if count == 0 {
		t.Fatal("the trace has no congestion state event")
	}
}

// mtuLimitedConn 让 socket 像小 MTU 的路径那样拒收过大的数据报。
type mtuLimitedConn struct {
	net.PacketConn
	limit int
}

func (c *mtuLimitedConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) > c.limit {
		return 0, syscall.EMSGSIZE
	}
	return c.PacketConn.WriteTo(p, addr)
}

// socket 拒收过大的包时，发送方下调 MTU 后照常送达，trace 里不会留下从未发出的包。
func TestTraceRecordsRefusedPackets(t *testing.T) {
	dir := t.TempDir()
	const limit = 1232
	credential := NewCredential("password")
	listenerConn := udpConn(t)
	_, peers := testListen(t, listenerConn, credential, Options{Trace: TraceOptions{Dir: dir}})
	client := testDial(t, testContext(t, 10*time.Second), &mtuLimitedConn{PacketConn: udpConn(t), limit: limit}, listenerConn.LocalAddr(), credential, Options{Trace: TraceOptions{Dir: dir}})
	server := testAccept(t, testContext(t, 5*time.Second), peers)
	ctx := testContext(t, 5*time.Second)
	stream, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	payload := testPayload(4096)
	_, err = stream.Write(payload)
	if err != nil {
		t.Fatal(err)
	}
	read, err := readExactly(accepted, len(payload))
	if err != nil {
		t.Fatal(err)
	}
	requirePayload(t, read, payload)
	_ = client.CloseWithError(nil)
	_ = server.CloseWithError(nil)

	_, clientRecords := readTrace(t, traceFiles(t, dir)[0])
	var refused tracePacketDropped
	for _, record := range clientRecords {
		if record.Name != "transport:packet_dropped" {
			continue
		}
		err = json.Unmarshal(record.Data, &refused)
		if err != nil {
			t.Fatal(err)
		}
		if refused.Trigger == "message_too_long" {
			break
		}
	}
	if refused.Trigger != "message_too_long" {
		t.Fatalf("the refusal is traced as %q", refused.Trigger)
	}
	sent := tracePackets(t, clientRecords, "transport:packet_sent")
	if len(sent) == 0 {
		t.Fatal("the client traced no sent packets")
	}
	for _, packet := range sent {
		if packet.Raw.Length > limit {
			t.Fatalf("a %d byte packet was traced as sent, the socket refuses anything above %d", packet.Raw.Length, limit)
		}
	}
}
