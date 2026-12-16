package udpx

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/logger"
)

const (
	traceQueueSize = 4096

	traceRecordSeparator = 0x1e

	traceFileExt = ".sqlog"

	defaultTraceCapacity = 384

	traceFlushInterval = time.Second
)

type TraceOptions struct {
	Path     string
	Capacity int
}

type traceEvent struct {
	at   time.Duration
	name string
	data any
}

type traceDirectory struct {
	path  string
	limit int64
	used  atomic.Int64
	refs  int
}

var (
	traceDirectoriesMu sync.Mutex
	traceDirectories   = make(map[string]*traceDirectory)
)

func acquireTraceDirectory(dir string, capacity int) *traceDirectory {
	path, err := filepath.Abs(dir)
	if err != nil {
		path = filepath.Clean(dir)
	}
	traceDirectoriesMu.Lock()
	defer traceDirectoriesMu.Unlock()
	if directory, loaded := traceDirectories[path]; loaded {
		directory.refs++
		return directory
	}
	directory := &traceDirectory{path: path, limit: int64(capacity) << 20, refs: 1}
	if entries, err := os.ReadDir(path); err == nil {
		var used int64
		for _, entry := range entries {
			if entry.IsDir() || filepath.Ext(entry.Name()) != traceFileExt {
				continue
			}
			info, err := entry.Info()
			if err != nil {
				continue
			}
			used += info.Size()
		}
		directory.used.Store(used)
	}
	traceDirectories[path] = directory
	return directory
}

func (d *traceDirectory) release() {
	traceDirectoriesMu.Lock()
	d.refs--
	if d.refs == 0 {
		delete(traceDirectories, d.path)
	}
	traceDirectoriesMu.Unlock()
}

func (d *traceDirectory) reserve(size int64) bool {
	for {
		used := d.used.Load()
		if used+size > d.limit {
			return false
		}
		if d.used.CompareAndSwap(used, used+size) {
			return true
		}
	}
}

func (d *traceDirectory) unreserve(size int64) {
	d.used.Add(-size)
}

type tracer struct {
	enabled   bool
	start     time.Time
	path      string
	directory *traceDirectory
	logger    logger.Logger

	mu      sync.Mutex
	events  chan traceEvent
	closed  bool
	dropped int
	done    chan struct{}
}

func newTracer(options TraceOptions, vantage string, groupID connectionID, log logger.Logger) *tracer {
	t := &tracer{logger: log}
	dir := options.Path
	if dir == "" {
		return t
	}
	err := os.MkdirAll(dir, 0o755)
	if err != nil {
		log.Debug("udpx: create trace directory: ", err)
		return t
	}
	capacity := options.Capacity
	if capacity <= 0 {
		capacity = defaultTraceCapacity
	}
	now := time.Now()
	path := filepath.Join(dir, vantage+"-"+groupID.String()+"-"+now.Format("20060102T150405.000000")+traceFileExt)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		log.Debug("udpx: create trace file: ", err)
		return t
	}
	t.enabled = true
	t.start = now
	t.path = path
	t.directory = acquireTraceDirectory(dir, capacity)
	t.events = make(chan traceEvent, traceQueueSize)
	t.done = make(chan struct{})
	go t.run(file, vantage, groupID)
	return t
}

func (t *tracer) record(name string, data any) {
	if !t.enabled {
		return
	}
	event := traceEvent{at: time.Since(t.start), name: name, data: data}
	t.mu.Lock()
	if !t.closed {
		select {
		case t.events <- event:
		default:
			t.dropped++
		}
	}
	t.mu.Unlock()
}

func (t *tracer) close() {
	if !t.enabled {
		return
	}
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	t.closed = true
	close(t.events)
	t.mu.Unlock()
	<-t.done
}

func (t *tracer) run(file io.WriteCloser, vantage string, groupID connectionID) {
	sink := traceSink{tracer: t, writer: bufio.NewWriterSize(file, 64<<10), directory: t.directory}
	if sink.writeHeader(vantage, groupID) {
		sink.writeEvents()
	}
	sink.flush()
	_ = file.Close()
	if sink.written == 0 {
		_ = os.Remove(t.path)
	}
	t.directory.release()
	close(t.done)
}

type traceSink struct {
	tracer    *tracer
	writer    *bufio.Writer
	record    []byte
	directory *traceDirectory
	written   int
	events    int
	dropped   int
	truncated bool
	failure   error
}

func (s *traceSink) writeHeader(vantage string, groupID connectionID) bool {
	header := traceFileHeader{
		FileSchema:          "urn:ietf:params:qlog:file:sequential",
		SerializationFormat: "application/qlog+json-seq",
		Title:               "udpx qlog",
		Trace: traceHeader{
			VantagePoint: traceVantagePoint{Type: vantage},
			CommonFields: traceCommonFields{
				GroupID: groupID.String(),
				ReferenceTime: traceReferenceTime{
					ClockType:     "monotonic",
					Epoch:         "unknown",
					WallClockTime: s.tracer.start.Format(time.RFC3339Nano),
				},
			},
		},
		QlogFormat:  "JSON-SEQ",
		QlogVersion: "0.3",
	}
	line, err := json.Marshal(header)
	if err != nil {
		return false
	}
	return s.put(line)
}

func (s *traceSink) writeEvents() {
	flushed := time.Now()
	for event := range s.tracer.events {
		line, err := json.Marshal(traceRecord{
			Time: traceMillis(event.at),
			Name: event.name,
			Data: event.data,
		})
		if err != nil || !s.put(line) {
			s.dropped++
			continue
		}
		s.events++
		if time.Since(flushed) >= traceFlushInterval {
			s.flush()
			flushed = time.Now()
		}
	}
	s.tracer.mu.Lock()
	s.dropped += s.tracer.dropped
	s.tracer.mu.Unlock()
	if s.dropped == 0 && !s.truncated {
		return
	}
	line, err := json.Marshal(traceRecord{
		Time: traceMillis(time.Since(s.tracer.start)),
		Name: "udpx:trace_closed",
		Data: traceClosed{
			Events:  s.events,
			Dropped: s.dropped,
			Bytes:   s.written,
		},
	})
	if err != nil {
		return
	}
	s.writeLine(line)
}

func (s *traceSink) put(line []byte) bool {
	if s.failure != nil || s.truncated {
		return false
	}
	size := int64(len(line) + 2)
	if !s.directory.reserve(size) {
		s.exhausted()
		return false
	}
	if !s.writeLine(line) {
		s.directory.unreserve(size)
		return false
	}
	return true
}

func (s *traceSink) writeLine(line []byte) bool {
	if s.failure != nil {
		return false
	}
	s.record = append(append(append(s.record[:0], traceRecordSeparator), line...), '\n')
	_, err := s.writer.Write(s.record)
	if err != nil {
		s.fail(err)
		return false
	}
	s.written += len(line) + 2
	return true
}

func (s *traceSink) flush() {
	if s.failure != nil {
		return
	}
	if err := s.writer.Flush(); err != nil {
		s.fail(err)
	}
}

func (s *traceSink) fail(err error) {
	s.failure = err
	s.tracer.logger.Debug("udpx: trace write failed: ", err, ", stopped at ", s.written, " bytes and ", s.events, " events")
}

func (s *traceSink) exhausted() {
	if s.truncated {
		return
	}
	s.truncated = true
	s.tracer.logger.Debug("udpx: trace directory ", s.directory.path, " is full at ", s.directory.limit, " bytes, stopped the trace at ", s.written, " bytes after ", s.events, " events")
}

func (id connectionID) String() string {
	return hex.EncodeToString(id[:])
}

func traceCloseOf(cause error) (string, closeCode) {
	code := closeCodeOf(cause)
	switch {
	case errors.Is(cause, ErrIdleTimeout):
		return "idle_timeout", code
	case errors.Is(cause, ErrProbeTimeout):
		return "probe_timeout", code
	case IsNormalClose(cause):
		return "clean", code
	default:
		return "error", code
	}
}

func traceMillis(duration time.Duration) float64 {
	return float64(duration) / float64(time.Millisecond)
}

type traceRecord struct {
	Time float64 `json:"time"`
	Name string  `json:"name"`
	Data any     `json:"data"`
}

type traceFileHeader struct {
	FileSchema          string      `json:"file_schema"`
	SerializationFormat string      `json:"serialization_format"`
	Title               string      `json:"title"`
	Trace               traceHeader `json:"trace"`
	QlogFormat          string      `json:"qlog_format"`
	QlogVersion         string      `json:"qlog_version"`
}

type traceHeader struct {
	VantagePoint traceVantagePoint `json:"vantage_point"`
	CommonFields traceCommonFields `json:"common_fields"`
}

type traceVantagePoint struct {
	Type string `json:"type"`
}

type traceCommonFields struct {
	GroupID       string             `json:"group_id"`
	ReferenceTime traceReferenceTime `json:"reference_time"`
}

type traceReferenceTime struct {
	ClockType     string `json:"clock_type"`
	Epoch         string `json:"epoch"`
	WallClockTime string `json:"wall_clock_time"`
}

type traceConnectionStarted struct {
	Role        string  `json:"role"`
	LocalID     string  `json:"local_id"`
	PeerID      string  `json:"peer_id"`
	Remote      string  `json:"remote"`
	MTU         int     `json:"mtu"`
	Version     int     `json:"version"`
	Features    uint64  `json:"features,omitempty"`
	IdleTimeout float64 `json:"idle_timeout,omitempty"`
	KeepAlive   float64 `json:"keep_alive,omitempty"`
}

type traceConnectionClosed struct {
	Initiator string `json:"initiator"`
	Trigger   string `json:"trigger,omitempty"`
	ErrorCode int    `json:"error_code,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

type tracePacketHeader struct {
	PacketType   string `json:"packet_type"`
	PacketNumber uint64 `json:"packet_number"`
}

type tracePacketRaw struct {
	Length int `json:"length"`
}

type tracePacket struct {
	Header tracePacketHeader `json:"header"`
	Raw    tracePacketRaw    `json:"raw"`
	Frames []traceFrame      `json:"frames,omitempty"`
}

type tracePacketLost struct {
	Header  tracePacketHeader `json:"header"`
	Trigger string            `json:"trigger"`
}

type tracePacketDropped struct {
	Header  tracePacketHeader `json:"header"`
	Raw     tracePacketRaw    `json:"raw"`
	Trigger string            `json:"trigger"`
}

type traceFrame struct {
	FrameType  string      `json:"frame_type"`
	Length     int         `json:"length"`
	StreamID   uint32      `json:"stream_id,omitempty"`
	Offset     uint64      `json:"offset,omitempty"`
	Fin        bool        `json:"fin,omitempty"`
	Maximum    uint64      `json:"maximum,omitempty"`
	StreamType string      `json:"stream_type,omitempty"`
	ErrorCode  int         `json:"error_code,omitempty"`
	FinalSize  uint64      `json:"final_size,omitempty"`
	AckDelay   float64     `json:"ack_delay,omitempty"`
	AckRanges  [][2]uint64 `json:"acked_ranges,omitempty"`
}

type traceMetrics struct {
	MinRTT               float64 `json:"min_rtt,omitempty"`
	SmoothedRTT          float64 `json:"smoothed_rtt,omitempty"`
	LatestRTT            float64 `json:"latest_rtt,omitempty"`
	RTTVariance          float64 `json:"rtt_variance,omitempty"`
	CongestionWindow     uint64  `json:"congestion_window,omitempty"`
	BytesInFlight        uint64  `json:"bytes_in_flight,omitempty"`
	PacketsInFlight      int     `json:"packets_in_flight,omitempty"`
	PTO                  float64 `json:"pto,omitempty"`
	ProbeCount           int     `json:"probe_count,omitempty"`
	ReorderThreshold     uint64  `json:"reorder_threshold,omitempty"`
	BandwidthEstimate    uint64  `json:"bandwidth_estimate,omitempty"`
	PacingRate           uint64  `json:"pacing_rate,omitempty"`
	MaxAckHeight         uint64  `json:"max_ack_height,omitempty"`
	PacingGain           float64 `json:"pacing_gain,omitempty"`
	CongestionWindowGain float64 `json:"congestion_window_gain,omitempty"`
	AtFullBandwidth      bool    `json:"is_at_full_bandwidth,omitempty"`
}

type traceCongestionState struct {
	Old string `json:"old,omitempty"`
	New string `json:"new"`
}

type traceMTU struct {
	MTU int `json:"mtu"`
}

type traceMTUProbe struct {
	Candidate int  `json:"candidate"`
	Confirmed bool `json:"confirmed"`
}

type traceDatagramDrop struct {
	Message uint32 `json:"message"`
	Reason  string `json:"reason"`
}

type tracePathChanged struct {
	Remote string `json:"remote"`
	Reason string `json:"reason"`
}

type traceClosed struct {
	Events  int `json:"events"`
	Dropped int `json:"dropped"`
	Bytes   int `json:"bytes"`
}
