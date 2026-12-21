// Package trace implements the udpx qlog writer. Recording is opt-in: New
// returns nil when tracing is disabled and every method is safe on a nil
// recorder, so the hot path pays one pointer check and nothing else.
package trace

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/logger"

	"github.com/klauspost/compress/zstd"
)

const (
	QueueSize         = 4096
	RecordSeparator   = 0x1e
	FileExt           = ".sqlog"
	CompressedExt     = ".zst"
	DefaultCapacity   = 384
	CompressionWindow = 256 << 10
	AccountChunk      = 32 << 10
	WriteChunk        = 32 << 10
	FlushInterval     = time.Second
)

func IsFile(name string) bool {
	return strings.HasSuffix(name, FileExt) || strings.HasSuffix(name, FileExt+CompressedExt)
}

type Options struct {
	Path     string
	Capacity int
}

type event struct {
	at   time.Duration
	name string
	data any
}

type directory struct {
	path  string
	limit int64
	used  atomic.Int64
	refs  int
}

var (
	directoriesMu sync.Mutex
	directories   = make(map[string]*directory)
)

func acquireDirectory(path string, capacity int) *directory {
	absolute, err := filepath.Abs(path)
	if err != nil {
		absolute = filepath.Clean(path)
	}
	directoriesMu.Lock()
	defer directoriesMu.Unlock()
	if existing, loaded := directories[absolute]; loaded {
		existing.refs++
		return existing
	}
	directory := &directory{path: absolute, limit: int64(capacity) << 20, refs: 1}
	if entries, err := os.ReadDir(absolute); err == nil {
		var used int64
		for _, entry := range entries {
			if entry.IsDir() || !IsFile(entry.Name()) {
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
	directories[absolute] = directory
	return directory
}

func (d *directory) release() {
	directoriesMu.Lock()
	d.refs--
	if d.refs == 0 {
		delete(directories, d.path)
	}
	directoriesMu.Unlock()
}

func (d *directory) reserve(size int64) bool {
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

type output struct {
	writer  io.Writer
	written atomic.Int64
}

func (o *output) Write(p []byte) (int, error) {
	n, err := o.writer.Write(p)
	o.written.Add(int64(n))
	return n, err
}

type Recorder struct {
	start     time.Time
	path      string
	directory *directory
	logger    logger.Logger
	mu        sync.Mutex
	events    chan event
	closed    bool
	dropped   int
	done      chan struct{}
}

func New(options Options, vantage string, groupID string, log logger.Logger) *Recorder {
	if options.Path == "" {
		return nil
	}
	if log == nil {
		log = logger.NOP()
	}
	err := os.MkdirAll(options.Path, 0o755)
	if err != nil {
		log.Debug("udpx: create trace directory: ", err)
		return nil
	}
	capacity := options.Capacity
	if capacity <= 0 {
		capacity = DefaultCapacity
	}
	now := time.Now()
	path := filepath.Join(options.Path, vantage+"-"+groupID+"-"+now.Format("20060102T150405.000000")+FileExt+CompressedExt)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		log.Debug("udpx: create trace file: ", err)
		return nil
	}
	recorder := &Recorder{
		start:     now,
		path:      path,
		directory: acquireDirectory(options.Path, capacity),
		logger:    log,
		events:    make(chan event, QueueSize),
		done:      make(chan struct{}),
	}
	go recorder.run(file, vantage, groupID)
	return recorder
}

func (r *Recorder) Enabled() bool {
	return r != nil
}

func (r *Recorder) Path() string {
	if r == nil {
		return ""
	}
	return r.path
}

func (r *Recorder) Record(name string, data any) {
	if r == nil {
		return
	}
	queued := event{at: time.Since(r.start), name: name, data: data}
	r.mu.Lock()
	if !r.closed {
		select {
		case r.events <- queued:
		default:
			r.dropped++
		}
	}
	r.mu.Unlock()
}

func (r *Recorder) Close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	close(r.events)
	r.mu.Unlock()
	<-r.done
}

func (r *Recorder) run(file io.WriteCloser, vantage string, groupID string) {
	sink, err := newSink(r, file, r.directory)
	if err != nil {
		r.logger.Debug("udpx: create trace encoder: ", err)
		_ = file.Close()
		_ = os.Remove(r.path)
		r.directory.release()
		close(r.done)
		return
	}
	if sink.writeHeader(vantage, groupID) {
		sink.writeEvents()
	}
	sink.finish()
	_ = file.Close()
	if sink.records == 0 {
		_ = os.Remove(r.path)
	}
	r.directory.release()
	close(r.done)
}

type sink struct {
	recorder  *Recorder
	output    *output
	encoder   *zstd.Encoder
	buffer    []byte
	pending   int
	directory *directory
	written   int
	records   int
	events    int
	dropped   int
	truncated bool
	failure   error
}

func newSink(recorder *Recorder, target io.Writer, directory *directory) (*sink, error) {
	charged := &output{writer: target}
	encoder, err := zstd.NewWriter(charged,
		zstd.WithEncoderLevel(zstd.SpeedFastest),
		zstd.WithEncoderConcurrency(1),
		zstd.WithLowerEncoderMem(true),
		zstd.WithWindowSize(CompressionWindow),
	)
	if err != nil {
		return nil, err
	}
	return &sink{recorder: recorder, output: charged, encoder: encoder, directory: directory}, nil
}

func (s *sink) writeHeader(vantage string, groupID string) bool {
	header := fileHeader{
		FileSchema:          "urn:ietf:params:qlog:file:sequential",
		SerializationFormat: "application/qlog+json-seq",
		Title:               "udpx qlog",
		Trace: headerTrace{
			VantagePoint: headerVantagePoint{Type: vantage},
			CommonFields: headerCommonFields{
				GroupID: groupID,
				ReferenceTime: headerReferenceTime{
					ClockType:     "monotonic",
					Epoch:         "unknown",
					WallClockTime: s.recorder.start.Format(time.RFC3339Nano),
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

func (s *sink) writeEvents() {
	flushed := time.Now()
	for queued := range s.recorder.events {
		if !s.appendRecord(queued.at, queued.name, queued.data) {
			s.dropped++
			continue
		}
		s.events++
		if s.pending >= AccountChunk || time.Since(flushed) >= FlushInterval {
			s.flush()
			flushed = time.Now()
		}
	}
	s.recorder.mu.Lock()
	s.dropped += s.recorder.dropped
	s.recorder.mu.Unlock()
	if s.dropped == 0 && !s.truncated {
		return
	}
	if s.failure != nil {
		return
	}
	start := len(s.buffer)
	s.buffer = append(s.buffer, RecordSeparator)
	s.buffer = appendRecord(s.buffer, time.Since(s.recorder.start), "udpx:trace_closed", Closed{
		Events:  s.events,
		Dropped: s.dropped,
		Bytes:   s.written,
	})
	s.buffer = append(s.buffer, '\n')
	s.pending += len(s.buffer) - start
	s.records++
	if len(s.buffer) >= WriteChunk {
		s.writeBuffer()
	}
}

func (s *sink) appendRecord(at time.Duration, name string, data any) bool {
	if s.failure != nil || s.truncated {
		return false
	}
	start := len(s.buffer)
	s.buffer = append(s.buffer, RecordSeparator)
	s.buffer = appendRecord(s.buffer, at, name, data)
	s.buffer = append(s.buffer, '\n')
	s.pending += len(s.buffer) - start
	s.records++
	if len(s.buffer) >= WriteChunk {
		s.writeBuffer()
	}
	return s.failure == nil && !s.truncated
}

func (s *sink) put(line []byte) bool {
	if s.failure != nil || s.truncated {
		return false
	}
	start := len(s.buffer)
	s.buffer = append(s.buffer, RecordSeparator)
	s.buffer = append(s.buffer, line...)
	s.buffer = append(s.buffer, '\n')
	s.pending += len(s.buffer) - start
	s.records++
	if len(s.buffer) >= WriteChunk {
		s.writeBuffer()
	}
	return s.failure == nil && !s.truncated
}

func (s *sink) writeBuffer() {
	if s.failure != nil || len(s.buffer) == 0 {
		return
	}
	_, err := s.encoder.Write(s.buffer)
	s.buffer = s.buffer[:0]
	if err != nil {
		s.fail(err)
	}
}

func (s *sink) flush() {
	if s.failure != nil {
		return
	}
	s.writeBuffer()
	if s.failure != nil {
		return
	}
	if err := s.encoder.Flush(); err != nil {
		s.fail(err)
		return
	}
	s.pending = 0
	s.account()
}

func (s *sink) finish() {
	s.writeBuffer()
	if err := s.encoder.Close(); err != nil && s.failure == nil {
		s.fail(err)
	}
	if s.failure == nil {
		s.account()
	}
}

func (s *sink) account() {
	written := int(s.output.written.Load())
	delta := int64(written - s.written)
	s.written = written
	if delta <= 0 || s.truncated {
		return
	}
	if !s.directory.reserve(delta) {
		s.exhausted()
	}
}

func (s *sink) fail(err error) {
	s.failure = err
	s.recorder.logger.Debug("udpx: trace write failed: ", err, ", stopped at ", s.written, " bytes and ", s.events, " events")
}

func (s *sink) exhausted() {
	if s.truncated {
		return
	}
	s.truncated = true
	s.recorder.logger.Debug("udpx: trace directory ", s.directory.path, " is full at ", s.directory.limit, " bytes, stopped the trace at ", s.written, " bytes after ", s.events, " events")
}

type fileHeader struct {
	FileSchema          string      `json:"file_schema"`
	SerializationFormat string      `json:"serialization_format"`
	Title               string      `json:"title"`
	Trace               headerTrace `json:"trace"`
	QlogFormat          string      `json:"qlog_format"`
	QlogVersion         string      `json:"qlog_version"`
}

type headerTrace struct {
	VantagePoint headerVantagePoint `json:"vantage_point"`
	CommonFields headerCommonFields `json:"common_fields"`
}

type headerVantagePoint struct {
	Type string `json:"type"`
}

type headerCommonFields struct {
	GroupID       string              `json:"group_id"`
	ReferenceTime headerReferenceTime `json:"reference_time"`
}

type headerReferenceTime struct {
	ClockType     string `json:"clock_type"`
	Epoch         string `json:"epoch"`
	WallClockTime string `json:"wall_clock_time"`
}
