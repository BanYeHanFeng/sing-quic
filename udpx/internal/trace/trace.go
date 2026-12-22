// Package trace implements the udpx trace log writer. Recording is opt-in:
// New returns nil when tracing is disabled and every method is safe on a nil
// recorder, so the hot path pays one pointer check and nothing else.
//
// Every trace file is a zstd stream of line-delimited JSON with a flat
// top-level object per line: {"time":<ms>,"event":"<name>",...event fields...}.
// Files use the .udpxlog.zst extension and share the configured directory size
// limit, charged in compressed bytes.
package trace

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/logger"

	"github.com/klauspost/compress/zstd"
)

const (
	FormatVersion     = 1
	QueueSize         = 4096
	FileExt           = ".udpxlog"
	CompressedExt     = ".zst"
	DefaultCapacity   = 384
	CompressionWindow = 256 << 10
	WriteChunk        = 32 << 10
	FlushInterval     = time.Second
)

var zstdMagic = []byte{0x28, 0xb5, 0x2f, 0xfd}

func IsFile(name string) bool {
	return strings.HasSuffix(name, FileExt) || strings.HasSuffix(name, FileExt+CompressedExt)
}

// ReadFile returns the decompressed contents of a trace file. Plain text logs
// written by older builds are returned unchanged.
func ReadFile(path string) ([]byte, error) {
	compressed, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(compressed, zstdMagic) {
		return compressed, nil
	}
	decoder, err := zstd.NewReader(bytes.NewReader(compressed), zstd.WithDecoderConcurrency(1))
	if err != nil {
		return nil, err
	}
	defer decoder.Close()
	return io.ReadAll(decoder)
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

func New(options Options, role string, id string, log logger.Logger) *Recorder {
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
	path := filepath.Join(options.Path, role+"-"+id+"-"+now.Format("20060102T150405.000000")+FileExt+CompressedExt)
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
	go recorder.run(file, role, id)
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

func (r *Recorder) run(file io.WriteCloser, role string, id string) {
	defer close(r.done)
	sink, err := newSink(r, file)
	if err != nil {
		r.logger.Debug("udpx: create trace encoder: ", err)
		_ = file.Close()
		_ = os.Remove(r.path)
		r.directory.release()
		return
	}
	sink.writeRecord(0, "udpx:trace_started", TraceStarted{
		Format:  "udpx-trace",
		Version: FormatVersion,
		Role:    role,
		ID:      id,
	})
	ticker := time.NewTicker(FlushInterval)
	defer ticker.Stop()
drain:
	for {
		select {
		case queued, loaded := <-r.events:
			if !loaded {
				break drain
			}
			if !sink.writeRecord(queued.at, queued.name, queued.data) {
				sink.dropped++
				continue
			}
			sink.events++
			if len(sink.buffer) >= WriteChunk {
				sink.flush()
			}
		case <-ticker.C:
			sink.flush()
		}
	}
	r.mu.Lock()
	sink.dropped += r.dropped
	r.mu.Unlock()
	if sink.dropped > 0 || sink.truncated {
		sink.appendSummary(time.Since(r.start))
	}
	sink.finish()
	_ = file.Close()
	if sink.events == 0 {
		_ = os.Remove(r.path)
	}
	r.directory.release()
}

type counter struct {
	writer  io.Writer
	written int64
}

func (c *counter) Write(p []byte) (int, error) {
	n, err := c.writer.Write(p)
	c.written += int64(n)
	return n, err
}

type sink struct {
	recorder  *Recorder
	counter   *counter
	encoder   *zstd.Encoder
	buffer    []byte
	events    int
	dropped   int
	written   int64
	truncated bool
	failure   error
}

func newSink(recorder *Recorder, target io.Writer) (*sink, error) {
	counter := &counter{writer: target}
	encoder, err := zstd.NewWriter(counter,
		zstd.WithEncoderLevel(zstd.SpeedFastest),
		zstd.WithEncoderConcurrency(1),
		zstd.WithLowerEncoderMem(true),
		zstd.WithWindowSize(CompressionWindow),
	)
	if err != nil {
		return nil, err
	}
	return &sink{recorder: recorder, counter: counter, encoder: encoder}, nil
}

func (s *sink) writeRecord(at time.Duration, name string, data any) bool {
	if s.failure != nil || s.truncated {
		return false
	}
	s.buffer = appendEventLine(s.buffer, at, name, data)
	return true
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
	s.account()
}

func (s *sink) writeBuffer() {
	if len(s.buffer) == 0 {
		return
	}
	if _, err := s.encoder.Write(s.buffer); err != nil {
		s.fail(err)
		return
	}
	s.buffer = s.buffer[:0]
}

func (s *sink) finish() {
	if s.failure == nil {
		s.writeBuffer()
	}
	if err := s.encoder.Close(); err != nil && s.failure == nil {
		s.fail(err)
	}
	if s.failure == nil {
		s.account()
	}
}

func (s *sink) appendSummary(at time.Duration) {
	s.buffer = appendEventLine(s.buffer, at, "udpx:trace_closed", Closed{
		Events:  s.events,
		Dropped: s.dropped,
		Bytes:   int(s.written),
	})
	s.flush()
}

func (s *sink) account() {
	written := s.counter.written
	delta := written - s.written
	s.written = written
	if delta <= 0 || s.truncated {
		return
	}
	if s.recorder.directory != nil && !s.recorder.directory.reserve(delta) {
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
	s.recorder.logger.Debug("udpx: trace directory ", s.recorder.directory.path, " is full at ", s.recorder.directory.limit, " bytes, stopped the trace at ", s.written, " bytes after ", s.events, " events")
}

func appendEventLine(dst []byte, at time.Duration, name string, data any) []byte {
	dst = append(dst, `{"time":`...)
	dst = strconv.AppendFloat(dst, float64(at)/float64(time.Millisecond), 'f', 3, 64)
	dst = append(dst, `,"event":`...)
	dst = strconv.AppendQuote(dst, name)
	if data != nil {
		payload, err := json.Marshal(data)
		if err == nil {
			switch {
			case len(payload) > 2 && payload[0] == '{':
				dst = append(dst, ',')
				dst = append(dst, payload[1:len(payload)-1]...)
			case len(payload) > 0 && string(payload) != "{}" && string(payload) != "null":
				dst = append(dst, `,"data":`...)
				dst = append(dst, payload...)
			}
		}
	}
	return append(dst, '}', '\n')
}
