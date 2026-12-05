package udpx

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/sagernet/sing/common/logger"
)

const (
	traceQueueSize = 4096

	traceRecordSeparator = 0x1e

	traceFileExt = ".sqlog"

	defaultTraceCapacity = 384

	// traceFlushInterval 决定缓冲区多久落盘一次，进程被杀时最多丢这么多事件。
	traceFlushInterval = time.Second
)

// TraceOptions 控制 qlog 输出。
type TraceOptions struct {
	// Dir 非空时每条连接在里面写一个 qlog JSON-SEQ 文件。
	Dir string
	// Capacity 是这个目录里全部 qlog 的合计上限，单位 MB，零值使用默认值 384。
	// 目录里已有的文件同样计入占用，写满后按最旧优先淘汰，始终留下最近的数据。
	Capacity int
}

// traceEvent 在产生它的 goroutine 上取时间，序列化与写盘交给后台。
type traceEvent struct {
	at   time.Duration
	name string
	data any
}

// tracer 把一条连接上的事件写成 qlog JSON-SEQ，文件名按连接标识生成。
// tracer 永不为 nil：没开 trace 或者文件建不出来时 enabled 为假，record 与 close 直接返回。
type tracer struct {
	enabled bool
	start   time.Time
	path    string
	quota   *traceQuota
	logger  logger.Logger

	mu      sync.Mutex
	events  chan traceEvent
	closed  bool
	dropped int
	done    chan struct{}
}

func newTracer(dir string, vantage string, groupID connectionID, capacity int, log logger.Logger) *tracer {
	t := &tracer{logger: log}
	if dir == "" {
		return t
	}
	err := os.MkdirAll(dir, 0o755)
	if err != nil {
		log.Debug("udpx: create trace directory: ", err)
		return t
	}
	quota := traceQuotaFor(dir, capacity)
	now := time.Now()
	path := filepath.Join(quota.dir, vantage+"-"+groupID.String()+"-"+now.Format("20060102T150405.000000")+traceFileExt)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		log.Debug("udpx: create trace file: ", err)
		return t
	}
	t.enabled = true
	t.start = now
	t.path = path
	t.quota = quota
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
	sink := traceSink{tracer: t, writer: bufio.NewWriterSize(file, 64<<10)}
	if sink.writeHeader(vantage, groupID) {
		sink.writeEvents()
	}
	sink.flush()
	_ = file.Close()
	if sink.written == 0 {
		_ = os.Remove(t.path)
	} else {
		t.quota.release(t.path, int64(sink.written))
	}
	close(t.done)
}

// traceSink 把一条条记录写进 qlog 文件并同步记账：每条记录写之前由调用方向配额预占它的字节，
// 写盘失败或配额耗尽之后不再落盘，只计数。
type traceSink struct {
	tracer    *tracer
	writer    *bufio.Writer
	record    []byte
	written   int   // 已经预占配额并写进文件的字节
	events    int   // 已经写下的事件数
	dropped   int   // 没有写下的事件数
	truncated bool  // 配额耗尽过
	failure   error // 第一个写盘错误
}

// writeHeader 写文件头，文件头写不进去时这个文件没有用处。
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
	if !s.tracer.quota.reserve(int64(len(line)) + 2) {
		s.exhausted()
		return false
	}
	return s.put(line)
}

// writeEvents 消费队列直到它关闭，配额不够或写盘失败的事件只计数不落盘。
func (s *traceSink) writeEvents() {
	flushed := time.Now()
	for event := range s.tracer.events {
		line, err := json.Marshal(traceRecord{
			Time: traceMillis(event.at),
			Name: event.name,
			Data: event.data,
		})
		if err != nil {
			s.dropped++
			continue
		}
		if s.failure != nil {
			s.dropped++
			continue
		}
		if !s.tracer.quota.reserve(int64(len(line)) + 2) {
			s.exhausted()
			s.dropped++
			continue
		}
		if !s.put(line) {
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
	s.tracer.quota.reserveOver(int64(len(line)) + 2)
	s.put(line)
}

// put 写一条记录并记下它的字节，调用方已经为它预占了配额。
// 写盘失败时退回这份配额并记下错误，之后的写入都不再尝试。
func (s *traceSink) put(line []byte) bool {
	if s.failure == nil {
		s.record = append(append(append(s.record[:0], traceRecordSeparator), line...), '\n')
		_, err := s.writer.Write(s.record)
		if err == nil {
			s.written += len(line) + 2
			return true
		}
		s.fail(err)
	}
	s.tracer.quota.refund(int64(len(line) + 2))
	return false
}

// flush 把缓冲落盘，失败时按没写出去的字节退回配额。
func (s *traceSink) flush() {
	if s.failure != nil {
		return
	}
	if err := s.writer.Flush(); err != nil {
		s.fail(err)
	}
}

// fail 记下第一个写盘错误，退回缓冲里没能落盘的配额。
func (s *traceSink) fail(err error) {
	s.failure = err
	buffered := s.writer.Buffered()
	s.written -= buffered
	s.tracer.quota.refund(int64(buffered))
	s.tracer.logger.Debug("udpx: trace write failed: ", err, ", stopped at ", s.written, " bytes and ", s.events, " events")
}

// exhausted 记下配额耗尽，第一次时留下一条日志。
func (s *traceSink) exhausted() {
	if s.truncated {
		return
	}
	s.truncated = true
	s.tracer.logger.Debug("udpx: trace quota exhausted in ", s.tracer.quota.dir, " after ", s.written, " bytes and ", s.events, " events")
}

// traceQuota 是目录级的 qlog 配额：同一目录里所有文件合计不超过 limit 字节。
// 目录里已有的文件也计入占用，写完的文件排进淘汰队列，配额不够时按最旧优先删除。
type traceQuota struct {
	dir   string
	limit int64

	mu        sync.Mutex
	used      int64
	evictable []traceCandidate
}

type traceCandidate struct {
	path string
	size int64
	at   time.Time
}

var traceQuotas struct {
	sync.Mutex
	dirs map[string]*traceQuota
}

// traceQuotaFor 取目录共享的配额。capacity 是该目录合计上限（MB），
// 同一目录被配置成不同上限时以最小值生效。
func traceQuotaFor(dir string, capacity int) *traceQuota {
	if capacity <= 0 {
		capacity = defaultTraceCapacity
	}
	limit := int64(capacity) << 20
	key, err := filepath.Abs(dir)
	if err != nil {
		key = dir
	}
	traceQuotas.Lock()
	defer traceQuotas.Unlock()
	if traceQuotas.dirs == nil {
		traceQuotas.dirs = make(map[string]*traceQuota)
	}
	quota, loaded := traceQuotas.dirs[key]
	if !loaded {
		quota = newTraceQuota(key, limit)
		traceQuotas.dirs[key] = quota
		return quota
	}
	quota.mu.Lock()
	if limit < quota.limit {
		quota.limit = limit
	}
	quota.mu.Unlock()
	return quota
}

// newTraceQuota 统计目录里已有的 qlog，让配额跨进程重启依然有效。
func newTraceQuota(dir string, limit int64) *traceQuota {
	quota := &traceQuota{dir: dir, limit: limit}
	matches, err := filepath.Glob(filepath.Join(dir, "*"+traceFileExt))
	if err != nil {
		return quota
	}
	for _, path := range matches {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		quota.used += info.Size()
		quota.evictable = append(quota.evictable, traceCandidate{path: path, size: info.Size(), at: info.ModTime()})
	}
	sort.Slice(quota.evictable, func(i, j int) bool {
		return quota.evictable[i].at.Before(quota.evictable[j].at)
	})
	return quota
}

// release 把写完的文件交给淘汰队列，它的字节继续占用配额。
func (q *traceQuota) release(path string, size int64) {
	q.mu.Lock()
	q.evictable = append(q.evictable, traceCandidate{path: path, size: size, at: time.Now()})
	q.mu.Unlock()
}

// reserve 申请 n 字节配额，空间不够时淘汰最旧的已写完文件。
func (q *traceQuota) reserve(n int64) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	for q.used+n > q.limit && len(q.evictable) > 0 {
		candidate := q.evictable[0]
		q.evictable = q.evictable[1:]
		err := os.Remove(candidate.path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			continue
		}
		// 文件已经不在了（被外部清掉）时同样要减掉占用，否则配额被永久缩小。
		q.used -= candidate.size
	}
	if q.used+n > q.limit {
		return false
	}
	q.used += n
	return true
}

// reserveOver 申请 n 字节配额，空间不够也照样记账：给必须写出来的收尾记录用。
func (q *traceQuota) reserveOver(n int64) {
	q.mu.Lock()
	q.used += n
	q.mu.Unlock()
}

// refund 退回预占了却没能写进文件的字节。
func (q *traceQuota) refund(n int64) {
	q.mu.Lock()
	q.used -= n
	q.mu.Unlock()
}

func (id connectionID) String() string {
	return hex.EncodeToString(id[:])
}

// traceCloseOf 把连接结束的原因归类成 qlog 的 trigger。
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

// traceFrameOf 把线上帧还原成 qlog 的 frame 对象。
func traceFrameOf(payload []byte) traceFrame {
	if len(payload) < frameHeaderLen {
		return traceFrame{FrameType: "unknown"}
	}
	frameType := payload[0]
	bodyLength := int(binary.BigEndian.Uint16(payload[1:3]))
	if bodyLength > len(payload)-frameHeaderLen {
		return traceFrame{FrameType: "unknown"}
	}
	body := payload[frameHeaderLen : frameHeaderLen+bodyLength]
	switch frameType & frameTypeMask {
	case frameTypePadding:
		return traceFrame{FrameType: "padding", Length: bodyLength}
	case frameTypePing:
		return traceFrame{FrameType: "ping"}
	case frameTypeClose:
		frame := traceFrame{FrameType: "connection_close"}
		if len(body) > 0 {
			frame.ErrorCode = int(body[0])
		}
		return frame
	case frameTypeAck:
		return traceAckFrame(body)
	case frameTypeStream:
		if len(body) < 12 {
			return traceFrame{FrameType: "stream"}
		}
		return traceFrame{
			FrameType: "stream",
			StreamID:  binary.BigEndian.Uint32(body),
			Offset:    binary.BigEndian.Uint64(body[4:]),
			Length:    len(body) - 12,
			Fin:       frameType&frameFlagFin != 0,
		}
	case frameTypeMaxData:
		if len(body) < 8 {
			return traceFrame{FrameType: "max_data"}
		}
		return traceFrame{FrameType: "max_data", Maximum: binary.BigEndian.Uint64(body)}
	case frameTypeMaxStreamData:
		if len(body) < 12 {
			return traceFrame{FrameType: "max_stream_data"}
		}
		return traceFrame{
			FrameType: "max_stream_data",
			StreamID:  binary.BigEndian.Uint32(body),
			Maximum:   binary.BigEndian.Uint64(body[4:]),
		}
	case frameTypeResetStream:
		if len(body) < 13 {
			return traceFrame{FrameType: "reset_stream"}
		}
		return traceFrame{
			FrameType: "reset_stream",
			StreamID:  binary.BigEndian.Uint32(body),
			FinalSize: binary.BigEndian.Uint64(body[4:]),
		}
	case frameTypeDatagram:
		if len(body) < 4 {
			return traceFrame{FrameType: "datagram"}
		}
		return traceFrame{FrameType: "datagram", Length: len(body) - 4}
	case frameTypeMaxStreams:
		if len(body) < 4 {
			return traceFrame{FrameType: "max_streams"}
		}
		return traceFrame{
			FrameType:  "max_streams",
			Maximum:    uint64(binary.BigEndian.Uint32(body)),
			StreamType: "bidirectional",
		}
	default:
		return traceFrame{FrameType: "unknown"}
	}
}

func traceAckFrame(body []byte) traceFrame {
	frame := traceFrame{FrameType: "ack", Length: len(body)}
	if len(body) < ackFixedLen {
		return frame
	}
	frame.AckDelay = traceMillis(time.Duration(binary.BigEndian.Uint16(body[8:])) * time.Microsecond)
	count := int(body[ackFixedLen-1])
	if count == 0 || len(body) < ackFixedLen+count*16 {
		return frame
	}
	frame.AckRanges = make([][2]uint64, 0, count)
	for index := range count {
		start := binary.BigEndian.Uint64(body[ackFixedLen+index*16:])
		end := binary.BigEndian.Uint64(body[ackFixedLen+index*16+8:])
		frame.AckRanges = append(frame.AckRanges, [2]uint64{start, end})
	}
	return frame
}
