package udpx

import (
	"encoding/binary"
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing-quic/udpx/internal/congestion"
)

const maxProbeBackoff = 5

const frameBufferSize = maxPacketSize

var frameBufferPool = sync.Pool{
	New: func() any {
		buffer := make([]byte, frameBufferSize)
		return &buffer
	},
}

// outFrame 是排队或已在途的一帧。payload 的所有权跟着帧走：排队时归队列，打包后归包，
// 确认或丢弃时由 release 归还缓冲池。
type outFrame struct {
	payload []byte

	buffer *[]byte

	stream *Stream

	message *datagramMessage
}

func (f *outFrame) release() {
	if f.buffer == nil {
		return
	}
	buffer := (*f.buffer)[:frameBufferSize]
	frameBufferPool.Put(&buffer)
	f.buffer = nil
}

func releaseFrames(frames []outFrame) {
	for index := range frames {
		frames[index].release()
	}
}

func newStreamFrame(stream *Stream, offset uint64, fin bool, data []byte) outFrame {
	buffer := frameBufferPool.Get().(*[]byte)
	payload := appendStreamHeader((*buffer)[:0], stream.id, offset, fin, len(data))
	payload = append(payload, data...)
	return outFrame{
		payload: payload,
		buffer:  buffer,
		stream:  stream,
	}
}

// sender 的全部字段由 conn.sendMu 保护。
//
// 三条队列就是优先级：probe 与 retransmit 绕过拥塞窗口，fresh 受它约束。
// ACK 与 MTU 探测不进队列，打包时按需生成。
type sender struct {
	conn *Conn

	probe      []outFrame // PTO 探测重传：比其它重传先发
	retransmit []outFrame // 丢包重传、换路径与写失败回队的帧
	fresh      []outFrame // 新数据与流控帧

	inFlight inFlight
	batch    batch

	// 连接级已用额度；对端给的额度在 Conn.sendLimit 里
	sendUsed uint64

	rtt rttEstimator
	cc  congestion.Controller

	ccMode string

	sendPacket uint64
	probes     int
	probeSince time.Time
	lastSentAt time.Time

	// 乱序阈值跟着路径上观察到的虚假丢包翻倍：spurious 记着最近判丢的包号，
	// 它们之后又被确认就说明判丢是乱序造成的。
	reorderShift uint8
	spurious     [spuriousWindow]uint64
	spuriousLen  int
	spuriousNext int

	idleAt      time.Time
	keepAliveAt time.Time

	mtu             mtuState
	datagramMessage uint32
}

func (s *sender) init(conn *Conn, mtu int) {
	s.conn = conn
	remembered, rememberedValid := s.loadMTU(conn.RemoteAddr())
	s.mtu.init(mtu, conn.options.MTU, conn.RemoteAddr(), remembered, rememberedValid)
	s.batch = newBatch()
	s.cc = newCongestionController()
	s.cc.SetMinRTTProvider(&s.rtt)
}

// resetPath 换路径后重来：在途的可靠帧重新排队，拥塞窗口、RTT 与 MTU 阶梯都按新路径算。
// 在途的数据报不重发：它们可能已经到了对端，重发只会让上层收到重复的包；
// 队列里发了一半的数据报从头再切一遍。
// 调用方持有 sendMu，并先更新对端地址，MTU 记忆才能记到新路径上。
func (s *sender) resetPath(remote net.Addr) {
	for _, packet := range s.inFlight.clear() {
		for _, frame := range packet.takeFrames() {
			if frame.message == nil && frameSpecs[frame.payload[0]&frameTypeMask].retransmittable {
				s.retransmit = append(s.retransmit, frame)
			} else {
				frame.release()
			}
		}
	}
	for _, queue := range [][]outFrame{s.probe, s.retransmit, s.fresh} {
		for _, frame := range queue {
			if frame.message != nil {
				frame.message.next = 0
			}
		}
	}
	s.probes = 0
	s.probeSince = time.Time{}
	s.reorderShift = 0
	s.spuriousLen = 0
	s.spuriousNext = 0
	// 新路径的 MTU 与旧路径无关：记忆值来自旧路径，这里从头探测。
	s.mtu = mtuState{}
	s.mtu.init(initialMTU(s.conn.options.MTU), s.conn.options.MTU, remote, 0, false)
	s.rtt = rttEstimator{}
	s.conn.smoothedRTT.Store(0)
	s.cc = newCongestionController()
	s.cc.SetMinRTTProvider(&s.rtt)
	s.lastSentAt = time.Time{}
	s.keepAliveAt = time.Time{}
	s.conn.lastHeard.Store(int64(time.Since(s.conn.epoch)))
}

func (s *sender) payloadSize() int {
	return s.mtu.size - headerLen - tagLen
}

// queue 入队一个需要对端确认的新帧；连接已经结束时不收。
func (s *sender) queue(frame outFrame) {
	if s.conn.ctx.Err() != nil {
		frame.release()
		return
	}
	s.fresh = append(s.fresh, frame)
}

// requeueFrames 把 socket 拒收的帧放回重传队列：这些包没有离开本机，重发不会重复。
func (s *sender) requeueFrames(frames []outFrame) {
	for index := range frames {
		frame := frames[index]
		switch {
		case frame.message != nil:
			requeueMessage(frame.message, &s.retransmit)
		case frameSpecs[frame.payload[0]&frameTypeMask].retransmittable:
			s.retransmit = append(s.retransmit, frame)
		default:
			frame.release()
		}
	}
}

// discard 丢弃排队与在途的帧。
func (s *sender) discard() {
	releaseFrames(s.probe)
	s.probe = nil
	releaseFrames(s.retransmit)
	s.retransmit = nil
	releaseFrames(s.fresh)
	s.fresh = nil
	for _, packet := range s.inFlight.clear() {
		releaseFrames(packet.takeFrames())
	}
}

func (s *sender) queued() bool {
	return len(s.probe) > 0 || len(s.retransmit) > 0 || len(s.fresh) > 0
}

// pending 有帧可以发，此时只差 pacing。
func (s *sender) pending() bool {
	if len(s.probe) > 0 || len(s.retransmit) > 0 {
		return true
	}
	return len(s.fresh) > 0 && s.cc.CanSend(s.inFlight.bytes)
}

func (s *sender) runTimers(now time.Time) error {
	c := s.conn
	activeStreams := c.activeStreams()
	s.idleAt = c.heardAt().Add(c.options.IdleTimeout)
	if !now.Before(s.idleAt) {
		if activeStreams == 0 {
			return ErrIdleTimeout
		}
		c.lastHeard.Store(int64(now.Sub(c.epoch)))
		s.idleAt = now.Add(c.options.IdleTimeout)
	}
	s.cc.OnTimePassed(now)
	if c.tracer.enabled {
		s.recordCongestionState(s.cc.State().Mode)
	}
	if s.mtu.active && !now.Before(s.mtu.deadline) {
		candidate, packetNumber := s.mtu.candidate, s.mtu.packet
		s.mtu.dropCandidate()
		s.dropProbe(packetNumber)
		c.logDebug("mtu probe of ", candidate, " unanswered, mtu stays ", s.mtu.size)
		c.tracer.record("udpx:mtu_probe", traceMTUProbe{Candidate: candidate})
		if s.mtu.exhausted() {
			s.rememberMTU()
		}
	}
	keepAlive := c.options.KeepAlivePeriod
	if keepAlive <= 0 && activeStreams > 0 {
		keepAlive = c.options.IdleTimeout / 2
	}
	if keepAlive > 0 {
		if s.keepAliveAt.IsZero() {
			s.keepAliveAt = now.Add(keepAlive)
		} else if !now.Before(s.keepAliveAt) {
			// 在途还有包时不再补 PING：让 PTO 去发现对端已经不在了。
			if s.inFlight.len() == 0 && !s.queued() {
				s.queue(outFrame{payload: appendPingFrame(nil)})
			}
			s.keepAliveAt = now.Add(keepAlive)
		}
	} else {
		s.keepAliveAt = time.Time{}
	}
	if s.inFlight.len() > 0 && !now.Before(s.ptoDeadline()) {
		if cause := s.probeOldest(now); cause != nil {
			return cause
		}
	}
	return nil
}

func (s *sender) dropProbe(packetNumber uint64) {
	for _, packet := range s.inFlight.packets {
		if packet.packetNumber != packetNumber {
			continue
		}
		s.inFlight.remove(packet)
		releaseFrames(packet.takeFrames())
		return
	}
}

// probeOldest 在 PTO 到期时把最老的在途包重发一遍；连续探测都得不到应答就算对端消失。
func (s *sender) probeOldest(now time.Time) error {
	oldest := s.inFlight.oldest()
	if oldest == nil {
		return nil
	}
	s.probes++
	if s.probes == 1 {
		s.probeSince = now
	}
	if silence := s.probeSilence(); now.Sub(s.probeSince) >= silence {
		s.conn.logDebug("probe ", oldest.packetNumber, " unanswered for ", silence, ", closing")
		return ErrProbeTimeout
	}
	s.conn.tracer.record("recovery:packet_lost", tracePacketLost{
		Header:  tracePacketHeader{PacketType: "1RTT", PacketNumber: oldest.packetNumber},
		Trigger: "pto_expired",
	})
	s.inFlight.remove(oldest)
	for _, frame := range oldest.takeFrames() {
		if frameSpecs[frame.payload[0]&frameTypeMask].retransmittable {
			s.probe = append(s.probe, frame)
		} else {
			frame.release()
		}
	}
	if len(s.probe) == 0 {
		s.probe = append(s.probe, outFrame{payload: appendPingFrame(nil)})
	}
	return nil
}

// probeSilence 用空闲超时决定多长的静默算对端消失。
// 两个定时器描述的是同一件事，分开取值只会让配置的 idle_timeout 看起来没生效。
func (s *sender) probeSilence() time.Duration {
	return s.conn.options.IdleTimeout
}

func (s *sender) ptoDeadline() time.Time {
	if s.inFlight.len() == 0 {
		return time.Time{}
	}
	base := s.lastSentAt
	if base.IsZero() {
		base = s.inFlight.oldest().sentAt
	}
	deadline := base.Add(s.rtt.pto() << min(s.probes, maxProbeBackoff))
	if s.probes > 0 {
		// 探测重发会刷新 lastSentAt，退避只能拉长重发间隔，静默上限必须准时到期。
		limit := s.probeSince.Add(s.probeSilence())
		if limit.Before(deadline) {
			deadline = limit
		}
	}
	return deadline
}

// ackRangeLifetime 让确认区间至少活过发送方判定丢包的时间尺度：低于 3 个 PTO
// 的区间仍可能对应对端的在途包，过早遗忘会让它多一次无谓的重传。
// 固定的一秒下限会让低延迟链路的每一帧 ACK 都拖着十几个永远填不上的洞，
// 而 PTO 已经跟着 RTT 走，足够覆盖对端按时间阈值判丢所需的量级。
// 突发延迟把判丢阈值拉长时按 lossDelay 兜底，避免区间比对端的重传更早消失。
func (s *sender) ackRangeLifetime() time.Duration {
	return max(3*s.rtt.pto(), lossDelay(s.rtt))
}

// nextDeadline 下一次需要醒来的时刻：定时器，加上“现在就能发”时的 pacing 等待。
func (s *sender) nextDeadline(now time.Time) time.Time {
	deadline := s.idleAt
	consider := func(at time.Time) {
		if at.IsZero() {
			return
		}
		if deadline.IsZero() || at.Before(deadline) {
			deadline = at
		}
	}
	consider(s.conn.ackDeadline())
	consider(s.keepAliveAt)
	if s.mtu.active {
		consider(s.mtu.deadline)
	}
	if s.inFlight.len() > 0 {
		consider(s.ptoDeadline())
	}
	if s.pending() {
		if wait := s.cc.PacingWait(now); wait > 0 {
			consider(now.Add(wait))
		} else {
			consider(now)
		}
	}
	if s.probeReady() {
		consider(now)
	}
	return deadline
}

func (s *sender) stepDown() bool {
	next, loaded := s.mtu.nextBelow(s.mtu.size)
	if !loaded {
		return false
	}
	s.mtu.size = next
	s.rememberMTU()
	return true
}

// loadMTU 取上一条会话给这个对端留下的可用 MTU，第二个值说明记忆是否还在有效期内。
func (s *sender) loadMTU(remote net.Addr) (int, bool) {
	if s.conn.options.MTUCache == nil {
		return 0, false
	}
	return s.conn.options.MTUCache.load(remote)
}

// rememberMTU 记下这条路径的结论：探测被确认、socket 拒收都是硬证据，
// 阶梯走完也没探上去同样是结论。记忆有 TTL，一次偶然的丢包不会把路径永久锁在小包上。
func (s *sender) rememberMTU() {
	if cache := s.conn.options.MTUCache; cache != nil {
		cache.store(s.conn.path.Load().remote, s.mtu.size)
	}
}

// splitHead 把队首放不下的流帧切成两半：前一半交给调用方装进这个包，
// 后一半改写偏移后留在队首。队列长度不变，不需要在中间插入。
func (s *sender) splitHead(queue *[]outFrame, maxPayload int) outFrame {
	head := (*queue)[0]
	offset := binary.BigEndian.Uint64(head.payload[7:])
	fin := head.payload[0]&frameFlagFin != 0
	data := head.payload[streamHeaderLen:]
	firstLen := maxPayload - streamHeaderLen
	first := newStreamFrame(head.stream, offset, false, data[:firstLen])
	second := newStreamFrame(head.stream, offset+uint64(firstLen), fin, data[firstLen:])
	head.release()
	(*queue)[0] = second
	return first
}
