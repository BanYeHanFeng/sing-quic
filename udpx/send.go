package udpx

import (
	"errors"
	"slices"
	"syscall"
	"time"

	"github.com/sagernet/sing-quic/udpx/internal/congestion"
	"github.com/sagernet/sing-quic/udpx/internal/udpio"
)

// stepOutcome 是一次 step 的全部产出。发送循环拿着它离开锁，写出之后再把结果交回
// refuse：batch 只在两次 step 之间被发送循环访问，锁外读到的只有这份产出。
type stepOutcome struct {
	path    *connPath
	packets []udpio.Packet
	sent    []*sentPacket
	traced  []traceSent
	wait    time.Duration
	cause   error
}

// step 一次加锁内完成：定时器、打包、算下一次唤醒。
func (c *Conn) step(now time.Time) stepOutcome {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	s := &c.send
	outcome := stepOutcome{path: c.path.Load()}
	if acknowledgement, loaded := c.takePeerAck(); loaded {
		s.handleAck(acknowledgement, now)
	}
	outcome.cause = s.runTimers(now)
	if outcome.cause == nil {
		s.batch.reset()
		s.take(now)
		outcome.sent = s.batch.sent
		outcome.packets = s.packets()
		outcome.traced = s.traceSent()
	}
	if wait := time.Until(s.nextDeadline(now)); wait > 0 {
		outcome.wait = wait
	}
	return outcome
}

func (c *Conn) sendLoop() {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		if c.repath.Swap(false) {
			c.recoverPath(c.path.Load())
		}
		outcome := c.step(time.Now())
		if len(outcome.packets) > 0 {
			c.write(outcome)
		}
		if outcome.cause != nil {
			c.close(outcome.cause, true)
			return
		}
		timer.Reset(outcome.wait)
		select {
		case <-c.sendWake:
		case <-timer.C:
		case <-c.ctx.Done():
			return
		}
	}
}

// recoverPath 请上层给一条新 socket：换好之后在途的这批包已经重新排队，
// 继续用同一条连接发送，流与通道都不用断。
// failed 是发现失效的那条路径；读循环、写批次和上层要求换路径可能同时进来，
// 只有第一个请求者真正换路径，后来者看到路径已经变了就算成功。
func (c *Conn) recoverPath(failed *connPath) bool {
	c.recoverMu.Lock()
	defer c.recoverMu.Unlock()
	if c.path.Load() != failed {
		return true
	}
	socket, remote, err := c.options.NewPath()
	if err != nil {
		c.logDebug("no new path: ", err)
		return false
	}
	if err = c.setPath(socket, remote); err != nil {
		_ = socket.Close()
		return false
	}
	return true
}

// write 发出本批包。EMSGSIZE 说明路径装不下，交给 refuse 处理；
// 其他错误里只有路径失效值得换一条路径重试，其余直接结束连接。
//
// 整批写可能只写出一部分，回队只针对失败位置之后的包；已经发出的包不再重复。
// trace 在这里按 socket 的反馈记账：写出去的才算 packet_sent，其余记丢弃，
// 否则 qlog 里会出现从未离开本机的包，事后排查会被带偏。
func (c *Conn) write(outcome stepOutcome) {
	if c.ctx.Err() != nil {
		return
	}
	c.pathMu.Lock()
	// 路径变了就丢掉按旧路径打好的批：这些帧已经由 resetPath 放回队列。
	if c.path.Load() != outcome.path {
		c.pathMu.Unlock()
		return
	}
	written, err := outcome.path.io.WritePackets(outcome.packets)
	c.pathMu.Unlock()
	c.traceBatch(outcome.traced, written, err)
	if err == nil {
		return
	}
	if !isMessageTooLong(err) {
		if c.options.NewPath != nil && isPathFailure(err) {
			c.logDebug("path failed: ", err)
			if c.recoverPath(outcome.path) {
				return
			}
		}
		c.close(err, false)
		return
	}
	c.refuse(outcome.sent, written, err)
}

// refuse 处理 socket 拒收：探测包被拒说明这个候选太大，候选作废；否则整体下调 MTU。
// 两种情况下没写出去的帧都放回重传队列。
func (c *Conn) refuse(sent []*sentPacket, written int, cause error) {
	if written >= len(sent) {
		c.close(cause, false)
		return
	}
	failed := sent[written:]
	c.sendMu.Lock()
	s := &c.send
	refused, candidate := s.mtu.size, s.mtu.candidate
	probeRefused := s.mtu.active && slices.ContainsFunc(failed, func(packet *sentPacket) bool {
		return packet.packetNumber == s.mtu.packet
	})
	if probeRefused {
		s.mtu.dropCandidate()
		if s.mtu.exhausted() {
			s.rememberMTU()
		}
	} else if !s.stepDown() {
		c.sendMu.Unlock()
		c.logDebug("mtu ", refused, " refused by the socket and no candidate is left")
		c.close(cause, false)
		return
	}
	next := s.mtu.size
	for _, packet := range failed {
		// 帧表已经空了的包由确认、丢包或换路径处理过，不再回队一次。
		frames := packet.takeFrames()
		if frames == nil {
			continue
		}
		s.inFlight.remove(packet)
		s.requeueFrames(frames)
	}
	c.sendMu.Unlock()
	if probeRefused {
		c.logDebug("mtu ", candidate, " too large for the path")
		c.tracer.record("udpx:mtu_probe", traceMTUProbe{Candidate: candidate})
	} else {
		c.logDebug("mtu ", refused, " refused by the socket, mtu now ", next)
		c.tracer.record("udpx:mtu_probe", traceMTUProbe{Candidate: refused})
		c.tracer.record("recovery:mtu_updated", traceMTU{MTU: next})
	}
	c.wake()
}

// traceFrames 在打包时取帧信息：帧缓冲在写出前后就可能被确认回收，事后读会读到别人的数据。
func (s *sender) traceFrames(frames []outFrame) []traceFrame {
	if !s.conn.tracer.enabled {
		return nil
	}
	traced := make([]traceFrame, len(frames))
	for index := range frames {
		traced[index] = traceFrameOf(frames[index].payload)
	}
	return traced
}

type traceSent struct {
	frames       []traceFrame
	packetNumber uint64
	size         int
}

func (s *sender) traceSent() []traceSent {
	if !s.conn.tracer.enabled {
		return nil
	}
	traced := make([]traceSent, len(s.batch.sent))
	for index, sent := range s.batch.sent {
		traced[index] = traceSent{frames: sent.traced, packetNumber: sent.packetNumber, size: sent.size}
	}
	return traced
}

// traceBatch 记录本批的结局：written 之前的包进了 socket，之后的留在本机。
func (c *Conn) traceBatch(traced []traceSent, written int, cause error) {
	if !c.tracer.enabled {
		return
	}
	trigger := ""
	if cause != nil {
		trigger = "write_failed"
		if isMessageTooLong(cause) {
			trigger = "message_too_long"
		}
	}
	for index, sent := range traced {
		header := tracePacketHeader{PacketType: "1RTT", PacketNumber: sent.packetNumber}
		raw := tracePacketRaw{Length: sent.size}
		if trigger == "" || index < written {
			c.tracer.record("transport:packet_sent", tracePacket{Header: header, Raw: raw, Frames: sent.frames})
			continue
		}
		c.tracer.record("transport:packet_dropped", tracePacketDropped{Header: header, Raw: raw, Trigger: trigger})
	}
}

func isMessageTooLong(err error) bool {
	return errors.Is(err, syscall.EMSGSIZE)
}

// queueFrame 入队一个需要对端确认的帧。
func (c *Conn) queueFrame(frame outFrame) {
	c.sendMu.Lock()
	c.send.queue(frame)
	c.sendMu.Unlock()
	c.wake()
}

// queueControl 入队一个需要对端确认的控制帧（流控、RESET_STREAM）。
func (c *Conn) queueControl(payload []byte) {
	c.queueFrame(outFrame{payload: payload})
}

// take 把尽可能多的帧打成包。ACK 与 MTU 探测不受窗口和 pacing 约束，其余两者都要看。
func (s *sender) take(now time.Time) {
	paced := s.cc.PacingWait(now) <= 0
	for len(s.batch.sent) < maxSendBatch {
		frames := s.takeFrames(now, paced)
		if frames == nil {
			break
		}
		// 帧已经从队列里取走：队列空说明这一包之后没有数据撑着，
		// 它的采样反映不了链路容量，标成 app-limited。
		if !s.queued() {
			s.cc.OnAppLimited()
		}
		s.packPacket(now, frames)
	}
	if s.probeReady() && len(s.batch.sent) < maxSendBatch {
		s.cc.OnAppLimited()
		s.packProbe(now)
	}
}

// takeFrames 按优先级取下一包的帧：到期的 ACK 先占位，然后依次是探测重传、
// 丢包重传、新数据。ACK 与数据同包发出：单独成包的 ACK 每帧都要多付一个包头与校验标签。
func (s *sender) takeFrames(now time.Time, paced bool) []outFrame {
	var frames []outFrame
	room := s.payloadSize()
	if ack := s.conn.takeAck(now, s.ackRangeLifetime()); ack != nil {
		frames = append(frames, outFrame{payload: ack})
		room -= len(ack)
	}
	if !paced || !s.pending() {
		return frames
	}
	switch {
	case len(s.probe) > 0:
		return append(frames, s.takeFrom(&s.probe, room)...)
	case len(s.retransmit) > 0:
		return append(frames, s.takeFrom(&s.retransmit, room)...)
	default:
		return append(frames, s.takeFrom(&s.fresh, room)...)
	}
}

// takeFrom 按给定的余量从队首取一包帧：流帧装不下就切开，数据报按当前大小分片。
func (s *sender) takeFrom(queue *[]outFrame, room int) []outFrame {
	var frames []outFrame
	for len(*queue) > 0 {
		frame := (*queue)[0]
		if frame.message != nil {
			fragmentLen := frame.message.prepare(s.payloadSize())
			size := frame.message.nextSize(fragmentLen)
			if size > room {
				break
			}
			frame.payload = frame.message.fragment(fragmentLen)
			frames = append(frames, frame)
			room -= size
			if int(frame.message.next) < int(frame.message.total) {
				// 剩下的分片留在队首，下一个包接着切。
				break
			}
			frame.message.queued = false
		} else if len(frame.payload) > room {
			if len(frames) > 0 || room <= streamHeaderLen {
				break
			}
			if frame.stream == nil {
				// 控制帧按定义装得下；真出现装不下的只能丢弃，免得它卡死整个发送队列。
				*queue = (*queue)[1:]
				s.conn.logDebug("dropped a frame of ", len(frame.payload), " bytes that does not fit in ", room)
				continue
			}
			frames = append(frames, s.splitHead(queue, room))
			break
		} else {
			frames = append(frames, frame)
			room -= len(frame.payload)
		}
		(*queue)[0] = outFrame{}
		*queue = (*queue)[1:]
	}
	if len(*queue) == 0 {
		*queue = nil
	}
	return frames
}

// probeReady 说明可以发一个 MTU 探测包：没有在途的探测，还有更大的候选。
func (s *sender) probeReady() bool {
	_, loaded := s.mtu.next(s.mtu.size)
	return !s.mtu.active && loaded
}

// packProbe 生成并发出一个独占一包的 MTU 探测：PING 加填充到候选尺寸。
func (s *sender) packProbe(now time.Time) {
	candidate, _ := s.mtu.next(s.mtu.size)
	payloadLen := candidate - headerLen - tagLen
	probe := appendPaddingFrame(appendPingFrame(nil), payloadLen-frameHeaderLen-len(appendPingFrame(nil)))
	packetNumber := s.packPacket(now, []outFrame{{payload: probe}})
	s.mtu.start(candidate, packetNumber, now, s.mtuProbeTimeout())
}

// mtuProbeTimeout 是一次探测等多久：两个 PTO 覆盖探测包与它引起的确认各丢一次的代价，
// 比固定的一秒在高延迟链路上更可靠，在低延迟链路上更快。
func (s *sender) mtuProbeTimeout() time.Duration {
	return max(mtuProbeFloor, 2*s.rtt.pto())
}

func (s *sender) packPacket(now time.Time, frames []outFrame) uint64 {
	payloadLen := 0
	ackEliciting := false
	for index := range frames {
		payloadLen += len(frames[index].payload)
		ackEliciting = ackEliciting || frameSpecs[frames[index].payload[0]&frameTypeMask].ackEliciting
	}
	length := headerLen + payloadLen + tagLen
	packetNumber := s.sendPacket
	s.sendPacket++
	start := len(s.batch.buffer)
	s.batch.buffer = slices.Grow(s.batch.buffer, length)[:start+length]
	packet := s.batch.buffer[start:]
	header{ConnectionID: s.conn.peerID, Type: packetTypeData, PacketNumber: packetNumber}.appendTo(packet[:0])
	offset := headerLen
	for index := range frames {
		copy(packet[offset:], frames[index].payload)
		offset += len(frames[index].payload)
	}
	s.conn.sendCipher.seal(packet, headerLen, packetNumber)
	sent := &sentPacket{
		sentAt:       now,
		frames:       frames,
		traced:       s.traceFrames(frames),
		data:         packet,
		size:         length,
		packetNumber: packetNumber,
	}
	s.batch.sent = append(s.batch.sent, sent)
	if !ackEliciting {
		// 不需要对端确认的包不进在途表，帧用完即还。
		releaseFrames(sent.takeFrames())
		return packetNumber
	}
	s.lastSentAt = now
	priorInFlight := s.inFlight.bytes
	s.inFlight.append(sent)
	sent.sendState = s.cc.OnPacketSent(now, priorInFlight, congestion.PacketNumber(packetNumber), congestion.ByteCount(length))
	return packetNumber
}

// packets 把本批已打好的包交给发送循环。
func (s *sender) packets() []udpio.Packet {
	s.batch.packets = s.batch.packets[:0]
	remote := s.conn.path.Load().remote
	for _, sent := range s.batch.sent {
		s.batch.packets = append(s.batch.packets, udpio.Packet{Data: sent.data, Addr: remote})
	}
	return s.batch.packets
}
