package udpx

import (
	"errors"
	"slices"
	"syscall"
	"time"

	"github.com/sagernet/sing-quic/udpx/internal/congestion"
	"github.com/sagernet/sing-quic/udpx/internal/udpio"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	maxSendBatch = 16

	batchRoom = maxSendBatch * maxPacketSize
)

type stepOutcome struct {
	path    *connPath
	packets []udpio.Packet
	sent    []*sentPacket
	traced  []traceSent
	wait    time.Duration
	cause   error
}

func (c *Conn) step(now time.Time) stepOutcome {
	c.send.mu.Lock()
	defer c.send.mu.Unlock()
	s := &c.send
	outcome := stepOutcome{path: c.path.current.Load()}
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
		if c.path.repath.Swap(false) {
			c.recoverPath(c.path.current.Load())
		}
		outcome := c.step(time.Now())
		if len(outcome.packets) > 0 {
			c.write(outcome)
		}
		if outcome.cause != nil {
			if errors.Is(outcome.cause, ErrProbeTimeout) && c.recoverSilentPath() {
				continue
			}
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

func (c *Conn) recoverPath(failed *connPath) bool {
	c.path.recoverMu.Lock()
	defer c.path.recoverMu.Unlock()
	if c.path.current.Load() != failed {
		return true
	}
	if c.ctx.Err() != nil {
		return false
	}
	socket, remote, err := c.deps.NewPath()
	if err != nil {
		if !E.IsCanceled(err) {
			c.logDebug("no new path: ", err)
		}
		return false
	}
	if err = c.setPath(socket, remote); err != nil {
		_ = socket.Close()
		return false
	}
	return true
}

func (c *Conn) recoverFailedPath(failed *connPath) bool {
	if !c.recoverPath(failed) {
		return false
	}
	c.path.recoveredAt.Store(time.Now().UnixNano())
	return true
}

func (c *Conn) recoverSilentPath() bool {
	if c.deps.NewPath == nil || c.path.recovered.Load() {
		return false
	}
	c.logDebug("the path stopped answering, trying a new one")
	if !c.recoverFailedPath(c.path.current.Load()) {
		return false
	}
	c.path.recovered.Store(true)
	return true
}

func (c *Conn) write(outcome stepOutcome) {
	if c.ctx.Err() != nil {
		return
	}
	c.path.mu.Lock()
	if c.path.current.Load() != outcome.path {
		c.path.mu.Unlock()
		return
	}
	written, err := outcome.path.io.WritePackets(outcome.packets)
	c.path.mu.Unlock()
	c.traceBatch(outcome.traced, written, err)
	if err == nil {
		return
	}
	if !isMessageTooLong(err) {
		if c.deps.NewPath != nil && isPathFailure(err) {
			c.logDebug("path failed: ", err)
			if c.recoverFailedPath(outcome.path) {
				return
			}
		}
		c.close(err, false)
		return
	}
	c.refuse(outcome.sent, written, err)
}

func (c *Conn) refuse(sent []*sentPacket, written int, cause error) {
	if written >= len(sent) {
		c.close(cause, false)
		return
	}
	failed := sent[written:]
	c.send.mu.Lock()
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
		c.send.mu.Unlock()
		c.logDebug("mtu ", refused, " refused by the socket and no candidate is left")
		c.close(cause, false)
		return
	}
	next := s.mtu.size
	for _, packet := range failed {
		frames := packet.takeFrames()
		if frames == nil {
			continue
		}
		s.inFlight.remove(packet)
		s.requeueFrames(frames)
	}
	c.send.mu.Unlock()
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

type batch struct {
	buffer  []byte
	packets []udpio.Packet
	sent    []*sentPacket
}

func newBatch() batch {
	return batch{buffer: make([]byte, 0, batchRoom)}
}

func (b *batch) reset() {
	for index := range b.sent {
		b.sent[index] = nil
	}
	b.sent = b.sent[:0]
	b.packets = b.packets[:0]
	b.buffer = b.buffer[:0]
}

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

func (c *Conn) queueFrame(frame outFrame) {
	c.send.mu.Lock()
	c.send.queue(frame)
	c.send.mu.Unlock()
	c.wake()
}

func (c *Conn) queueControl(payload []byte) {
	c.queueFrame(outFrame{payload: payload})
}

func (s *sender) take(now time.Time) {
	paced := s.cc.PacingWait(now) <= 0
	for len(s.batch.sent) < maxSendBatch {
		frames := s.takeFrames(now, paced)
		if frames == nil {
			break
		}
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
				break
			}
			frame.message.queued = false
		} else if len(frame.payload) > room {
			if len(frames) > 0 || room <= streamHeaderLen {
				break
			}
			if frame.stream == nil {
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

func (s *sender) probeReady() bool {
	_, loaded := s.mtu.next(s.mtu.size)
	return !s.mtu.active && loaded
}

func (s *sender) packProbe(now time.Time) {
	candidate, _ := s.mtu.next(s.mtu.size)
	payloadLen := candidate - headerLen - tagLen
	probe := appendPaddingFrame(appendPingFrame(nil), payloadLen-frameHeaderLen-len(appendPingFrame(nil)))
	packetNumber := s.packPacket(now, []outFrame{{payload: probe}})
	s.mtu.start(candidate, packetNumber, now, s.mtuProbeTimeout())
}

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
		releaseFrames(sent.takeFrames())
		return packetNumber
	}
	s.lastSentAt = now
	priorInFlight := s.inFlight.bytes
	s.inFlight.append(sent)
	sent.sendState = s.cc.OnPacketSent(now, priorInFlight, congestion.PacketNumber(packetNumber), congestion.ByteCount(length))
	return packetNumber
}

func (s *sender) packets() []udpio.Packet {
	s.batch.packets = s.batch.packets[:0]
	remote := s.conn.path.current.Load().remote
	for _, sent := range s.batch.sent {
		s.batch.packets = append(s.batch.packets, udpio.Packet{Data: sent.data, Addr: remote})
	}
	return s.batch.packets
}
