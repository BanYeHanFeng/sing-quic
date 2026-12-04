package udpx

import (
	"encoding/binary"
	"net"
	"time"
)

// frameHandlers 按帧类型分派收包处理；没有处理函数的就是未知帧。
// 帧的传输特征在 frame.go 的 frameTraitsOf 里，两张表都只按帧类型索引。
var frameHandlers = [frameTypeMask + 1]func(*Conn, byte, []byte, time.Time) error{
	frameTypePadding:       (*Conn).ignoreFrame,
	frameTypePing:          (*Conn).ignoreFrame,
	frameTypeClose:         (*Conn).handleClose,
	frameTypeAck:           (*Conn).handleAck,
	frameTypeStream:        (*Conn).handleStreamFrame,
	frameTypeMaxData:       (*Conn).handleMaxData,
	frameTypeMaxStreamData: (*Conn).handleMaxStreamData,
	frameTypeResetStream:   (*Conn).handleResetStream,
	frameTypeDatagram:      (*Conn).handleDatagram,
	frameTypeMaxStreams:    (*Conn).handleMaxStreams,
}

// receiver 是接收侧的全部状态：连接级接收额度与 ACK 调度。
// 收包循环、读侧归还额度与发送循环取 ACK 都在 conn.rxMu 下访问它，发送锁不参与。
type receiver struct {
	window receiveWindow
	ack    ackScheduler
	ackAt  time.Time // 下一次该发 ACK 的时刻，零值表示没有待发的 ACK
}

// rxPacket 记下一个收到的包：刷新对端静默计时，按需安排 ACK 并唤醒发送循环。
func (c *Conn) rxPacket(packetNumber uint64, ackEliciting bool, now time.Time) {
	c.lastHeard.Store(int64(now.Sub(c.epoch)))
	if !ackEliciting {
		return
	}
	c.rxMu.Lock()
	if c.rx.ack.received(packetNumber, now) {
		c.rx.ackAt = now
	} else if c.rx.ackAt.IsZero() {
		c.rx.ackAt = now.Add(c.ackDelay())
	}
	c.rxMu.Unlock()
	c.wake()
}

// takeAck 在 ACK 到期时把它打成一个帧，nil 表示现在不用发。
func (c *Conn) takeAck(now time.Time, lifetime time.Duration) []byte {
	c.rxMu.Lock()
	defer c.rxMu.Unlock()
	if c.rx.ackAt.IsZero() || now.Before(c.rx.ackAt) {
		return nil
	}
	c.rx.ackAt = time.Time{}
	return c.rx.ack.pack(now, lifetime)
}

func (c *Conn) ackDeadline() time.Time {
	c.rxMu.Lock()
	defer c.rxMu.Unlock()
	return c.rx.ackAt
}

// ackDelay 是延迟 ACK 的等待：跟着 RTT 走，但不超过 maxAckDelay。
func (c *Conn) ackDelay() time.Duration {
	smoothed := time.Duration(c.smoothedRTT.Load())
	if smoothed <= 0 {
		return maxAckDelay
	}
	return min(maxAckDelay, max(minAckDelay, smoothed/8))
}

func (c *Conn) handlePacket(packet []byte, packetHeader header, source net.Addr) error {
	if packetHeader.ConnectionID != c.localID {
		c.tracer.record("transport:packet_dropped", tracePacketDropped{
			Header:  tracePacketHeader{PacketType: "1RTT", PacketNumber: packetHeader.PacketNumber},
			Raw:     tracePacketRaw{Length: len(packet)},
			Trigger: "unknown_connection_id",
		})
		return errAuthentication
	}
	payload, err := c.recvCipher.open(packet, packetHeader)
	if err != nil {
		c.tracer.record("transport:packet_dropped", tracePacketDropped{
			Header:  tracePacketHeader{PacketType: "1RTT", PacketNumber: packetHeader.PacketNumber},
			Raw:     tracePacketRaw{Length: len(packet)},
			Trigger: "authentication_failed",
		})
		return err
	}
	if !sameAddr(c.path.Load().remote, source) {
		_ = c.setPath(nil, source)
	}
	err = c.handlePayload(packetHeader.PacketNumber, payload, len(packet), time.Now())
	if err != nil {
		c.close(err, true)
	}
	return err
}

func (c *Conn) recordPacketReceived(packetNumber uint64, packetSize int, frames []traceFrame) {
	if !c.tracer.enabled {
		return
	}
	c.tracer.record("transport:packet_received", tracePacket{
		Header: tracePacketHeader{PacketType: "1RTT", PacketNumber: packetNumber},
		Raw:    tracePacketRaw{Length: packetSize},
		Frames: frames,
	})
}

// handlePayload 按 frameSpecs 分派一个包里的全部帧。连接在处理中结束就停下：
// CLOSE 之后或者出错的包不该再建流。
func (c *Conn) handlePayload(packetNumber uint64, payload []byte, packetSize int, now time.Time) error {
	var frames []traceFrame
	ackEliciting := false
	for len(payload) > 0 {
		if len(payload) < frameHeaderLen {
			c.recordPacketReceived(packetNumber, packetSize, frames)
			return errShortFrame
		}
		frameType := payload[0]
		length := int(binary.BigEndian.Uint16(payload[1:3]))
		if len(payload) < frameHeaderLen+length {
			c.recordPacketReceived(packetNumber, packetSize, frames)
			return errShortFrame
		}
		frame := payload[:frameHeaderLen+length]
		body := frame[frameHeaderLen:]
		payload = payload[frameHeaderLen+length:]
		handle := frameHandlers[frameType&frameTypeMask]
		if handle == nil {
			c.recordPacketReceived(packetNumber, packetSize, frames)
			return errUnknownFrame
		}
		if c.tracer.enabled {
			frames = append(frames, traceFrameOf(frame))
		}
		ackEliciting = ackEliciting || frameTraitsOf[frameType&frameTypeMask].ackEliciting
		err := handle(c, frameType, body, now)
		if err != nil || c.ctx.Err() != nil {
			c.recordPacketReceived(packetNumber, packetSize, frames)
			return err
		}
	}
	c.recordPacketReceived(packetNumber, packetSize, frames)
	c.rxPacket(packetNumber, ackEliciting, now)
	return nil
}

func (c *Conn) ignoreFrame(byte, []byte, time.Time) error { return nil }

func (c *Conn) handleClose(_ byte, body []byte, _ time.Time) error {
	code := closeCodeNormal
	if len(body) > 0 {
		code = closeCode(body[0])
	}
	c.closedByPeer.Store(true)
	c.close(code.err(), false)
	return nil
}

func (c *Conn) handleAck(_ byte, body []byte, now time.Time) error {
	acknowledgement, err := parseAckFrame(body)
	if err != nil {
		return err
	}
	c.sendMu.Lock()
	c.send.handleAck(acknowledgement, now)
	c.sendMu.Unlock()
	c.wake()
	return nil
}

func (c *Conn) handleMaxData(_ byte, body []byte, _ time.Time) error {
	if len(body) < 8 {
		return errShortFrame
	}
	limit := binary.BigEndian.Uint64(body)
	c.sendMu.Lock()
	moved := c.send.sendLimit < limit
	if moved {
		c.send.sendLimit = limit
	}
	c.sendMu.Unlock()
	if moved {
		c.notifyStreams()
	}
	return nil
}

func (c *Conn) handleMaxStreamData(_ byte, body []byte, _ time.Time) error {
	if len(body) < 12 {
		return errShortFrame
	}
	streamID := binary.BigEndian.Uint32(body)
	stream := c.stream(streamID)
	if stream == nil {
		return nil
	}
	stream.giveSendCredit(binary.BigEndian.Uint64(body[4:]))
	return nil
}

func (c *Conn) handleMaxStreams(_ byte, body []byte, _ time.Time) error {
	if len(body) < 4 {
		return errShortFrame
	}
	limit := binary.BigEndian.Uint32(body)
	c.streamsMu.Lock()
	if limit <= c.outbound.credit {
		c.streamsMu.Unlock()
		return nil
	}
	c.outbound.credit = limit
	close(c.outbound.creditWait)
	c.outbound.creditWait = make(chan struct{})
	c.streamsMu.Unlock()
	return nil
}

func (c *Conn) handleStreamFrame(frameType byte, body []byte, _ time.Time) error {
	if len(body) < 12 {
		return errShortFrame
	}
	data := parseStreamFrame(frameType, body)
	stream := c.stream(data.streamID)
	if stream == nil {
		if c.initiator {
			// 流只由拨号方打开：表里没有说明它已经关闭，丢弃数据并归还连接级额度。
			c.dataDropped(len(data.data))
			return nil
		}
		var err error
		stream, err = c.acceptOpenedStream(data.streamID)
		if err != nil {
			return err
		}
		if stream == nil {
			c.dataDropped(len(data.data))
			return nil
		}
	}
	received, err := stream.push(data.offset, data.data, data.fin)
	if err != nil {
		return err
	}
	return c.dataReceived(received)
}

func (c *Conn) handleResetStream(_ byte, body []byte, _ time.Time) error {
	if len(body) < 13 {
		return errShortFrame
	}
	reset := parseResetStream(body)
	stream := c.stream(reset.streamID)
	if stream == nil {
		c.releaseSkippedStream(reset.streamID)
		return nil
	}
	stream.resetFromPeer(reset.finalOffset)
	c.removeStream(reset.streamID)
	return nil
}

func (c *Conn) handleDatagram(_ byte, body []byte, _ time.Time) error {
	if len(body) < 4 {
		return errShortFrame
	}
	data := parseDatagram(body)
	message, complete, err := c.defragger.feed(data, time.Now())
	if err != nil {
		return err
	}
	if complete {
		c.handler.OnDatagram(c, message)
	}
	return nil
}
