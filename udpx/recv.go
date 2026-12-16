package udpx

import (
	"encoding/binary"
	"net"
	"sync"
	"time"
)

type receiver struct {
	mu sync.Mutex

	window receiveWindow
	ack    ackScheduler
	ackAt  time.Time

	peerAck    ack
	hasPeerAck bool

	defragger datagramDefragger
}

func (c *Conn) rxPacket(packetNumber uint64, ackEliciting bool, now time.Time) {
	c.path.lastHeard.Store(int64(now.Sub(c.path.epoch)))
	c.path.recovered.Store(false)
	if !ackEliciting {
		return
	}
	c.recv.mu.Lock()
	if c.recv.ack.received(packetNumber, now) {
		c.recv.ackAt = now
	} else if c.recv.ackAt.IsZero() {
		c.recv.ackAt = now.Add(c.ackDelay())
	}
	c.recv.mu.Unlock()
	c.wake()
}

func (c *Conn) takePeerAck() (ack, bool) {
	c.recv.mu.Lock()
	defer c.recv.mu.Unlock()
	if !c.recv.hasPeerAck {
		return ack{}, false
	}
	c.recv.hasPeerAck = false
	return c.recv.peerAck, true
}

func (c *Conn) takeAck(now time.Time, lifetime time.Duration) []byte {
	c.recv.mu.Lock()
	defer c.recv.mu.Unlock()
	if c.recv.ackAt.IsZero() || now.Before(c.recv.ackAt) {
		return nil
	}
	c.recv.ackAt = time.Time{}
	return c.recv.ack.pack(now, lifetime)
}

func (c *Conn) ackDeadline() time.Time {
	c.recv.mu.Lock()
	defer c.recv.mu.Unlock()
	return c.recv.ackAt
}

func (c *Conn) ackDelay() time.Duration {
	return delayedAckFor(time.Duration(c.smoothedRTT.Load()))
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
	if !sameAddr(c.path.current.Load().remote, source) {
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
		spec := &frameSpecs[frameType&frameTypeMask]
		if spec.handle == nil {
			c.recordPacketReceived(packetNumber, packetSize, frames)
			return errUnknownFrame
		}
		if c.tracer.enabled {
			frames = append(frames, traceFrameOf(frame))
		}
		ackEliciting = ackEliciting || spec.ackEliciting
		err := spec.handle(c, frameType, body, now)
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

func (c *Conn) handleAck(_ byte, body []byte, _ time.Time) error {
	acknowledgement, err := parseAckFrame(body)
	if err != nil {
		return err
	}
	c.recv.mu.Lock()
	if !c.recv.hasPeerAck || acknowledgement.largest >= c.recv.peerAck.largest {
		c.recv.peerAck, c.recv.hasPeerAck = acknowledgement, true
	}
	c.recv.mu.Unlock()
	c.wake()
	return nil
}

func (c *Conn) handleMaxData(_ byte, body []byte, _ time.Time) error {
	if len(body) < 8 {
		return errShortFrame
	}
	if raiseLimit(&c.sendLimit, binary.BigEndian.Uint64(body)) {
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
	c.streams.mu.Lock()
	if limit <= c.streams.outbound.credit {
		c.streams.mu.Unlock()
		return nil
	}
	c.streams.outbound.credit = limit
	close(c.streams.outbound.creditWait)
	c.streams.outbound.creditWait = make(chan struct{})
	c.streams.mu.Unlock()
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
	if len(body) < 6 {
		return errShortFrame
	}
	data := parseDatagram(body)
	message, complete, err := c.recv.defragger.feed(data, time.Now())
	if err != nil {
		return err
	}
	if complete {
		c.handler.OnDatagram(c, message)
	}
	return nil
}
