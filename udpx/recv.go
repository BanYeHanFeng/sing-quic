package udpx

import (
	"encoding/binary"
	"net"
	"time"
)

func (c *Conn) rxDone(packetNumber uint32, ackEliciting bool, now time.Time) {
	c.sendMu.Lock()
	c.send.rxPacket(packetNumber, ackEliciting, now)
	c.sendMu.Unlock()
	c.wake()
}

func (c *Conn) handlePacket(packet []byte, source net.Addr) error {
	packetHeader, err := parseHeader(packet)
	if err != nil {
		c.tracer.record("transport:packet_dropped", tracePacketDropped{
			Header:  tracePacketHeader{PacketType: "1RTT"},
			Raw:     tracePacketRaw{Length: len(packet)},
			Trigger: "invalid_header",
		})
		return err
	}
	if packetHeader.ConnectionID != c.localID {
		c.tracer.record("transport:packet_dropped", tracePacketDropped{
			Header:  tracePacketHeader{PacketType: "1RTT", PacketNumber: packetHeader.PacketNumber},
			Raw:     tracePacketRaw{Length: len(packet)},
			Trigger: "unknown_connection_id",
		})
		return errAuthentication
	}
	_, payload, err := c.recvCipher.open(packet)
	if err != nil {
		c.tracer.record("transport:packet_dropped", tracePacketDropped{
			Header:  tracePacketHeader{PacketType: "1RTT", PacketNumber: packetHeader.PacketNumber},
			Raw:     tracePacketRaw{Length: len(packet)},
			Trigger: "authentication_failed",
		})
		return err
	}
	rebound := !sameHost(c.RemoteAddr(), source)
	c.peerAddr.Store(&source)
	if rebound {
		c.rebound()
	}
	err = c.handlePayload(packetHeader.PacketNumber, payload, len(packet), time.Now())
	if err != nil {
		c.shutdown(err, true)
	}
	return err
}

func (c *Conn) recordPacketReceived(packetNumber uint32, packetSize int, frames []traceFrame) {
	if c.tracer == nil {
		return
	}
	c.tracer.record("transport:packet_received", tracePacket{
		Header: tracePacketHeader{PacketType: "1RTT", PacketNumber: packetNumber},
		Raw:    tracePacketRaw{Length: packetSize},
		Frames: frames,
	})
}

// ackElicitingFrame 说明哪种帧需要对端确认：唯一一张表，不再散写在 switch 里。
func ackElicitingFrame(frameType uint8) bool {
	switch frameType {
	case frameTypePadding, frameTypeAck, frameTypeClose:
		return false
	default:
		return true
	}
}

func (c *Conn) handlePayload(packetNumber uint32, payload []byte, packetSize int, now time.Time) error {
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
		if c.tracer != nil {
			frames = append(frames, traceFrameOf(payload[:frameHeaderLen+length]))
		}
		body := payload[frameHeaderLen : frameHeaderLen+length]
		payload = payload[frameHeaderLen+length:]
		ackEliciting = ackEliciting || ackElicitingFrame(frameType&frameTypeMask)
		var err error
		switch frameType & frameTypeMask {
		case frameTypePadding, frameTypePing:
		case frameTypeClose:
			code := closeCodeNormal
			if len(body) > 0 {
				code = closeCode(body[0])
			}
			c.recordPacketReceived(packetNumber, packetSize, frames)
			c.closedByPeer.Store(true)
			c.rxDone(packetNumber, ackEliciting, now)
			c.shutdown(code.err(), false)
			return nil
		case frameTypeAck:
			err = c.handleAck(body, now)
		case frameTypeStream:
			err = c.handleStreamFrame(frameType, body)
		case frameTypeMaxData:
			err = c.handleMaxData(body)
		case frameTypeMaxStreamData:
			err = c.handleMaxStreamData(body)
		case frameTypeResetStream:
			err = c.handleResetStream(body)
		case frameTypeDatagram:
			err = c.handleDatagram(body)
		case frameTypeMaxStreams:
			err = c.handleMaxStreams(body)
		default:
			c.recordPacketReceived(packetNumber, packetSize, frames)
			return errUnknownFrame
		}
		if err != nil {
			c.recordPacketReceived(packetNumber, packetSize, frames)
			return err
		}
	}
	c.recordPacketReceived(packetNumber, packetSize, frames)
	c.rxDone(packetNumber, ackEliciting, now)
	return nil
}

func (c *Conn) handleAck(body []byte, now time.Time) error {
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
