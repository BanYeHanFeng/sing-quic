package engine

import (
	"net"
	"time"

	"github.com/sagernet/sing-quic/udpx/internal/trace"
	"github.com/sagernet/sing-quic/udpx/wire"
)

type inboundPacket struct {
	raw        []byte
	buffer     *packetBuffer
	header     wire.ShortHeader
	headerLen  int
	source     net.Addr
	generation uint64
	arrival    time.Time
}

type readError struct {
	entry *pathEntry
	probe bool
	err   error
}

func (c *Conn) startReader(entry *pathEntry) {
	if entry == nil || entry.readerOn {
		return
	}
	entry.readerOn = true
	c.readersWG.Add(1)
	go c.readerLoop(entry)
}

func (c *Conn) readerLoop(entry *pathEntry) {
	defer c.readersWG.Done()
	batch := acquireInboundBatch()
	for {
		packet, err := entry.io.ReadPacket()
		if err != nil {
			releaseInboundBatch(batch)
			if c.ctx.Err() != nil {
				return
			}
			c.reportReadError(readError{entry: entry, err: err})
			return
		}
		arrival := c.clock.Now()
		packet.ForEach(func(datagram []byte) {
			if len(batch.packets) >= inboundBatchPackets {
				c.deliverInboundBatch(batch)
				batch = acquireInboundBatch()
			}
			c.decodeInbound(batch, entry, datagram, packet.Addr, arrival)
		})
		packet.Release()
		if len(batch.packets) == 0 {
			continue
		}
		c.deliverInboundBatch(batch)
		batch = acquireInboundBatch()
	}
}

func (c *Conn) reportReadError(ev readError) {
	select {
	case c.readErrors <- ev:
	case <-c.ctx.Done():
	default:
	}
}

func (c *Conn) decodeInbound(batch *inboundBatch, entry *pathEntry, datagram []byte, source net.Addr, arrival time.Time) {
	if len(datagram) == 0 {
		c.statsMalformed.Add(1)
		c.tracePacketDropped(0, 0, "malformed")
		return
	}
	if datagram[0]&0x80 != 0 {
		if c.handlePathProbeEcho(entry, datagram, arrival) {
			return
		}
		if c.handleSessionReset(datagram) {
			return
		}
		c.statsLateHandshake.Add(1)
		c.tracePacketDropped(0, len(datagram), "late_handshake")
		return
	}
	header, headerLen, err := wire.ParseShortHeader(datagram)
	if err != nil {
		c.statsMalformed.Add(1)
		c.tracePacketDropped(0, len(datagram), "malformed")
		return
	}
	if header.CID != c.localID {
		c.statsUnknownCID.Add(1)
		c.tracePacketDropped(0, len(datagram), "unknown_cid")
		return
	}
	buffer := c.acquireRecvBuffer(len(datagram))
	raw := buffer.data
	copy(raw, datagram)
	batch.packets = append(batch.packets, inboundPacket{
		raw:        raw,
		buffer:     buffer,
		header:     header,
		headerLen:  headerLen,
		source:     source,
		generation: c.pathGeneration(),
		arrival:    arrival,
	})
}

// handleSessionReset accepts the stateless hint of a peer that does not know
// the connection ID we address it with. The session cannot be revived, so it
// closes right away and lets the caller re-handshake instead of paying for a
// probe timeout.
func (c *Conn) handleSessionReset(datagram []byte) bool {
	header, _, err := wire.ParseLongHeader(datagram)
	if err != nil || header.Type != wire.HandshakeSessionReset {
		return false
	}
	if !c.initiator || header.CID != c.peerID {
		return false
	}
	if c.statsSessionResets.Add(1) == 1 {
		c.logDebug("peer does not know the session anymore")
	}
	c.abortWithCause(ErrSessionReset)
	return true
}

func (c *Conn) enqueueInbound(packet inboundPacket) {
	batch := acquireInboundBatch()
	batch.packets = append(batch.packets, packet)
	select {
	case c.inbound <- batch:
	default:
		c.releaseRecvBuffer(packet.buffer)
		releaseInboundBatch(batch)
		c.statsQueueDropped.Add(1)
		if c.tracer != nil {
			source := ""
			if packet.source != nil {
				source = packet.source.String()
			}
			c.tracer.Record("transport:packet_dropped", trace.PacketDropped{Source: source, Length: len(packet.raw), Trigger: "queue_full"})
		}
	}
}

func (c *Conn) deliverInboundBatch(batch *inboundBatch) {
	select {
	case c.inbound <- batch:
	case <-c.ctx.Done():
		for index := range batch.packets {
			c.releaseRecvBuffer(batch.packets[index].buffer)
		}
		releaseInboundBatch(batch)
	}
}
