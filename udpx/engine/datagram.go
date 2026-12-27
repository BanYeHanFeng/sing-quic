package engine

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/sagernet/sing-quic/udpx/wire"
)

const (
	datagramSendQueueBytes    = 4 * 1024 * 1024
	datagramSendQueueCount    = 256
	datagramRequestQueueSize  = 64
	datagramFragmentSlack     = 8
	datagramReassemblyCount   = 64
	datagramReassemblyBytes   = 256 * 1024
	datagramReassemblyTimeout = 4 * time.Second
)

var (
	ErrDatagramTooLarge  = errors.New("udpx: datagram exceeds maximum size")
	ErrDatagramQueueFull = errors.New("udpx: datagram send queue is full")
)

type datagramRequest struct {
	data   []byte
	result chan error
}

func (r datagramRequest) respond(err error) {
	select {
	case r.result <- err:
	default:
	}
}

type datagramMessage struct {
	id       uint32
	data     []byte
	offset   int
	index    uint8
	total    uint8
	fragSize int
}

func (c *Conn) SendDatagram(data []byte) error {
	if len(data) > wire.MaxDatagramSize {
		return ErrDatagramTooLarge
	}
	if err := c.ctx.Err(); err != nil {
		return context.Cause(c.ctx)
	}
	payload := make([]byte, len(data))
	copy(payload, data)
	req := datagramRequest{data: payload, result: make(chan error, 1)}
	select {
	case c.datagramRequests <- req:
	case <-c.ctx.Done():
		return context.Cause(c.ctx)
	case <-c.done:
		return net.ErrClosed
	}
	select {
	case err := <-req.result:
		return err
	case <-c.ctx.Done():
		select {
		case err := <-req.result:
			return err
		default:
		}
		return context.Cause(c.ctx)
	case <-c.done:
		return net.ErrClosed
	}
}

func (c *Conn) handleDatagramSend(req datagramRequest) {
	if c.closing {
		req.respond(net.ErrClosed)
		return
	}
	if len(c.datagramQueue) >= datagramSendQueueCount || c.datagramQueued+len(req.data) > datagramSendQueueBytes {
		c.statsDatagramsSendDropped.Add(1)
		c.traceDatagramDropped(0, len(req.data), "send_queue_full")
		req.respond(ErrDatagramQueueFull)
		return
	}
	c.datagramNextID++
	c.datagramQueue = append(c.datagramQueue, &datagramMessage{id: c.datagramNextID, data: req.data})
	c.datagramQueued += len(req.data)
	req.respond(nil)
}

func (c *Conn) drainDatagramRequests() {
	for {
		select {
		case req := <-c.datagramRequests:
			c.handleDatagramSend(req)
		default:
			return
		}
	}
}

func (c *Conn) popDatagramMessage(msg *datagramMessage) {
	c.datagramQueue[0] = nil
	c.datagramQueue = c.datagramQueue[1:]
	c.datagramQueued -= len(msg.data)
	c.statsDatagramsSent.Add(1)
	c.statsDatagramBytesSent.Add(uint64(len(msg.data)))
}

func (c *Conn) restartDatagramMessage(msg *datagramMessage) {
	c.datagramNextID++
	msg.id = c.datagramNextID
	msg.offset = 0
	msg.index = 0
	msg.total = 0
	msg.fragSize = 0
	c.statsDatagramRefragmented.Add(1)
	c.traceDatagramRefragmented(msg.id)
}

func (c *Conn) resetDatagramState() {
	c.datagramQueue = nil
	c.datagramQueued = 0
	c.datagramReassembler.reset()
}

func datagramFrameOverhead(messageID uint64, dataLen int) int {
	bodyLen := udpxVarintLen(messageID) + 2 + dataLen
	return 1 + udpxVarintLen(uint64(bodyLen)) + bodyLen
}

func maxDatagramDataLen(room int, messageID uint64) int {
	if room <= 0 {
		return -1
	}
	dataLen := room - datagramFrameOverhead(messageID, 0)
	if dataLen < 0 {
		return -1
	}
	for dataLen > 0 && datagramFrameOverhead(messageID, dataLen) > room {
		dataLen--
	}
	for datagramFrameOverhead(messageID, dataLen+1) <= room {
		dataLen++
	}
	if datagramFrameOverhead(messageID, dataLen) > room {
		return -1
	}
	return dataLen
}

func (c *Conn) collectDatagramFrames(b *packetBuilder) {
	for len(c.datagramQueue) > 0 {
		if !b.canContinue() {
			return
		}
		msg := c.datagramQueue[0]
		if msg.total == 0 {
			if len(b.payload) > 0 && !b.sealCurrent() {
				return
			}
			if !planDatagramMessage(b, msg) {
				return
			}
		}
		if !appendDatagramFragment(b, msg) {
			return
		}
	}
}

func planDatagramMessage(b *packetBuilder, msg *datagramMessage) bool {
	maxData := maxDatagramDataLen(b.room(), uint64(msg.id))
	remaining := len(msg.data) - msg.offset
	if remaining == 0 {
		if maxData < 0 {
			return false
		}
		msg.total = 1
		msg.fragSize = 0
		return true
	}
	if maxData < 1 {
		return false
	}
	fragSize := maxData - datagramFragmentSlack
	if fragSize < 1 {
		fragSize = 1
	}
	if fragSize > remaining {
		fragSize = remaining
	}
	total := (remaining + fragSize - 1) / fragSize
	if total > 255 {
		fragSize = (remaining + 254) / 255
		if fragSize > maxData {
			return false
		}
		total = (remaining + fragSize - 1) / fragSize
	}
	msg.fragSize = fragSize
	msg.total = uint8(total)
	return true
}

func appendDatagramFragment(b *packetBuilder, msg *datagramMessage) bool {
	remaining := len(msg.data) - msg.offset
	left := int(msg.total) - int(msg.index)
	if left <= 0 {
		return false
	}
	need := (remaining + left - 1) / left
	dataLen := min(msg.fragSize, remaining)
	if dataLen < need {
		dataLen = need
	}
	room := b.room()
	maxData := maxDatagramDataLen(room, uint64(msg.id))
	if maxData < dataLen {
		if len(b.payload) > 0 {
			return b.sealCurrent()
		}
		b.c.restartDatagramMessage(msg)
		return true
	}
	if !b.canContinue() {
		return false
	}
	if dataLen > remaining {
		dataLen = remaining
	}
	payload, err := wire.AppendDatagram(b.payload, wire.DatagramFrame{
		MessageID: uint64(msg.id),
		Index:     msg.index,
		Total:     msg.total,
		Data:      msg.data[msg.offset : msg.offset+dataLen],
	})
	if err != nil {
		return false
	}
	b.payload = payload
	b.noteDatagramFrame()
	msg.offset += dataLen
	msg.index++
	if msg.offset >= len(msg.data) {
		b.c.popDatagramMessage(msg)
	}
	return true
}

func (c *Conn) handleDatagramFrame(frame *wire.DatagramFrame, now time.Time) {
	c.statsDatagramFramesRecv.Add(1)
	result := c.datagramReassembler.feed(frame, now)
	for _, evicted := range result.evicted {
		c.statsDatagramsRecvDropped.Add(1)
		c.traceDatagramDropped(evicted, 0, "reassembly_limit")
	}
	switch result.outcome {
	case datagramFragmentCached:
	case datagramCompleted:
		c.statsDatagramsReceived.Add(1)
		c.statsDatagramBytesRecv.Add(uint64(len(result.data)))
		if c.handler != nil {
			c.handler.OnDatagram(c, result.data)
		}
	case datagramDroppedDuplicate:
		c.dropDatagramFrame(uint32(frame.MessageID), "duplicate_fragment")
	case datagramDroppedMismatch:
		c.dropDatagramFrame(uint32(frame.MessageID), "total_mismatch")
	case datagramDroppedTooLarge:
		c.dropDatagramFrame(uint32(frame.MessageID), "reassembly_too_large")
	}
}

func (c *Conn) dropDatagramFrame(messageID uint32, reason string) {
	c.statsDatagramsRecvDropped.Add(1)
	c.traceDatagramDropped(messageID, 0, reason)
}

func (c *Conn) expireDatagramReassembly(now time.Time) {
	for _, messageID := range c.datagramReassembler.expire(now) {
		c.dropDatagramFrame(messageID, "reassembly_timeout")
	}
}

type datagramFeedOutcome uint8

const (
	datagramFragmentCached datagramFeedOutcome = iota
	datagramCompleted
	datagramDroppedDuplicate
	datagramDroppedMismatch
	datagramDroppedTooLarge
)

type datagramFeedResult struct {
	outcome datagramFeedOutcome
	data    []byte
	evicted []uint32
}

type datagramReassembly struct {
	parts  [][]byte
	total  uint8
	filled int
	size   int
	added  time.Time
	order  uint64
}

type datagramReassembler struct {
	entries  map[uint32]*datagramReassembly
	bytes    int
	oldest   time.Time
	sequence uint64
}

func (r *datagramReassembler) reset() {
	r.entries = make(map[uint32]*datagramReassembly)
	r.bytes = 0
	r.oldest = time.Time{}
}

func (r *datagramReassembler) feed(frame *wire.DatagramFrame, now time.Time) datagramFeedResult {
	if frame.Total == 1 {
		return datagramFeedResult{outcome: datagramCompleted, data: append([]byte(nil), frame.Data...)}
	}
	if r.entries == nil {
		r.entries = make(map[uint32]*datagramReassembly)
	}
	messageID := uint32(frame.MessageID)
	entry, loaded := r.entries[messageID]
	if loaded && entry.total != frame.Total {
		return datagramFeedResult{outcome: datagramDroppedMismatch}
	}
	if !loaded {
		r.sequence++
		entry = &datagramReassembly{parts: make([][]byte, frame.Total), total: frame.Total, added: now, order: r.sequence}
		r.entries[messageID] = entry
		if r.oldest.IsZero() || now.Before(r.oldest) {
			r.oldest = now
		}
	}
	if entry.parts[frame.Index] != nil {
		return datagramFeedResult{outcome: datagramDroppedDuplicate}
	}
	if entry.size+len(frame.Data) > wire.MaxDatagramSize {
		r.remove(messageID)
		return datagramFeedResult{outcome: datagramDroppedTooLarge}
	}
	entry.parts[frame.Index] = append([]byte(nil), frame.Data...)
	entry.filled++
	entry.size += len(frame.Data)
	r.bytes += len(frame.Data)
	var result datagramFeedResult
	for len(r.entries) > datagramReassemblyCount || r.bytes > datagramReassemblyBytes {
		oldestID, found := r.oldestEntry(messageID)
		if !found {
			break
		}
		r.remove(oldestID)
		result.evicted = append(result.evicted, oldestID)
	}
	if entry.filled == int(entry.total) {
		data := make([]byte, 0, entry.size)
		for _, part := range entry.parts {
			data = append(data, part...)
		}
		r.remove(messageID)
		result.outcome = datagramCompleted
		result.data = data
		return result
	}
	result.outcome = datagramFragmentCached
	return result
}

func (r *datagramReassembler) oldestEntry(exclude uint32) (uint32, bool) {
	var oldestID uint32
	var oldest *datagramReassembly
	for id, entry := range r.entries {
		if id == exclude {
			continue
		}
		if oldest == nil || entry.order < oldest.order {
			oldestID = id
			oldest = entry
		}
	}
	if oldest == nil {
		return 0, false
	}
	return oldestID, true
}

func (r *datagramReassembler) remove(messageID uint32) {
	entry, loaded := r.entries[messageID]
	if !loaded {
		return
	}
	r.bytes -= entry.size
	delete(r.entries, messageID)
	if len(r.entries) == 0 {
		r.oldest = time.Time{}
		return
	}
	if entry.added.Equal(r.oldest) {
		var first time.Time
		for _, remaining := range r.entries {
			if first.IsZero() || remaining.added.Before(first) {
				first = remaining.added
			}
		}
		r.oldest = first
	}
}

func (r *datagramReassembler) expire(now time.Time) (expired []uint32) {
	for id, entry := range r.entries {
		if now.Sub(entry.added) >= datagramReassemblyTimeout {
			r.remove(id)
			expired = append(expired, id)
		}
	}
	return expired
}

func (r *datagramReassembler) deadline() time.Time {
	if len(r.entries) == 0 || r.oldest.IsZero() {
		return time.Time{}
	}
	return r.oldest.Add(datagramReassemblyTimeout)
}
