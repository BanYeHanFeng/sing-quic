package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-quic/udpx/udpio"
	"github.com/sagernet/sing-quic/udpx/wire"
)

const (
	maxStreamDataRounds = 4
)

const wireErrorCodeStreamReset = wire.ErrorCodeStreamReset

type openResult struct {
	stream *Stream
	err    error
}

type openWaiter struct {
	ctx      context.Context
	canceled atomic.Bool
	result   chan openResult
}

func newOpenWaiter(ctx context.Context) *openWaiter {
	return &openWaiter{ctx: ctx, result: make(chan openResult, 1)}
}

func (w *openWaiter) respond(stream *Stream, err error) {
	select {
	case w.result <- openResult{stream: stream, err: err}:
	default:
	}
}

func (c *Conn) localStreamBit() uint64 {
	if c.initiator {
		return 0
	}
	return 1
}

func (c *Conn) peerStreamBit() uint64 {
	if c.initiator {
		return 1
	}
	return 0
}

func (c *Conn) initStreamTable() {
	c.streams = make(map[uint64]*Stream)
	c.streamSkipped = make(map[uint64]struct{})
	c.streamOpenCredit = initialStreams
	c.streamPeerLimit = initialStreams
	c.connRecv = newConnectionReceiveWindow()
	c.sendDataLimit = initialConnectionWindow
}

func (c *Conn) allocateStream(now time.Time) *Stream {
	id := (c.streamNextSeq << 1) | c.localStreamBit()
	c.streamNextSeq++
	stream := newStream(c, id)
	c.streams[id] = stream
	c.activeStreams++
	c.statsStreamsOpened.Add(1)
	c.traceStream("stream:opened", id, "")
	return stream
}

func (c *Conn) OpenStream(ctx context.Context) (*Stream, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	waiter := newOpenWaiter(ctx)
	request := request{kind: requestOpenStream, waiter: waiter}
	select {
	case c.requests <- request:
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	case <-c.ctx.Done():
		return nil, c.closeCause()
	case <-c.done:
		return nil, net.ErrClosed
	}
	ctxCh := ctx.Done()
	connCh := c.ctx.Done()
	for {
		select {
		case res := <-waiter.result:
			if res.err != nil {
				return nil, res.err
			}
			if err := ctx.Err(); err != nil {
				_ = res.stream.Close()
				return nil, context.Cause(ctx)
			}
			if err := c.ctx.Err(); err != nil {
				_ = res.stream.Close()
				return nil, context.Cause(c.ctx)
			}
			return res.stream, nil
		case <-ctxCh:
			ctxCh = nil
			waiter.canceled.Store(true)
			c.kickStreams()
		case <-connCh:
			connCh = nil
			waiter.canceled.Store(true)
			c.kickStreams()
		case <-c.done:
			return nil, net.ErrClosed
		}
	}
}

func (c *Conn) handleOpenStreamRequest(req request, now time.Time) {
	waiter := req.waiter
	if c.closing {
		waiter.respond(nil, net.ErrClosed)
		return
	}
	if waiter.ctx.Err() != nil {
		cause := context.Cause(waiter.ctx)
		if cause == nil {
			cause = net.ErrClosed
		}
		waiter.respond(nil, cause)
		return
	}
	c.openWaiters = append(c.openWaiters, waiter)
	c.drainOpenWaiters(now)
}

func (c *Conn) drainOpenWaiters(now time.Time) {
	if len(c.openWaiters) == 0 {
		return
	}
	kept := c.openWaiters[:0]
	for _, waiter := range c.openWaiters {
		if waiter.canceled.Load() || waiter.ctx.Err() != nil {
			cause := context.Cause(waiter.ctx)
			if cause == nil {
				cause = net.ErrClosed
			}
			waiter.respond(nil, cause)
			continue
		}
		if c.closing {
			waiter.respond(nil, net.ErrClosed)
			continue
		}
		if c.streamNextSeq >= c.streamOpenCredit {
			kept = append(kept, waiter)
			continue
		}
		stream := c.allocateStream(now)
		waiter.respond(stream, nil)
	}
	for index := len(kept); index < len(c.openWaiters); index++ {
		c.openWaiters[index] = nil
	}
	c.openWaiters = kept
}

func (c *Conn) cancelOpenWaiters(cause error) {
	for _, waiter := range c.openWaiters {
		waiter.respond(nil, cause)
	}
	c.openWaiters = nil
}

func (c *Conn) lookupOrOpenPeerStream(id uint64) (*Stream, error) {
	if stream := c.streams[id]; stream != nil {
		return stream, nil
	}
	if id&1 == c.localStreamBit() {
		return nil, nil
	}
	seq := id >> 1
	if seq >= c.streamPeerLimit {
		return nil, fmt.Errorf("%w: peer opened stream %d with limit %d", ErrFlowControlError, id, c.streamPeerLimit)
	}
	if seq < c.streamPeerNext {
		if _, skipped := c.streamSkipped[seq]; !skipped {
			return nil, nil
		}
		delete(c.streamSkipped, seq)
	} else {
		for skipped := c.streamPeerNext; skipped < seq; skipped++ {
			if len(c.streamSkipped) >= maxSkippedStreams {
				return nil, fmt.Errorf("%w: too many skipped streams", ErrFlowControlError)
			}
			c.streamSkipped[skipped] = struct{}{}
		}
		c.streamPeerNext = seq + 1
	}
	stream := newStream(c, id)
	c.streams[id] = stream
	c.activeStreams++
	c.statsStreamsAccepted.Add(1)
	c.traceStream("stream:accepted", id, "")
	if c.handler != nil {
		go c.handler.OnStream(c, stream)
	}
	return stream, nil
}

func (c *Conn) grantStreamCredit() {
	if c.closing {
		return
	}
	c.streamPeerLimit++
	if c.streamPeerLimit > wire.MaxVarint {
		return
	}
	c.streamMaxStreamsPending = c.streamPeerLimit
}

func (c *Conn) handleStreamFrame(frame *wire.StreamFrame, now time.Time) error {
	c.statsStreamFramesRecv.Add(1)
	c.statsStreamBytesRecv.Add(uint64(len(frame.Data)))
	stream, err := c.lookupOrOpenPeerStream(frame.StreamID)
	if err != nil {
		return err
	}
	if stream == nil {
		return nil
	}
	received, err := stream.push(frame.Offset, frame.Data, frame.Fin)
	if err != nil {
		return err
	}
	if received > 0 {
		if !c.connRecv.add(uint64(received)) {
			return fmt.Errorf("%w: connection received beyond window %d", ErrFlowControlError, c.connRecv.limit)
		}
		if limit, moved := c.connRecv.next(); moved {
			c.maxDataPending = limit
		}
	}
	return nil
}

func (c *Conn) handleResetStreamFrame(frame *wire.ResetStreamFrame, now time.Time) error {
	if stream := c.streams[frame.StreamID]; stream != nil {
		updated, err := stream.resetFromPeer(frame.FinalOffset)
		if err != nil {
			return err
		}
		if updated > 0 {
			if !c.connRecv.add(uint64(updated)) {
				return fmt.Errorf("%w: connection received beyond window %d", ErrFlowControlError, c.connRecv.limit)
			}
			if limit, moved := c.connRecv.next(); moved {
				c.maxDataPending = limit
			}
		}
		c.statsStreamsReset.Add(1)
		c.traceStream("stream:reset", frame.StreamID, "peer")
		return nil
	}
	if frame.StreamID&1 == c.localStreamBit() {
		return nil
	}
	seq := frame.StreamID >> 1
	if seq >= c.streamPeerLimit {
		return fmt.Errorf("%w: peer reset stream %d with limit %d", ErrFlowControlError, frame.StreamID, c.streamPeerLimit)
	}
	if _, skipped := c.streamSkipped[seq]; skipped {
		delete(c.streamSkipped, seq)
		c.grantStreamCredit()
		return nil
	}
	if seq >= c.streamPeerNext {
		for missing := c.streamPeerNext; missing < seq; missing++ {
			if len(c.streamSkipped) >= maxSkippedStreams {
				return fmt.Errorf("%w: too many skipped streams", ErrFlowControlError)
			}
			c.streamSkipped[missing] = struct{}{}
		}
		c.streamPeerNext = seq + 1
		c.grantStreamCredit()
		return nil
	}
	return nil
}

func (c *Conn) handleMaxData(limit uint64) {
	c.sendFlowMu.Lock()
	if limit > c.sendDataLimit {
		c.sendDataLimit = limit
		c.sendFlowMu.Unlock()
		c.sendDataNote.notify()
		return
	}
	c.sendFlowMu.Unlock()
}

func (c *Conn) handleMaxStreamData(streamID uint64, limit uint64) {
	stream := c.streams[streamID]
	if stream == nil {
		return
	}
	stream.giveSendCredit(limit)
}

func (c *Conn) handleMaxStreams(limit uint64) {
	if limit > c.streamOpenCredit && limit <= wire.MaxVarint {
		c.streamOpenCredit = limit
		c.drainOpenWaiters(c.clock.Now())
	}
}

func (c *Conn) reserveSendData(limit uint64) uint64 {
	c.sendFlowMu.Lock()
	defer c.sendFlowMu.Unlock()
	if c.sendDataUsed >= c.sendDataLimit {
		return 0
	}
	allowed := min(limit, c.sendDataLimit-c.sendDataUsed)
	c.sendDataUsed += allowed
	return allowed
}

// releaseSendData returns connection-level credit reserved by a Write whose
// data is discarded before ever reaching the wire, so discarded streams do
// not permanently exhaust the peer's MAX_DATA window.
func (c *Conn) releaseSendData(n uint64) {
	if n == 0 {
		return
	}
	c.sendFlowMu.Lock()
	c.sendDataUsed -= n
	c.sendFlowMu.Unlock()
	c.sendDataNote.notify()
}

func (c *Conn) handleStreamError(err error, now time.Time) {
	if errors.Is(err, ErrFlowControlError) {
		c.handleFlowControlError(err, now)
		return
	}
	c.handleProtocolError(err, now)
}

func (c *Conn) handleFlowControlError(err error, now time.Time) {
	c.statsFlowControlErrors.Add(1)
	cause := fmt.Errorf("%w: %v", ErrFlowControlError, err)
	chosen, notify := c.decideClose(cause, true)
	c.beginClose(chosen, notify, now)
}

func (c *Conn) maybeRemoveStream(stream *Stream) {
	if c.streams[stream.id] != stream {
		return
	}
	stream.mu.Lock()
	removable := stream.removableLocked()
	readBytes := stream.readUnreported
	stream.readUnreported = 0
	stream.mu.Unlock()
	if readBytes > 0 {
		c.releaseConnRead(readBytes)
	}
	if !removable {
		return
	}
	delete(c.streams, stream.id)
	c.activeStreams--
	c.statsStreamsClosed.Add(1)
	c.traceStream("stream:closed", stream.id, "")
	if stream.id&1 == c.peerStreamBit() {
		c.grantStreamCredit()
	}
}

func (c *Conn) releaseConnRead(n uint64) {
	if n == 0 {
		return
	}
	c.connRecv.onRead(n)
	if limit, moved := c.connRecv.next(); moved {
		if limit > c.maxDataPending {
			c.maxDataPending = limit
		}
	}
}

func (c *Conn) terminateStreams(cause error) {
	for id, stream := range c.streams {
		stream.terminate(cause)
		delete(c.streams, id)
	}
	c.activeStreams = 0
}

func (c *Conn) kickStreams() {
	select {
	case c.streamEvents <- struct{}{}:
	default:
	}
}

type packetBuilder struct {
	c            *Conn
	path         *Path
	packets      []udpio.Packet
	metas        []sentMeta
	payload      []byte
	ranges       []streamRange
	controls     [][]byte
	arena        *rangeArena
	maxPackets   int
	ack          bool
	ackEliciting bool
	ping         bool
	closeFrame   bool
	datagrams    int
	now          time.Time
	allowNewData bool
}

func newPacketBuilder(c *Conn, path *Path) *packetBuilder {
	capacity := c.maxPayload(path, c.sendPN)
	if capacity < 0 {
		capacity = 0
	}
	return &packetBuilder{c: c, path: path, payload: make([]byte, 0, capacity), maxPackets: c.sendBatchLimit()}
}

func (c *Conn) resetBuilder(path *Path, now time.Time, allowNewData bool) *packetBuilder {
	b := &c.builder
	b.c = c
	b.path = path
	b.now = now
	b.allowNewData = allowNewData
	b.maxPackets = c.sendBatchLimit()
	b.packets = b.packets[:0]
	b.metas = b.metas[:0]
	b.ranges = b.ranges[:0]
	b.controls = b.controls[:0]
	b.arena = nil
	b.ack = false
	b.ackEliciting = false
	b.ping = false
	b.closeFrame = false
	b.datagrams = 0
	capacity := c.maxPayload(path, c.sendPN)
	if capacity < 0 {
		capacity = 0
	}
	if cap(b.payload) < capacity {
		b.payload = make([]byte, 0, capacity)
	} else {
		b.payload = b.payload[:0]
	}
	return b
}

func (b *packetBuilder) maxPayload() int {
	return b.c.maxPayload(b.path, b.c.sendPN)
}

func (b *packetBuilder) room() int {
	return b.maxPayload() - b.c.fecDataReserve() - len(b.payload)
}

func (b *packetBuilder) canContinue() bool {
	return len(b.packets) < b.maxPackets
}

func (b *packetBuilder) noteKind(kind frameKind) {
	switch kind {
	case frameKindAck:
		b.ack = true
	case frameKindPing:
		b.ping = true
		b.ackEliciting = true
	case frameKindControl, frameKindPath:
		b.ackEliciting = true
	case frameKindClose:
		b.closeFrame = true
	}
}

func (b *packetBuilder) noteDatagramFrame() {
	b.ackEliciting = true
	b.datagrams++
	b.c.statsDatagramFramesSent.Add(1)
}

func (b *packetBuilder) noteStreamRange(r streamRange) {
	b.ackEliciting = true
	b.ranges = append(b.ranges, r)
	b.c.statsStreamFramesSent.Add(1)
	b.c.statsStreamBytesSent.Add(r.length)
}

func (b *packetBuilder) sealCurrent() bool {
	if len(b.payload) == 0 {
		return b.canContinue()
	}
	if !b.canContinue() {
		return false
	}
	packetNumber := b.c.sendPN
	packet, meta, err := b.c.sealPacket(b.path, packetNumber, b.payload)
	if err != nil {
		b.c.logDebug("build packet: ", err)
		return false
	}
	meta.trace = b.c.traceFrames(b.payload)
	meta.ack = b.ack
	meta.ackEliciting = b.ackEliciting
	meta.datagrams = b.datagrams
	dataSymbol := len(b.ranges) > 0 || b.datagrams > 0
	if b.ack {
		b.c.statsAckFramesSent.Add(1)
	}
	if b.ping {
		b.c.statsPingsSent.Add(1)
		b.c.pingPending = false
	}
	if len(b.ranges) > 0 {
		if b.arena == nil {
			b.arena = acquireRangeArena()
		}
		start := len(b.arena.ranges)
		b.arena.ranges = append(b.arena.ranges, b.ranges...)
		meta.ranges = b.arena.ranges[start:len(b.arena.ranges)]
		meta.arena = b.arena
		b.arena.retain()
	}
	if len(b.controls) > 0 {
		meta.controls = append([][]byte(nil), b.controls...)
	}
	if dataSymbol {
		b.c.recordFECSymbol(packetNumber, b.payload, b.now)
	}
	b.c.sendPN++
	b.packets = append(b.packets, packet)
	b.metas = append(b.metas, meta)
	b.c.trackSentPacket(meta, b.now)
	b.payload = b.payload[:0]
	b.ranges = b.ranges[:0]
	b.controls = b.controls[:0]
	b.ack = false
	b.ackEliciting = false
	b.ping = false
	b.closeFrame = false
	b.datagrams = 0
	if dataSymbol {
		b.c.appendFECRepair(b)
	}
	return true
}

func (b *packetBuilder) appendControl(data []byte, kind frameKind) bool {
	if len(data) == 0 || len(data) > b.maxPayload() {
		return false
	}
	if !b.canContinue() {
		return false
	}
	if len(data) > b.room() {
		if !b.sealCurrent() || !b.canContinue() {
			return false
		}
		if len(data) > b.room() {
			return false
		}
	}
	b.payload = append(b.payload, data...)
	b.noteKind(kind)
	if kind == frameKindControl {
		b.controls = append(b.controls, data)
	}
	return true
}

func (c *Conn) collectStreamFrames(b *packetBuilder, now time.Time) {
	c.drainOpenWaiters(now)
	for _, stream := range c.streams {
		c.controlForStream(b, stream)
	}
	if c.maxDataPending != 0 {
		if b.appendControl(wire.AppendMaxData(nil, c.maxDataPending), frameKindControl) {
			c.maxDataPending = 0
		}
	}
	if c.streamMaxStreamsPending != 0 {
		if b.appendControl(wire.AppendMaxStreams(nil, c.streamMaxStreamsPending), frameKindControl) {
			c.streamMaxStreamsPending = 0
		}
	}
	for _, stream := range c.streams {
		c.maybeRemoveStream(stream)
	}
	for range maxStreamDataRounds {
		progress := false
		for _, stream := range c.streams {
			if !b.canContinue() {
				return
			}
			if stream.tryAppendStreamFrame(b) {
				progress = true
			}
		}
		if !progress {
			return
		}
	}
}

func (c *Conn) controlForStream(b *packetBuilder, stream *Stream) {
	stream.mu.Lock()
	readBytes := stream.readUnreported
	stream.readUnreported = 0
	windowPending := stream.windowPending
	windowLimit := stream.windowLimit
	resetPending := stream.reset && !stream.resetSent
	var resetOffset, resetCode uint64
	if resetPending {
		resetOffset = stream.resetOffset
		resetCode = stream.resetCode
	}
	stream.maybeDoneLocked()
	stream.mu.Unlock()
	if readBytes > 0 {
		c.releaseConnRead(readBytes)
	}
	if windowPending {
		if b.appendControl(wire.AppendMaxStreamData(nil, stream.id, windowLimit), frameKindControl) {
			stream.mu.Lock()
			if stream.windowLimit == windowLimit {
				stream.windowPending = false
			}
			stream.mu.Unlock()
		}
	}
	if resetPending {
		if b.appendControl(wire.AppendResetStream(nil, wire.ResetStreamFrame{
			StreamID:    stream.id,
			FinalOffset: resetOffset,
			ErrorCode:   resetCode,
		}), frameKindControl) {
			stream.mu.Lock()
			stream.resetSent = true
			stream.mu.Unlock()
			c.statsStreamsReset.Add(1)
		}
	}
}

func (s *Stream) tryAppendStreamFrame(b *packetBuilder) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reset {
		return false
	}
	var offset, available uint64
	var fromRetransmit, fin, finishing bool
	switch {
	case len(s.retransmit) > 0:
		offset = s.retransmit[0].offset
		available = s.retransmit[0].length
		if available == 0 || offset+available <= s.ackedOffset {
			s.retransmit = s.retransmit[1:]
			return false
		}
		if offset < s.ackedOffset {
			available -= s.ackedOffset - offset
			offset = s.ackedOffset
		}
		fromRetransmit = true
		if s.closeWrite && !s.finAcked && offset+available == s.sendOffset {
			finishing = true
		}
	case s.sentOffset < s.sendOffset:
		if !b.allowNewData {
			return false
		}
		offset = s.sentOffset
		available = s.sendOffset - offset
		finishing = s.closeWrite && !s.finAcked
	case s.closeWrite && !s.finSent && !s.finAcked:
		if !b.allowNewData {
			return false
		}
		offset = s.sentOffset
		fin = true
	default:
		return false
	}
	if !b.canContinue() {
		return false
	}
	room := b.room()
	if room <= 0 {
		if len(b.payload) == 0 || !b.sealCurrent() || !b.canContinue() {
			return false
		}
		room = b.room()
	}
	if room < streamFrameOverhead(s.id, offset, 0) {
		if len(b.payload) == 0 || !b.sealCurrent() || !b.canContinue() {
			return false
		}
		room = b.room()
		if room < streamFrameOverhead(s.id, offset, 0) {
			return false
		}
	}
	dataLen := 0
	if available > 0 {
		maxData := maxStreamDataLen(room, s.id, offset)
		if maxData == 0 {
			if len(b.payload) == 0 || !b.sealCurrent() || !b.canContinue() {
				return false
			}
			room = b.room()
			maxData = maxStreamDataLen(room, s.id, offset)
		}
		if maxData <= 0 {
			return false
		}
		dataLen = int(min(available, uint64(maxData)))
		if finishing && uint64(dataLen) == available {
			fin = true
		}
	}
	headerLen := streamFrameOverhead(s.id, offset, dataLen)
	if headerLen+dataLen > room {
		return false
	}
	headerStart := len(b.payload)
	b.payload = appendStreamFrameHeader(b.payload, s.id, offset, dataLen, fin)
	dataStart := len(b.payload)
	b.payload = b.payload[:dataStart+dataLen]
	if dataLen > 0 {
		if copied := s.copySendDataLocked(b.payload[dataStart:], offset, dataLen); copied != dataLen {
			b.payload = b.payload[:headerStart]
			return false
		}
	}
	s.markSentLocked(offset, uint64(dataLen))
	if fromRetransmit {
		s.consumeRetransmitLocked(uint64(dataLen))
		b.c.statsFramesRetransmitted.Add(1)
	}
	if fin {
		s.finSent = true
	}
	b.noteStreamRange(streamRange{streamID: s.id, offset: offset, length: uint64(dataLen), fin: fin})
	return true
}

func udpxVarintLen(value uint64) int {
	switch {
	case value <= 0x3f:
		return 1
	case value <= 0x3fff:
		return 2
	case value <= 0x3fffffff:
		return 4
	default:
		return 8
	}
}

func streamFrameOverhead(streamID uint64, offset uint64, dataLen int) int {
	bodyLen := uint64(udpxVarintLen(streamID) + udpxVarintLen(offset) + dataLen)
	return 1 + udpxVarintLen(bodyLen) + udpxVarintLen(streamID) + udpxVarintLen(offset)
}

func maxStreamDataLen(room int, streamID uint64, offset uint64) int {
	if room <= 0 {
		return 0
	}
	dataLen := room
	for range 4 {
		next := room - streamFrameOverhead(streamID, offset, dataLen)
		if next == dataLen {
			break
		}
		if next < 0 {
			return 0
		}
		dataLen = next
	}
	if dataLen < 0 || streamFrameOverhead(streamID, offset, dataLen) > room {
		return 0
	}
	return dataLen
}

func appendStreamFrameHeader(dst []byte, streamID uint64, offset uint64, dataLen int, fin bool) []byte {
	bodyLen := uint64(udpxVarintLen(streamID) + udpxVarintLen(offset) + dataLen)
	var flags uint8
	if fin {
		flags = wire.FrameFlagStreamFin
	}
	dst = append(dst, byte(wire.FrameTypeStream)|flags<<wire.FrameFlagsShift)
	dst = wire.AppendVarint(dst, bodyLen)
	dst = wire.AppendVarint(dst, streamID)
	return wire.AppendVarint(dst, offset)
}

func ackContains(ranges []wire.PNRange, pn uint64) bool {
	for _, current := range ranges {
		if pn > current.End {
			continue
		}
		if pn >= current.Start {
			return true
		}
	}
	return false
}
