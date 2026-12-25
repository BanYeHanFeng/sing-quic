package engine

import (
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing/common/pipe"
)

const (
	streamChunkSize         = 32 * 1024
	streamRecvChunkSize     = 2048
	maxStreamRecvSegments   = 8192
	initialStreamWindow     = 512 * 1024
	maxStreamWindow         = 8 * 1024 * 1024
	initialConnectionWindow = 2 * 1024 * 1024
	maxConnectionWindow     = 16 * 1024 * 1024
	initialStreams          = 256
	maxSkippedStreams       = initialStreams * 2
)

var ErrStreamReset error = streamResetError{}

type streamResetError struct{}

func (streamResetError) Error() string {
	return "udpx: stream reset by the peer"
}

func (streamResetError) Is(target error) bool {
	return target == net.ErrClosed
}

type notifier struct {
	mu      sync.Mutex
	waiters []chan struct{}
	free    []chan struct{}
}

func (n *notifier) wait() chan struct{} {
	n.mu.Lock()
	defer n.mu.Unlock()
	var channel chan struct{}
	if count := len(n.free); count > 0 {
		channel = n.free[count-1]
		n.free = n.free[:count-1]
	} else {
		channel = make(chan struct{}, 1)
	}
	n.waiters = append(n.waiters, channel)
	return channel
}

func (n *notifier) done(channel chan struct{}) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for index, current := range n.waiters {
		if current == channel {
			n.waiters = append(n.waiters[:index], n.waiters[index+1:]...)
			break
		}
	}
	select {
	case <-channel:
	default:
	}
	n.free = append(n.free, channel)
}

func (n *notifier) notify() {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, channel := range n.waiters {
		select {
		case channel <- struct{}{}:
		default:
		}
	}
}

type receiveWindow struct {
	read     uint64
	received uint64
	limit    uint64
	window   uint64
	size     uint64
}

func newStreamReceiveWindow() receiveWindow {
	return receiveWindow{limit: initialStreamWindow, window: maxStreamWindow, size: initialStreamWindow}
}

func newConnectionReceiveWindow() receiveWindow {
	return receiveWindow{limit: initialConnectionWindow, window: maxConnectionWindow, size: initialConnectionWindow}
}

func (w *receiveWindow) add(n uint64) bool {
	w.received += n
	return w.received <= w.limit
}

func (w *receiveWindow) observe(end uint64) int {
	if end <= w.received {
		return 0
	}
	received := int(end - w.received)
	w.received = end
	return received
}

func (w *receiveWindow) onRead(n uint64) {
	w.read += n
}

func (w *receiveWindow) next() (uint64, bool) {
	if w.read < w.limit-w.size+w.size/2 {
		return 0, false
	}
	if w.size < w.window {
		w.size = min(w.size*2, w.window)
	}
	limit := w.read + w.size
	if limit <= w.limit {
		return 0, false
	}
	w.limit = limit
	return limit, true
}

type streamRange struct {
	streamID uint64
	offset   uint64
	length   uint64
	fin      bool
}

type sendRange struct {
	offset uint64
	length uint64
}

type sendChunk struct {
	offset uint64
	buffer *chunkBuffer
}

type chunkBuffer struct {
	data []byte
}

var sendChunkPool = sync.Pool{
	New: func() any {
		return &chunkBuffer{data: make([]byte, 0, streamChunkSize)}
	},
}

func acquireSendChunk() *chunkBuffer {
	buffer := sendChunkPool.Get().(*chunkBuffer)
	buffer.data = buffer.data[:0]
	return buffer
}

func (b *chunkBuffer) releaseSend() {
	if b == nil || cap(b.data) != streamChunkSize {
		return
	}
	b.data = b.data[:0]
	sendChunkPool.Put(b)
}

type recvSegment struct {
	offset uint64
	data   []byte
	buffer *chunkBuffer
}

var recvSegmentPool = sync.Pool{
	New: func() any {
		return &chunkBuffer{data: make([]byte, streamRecvChunkSize)}
	},
}

func acquireRecvSegment(data []byte) recvSegment {
	if len(data) <= streamRecvChunkSize {
		buffer := recvSegmentPool.Get().(*chunkBuffer)
		buffer.data = buffer.data[:streamRecvChunkSize]
		segmentData := buffer.data[:len(data)]
		copy(segmentData, data)
		return recvSegment{data: segmentData, buffer: buffer}
	}
	copied := make([]byte, len(data))
	copy(copied, data)
	return recvSegment{data: copied}
}

func releaseRecvSegment(segment recvSegment) {
	if segment.buffer == nil {
		return
	}
	segment.buffer.data = segment.buffer.data[:streamRecvChunkSize]
	recvSegmentPool.Put(segment.buffer)
}

func (c *sendChunk) data() []byte {
	return c.buffer.data
}

type Stream struct {
	conn            *Conn
	id              uint64
	mu              sync.Mutex
	sendChunks      []sendChunk
	sendOffset      uint64
	sentOffset      uint64
	ackedOffset     uint64
	sentRanges      []sendRange
	sentSpare       []sendRange
	retransmit      []streamRange
	retransSpare    []streamRange
	sendLimit       uint64
	closeWrite      bool
	finOffset       uint64
	finSent         bool
	finAcked        bool
	reset           bool
	resetSent       bool
	resetOffset     uint64
	resetCode       uint64
	recv            receiveWindow
	recvSegments    []recvSegment
	finReceived     bool
	recvFinOffset   uint64
	resetReceived   bool
	resetRecvOffset uint64
	readUnreported  uint64
	windowPending   bool
	windowLimit     uint64
	endErr          error
	doneKicked      bool
	readDeadline    pipe.Deadline
	writeDeadline   pipe.Deadline
	recvNote        notifier
	sendNote        notifier
}

func newStream(conn *Conn, id uint64) *Stream {
	return &Stream{
		conn:          conn,
		id:            id,
		sendLimit:     initialStreamWindow,
		recv:          newStreamReceiveWindow(),
		readDeadline:  pipe.MakeDeadline(),
		writeDeadline: pipe.MakeDeadline(),
	}
}

func (s *Stream) ID() uint64 {
	return s.id
}

func (s *Stream) LocalAddr() net.Addr {
	return s.conn.LocalAddr()
}

func (s *Stream) RemoteAddr() net.Addr {
	return s.conn.RemoteAddr()
}

func (s *Stream) SetDeadline(deadline time.Time) error {
	_ = s.SetReadDeadline(deadline)
	return s.SetWriteDeadline(deadline)
}

func (s *Stream) SetReadDeadline(deadline time.Time) error {
	s.readDeadline.Set(deadline)
	s.mu.Lock()
	s.recvNote.notify()
	s.mu.Unlock()
	return nil
}

func (s *Stream) SetWriteDeadline(deadline time.Time) error {
	s.writeDeadline.Set(deadline)
	s.mu.Lock()
	s.sendNote.notify()
	s.mu.Unlock()
	return nil
}

func (s *Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		s.mu.Lock()
		read := s.readLocked(p)
		if read > 0 {
			s.readUnreported += uint64(read)
			s.updateWindowLocked()
			s.maybeDoneLocked()
			s.mu.Unlock()
			s.conn.kickStreams()
			return read, nil
		}
		if err := s.readErrorLocked(); err != nil {
			s.mu.Unlock()
			return 0, err
		}
		wait := s.recvNote.wait()
		deadline := s.readDeadline.Wait()
		s.mu.Unlock()
		var waitErr error
		select {
		case <-wait:
		case <-deadline:
			waitErr = os.ErrDeadlineExceeded
		case <-s.conn.ctx.Done():
			waitErr = s.conn.closeCause()
		}
		s.recvNote.done(wait)
		if waitErr != nil {
			return 0, waitErr
		}
	}
}

func (s *Stream) readLocked(p []byte) int {
	read := 0
	consumed := 0
	for read < len(p) && consumed < len(s.recvSegments) {
		segment := &s.recvSegments[consumed]
		if segment.offset > s.recv.read {
			break
		}
		if segment.offset < s.recv.read {
			skip := s.recv.read - segment.offset
			if skip >= uint64(len(segment.data)) {
				releaseRecvSegment(*segment)
				s.recvSegments[consumed] = recvSegment{}
				consumed++
				continue
			}
			segment.offset += skip
			segment.data = segment.data[skip:]
		}
		copied := copy(p[read:], segment.data)
		read += copied
		segment.offset += uint64(copied)
		segment.data = segment.data[copied:]
		s.recv.read += uint64(copied)
		if len(segment.data) == 0 {
			releaseRecvSegment(*segment)
			s.recvSegments[consumed] = recvSegment{}
			consumed++
		}
	}
	if consumed > 0 {
		remaining := copy(s.recvSegments, s.recvSegments[consumed:])
		clear(s.recvSegments[remaining:])
		s.recvSegments = s.recvSegments[:remaining]
	}
	return read
}

func (s *Stream) readErrorLocked() error {
	switch {
	case s.resetReceived:
		return ErrStreamReset
	case s.reset:
		return net.ErrClosed
	case s.endErr != nil:
		return s.endErr
	case s.finReceived && s.recv.read >= s.recvFinOffset:
		return io.EOF
	case s.conn.ctx.Err() != nil:
		return s.conn.closeCause()
	}
	return nil
}

func (s *Stream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	written := 0
	for len(p) > 0 {
		s.mu.Lock()
		if err := s.writeErrorLocked(); err != nil {
			s.mu.Unlock()
			return written, err
		}
		available := s.sendLimit - s.sendOffset
		if available == 0 {
			wait := s.sendNote.wait()
			deadline := s.writeDeadline.Wait()
			s.mu.Unlock()
			err := s.waitWrite(wait, deadline)
			s.sendNote.done(wait)
			if err != nil {
				return written, err
			}
			continue
		}
		want := min(uint64(len(p)), available)
		allowed := s.conn.reserveSendData(want)
		if allowed == 0 {
			wait := s.conn.sendDataNote.wait()
			deadline := s.writeDeadline.Wait()
			s.mu.Unlock()
			err := s.waitWrite(wait, deadline)
			s.conn.sendDataNote.done(wait)
			if err != nil {
				return written, err
			}
			continue
		}
		s.appendSendLocked(p[:allowed])
		s.mu.Unlock()
		written += int(allowed)
		p = p[allowed:]
		s.conn.kickStreams()
	}
	return written, nil
}

func (s *Stream) writeErrorLocked() error {
	switch {
	case s.endErr != nil:
		return s.endErr
	case s.reset:
		return net.ErrClosed
	case s.closeWrite:
		return net.ErrClosed
	case s.conn.ctx.Err() != nil:
		return s.conn.closeCause()
	}
	return nil
}

func (s *Stream) waitWrite(wait <-chan struct{}, deadline <-chan struct{}) error {
	select {
	case <-wait:
		return nil
	case <-deadline:
		return os.ErrDeadlineExceeded
	case <-s.conn.ctx.Done():
		return s.conn.closeCause()
	}
}

func (s *Stream) appendSendLocked(p []byte) {
	for len(p) > 0 {
		if count := len(s.sendChunks); count > 0 {
			last := s.sendChunks[count-1].buffer
			if space := cap(last.data) - len(last.data); space > 0 {
				chunk := min(space, len(p))
				last.data = append(last.data, p[:chunk]...)
				s.sendOffset += uint64(chunk)
				p = p[chunk:]
				continue
			}
		}
		buffer := acquireSendChunk()
		buffer.data = buffer.data[:cap(buffer.data)]
		chunk := min(len(buffer.data), len(p))
		copy(buffer.data, p[:chunk])
		buffer.data = buffer.data[:chunk]
		s.sendChunks = append(s.sendChunks, sendChunk{offset: s.sendOffset, buffer: buffer})
		s.sendOffset += uint64(chunk)
		p = p[chunk:]
	}
}

func (s *Stream) copySendDataLocked(dst []byte, offset uint64, n int) int {
	written := 0
	for index := range s.sendChunks {
		chunk := &s.sendChunks[index]
		data := chunk.data()
		end := chunk.offset + uint64(len(data))
		if end <= offset {
			continue
		}
		if chunk.offset > offset+uint64(written) {
			break
		}
		position := byteOffset(offset+uint64(written), chunk.offset)
		copied := copy(dst[written:], data[position:])
		written += copied
		if written >= n {
			break
		}
	}
	return written
}

func (s *Stream) markSentLocked(offset uint64, length uint64) {
	if length > 0 {
		s.addSentRangeLocked(offset, length)
	}
	if end := offset + length; end > s.sentOffset {
		s.sentOffset = end
	}
}

func (s *Stream) addSentRangeLocked(offset uint64, length uint64) {
	if length == 0 {
		return
	}
	if count := len(s.sentRanges); count > 0 {
		last := s.sentRanges[count-1]
		lastEnd := last.offset + last.length
		switch {
		case lastEnd == offset:
			s.sentRanges[count-1].length += length
			return
		case lastEnd < offset:
			s.sentRanges = append(s.sentRanges, sendRange{offset: offset, length: length})
			return
		}
	} else {
		s.sentRanges = append(s.sentRanges, sendRange{offset: offset, length: length})
		return
	}
	inserted := sendRange{offset: offset, length: length}
	kept := make([]sendRange, 0, len(s.sentRanges)+1)
	merged := false
	for _, current := range s.sentRanges {
		currentEnd := current.offset + current.length
		insertedEnd := inserted.offset + inserted.length
		switch {
		case currentEnd < inserted.offset:
			kept = append(kept, current)
		case insertedEnd < current.offset:
			if !merged {
				kept = append(kept, inserted)
				merged = true
			}
			kept = append(kept, current)
		default:
			start := min(current.offset, inserted.offset)
			end := max(currentEnd, insertedEnd)
			inserted = sendRange{offset: start, length: end - start}
		}
	}
	if !merged {
		kept = append(kept, inserted)
	}
	s.sentRanges = kept
}

func (s *Stream) markAcked(offset uint64, length uint64, fin bool) {
	s.mu.Lock()
	if fin {
		s.finAcked = true
	}
	if length > 0 {
		s.removeSentRangeLocked(offset, length)
		s.removeRetransmitLocked(offset, length)
	}
	prefix := s.sentOffset
	if len(s.sentRanges) > 0 && s.sentRanges[0].offset < prefix {
		prefix = s.sentRanges[0].offset
	}
	if len(s.retransmit) > 0 && s.retransmit[0].offset < prefix {
		prefix = s.retransmit[0].offset
	}
	if prefix > s.ackedOffset {
		s.ackedOffset = prefix
		s.releaseSendChunksLocked()
	}
	s.maybeDoneLocked()
	s.mu.Unlock()
}

func (s *Stream) markLost(r streamRange) {
	s.mu.Lock()
	if s.reset {
		s.mu.Unlock()
		return
	}
	if r.length > 0 {
		s.removeSentRangeLocked(r.offset, r.length)
		offset := max(r.offset, s.ackedOffset)
		end := r.offset + r.length
		if end > offset {
			s.addRetransmitLocked(streamRange{streamID: r.streamID, offset: offset, length: end - offset})
		}
	}
	if r.fin && !s.finAcked {
		s.finSent = false
	}
	s.mu.Unlock()
}

func (s *Stream) addRetransmitLocked(r streamRange) {
	if r.length == 0 {
		return
	}
	index := 0
	for index < len(s.retransmit) && s.retransmit[index].offset < r.offset {
		index++
	}
	s.retransmit = append(s.retransmit, streamRange{})
	copy(s.retransmit[index+1:], s.retransmit[index:])
	s.retransmit[index] = r
	kept := s.retransmit[:1]
	for _, current := range s.retransmit[1:] {
		previous := &kept[len(kept)-1]
		if previous.offset+previous.length >= current.offset {
			end := max(previous.offset+previous.length, current.offset+current.length)
			previous.length = end - previous.offset
			continue
		}
		kept = append(kept, current)
	}
	for i := len(kept); i < len(s.retransmit); i++ {
		s.retransmit[i] = streamRange{}
	}
	s.retransmit = kept
}

func (s *Stream) removeRetransmitLocked(offset uint64, length uint64) {
	if len(s.retransmit) == 0 || length == 0 {
		return
	}
	start := offset
	end := offset + length
	kept := s.retransSpare[:0]
	for _, current := range s.retransmit {
		currentStart := current.offset
		currentEnd := current.offset + current.length
		if currentEnd <= start || currentStart >= end {
			kept = append(kept, current)
			continue
		}
		if currentStart < start {
			kept = append(kept, streamRange{streamID: current.streamID, offset: currentStart, length: start - currentStart})
		}
		if currentEnd > end {
			kept = append(kept, streamRange{streamID: current.streamID, offset: end, length: currentEnd - end})
		}
	}
	s.retransSpare = s.retransmit[:0]
	s.retransmit = kept
}

func (s *Stream) removeRetransmit(offset uint64, length uint64) {
	s.mu.Lock()
	s.removeRetransmitLocked(offset, length)
	s.mu.Unlock()
}

func (s *Stream) consumeRetransmitLocked(n uint64) {
	if len(s.retransmit) == 0 || n == 0 {
		return
	}
	head := s.retransmit[0]
	if head.length <= n {
		s.retransmit = s.retransmit[1:]
		return
	}
	s.retransmit[0] = streamRange{
		streamID: head.streamID,
		offset:   head.offset + n,
		length:   head.length - n,
	}
}

func (s *Stream) hasPendingSend() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reset {
		return false
	}
	if len(s.retransmit) > 0 {
		return true
	}
	if s.sentOffset < s.sendOffset {
		return true
	}
	return s.closeWrite && !s.finSent && !s.finAcked
}

func (s *Stream) removeSentRangeLocked(offset uint64, length uint64) {
	if length == 0 || len(s.sentRanges) == 0 {
		return
	}
	start := offset
	end := offset + length
	kept := s.sentSpare[:0]
	for _, current := range s.sentRanges {
		currentStart := current.offset
		currentEnd := current.offset + current.length
		if currentEnd <= start || currentStart >= end {
			kept = append(kept, current)
			continue
		}
		if currentStart < start {
			kept = append(kept, sendRange{offset: currentStart, length: start - currentStart})
		}
		if currentEnd > end {
			kept = append(kept, sendRange{offset: end, length: currentEnd - end})
		}
	}
	s.sentSpare = s.sentRanges[:0]
	s.sentRanges = kept
}

func (s *Stream) releaseSendChunksLocked() {
	released := 0
	for released < len(s.sendChunks) {
		chunk := s.sendChunks[released]
		if chunk.offset+uint64(len(chunk.data())) > s.ackedOffset {
			break
		}
		chunk.buffer.releaseSend()
		s.sendChunks[released] = sendChunk{}
		released++
	}
	if released == 0 {
		return
	}
	remaining := copy(s.sendChunks, s.sendChunks[released:])
	clear(s.sendChunks[remaining:])
	s.sendChunks = s.sendChunks[:remaining]
}

func (s *Stream) giveSendCredit(limit uint64) {
	s.mu.Lock()
	if limit > s.sendLimit {
		s.sendLimit = limit
		s.sendNote.notify()
	}
	s.mu.Unlock()
}

func (s *Stream) CloseWrite() error {
	s.mu.Lock()
	if s.closeWrite || s.reset {
		s.mu.Unlock()
		return nil
	}
	s.closeWrite = true
	s.finOffset = s.sendOffset
	s.sendNote.notify()
	s.mu.Unlock()
	s.conn.kickStreams()
	return nil
}

func (s *Stream) Close() error {
	s.mu.Lock()
	if s.reset {
		s.mu.Unlock()
		return nil
	}
	if s.closeWrite && s.recvFinishedLocked() {
		s.discardUnreadLocked()
		s.endLocked(net.ErrClosed)
		s.maybeDoneLocked()
		s.mu.Unlock()
		s.conn.kickStreams()
		return nil
	}
	s.reset = true
	s.resetPendingLocked()
	s.closeWrite = true
	s.finOffset = s.sendOffset
	s.discardSendLocked()
	s.discardUnreadLocked()
	s.endLocked(net.ErrClosed)
	s.maybeDoneLocked()
	s.mu.Unlock()
	s.conn.traceStream("stream:reset", s.id, "local")
	s.conn.kickStreams()
	return nil
}

func (s *Stream) resetPendingLocked() {
	s.resetOffset = s.sentOffset
	s.resetCode = wireErrorCodeStreamReset
	s.resetSent = false
}

func (s *Stream) discardSendLocked() {
	for index := range s.sendChunks {
		s.sendChunks[index].buffer.releaseSend()
		s.sendChunks[index] = sendChunk{}
	}
	s.sendChunks = nil
	s.sentRanges = nil
	s.retransmit = nil
	if unsent := s.sendOffset - s.sentOffset; unsent > 0 {
		s.sendOffset = s.sentOffset
		s.conn.releaseSendData(unsent)
	}
	s.sentOffset = s.sendOffset
	s.ackedOffset = s.sendOffset
}

func (s *Stream) discardUnreadLocked() uint64 {
	for index := range s.recvSegments {
		releaseRecvSegment(s.recvSegments[index])
		s.recvSegments[index] = recvSegment{}
	}
	s.recvSegments = nil
	var released uint64
	if s.recv.received > s.recv.read {
		released = s.recv.received - s.recv.read
		s.recv.read = s.recv.received
		s.readUnreported += released
	}
	return released
}

func (s *Stream) updateWindowLocked() {
	limit, moved := s.recv.next()
	if moved {
		s.windowPending = true
		s.windowLimit = limit
	}
}

func (s *Stream) push(offset uint64, data []byte, fin bool) (int, error) {
	end := offset + uint64(len(data))
	s.mu.Lock()
	defer s.mu.Unlock()
	if end > s.recv.limit {
		return 0, fmt.Errorf("%w: stream %d received to offset %d beyond limit %d", ErrFlowControlError, s.id, end, s.recv.limit)
	}
	if s.reset || s.resetReceived {
		return 0, nil
	}
	received := s.recv.observe(end)
	if len(data) > 0 && end > s.recv.read {
		if offset < s.recv.read {
			data = data[s.recv.read-offset:]
			offset = s.recv.read
		}
		if err := s.insertSegmentLocked(offset, data); err != nil {
			return 0, err
		}
	}
	if fin {
		if s.finReceived && s.recvFinOffset != end {
			return 0, fmt.Errorf("%w: stream %d conflicting final offset %d", ErrProtocolError, s.id, end)
		}
		s.finReceived = true
		s.recvFinOffset = end
	}
	s.recvNote.notify()
	s.maybeDoneLocked()
	return received, nil
}

func (s *Stream) insertSegmentLocked(offset uint64, data []byte) error {
	for _, current := range s.recvSegments {
		currentEnd := current.offset + uint64(len(current.data))
		if offset >= current.offset && offset+uint64(len(data)) <= currentEnd {
			return nil
		}
	}
	segment := acquireRecvSegment(data)
	segment.offset = offset
	end := offset + uint64(len(segment.data))
	if count := len(s.recvSegments); count > 0 {
		last := s.recvSegments[count-1]
		if last.offset+uint64(len(last.data)) <= segment.offset {
			if count >= maxStreamRecvSegments {
				releaseRecvSegment(segment)
				return fmt.Errorf("%w: stream %d has too many out-of-order segments", ErrProtocolError, s.id)
			}
			s.recvSegments = append(s.recvSegments, segment)
			return nil
		}
	}
	index := 0
	for index < len(s.recvSegments) && s.recvSegments[index].offset < segment.offset {
		index++
	}
	if index > 0 {
		previous := s.recvSegments[index-1]
		previousEnd := previous.offset + uint64(len(previous.data))
		if previousEnd > segment.offset {
			skip := previousEnd - segment.offset
			if skip >= uint64(len(segment.data)) {
				releaseRecvSegment(segment)
				return nil
			}
			segment.data = segment.data[skip:]
			segment.offset = previousEnd
		}
	}
	for index < len(s.recvSegments) {
		following := s.recvSegments[index]
		if following.offset >= end {
			break
		}
		followingEnd := following.offset + uint64(len(following.data))
		if followingEnd <= end {
			releaseRecvSegment(following)
			s.recvSegments = append(s.recvSegments[:index], s.recvSegments[index+1:]...)
			continue
		}
		segment.data = segment.data[:following.offset-segment.offset]
		break
	}
	if len(segment.data) == 0 {
		releaseRecvSegment(segment)
		return nil
	}
	if len(s.recvSegments) >= maxStreamRecvSegments {
		releaseRecvSegment(segment)
		return fmt.Errorf("%w: stream %d has too many out-of-order segments", ErrProtocolError, s.id)
	}
	s.recvSegments = append(s.recvSegments, recvSegment{})
	copy(s.recvSegments[index+1:], s.recvSegments[index:])
	s.recvSegments[index] = segment
	return nil
}

func (s *Stream) resetFromPeer(finalOffset uint64) (int, error) {
	s.mu.Lock()
	if s.resetReceived {
		same := s.resetRecvOffset == finalOffset
		s.mu.Unlock()
		if !same {
			return 0, fmt.Errorf("%w: stream %d conflicting reset final offset %d", ErrProtocolError, s.id, finalOffset)
		}
		return 0, nil
	}
	if finalOffset > s.recv.limit {
		s.mu.Unlock()
		return 0, fmt.Errorf("%w: stream %d reset offset %d beyond limit %d", ErrFlowControlError, s.id, finalOffset, s.recv.limit)
	}
	updated := s.recv.observe(finalOffset)
	s.resetReceived = true
	s.resetRecvOffset = finalOffset
	s.discardUnreadLocked()
	s.discardSendLocked()
	s.endLocked(ErrStreamReset)
	s.maybeDoneLocked()
	s.mu.Unlock()
	s.conn.kickStreams()
	return updated, nil
}

func (s *Stream) endLocked(err error) {
	if s.endErr == nil {
		s.endErr = err
	}
	s.sendNote.notify()
	s.recvNote.notify()
}

func (s *Stream) terminate(cause error) {
	s.mu.Lock()
	s.discardUnreadLocked()
	s.discardSendLocked()
	s.endLocked(cause)
	s.mu.Unlock()
}

func (s *Stream) recvFinishedLocked() bool {
	return s.resetReceived || (s.finReceived && s.recv.read >= s.recvFinOffset)
}

func (s *Stream) doneLocked() bool {
	recvDone := s.reset || s.recvFinishedLocked()
	if !recvDone {
		return false
	}
	var sendDone bool
	switch {
	case s.reset:
		sendDone = s.resetSent
	case s.resetReceived:
		sendDone = true
	case s.closeWrite:
		sendDone = s.finSent && s.finAcked
	}
	return sendDone
}

func (s *Stream) removableLocked() bool {
	return s.doneLocked()
}

func (s *Stream) maybeDoneLocked() {
	if !s.doneLocked() || s.doneKicked {
		return
	}
	s.doneKicked = true
	s.conn.kickStreams()
}

func byteOffset(absolute uint64, base uint64) uint64 {
	if absolute < base {
		return 0
	}
	return absolute - base
}

var _ net.Conn = (*Stream)(nil)

var _ interface {
	CloseWrite() error
} = (*Stream)(nil)
