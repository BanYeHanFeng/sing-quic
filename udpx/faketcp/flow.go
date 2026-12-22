package faketcp

import (
	"encoding/binary"
	"net/netip"
	"time"
)

// Timing constants follow a stock Linux TCP stack closely enough that the
// flow looks ordinary on the wire: delayed ACKs every second segment or after
// 40ms, a 200ms minimum RTO that doubles on timeout, an initial SYN timeout
// of one second and a small receive/retransmit working set.
const (
	delayedAckTimeout   = 40 * time.Millisecond
	delayedAckSegments  = 2
	rtoInitial          = time.Second
	rtoMin              = 200 * time.Millisecond
	rtoMax              = 3 * time.Second
	maxRetransmits      = 6
	maxUnackedSegments  = 512
	maxUnackedBytes     = 512 << 10
	maxOutOfOrderRanges = 32
	defaultIPv4MSS      = 536
	defaultIPv6MSS      = 1220
	synRetransmitFirst  = time.Second
	synRetransmitMax    = 16 * time.Second
	synRetransmitCount  = 6
)

// frameHeaderLen is the per-datagram framing prefix carried in the TCP
// payload. It lets the receiver recover datagram boundaries when the kernel
// coalesces consecutive segments into one GRO packet, which raw sockets get
// delivered whole.
const frameHeaderLen = 2

// appendFrame appends a datagram with its length prefix to dst.
func appendFrame(dst []byte, data []byte) []byte {
	dst = append(dst, 0, 0)
	binary.BigEndian.PutUint16(dst[len(dst)-frameHeaderLen:], uint16(len(data)))
	return append(dst, data...)
}

// splitFrames returns the datagrams packed in one TCP payload. It reports
// false when the payload is not framed (for example, a bare segment).
func splitFrames(payload []byte) ([][]byte, bool) {
	if len(payload) < frameHeaderLen {
		return nil, false
	}
	frames := make([][]byte, 0, 1)
	for offset := 0; offset < len(payload); {
		if len(payload)-offset < frameHeaderLen {
			return nil, false
		}
		length := int(binary.BigEndian.Uint16(payload[offset:]))
		offset += frameHeaderLen
		if length == 0 || length > len(payload)-offset {
			return nil, false
		}
		frames = append(frames, payload[offset:offset+length])
		offset += length
	}
	return frames, true
}

// seqBefore reports whether a precedes b in TCP sequence space.
func seqBefore(a, b uint32) bool {
	return int32(a-b) < 0
}

// defaultPeerMSS is the MSS assumed when the peer omits the option.
func defaultPeerMSS(ipv6 bool) uint16 {
	if ipv6 {
		return defaultIPv6MSS
	}
	return defaultIPv4MSS
}

type seqRange struct {
	from uint32
	to   uint32
}

// recvTracker mirrors the receive side sequence state a TCP peer would see:
// the next expected sequence number (what an ACK carries) plus the
// out-of-order ranges already received. Payload itself is delivered to the
// caller in arrival order; this tracker only decides what gets acknowledged.
type recvTracker struct {
	next    uint32
	ooo     []seqRange
	pending int
	ackAt   time.Time
}

func (r *recvTracker) reset(next uint32) {
	r.next = next
	r.ooo = r.ooo[:0]
	r.pending = 0
	r.ackAt = time.Time{}
}

// accept records a segment carrying length payload bytes (a FIN counts as one
// more sequence number). It reports whether the segment should be
// acknowledged immediately, which is what TCP does for duplicates and gaps.
func (r *recvTracker) accept(seq uint32, length int, fin bool) bool {
	total := uint32(length)
	if fin {
		total++
	}
	if total == 0 {
		return false
	}
	end := seq + total
	if !seqBefore(r.next, end) {
		return true
	}
	if seqBefore(r.next, seq) {
		r.insert(seq, end)
		return true
	}
	r.next = end
	r.advance()
	r.pending++
	return r.pending >= delayedAckSegments
}

func (r *recvTracker) advance() {
	for len(r.ooo) > 0 {
		first := r.ooo[0]
		if !seqBefore(r.next, first.to) {
			r.ooo = r.ooo[1:]
			continue
		}
		if seqBefore(r.next, first.from) {
			return
		}
		r.next = first.to
		r.ooo = r.ooo[1:]
	}
}

func (r *recvTracker) insert(from, to uint32) {
	merged := seqRange{from: from, to: to}
	kept := make([]seqRange, 0, len(r.ooo)+1)
	inserted := false
	for _, existing := range r.ooo {
		if seqBefore(existing.to, merged.from) {
			kept = append(kept, existing)
			continue
		}
		if seqBefore(merged.to, existing.from) {
			if !inserted {
				kept = append(kept, merged)
				inserted = true
			}
			kept = append(kept, existing)
			continue
		}
		if seqBefore(existing.from, merged.from) {
			merged.from = existing.from
		}
		if seqBefore(merged.to, existing.to) {
			merged.to = existing.to
		}
	}
	if !inserted {
		kept = append(kept, merged)
	}
	if len(kept) > maxOutOfOrderRanges {
		kept = kept[:maxOutOfOrderRanges]
	}
	r.ooo = kept
}

type unackedSegment struct {
	seq         uint32
	length      uint32
	flags       uint8
	payload     []byte
	sentAt      time.Time
	retransmits uint8
}

// sendTracker remembers unacknowledged segments so they can be retransmitted
// the way TCP would, while bounding the memory it pins to the send window.
type sendTracker struct {
	queue      []unackedSegment
	bytes      int
	una        uint32
	next       uint32
	rto        time.Duration
	srtt       time.Duration
	rttvar     time.Duration
	rttSampled bool
	dupAcks    int
}

func (s *sendTracker) reset(next uint32) {
	s.queue = s.queue[:0]
	s.bytes = 0
	s.una = next
	s.next = next
	s.rto = rtoInitial
	s.srtt = 0
	s.rttvar = 0
	s.rttSampled = false
	s.dupAcks = 0
}

func (s *sendTracker) record(seq uint32, flags uint8, payload []byte, length uint32, now time.Time) {
	segment := unackedSegment{seq: seq, length: length, flags: flags, sentAt: now}
	if len(payload) > 0 {
		segment.payload = append([]byte(nil), payload...)
	}
	s.queue = append(s.queue, segment)
	s.bytes += len(payload)
	if end := seq + length; seqBefore(s.next, end) {
		s.next = end
	}
	for len(s.queue) > maxUnackedSegments || s.bytes > maxUnackedBytes {
		s.dropHead()
	}
}

func (s *sendTracker) dropHead() {
	s.bytes -= len(s.queue[0].payload)
	s.una = s.queue[0].seq + s.queue[0].length
	s.queue = s.queue[1:]
	if len(s.queue) == 0 {
		s.queue = s.queue[:0]
	}
}

// ack consumes the peer's acknowledgement number and reports whether a fast
// retransmit of the oldest unacknowledged segment is due. Newly acknowledged
// data feeds the RFC 6298 round-trip estimator.
func (s *sendTracker) ack(ack uint32, now time.Time) bool {
	if seqBefore(s.next, ack) {
		return false
	}
	if seqBefore(ack, s.una) {
		return false
	}
	if ack == s.una {
		if s.una == s.next || len(s.queue) == 0 {
			return false
		}
		s.dupAcks++
		return s.dupAcks == 3
	}
	cut := 0
	var (
		sample  time.Duration
		sampled bool
	)
	for cut < len(s.queue) {
		segment := &s.queue[cut]
		if seqBefore(ack, segment.seq+segment.length) {
			break
		}
		if segment.retransmits == 0 {
			sample = now.Sub(segment.sentAt)
			sampled = true
		}
		s.bytes -= len(segment.payload)
		cut++
	}
	if cut > 0 {
		s.queue = s.queue[cut:]
		if len(s.queue) == 0 {
			s.queue = s.queue[:0]
		}
	}
	s.una = ack
	s.dupAcks = 0
	if sampled {
		s.observeRTT(sample)
	}
	return false
}

func (s *sendTracker) observeRTT(sample time.Duration) {
	if sample < 0 {
		sample = 0
	}
	if !s.rttSampled {
		s.rttSampled = true
		s.srtt = sample
		s.rttvar = sample / 2
	} else {
		diff := s.srtt - sample
		if diff < 0 {
			diff = -diff
		}
		s.rttvar = (3*s.rttvar + diff) / 4
		s.srtt = (7*s.srtt + sample) / 8
	}
	s.rto = min(max(s.srtt+4*s.rttvar, rtoMin), rtoMax)
}

func (s *sendTracker) fastRetransmit(now time.Time) (unackedSegment, bool) {
	if len(s.queue) == 0 {
		return unackedSegment{}, false
	}
	head := &s.queue[0]
	if head.retransmits >= maxRetransmits {
		return unackedSegment{}, false
	}
	head.retransmits++
	head.sentAt = now
	return *head, true
}

// due returns the oldest unacknowledged segment once its retransmission
// timer expired. Segments that exhausted their retry budget are dropped and
// reported through abandoned, mirroring a stack giving up on that segment.
func (s *sendTracker) due(now time.Time) (segment unackedSegment, ok bool, abandoned bool) {
	for len(s.queue) > 0 {
		head := &s.queue[0]
		if now.Sub(head.sentAt) < s.rto {
			return unackedSegment{}, false, false
		}
		if head.retransmits >= maxRetransmits {
			s.dropHead()
			abandoned = true
			continue
		}
		head.retransmits++
		head.sentAt = now
		s.rto = min(s.rto*2, rtoMax)
		return *head, true, false
	}
	return unackedSegment{}, false, abandoned
}

func (s *sendTracker) deadline() time.Time {
	if len(s.queue) == 0 {
		return time.Time{}
	}
	return s.queue[0].sentAt.Add(s.rto)
}

// payloadLimitFor returns the largest TCP payload a segment may carry: it is
// bounded both by the local path MTU and by the peer's advertised MSS, after
// the TCP options this side emits are subtracted.
func payloadLimitFor(addr netip.Addr, pathMTU int, peerMSS uint16, timestamp bool) int {
	limit := segmentMSS(addr, pathMTU)
	if peerMSS == 0 {
		peerMSS = defaultPeerMSS(!addr.Unmap().Is4())
	}
	if int(peerMSS) < limit {
		limit = int(peerMSS)
	}
	if timestamp {
		limit -= tcpTimestampOptionLen
	}
	if limit < 0 {
		return 0
	}
	return limit
}
