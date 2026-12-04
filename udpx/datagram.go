package udpx

import (
	"bytes"
	"context"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	maxDatagramSize = 0xffff

	maxDatagramReassemblyCount = 64
	maxDatagramReassemblyBytes = 256 * 1024

	datagramReassemblyAge = 4 * time.Second
)

type datagramKey uint16

type datagramReassembly struct {
	parts  [][]byte
	added  time.Time
	size   int
	filled int
}

type datagramDefragger struct {
	entries map[datagramKey]*datagramReassembly
	order   []datagramKey
	bytes   int
	trace   *tracer
}

func newDatagramDefragger(trace *tracer) datagramDefragger {
	return datagramDefragger{entries: make(map[datagramKey]*datagramReassembly), trace: trace}
}

func (d *datagramDefragger) feed(data datagramData, now time.Time) ([]byte, bool, error) {
	if data.total == 0 || data.index >= data.total {
		return nil, false, E.New("invalid datagram fragment ", int(data.index), " of ", int(data.total))
	}
	if data.total == 1 {
		return append(make([]byte, 0, len(data.data)), data.data...), true, nil
	}
	d.expire(now)
	key := datagramKey(data.message)
	reassembly, loaded := d.entries[key]
	if !loaded || len(reassembly.parts) != int(data.total) {
		if loaded {
			d.remove(key)
		}
		reassembly = &datagramReassembly{
			parts: make([][]byte, int(data.total)),
			added: now,
		}
		d.entries[key] = reassembly
		d.order = append(d.order, key)
	}
	if reassembly.parts[data.index] != nil {
		return nil, false, nil
	}
	if reassembly.size+len(data.data) > maxDatagramSize {
		d.remove(key)
		return nil, false, E.New("reassembled datagram exceeds ", maxDatagramSize, " bytes")
	}
	reassembly.parts[data.index] = append([]byte(nil), data.data...)
	reassembly.size += len(data.data)
	reassembly.filled++
	d.bytes += len(data.data)
	for len(d.entries) > maxDatagramReassemblyCount || d.bytes > maxDatagramReassemblyBytes {
		if !d.evictOldest() {
			break
		}
	}
	if reassembly.filled != len(reassembly.parts) {
		return nil, false, nil
	}
	datagram := make([]byte, 0, reassembly.size)
	for _, part := range reassembly.parts {
		datagram = append(datagram, part...)
	}
	d.remove(key)
	return datagram, true, nil
}

func (d *datagramDefragger) expire(now time.Time) {
	for key, reassembly := range d.entries {
		if now.Sub(reassembly.added) >= datagramReassemblyAge {
			d.remove(key)
			d.trace.record("udpx:datagram_dropped", traceDatagramDrop{Message: uint16(key), Reason: "reassembly_timeout"})
		}
	}
}

func (d *datagramDefragger) evictOldest() bool {
	for len(d.order) > 0 {
		key := d.order[0]
		d.order = d.order[1:]
		if _, loaded := d.entries[key]; loaded {
			d.remove(key)
			d.trace.record("udpx:datagram_dropped", traceDatagramDrop{Message: uint16(key), Reason: "reassembly_limit"})
			return true
		}
	}
	return false
}

func (d *datagramDefragger) remove(key datagramKey) {
	reassembly, loaded := d.entries[key]
	if !loaded {
		return
	}
	d.bytes -= reassembly.size
	delete(d.entries, key)
}

// datagramMessage 是排队中的整条数据报：分片长度在第一次打包时按当时的 payloadSize 定下，
// 之后 payloadSize 变了就从头重新分片。
type datagramMessage struct {
	id     uint16
	data   []byte
	next   uint8
	total  uint8
	queued bool
}

func (m *datagramMessage) prepare(payloadSize int) int {
	fragmentLen := payloadSize - datagramHeaderLen
	total := max((len(m.data)+fragmentLen-1)/fragmentLen, 1)
	if m.next > 0 && int(m.total) != total {
		m.next = 0
	}
	if m.next == 0 {
		m.total = uint8(total)
	}
	return fragmentLen
}

func (m *datagramMessage) nextSize(fragmentLen int) int {
	return datagramHeaderLen + min(fragmentLen, len(m.data)-int(m.next)*fragmentLen)
}

func (m *datagramMessage) fragment(fragmentLen int) []byte {
	start := int(m.next) * fragmentLen
	end := min(start+fragmentLen, len(m.data))
	payload := appendDatagramHeader(nil, m.id, m.next, m.total, end-start)
	payload = append(payload, m.data[start:end]...)
	m.next++
	return payload
}

func requeueMessage(m *datagramMessage, queue *[]outFrame) {
	m.next = 0
	if m.queued {
		return
	}
	m.queued = true
	*queue = append(*queue, outFrame{message: m})
}

func (c *Conn) SendDatagram(data []byte) error {
	select {
	case <-c.ctx.Done():
		return context.Cause(c.ctx)
	default:
	}
	if len(data) > maxDatagramSize {
		return E.New("datagram of ", len(data), " bytes is larger than ", maxDatagramSize)
	}
	c.sendMu.Lock()
	message := &datagramMessage{id: c.send.datagramMessage, data: bytes.Clone(data), queued: true}
	c.send.datagramMessage++
	c.send.queueData(outFrame{message: message})
	c.sendMu.Unlock()
	c.tracer.record("udpx:datagram_sent", traceDatagram{Message: message.id, Fragments: 0, Length: len(data)})
	c.wake()
	return nil
}

func (c *Conn) handleDatagram(body []byte) error {
	if len(body) < 4 {
		return errShortFrame
	}
	data := parseDatagram(body)
	message, complete, err := c.defragger.feed(data, time.Now())
	if err != nil {
		return err
	}
	if !complete {
		return nil
	}
	c.tracer.record("udpx:datagram_received", traceDatagram{Message: data.message, Fragments: int(data.total), Length: len(message)})
	c.handler.OnDatagram(c, message)
	return nil
}
