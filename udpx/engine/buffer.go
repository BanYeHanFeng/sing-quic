package engine

import "sync"

const (
	packetBufferSize    = 2048
	inboundBatchPackets = 64
	connBufferCache     = 64
)

type packetBuffer struct {
	data []byte
}

var packetBufferPool = sync.Pool{
	New: func() any {
		return &packetBuffer{data: make([]byte, packetBufferSize)}
	},
}

func acquirePacketBuffer(size int) *packetBuffer {
	if size > packetBufferSize {
		return &packetBuffer{data: make([]byte, size)}
	}
	buffer := packetBufferPool.Get().(*packetBuffer)
	buffer.data = buffer.data[:size]
	return buffer
}

func (b *packetBuffer) release() {
	if b == nil {
		return
	}
	if cap(b.data) != packetBufferSize {
		return
	}
	b.data = b.data[:packetBufferSize]
	packetBufferPool.Put(b)
}

func (b *packetBuffer) Release() {
	b.release()
}

func (c *Conn) acquireSendBuffer(size int) *packetBuffer {
	if count := len(c.sendBuffers); count > 0 && size <= packetBufferSize {
		buffer := c.sendBuffers[count-1]
		c.sendBuffers = c.sendBuffers[:count-1]
		buffer.data = buffer.data[:size]
		return buffer
	}
	return acquirePacketBuffer(size)
}

func (c *Conn) releaseSendBuffer(buffer *packetBuffer) {
	if buffer == nil {
		return
	}
	if cap(buffer.data) != packetBufferSize || len(c.sendBuffers) >= connBufferCache {
		buffer.release()
		return
	}
	buffer.data = buffer.data[:packetBufferSize]
	c.sendBuffers = append(c.sendBuffers, buffer)
}

func (c *Conn) acquireRecvBuffer(size int) *packetBuffer {
	if size <= packetBufferSize {
		select {
		case buffer := <-c.recvBuffers:
			buffer.data = buffer.data[:size]
			return buffer
		default:
		}
	}
	return acquirePacketBuffer(size)
}

func (c *Conn) releaseRecvBuffer(buffer *packetBuffer) {
	if buffer == nil || cap(buffer.data) != packetBufferSize {
		return
	}
	buffer.data = buffer.data[:packetBufferSize]
	select {
	case c.recvBuffers <- buffer:
	default:
		packetBufferPool.Put(buffer)
	}
}

type inboundBatch struct {
	packets []inboundPacket
}

var inboundBatchPool = sync.Pool{
	New: func() any {
		return &inboundBatch{packets: make([]inboundPacket, 0, inboundBatchPackets)}
	},
}

func acquireInboundBatch() *inboundBatch {
	batch := inboundBatchPool.Get().(*inboundBatch)
	batch.packets = batch.packets[:0]
	return batch
}

func releaseInboundBatch(batch *inboundBatch) {
	if batch == nil {
		return
	}
	clear(batch.packets)
	batch.packets = batch.packets[:0]
	inboundBatchPool.Put(batch)
}

type rangeArena struct {
	ranges []streamRange
	refs   int
}

var rangeArenaPool = sync.Pool{
	New: func() any {
		return &rangeArena{ranges: make([]streamRange, 0, 2*maxSendBatch)}
	},
}

func acquireRangeArena() *rangeArena {
	arena := rangeArenaPool.Get().(*rangeArena)
	arena.ranges = arena.ranges[:0]
	arena.refs = 0
	return arena
}

func (a *rangeArena) retain() {
	a.refs++
}

func (a *rangeArena) release() {
	if a == nil {
		return
	}
	a.refs--
	if a.refs > 0 {
		return
	}
	a.ranges = a.ranges[:0]
	rangeArenaPool.Put(a)
}
