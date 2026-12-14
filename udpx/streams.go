package udpx

import (
	"context"
	"sync"
	"sync/atomic"

	E "github.com/sagernet/sing/common/exceptions"
)

type streamTable struct {
	mu       sync.Mutex
	byID     map[uint32]*Stream
	outbound outboundStreamGate
	inbound  inboundStreamGate
	open     atomic.Int32
}

type outboundStreamGate struct {
	next       uint32
	credit     uint32
	creditWait chan struct{}
}

type inboundStreamGate struct {
	limit   uint32
	next    uint32
	skipped map[uint32]struct{}
}

func (c *Conn) OpenStream(ctx context.Context) (*Stream, error) {
	if !c.initiator {
		return nil, E.New("only the dialing side can open a stream")
	}
	for {
		c.streams.mu.Lock()
		if c.streams.outbound.next < c.streams.outbound.credit {
			id := c.streams.outbound.next
			c.streams.outbound.next++
			stream := newStream(c, id)
			c.streams.byID[id] = stream
			c.streams.mu.Unlock()
			c.streams.open.Add(1)
			c.queueFrame(newStreamFrame(stream, 0, false, nil))
			return stream, nil
		}
		creditWait := c.streams.outbound.creditWait
		c.streams.mu.Unlock()
		select {
		case <-creditWait:
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		case <-c.ctx.Done():
			return nil, context.Cause(c.ctx)
		}
	}
}

func (c *Conn) stream(id uint32) *Stream {
	c.streams.mu.Lock()
	defer c.streams.mu.Unlock()
	return c.streams.byID[id]
}

func (c *Conn) activeStreams() int {
	return int(c.streams.open.Load())
}

func (c *Conn) removeStream(id uint32) bool {
	c.streams.mu.Lock()
	_, loaded := c.streams.byID[id]
	if loaded {
		delete(c.streams.byID, id)
	}
	grant := loaded && !c.initiator
	if grant {
		c.streams.inbound.limit++
	}
	limit := c.streams.inbound.limit
	c.streams.mu.Unlock()
	if loaded {
		c.streams.open.Add(-1)
	}
	if grant {
		c.queueControl(appendMaxStreamsFrame(nil, limit))
	}
	return loaded
}

func (c *Conn) acceptOpenedStream(id uint32) (*Stream, error) {
	c.streams.mu.Lock()
	switch {
	case id < c.streams.inbound.next:
		if _, skipped := c.streams.inbound.skipped[id]; !skipped {
			c.streams.mu.Unlock()
			return nil, nil
		}
		delete(c.streams.inbound.skipped, id)
	case id >= c.streams.inbound.limit:
		limit := c.streams.inbound.limit
		c.streams.mu.Unlock()
		return nil, E.New("the peer opened stream ", id, " with a limit of ", limit)
	default:
		for skipped := c.streams.inbound.next; skipped < id; skipped++ {
			c.streams.inbound.skipped[skipped] = struct{}{}
		}
		c.streams.inbound.next = id + 1
	}
	stream := newStream(c, id)
	c.streams.byID[id] = stream
	c.streams.mu.Unlock()
	c.streams.open.Add(1)
	go c.handler.OnStream(c, stream)
	return stream, nil
}

func (c *Conn) releaseSkippedStream(id uint32) {
	c.streams.mu.Lock()
	if _, skipped := c.streams.inbound.skipped[id]; !skipped {
		c.streams.mu.Unlock()
		return
	}
	delete(c.streams.inbound.skipped, id)
	c.streams.inbound.limit++
	limit := c.streams.inbound.limit
	c.streams.mu.Unlock()
	c.queueControl(appendMaxStreamsFrame(nil, limit))
}

func (c *Conn) notifyStreams() {
	c.streams.mu.Lock()
	streams := make([]*Stream, 0, len(c.streams.byID))
	for _, stream := range c.streams.byID {
		streams = append(streams, stream)
	}
	c.streams.mu.Unlock()
	for _, stream := range streams {
		stream.signalSend()
	}
}
