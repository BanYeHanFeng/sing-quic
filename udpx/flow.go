package udpx

import (
	"sync/atomic"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	initialStreamWindow = 512 * 1024

	initialConnectionWindow = 2 * 1024 * 1024

	streamWindow = 8 * 1024 * 1024

	connectionWindow = 16 * 1024 * 1024

	initialStreams = 256
)

type receiveWindow struct {
	read     uint64
	received uint64
	limit    uint64
	window   uint64
	size     uint64
}

func newStreamReceiveWindow() receiveWindow {
	return receiveWindow{limit: initialStreamWindow, window: streamWindow, size: initialStreamWindow}
}

func newConnectionReceiveWindow() receiveWindow {
	return receiveWindow{limit: initialConnectionWindow, window: connectionWindow, size: initialConnectionWindow}
}

func (w *receiveWindow) add(n int) bool {
	w.received += uint64(n)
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

func (w *receiveWindow) onRead(n int) {
	w.read += uint64(n)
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

func raiseLimit(limit *atomic.Uint64, value uint64) bool {
	for {
		current := limit.Load()
		if value <= current {
			return false
		}
		if limit.CompareAndSwap(current, value) {
			return true
		}
	}
}

func (c *Conn) dataReceived(n int) error {
	if n == 0 {
		return nil
	}
	c.recv.mu.Lock()
	if !c.recv.window.add(n) {
		received, limit := c.recv.window.received, c.recv.window.limit
		c.recv.mu.Unlock()
		return E.New("connection received ", received, " bytes beyond its window ", limit)
	}
	limit, moved := c.recv.window.next()
	c.recv.mu.Unlock()
	if moved {
		c.queueControl(appendMaxDataFrame(nil, limit))
	}
	return nil
}

func (c *Conn) dataRead(n int) {
	if n == 0 {
		return
	}
	c.recv.mu.Lock()
	c.recv.window.onRead(n)
	limit, moved := c.recv.window.next()
	c.recv.mu.Unlock()
	if moved {
		c.queueControl(appendMaxDataFrame(nil, limit))
	}
}

func (c *Conn) dataDropped(n int) {
	if n == 0 {
		return
	}
	c.recv.mu.Lock()
	c.recv.window.add(n)
	c.recv.window.onRead(n)
	limit, moved := c.recv.window.next()
	c.recv.mu.Unlock()
	if moved {
		c.queueControl(appendMaxDataFrame(nil, limit))
	}
}
