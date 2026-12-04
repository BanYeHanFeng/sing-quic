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

// receiveWindow 是连接级与流级共用的接收额度。
// 流级用 observe 把 received 推到见过的最大偏移，连接级用 add 累加。
type receiveWindow struct {
	read     uint64 // 上层已取走的字节
	received uint64 // 已收到的字节
	limit    uint64 // 已通告的上限
	window   uint64 // 窗口上限
	size     uint64 // 当前窗口大小，从初值翻倍到这个上限
}

func newStreamReceiveWindow() receiveWindow {
	return receiveWindow{limit: initialStreamWindow, window: streamWindow, size: initialStreamWindow}
}

func newConnectionReceiveWindow() receiveWindow {
	return receiveWindow{limit: initialConnectionWindow, window: connectionWindow, size: initialConnectionWindow}
}

// add 记入 n 个已收字节；超出已通告的窗口说明对端犯规。
func (w *receiveWindow) add(n int) bool {
	w.received += uint64(n)
	return w.received <= w.limit
}

// observe 把 received 推到 end，返回新增的字节数。
func (w *receiveWindow) observe(end uint64) int {
	if end <= w.received {
		return 0
	}
	received := int(end - w.received)
	w.received = end
	return received
}

// onRead 读侧归还额度。
func (w *receiveWindow) onRead(n int) {
	w.read += uint64(n)
}

// next 在读侧取走当前窗口一半以上时推进，返回新上限。
// 推进时窗口翻倍，直到 window 上限；没人读时窗口不动，初值于是真的生效。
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

// raiseLimit 把对端给的额度抬高到 limit，返回额度是否变大。
// 额度只涨不落，收包循环不需要为此抢发送锁。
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

// dataReceived 收到流数据：记入连接级接收额度，窗口移动时入队 MAX_DATA。
func (c *Conn) dataReceived(n int) error {
	if n == 0 {
		return nil
	}
	c.rxMu.Lock()
	if !c.rx.window.add(n) {
		received, limit := c.rx.window.received, c.rx.window.limit
		c.rxMu.Unlock()
		return E.New("connection received ", received, " bytes beyond its window ", limit)
	}
	limit, moved := c.rx.window.next()
	c.rxMu.Unlock()
	if moved {
		c.queueControl(appendMaxDataFrame(nil, limit))
	}
	return nil
}

// dataRead 读侧归还连接级接收额度。
func (c *Conn) dataRead(n int) {
	if n == 0 {
		return
	}
	c.rxMu.Lock()
	c.rx.window.onRead(n)
	limit, moved := c.rx.window.next()
	c.rxMu.Unlock()
	if moved {
		c.queueControl(appendMaxDataFrame(nil, limit))
	}
}

// dataDropped 丢弃已关闭的流上的数据，额度立即归还。
func (c *Conn) dataDropped(n int) {
	if n == 0 {
		return
	}
	c.rxMu.Lock()
	c.rx.window.add(n)
	c.rx.window.onRead(n)
	limit, moved := c.rx.window.next()
	c.rxMu.Unlock()
	if moved {
		c.queueControl(appendMaxDataFrame(nil, limit))
	}
}
