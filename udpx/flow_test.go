package udpx

import (
	"testing"
)

// 初值就是刚建立连接时对端能灌入的上限，没人读时窗口不许自己往前跑。
func TestWindowHoldsInitialValue(t *testing.T) {
	window := newStreamReceiveWindow()
	if limit, moved := window.next(); moved {
		t.Fatalf("the window opened to %d without any read", limit)
	}
	window.received = window.limit
	if limit, moved := window.next(); moved {
		t.Fatalf("the window opened to %d while nobody read it", limit)
	}
	if window.received != initialStreamWindow {
		t.Fatalf("the peer filled %d bytes", window.received)
	}
}

// 读侧取走半个窗口之后才前进，并且窗口翻倍。
func TestWindowFollowsReader(t *testing.T) {
	window := newConnectionReceiveWindow()
	window.received = initialConnectionWindow
	window.read = initialConnectionWindow/2 - 1
	if _, moved := window.next(); moved {
		t.Fatal("the window moved before the reader took half of it")
	}
	window.read++
	limit, moved := window.next()
	if !moved {
		t.Fatal("the window did not move after the reader took half of it")
	}
	if limit != window.read+2*initialConnectionWindow {
		t.Fatalf("the window moved to %d instead of %d", limit, window.read+2*initialConnectionWindow)
	}
}

// 窗口一路翻倍到上限，之后保持上限继续跟着读侧滑动。
func TestWindowRampsToCap(t *testing.T) {
	window := newConnectionReceiveWindow()
	size := uint64(initialConnectionWindow)
	for {
		window.received = window.limit
		window.read = window.limit - size/2
		limit, moved := window.next()
		if !moved {
			t.Fatalf("the window did not move at %d bytes", size)
		}
		size = min(size*2, connectionWindow)
		if limit != window.read+size {
			t.Fatalf("the window moved to %d with a %d byte window", limit, size)
		}
		if size == connectionWindow {
			break
		}
	}
	window.received = window.limit
	window.read = window.limit - connectionWindow/2
	limit, moved := window.next()
	if !moved || limit != window.read+connectionWindow {
		t.Fatalf("the window moved to %d past its cap", limit)
	}
}

func TestWindowObserve(t *testing.T) {
	window := newStreamReceiveWindow()
	if received := window.observe(100); received != 100 {
		t.Fatalf("%d bytes were new", received)
	}
	if received := window.observe(100); received != 0 {
		t.Fatalf("%d bytes were new for a repeated offset", received)
	}
	if received := window.observe(150); received != 50 {
		t.Fatalf("%d bytes were new", received)
	}
	window.onRead(120)
	if window.read != 120 || window.received != 150 {
		t.Fatalf("the window counts read=%d received=%d", window.read, window.received)
	}
}

func TestWindowAddRefusesOverrun(t *testing.T) {
	window := newConnectionReceiveWindow()
	if !window.add(int(initialConnectionWindow)) {
		t.Fatal("the initial window was refused")
	}
	if window.add(1) {
		t.Fatal("a byte beyond the window was accepted")
	}
}
