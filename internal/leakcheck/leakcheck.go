// Package leakcheck detects goroutines that outlive a test.
//
// Check snapshots the running goroutines and registers a cleanup that waits
// for every goroutine created afterwards to exit. Runtime and test framework
// goroutines are ignored; a leaked protocol goroutine shows up with its stack.
package leakcheck

import (
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

const defaultGrace = 3 * time.Second

var ignoredPrefixes = []string{
	"testing.",
	"runtime.",
	"os/signal.",
	"internal/testlog.",
}

type Goroutine struct {
	ID    uint64
	Stack string
	Top   string
}

func Snapshot() map[uint64]Goroutine {
	buffer := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buffer, true)
		if n < len(buffer) {
			buffer = buffer[:n]
			break
		}
		buffer = make([]byte, len(buffer)*2)
	}
	snapshot := make(map[uint64]Goroutine)
	for _, block := range strings.Split(string(buffer), "\n\n") {
		block = strings.TrimSpace(block)
		if !strings.HasPrefix(block, "goroutine ") {
			continue
		}
		header, rest, _ := strings.Cut(block, "\n")
		fields := strings.Fields(header)
		if len(fields) < 2 {
			continue
		}
		id, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		snapshot[id] = Goroutine{ID: id, Stack: block, Top: topFrame(rest)}
	}
	return snapshot
}

func topFrame(stack string) string {
	for _, line := range strings.Split(stack, "\n") {
		if !strings.Contains(line, "(") || strings.HasPrefix(line, "\t") {
			continue
		}
		function := line
		if index := strings.Index(function, "("); index > 0 {
			function = function[:index]
		}
		if isIgnored(function) {
			continue
		}
		return function
	}
	return ""
}

func isIgnored(function string) bool {
	for _, prefix := range ignoredPrefixes {
		if strings.HasPrefix(function, prefix) {
			return true
		}
	}
	return false
}

func Find(before map[uint64]Goroutine, grace time.Duration) []Goroutine {
	deadline := time.Now().Add(grace)
	for {
		now := Snapshot()
		var leaked []Goroutine
		for id, goroutine := range now {
			if _, existed := before[id]; existed {
				continue
			}
			if goroutine.Top == "" {
				continue
			}
			leaked = append(leaked, goroutine)
		}
		if len(leaked) == 0 || time.Now().After(deadline) {
			return leaked
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func Check(t testing.TB) {
	t.Helper()
	before := Snapshot()
	t.Cleanup(func() {
		leaked := Find(before, defaultGrace)
		if len(leaked) == 0 {
			return
		}
		var message strings.Builder
		message.WriteString("goroutines outlived the test:")
		for _, goroutine := range leaked {
			message.WriteString("\n\n")
			message.WriteString(goroutine.Stack)
		}
		t.Error(message.String())
	})
}

func CheckGrace(t testing.TB, grace time.Duration) {
	t.Helper()
	before := Snapshot()
	t.Cleanup(func() {
		for _, goroutine := range Find(before, grace) {
			t.Errorf("goroutine outlived the test:\n%s", goroutine.Stack)
		}
	})
}
