package leakcheck

import (
	"strings"
	"testing"
	"time"
)

func TestFindReportsLeakedGoroutine(t *testing.T) {
	before := Snapshot()
	release := make(chan struct{})
	done := make(chan struct{})
	go func() {
		close(done)
		<-release
	}()
	<-done
	leaked := Find(before, 50*time.Millisecond)
	if len(leaked) != 1 {
		t.Fatalf("%d leaked goroutines", len(leaked))
	}
	if !strings.Contains(leaked[0].Stack, "TestFindReportsLeakedGoroutine") {
		t.Fatalf("the leak was not reported with its stack:\n%s", leaked[0].Stack)
	}
	close(release)
}

func TestFindIgnoresFinishedGoroutine(t *testing.T) {
	before := Snapshot()
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		time.Sleep(5 * time.Millisecond)
	}()
	<-finished
	if leaked := Find(before, 50*time.Millisecond); len(leaked) != 0 {
		t.Fatalf("%d leaked goroutines", len(leaked))
	}
}

func TestCheckPassesOnCleanTest(t *testing.T) {
	Check(t)
	time.Sleep(time.Millisecond)
}
