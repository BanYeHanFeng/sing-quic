package engine

import (
	"testing"
	"time"
)

func TestFECSimulateLossRegime(t *testing.T) {
	now := time.Unix(1700000000, 0)
	sender := &fecSender{level: 3, alpha: 0.375, rate: 300}
	receiver := &fecReceiver{storeUntil: now.Add(time.Minute)}
	nextPN := uint64(10)
	dataCount := 600
	lostPNs := map[uint64]bool{}
	recoveredPNs := map[uint64]bool{}
	recCount := func(items []fecRecoveredSymbol) {
		for _, item := range items {
			recoveredPNs[item.pn] = true
		}
	}
	for i := range dataCount {
		pn := nextPN
		nextPN++
		payload := fecTestPayload(i, 880)
		sentAt := now.Add(time.Duration(i) * time.Second / 300)
		sender.onDataSymbol(pn, payload, sentAt)
		lost := i%7 == 3 || i%13 == 8 || i%13 == 9
		if lost {
			lostPNs[pn] = true
		}
		if !lost {
			receiver.onPacket(pn, sentAt, false)
			rec := receiver.onSourceSymbol(pn, payload, sentAt)
			recCount(rec)
		}
		if sender.pending >= 1 {
			repairPN := nextPN
			nextPN++
			frame, ok := sender.buildRepair(repairPN, 1400)
			if !ok {
				t.Fatal("no repair")
			}
			sender.pending -= 1
			receiver.onPacket(repairPN, sentAt, false)
			parsed := decodeTestRepair(t, frame)
			rec, err := receiver.onRepair(repairPN, parsed, sentAt)
			if err != nil {
				t.Fatal(err)
			}
			recCount(rec)
		}
	}
	if len(recoveredPNs) != len(lostPNs) {
		t.Fatalf("recovered %d of %d lost symbols", len(recoveredPNs), len(lostPNs))
	}
	if len(receiver.rows) != 0 || sender.pending != 0 {
		t.Fatalf("decoder left %d rows, sender pending %v", len(receiver.rows), sender.pending)
	}
}
