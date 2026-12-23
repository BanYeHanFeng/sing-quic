package engine

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/udpx/wire"
)

func TestFECGFTable(t *testing.T) {
	for a := byte(1); a != 0; a++ {
		for b := byte(1); b != 0; b++ {
			product := gfMulTable[a][b]
			if product == 0 {
				t.Fatalf("gf(%d,%d) is zero", a, b)
			}
			if gfMulTable[b][a] != product {
				t.Fatalf("gf(%d,%d) is not commutative", a, b)
			}
			if gfMulTable[product][gfInvTable[b]] != a {
				t.Fatalf("inverse of %d failed for %d", b, a)
			}
		}
		if gfMulTable[a][gfInvTable[a]] != 1 {
			t.Fatalf("inverse of %d is not 1", a)
		}
	}
}

func TestFECSenderController(t *testing.T) {
	for _, tc := range []struct {
		loss  float64
		alpha float64
	}{
		{0.01, 0},
		{0.04, 0.125},
		{0.07, 0.25},
		{0.12, 0.375},
		{0.20, 0.5},
		{0.40, 0},
	} {
		s := &fecSender{loss: tc.loss}
		s.updateLevel()
		if s.alpha != tc.alpha {
			t.Fatalf("loss %v produced alpha %v, want %v", tc.loss, s.alpha, tc.alpha)
		}
	}
	s := &fecSender{}
	for _, tc := range []struct {
		loss  float64
		alpha float64
	}{
		{0.04, 0.125},
		{0.03, 0.125},
		{0.021, 0.125},
		{0.019, 0},
		{0.04, 0.125},
		{0.066, 0.25},
		{0.056, 0.25},
		{0.054, 0.125},
		{0.30, 0.5},
		{0.40, 0},
		{0.23, 0.5},
	} {
		s.loss = tc.loss
		s.updateLevel()
		if s.alpha != tc.alpha {
			t.Fatalf("loss %v produced alpha %v, want %v", tc.loss, s.alpha, tc.alpha)
		}
	}
}

func TestFECSenderFeedbackSmoothing(t *testing.T) {
	s := &fecSender{}
	s.onFeedback(0.1)
	if s.alpha == 0 {
		t.Fatal("first high feedback did not enable fec")
	}
	s.onFeedback(0.0)
	s.onFeedback(0.0)
	if s.alpha == 0 {
		t.Fatal("feeder dropped fec too quickly")
	}
	for range 8 {
		s.onFeedback(0.0)
	}
	if s.alpha != 0 {
		t.Fatal("fec stayed enabled under sustained clean feedback")
	}
}

func fecTestPayload(index int, size int) []byte {
	payload := make([]byte, size)
	binary.BigEndian.PutUint32(payload, uint32(index))
	for i := 4; i < size; i++ {
		payload[i] = byte(index*31 + i)
	}
	return payload
}

func fecTestSymbol(payload []byte) []byte {
	sym := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(sym, uint16(len(payload)))
	copy(sym[2:], payload)
	return sym
}

func encodeTestRepair(t *testing.T, symbolPNs map[uint64][]byte, repairPN uint64, seed uint32, window int) *wire.RepairFrame {
	t.Helper()
	base := fecRepairBase(repairPN)
	var pns []uint64
	for pn := range symbolPNs {
		if pn >= repairPN || pn < base {
			continue
		}
		if repairPN-base-pn >= fecWindowPN && repairPN > fecWindowPN {
			continue
		}
		pns = append(pns, pn)
	}
	sortUint64(pns)
	if len(pns) > window {
		pns = pns[len(pns)-window:]
	}
	maxLen := 0
	var mask uint64
	for _, pn := range pns {
		bit := pn - base
		if bit >= fecWindowPN {
			continue
		}
		mask |= 1 << bit
		if len(symbolPNs[pn]) > maxLen {
			maxLen = len(symbolPNs[pn])
		}
	}
	parity := make([]byte, maxLen)
	for _, pn := range pns {
		bit := pn - base
		if bit >= fecWindowPN {
			continue
		}
		coeff := fecCoefficient(seed, pn)
		gfScaleXor(parity, symbolPNs[pn], coeff)
	}
	return &wire.RepairFrame{Seed: seed, Mask: mask, Data: parity}
}

func sortUint64(values []uint64) {
	for i := 1; i < len(values); i++ {
		for j := i; j > 0 && values[j] < values[j-1]; j-- {
			values[j], values[j-1] = values[j-1], values[j]
		}
	}
}

func TestFECDecoderRecoversTwoLosses(t *testing.T) {
	now := time.Unix(1700000000, 0)
	receiver := &fecReceiver{storeUntil: now.Add(time.Minute)}
	payloads := make(map[uint64][]byte)
	symbols := make(map[uint64][]byte)
	for pn := uint64(1); pn <= 12; pn++ {
		payload := fecTestPayload(int(pn), 40+int(pn%3)*11)
		payloads[pn] = payload
		symbols[pn] = fecTestSymbol(payload)
	}
	lost := map[uint64]bool{5: true, 9: true}
	for pn := uint64(1); pn <= 12; pn++ {
		if lost[pn] {
			continue
		}
		receiver.onPacket(pn, now, false)
		recovered := receiver.onSourceSymbol(pn, payloads[pn], now)
		if len(recovered) != 0 {
			t.Fatalf("unexpected recovery before repair: %+v", recovered)
		}
	}
	receiver.onPacket(20, now, false)
	first := encodeTestRepair(t, symbols, 20, 7, 8)
	recovered, err := receiver.onRepair(20, first, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(recovered) != 0 {
		t.Fatalf("single equation recovered symbols: %+v", recovered)
	}
	receiver.onPacket(21, now, false)
	second := encodeTestRepair(t, symbols, 21, 8, 8)
	recovered, err = receiver.onRepair(21, second, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(recovered) != 2 {
		t.Fatalf("expected 2 recovered symbols, got %d", len(recovered))
	}
	got := make(map[uint64][]byte)
	for _, item := range recovered {
		got[item.pn] = item.payload
	}
	for pn := range lost {
		if !bytes.Equal(got[pn], payloads[pn]) {
			t.Fatalf("recovered payload for %d does not match", pn)
		}
	}
}

func TestFECDecoderLateSourceCompletesRow(t *testing.T) {
	now := time.Unix(1700000000, 0)
	receiver := &fecReceiver{storeUntil: now.Add(time.Minute)}
	payloads := make(map[uint64][]byte)
	symbols := make(map[uint64][]byte)
	for pn := uint64(1); pn <= 10; pn++ {
		payload := fecTestPayload(int(pn), 64)
		payloads[pn] = payload
		symbols[pn] = fecTestSymbol(payload)
	}
	lost := map[uint64]bool{4: true, 7: true}
	for pn := uint64(1); pn <= 10; pn++ {
		if lost[pn] {
			continue
		}
		receiver.onPacket(pn, now, false)
		receiver.onSourceSymbol(pn, payloads[pn], now)
	}
	receiver.onPacket(11, now, false)
	frame := encodeTestRepair(t, symbols, 11, 99, 8)
	recovered, err := receiver.onRepair(11, frame, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(recovered) != 0 {
		t.Fatalf("one equation with two unknowns resolved: %+v", recovered)
	}
	receiver.onPacket(4, now, false)
	recovered = receiver.onSourceSymbol(4, payloads[4], now)
	if len(recovered) != 1 || recovered[0].pn != 7 || !bytes.Equal(recovered[0].payload, payloads[7]) {
		t.Fatalf("late source did not complete the row: %+v", recovered)
	}
}

func TestFECSenderRepairRoundTrip(t *testing.T) {
	now := time.Unix(1700000000, 0)
	sender := &fecSender{level: 2, alpha: 0.25, rate: 100}
	receiver := &fecReceiver{storeUntil: now.Add(time.Minute)}
	const count = 64
	lostIndex := map[int]bool{4: true, 11: true, 18: true, 20: true, 33: true, 50: true}
	payloads := make(map[uint64][]byte)
	lostPayloads := make(map[uint64][]byte)
	recoveredPayloads := make(map[uint64][]byte)
	nextPN := uint64(100)
	sentAt := now
	for i := range count {
		pn := nextPN
		nextPN++
		payload := fecTestPayload(i, 60+(i%5)*37)
		payloads[pn] = payload
		sentAt = sentAt.Add(10 * time.Millisecond)
		sender.onDataSymbol(pn, payload, sentAt)
		if lostIndex[i] {
			lostPayloads[pn] = payload
		} else {
			receiver.onPacket(pn, sentAt, false)
			recovered := receiver.onSourceSymbol(pn, payload, sentAt)
			for _, item := range recovered {
				recoveredPayloads[item.pn] = item.payload
			}
			handleTestRecovered(t, recovered, payloads)
		}
		if sender.pending >= 1 {
			repairPN := nextPN
			nextPN++
			frame, ok := sender.buildRepair(repairPN, 1400)
			if !ok {
				t.Fatal("failed to build repair")
			}
			sender.pending -= 1
			receiver.onPacket(repairPN, sentAt, false)
			parsed := decodeTestRepair(t, frame)
			recovered, err := receiver.onRepair(repairPN, parsed, sentAt)
			if err != nil {
				t.Fatal(err)
			}
			for _, item := range recovered {
				recoveredPayloads[item.pn] = item.payload
			}
			handleTestRecovered(t, recovered, payloads)
		}
	}
	for pn, payload := range lostPayloads {
		recovered, ok := recoveredPayloads[pn]
		if !ok {
			t.Fatalf("lost packet %d was not recovered", pn)
		}
		if !bytes.Equal(recovered, payload) {
			t.Fatalf("recovered payload for %d mismatch", pn)
		}
	}
}

func TestFECDecoderDropsUnavailableEquation(t *testing.T) {
	now := time.Unix(1700000000, 0)
	receiver := &fecReceiver{storeUntil: now.Add(time.Minute)}
	payloads := make(map[uint64][]byte)
	symbols := make(map[uint64][]byte)
	for pn := uint64(1); pn <= 6; pn++ {
		payload := fecTestPayload(int(pn), 48)
		payloads[pn] = payload
		symbols[pn] = fecTestSymbol(payload)
	}
	receiver.onPacket(1, now, false)
	receiver.onSourceSymbol(1, payloads[1], now)
	receiver.onPacket(2, now, false)
	receiver.onPacket(4, now, false)
	receiver.onSourceSymbol(4, payloads[4], now)
	receiver.onPacket(10, now, false)
	window := encodeTestRepair(t, symbols, 10, 5, 8)
	recovered, err := receiver.onRepair(10, window, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(recovered) != 0 || len(receiver.rows) != 0 {
		t.Fatalf("equation with an unavailable known symbol was kept: %+v", recovered)
	}
}

func handleTestRecovered(t *testing.T, recovered []fecRecoveredSymbol, payloads map[uint64][]byte) {
	t.Helper()
	for _, item := range recovered {
		expected, loaded := payloads[item.pn]
		if !loaded {
			t.Fatalf("recovered unknown packet %d", item.pn)
		}
		if !bytes.Equal(item.payload, expected) {
			t.Fatalf("recovered payload for %d mismatch", item.pn)
		}
	}
}

func decodeTestRepair(t *testing.T, frame []byte) *wire.RepairFrame {
	t.Helper()
	var decoder wire.Decoder
	decoder.Reset(frame)
	if !decoder.Next() {
		t.Fatal("repair frame missing")
	}
	if decoder.Frame().Type != wire.FrameTypeRepair {
		t.Fatalf("frame type %d", decoder.Frame().Type)
	}
	parsed, err := wire.ParseRepairBody(decoder.Frame().Body)
	if err != nil {
		t.Fatal(err)
	}
	return &parsed
}

func TestFECDecoderRejectsFuturePacket(t *testing.T) {
	now := time.Unix(1700000000, 0)
	receiver := &fecReceiver{storeUntil: now.Add(time.Minute)}
	receiver.onPacket(10, now, false)
	frame := &wire.RepairFrame{Seed: 1, Mask: 1 << 10, Data: make([]byte, 16)}
	_, err := receiver.onRepair(10, frame, now)
	if err == nil {
		t.Fatal("repair referencing a future packet was accepted")
	}
	if _, err := receiver.onRepair(10, &wire.RepairFrame{Seed: 1, Data: make([]byte, 1)}, now); err == nil {
		t.Fatal("short repair symbol was accepted")
	}
}
