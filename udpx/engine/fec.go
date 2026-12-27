package engine

import (
	"encoding/binary"
	"errors"
	"math"
	"time"

	"github.com/sagernet/sing-quic/udpx/wire"
)

const (
	fecWindowPN        = 64
	fecMaxSendSymbols  = 64
	fecMaxRows         = 64
	fecMaxSymbolSize   = 8192
	fecMaxStoredSymbol = 128
	fecStoreDuration   = 5 * time.Second
	fecFeedbackPeriod  = 150 * time.Millisecond
	fecFeedbackIdle    = 500 * time.Millisecond
	fecLossWindow      = 192
	fecLossMargin      = 4
	fecLossMinSample   = 8
	fecMinRate         = 30.0
	fecWindowDuration  = 0.06
	fecMinWindow       = 8
	fecMaxWindow       = 48
	fecDataReserve     = 20
	fecRateInterval    = 100 * time.Millisecond
	fecTooLossyEnter   = 0.35
	fecTooLossyExit    = 0.27
	fecLossDownMargin  = 0.01
	fecStoreLossStart  = 0.015
)

var (
	fecAlphaLevels  = [4]float64{0, 0.25, 0.375, 0.5}
	fecUpThresholds = [3]float64{0.03, 0.06, 0.12}
	gfExp           [512]byte
	gfLog           [256]byte
	gfMulTable      [256][256]byte
	gfInvTable      [256]byte
)

func init() {
	x := 1
	for i := range 255 {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11d
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
	for a := 1; a < 256; a++ {
		row := &gfMulTable[a]
		for b := 1; b < 256; b++ {
			row[b] = gfExp[int(gfLog[a])+int(gfLog[b])]
		}
	}
	for a := 1; a < 256; a++ {
		gfInvTable[a] = gfExp[255-int(gfLog[a])]
	}
}

type FECConfig struct {
	Enabled bool
}

func gfScaleXor(dst, src []byte, coeff byte) {
	if coeff == 0 || len(src) == 0 {
		return
	}
	n := min(len(dst), len(src))
	table := &gfMulTable[coeff]
	for i := range n {
		dst[i] ^= table[src[i]]
	}
}

func fecRepairBase(repairPN uint64) uint64 {
	if repairPN > fecWindowPN {
		return repairPN - fecWindowPN
	}
	return 0
}

func fecCoefficient(seed uint32, pn uint64) byte {
	x := uint64(seed)*0x9e3779b97f4a7c15 ^ pn*0xc2b2ae3d27d4eb4f
	x ^= x >> 33
	x *= 0xff51afd7ed558ccd
	x ^= x >> 33
	x *= 0xc4ceb9fe1a85ec53
	x ^= x >> 33
	return byte(x%255) + 1
}

func fecMaxRepairSymbol(maxPayload int) int {
	maxL := maxPayload - 12
	for maxL > 0 {
		total := 1 + udpxVarintLen(uint64(12+maxL)) + 12 + maxL
		if total <= maxPayload {
			return maxL
		}
		maxL--
	}
	return 0
}

func fecDecodeSymbol(sym []byte) ([]byte, bool) {
	if len(sym) < 2 {
		return nil, false
	}
	length := int(binary.BigEndian.Uint16(sym[:2]))
	if length > len(sym)-2 {
		return nil, false
	}
	return sym[2 : 2+length], true
}

type fecState struct {
	sender   fecSender
	receiver fecReceiver
	queue    []fecRecoveredSymbol
}

type fecRecoveredSymbol struct {
	pn      uint64
	payload []byte
}

type fecSendSymbol struct {
	pn   uint64
	data []byte
}

type fecSender struct {
	level     int
	alpha     float64
	loss      float64
	lossSet   bool
	tooLossy  bool
	pending   float64
	seed      uint32
	symbols   []fecSendSymbol
	scratch   []byte
	parity    []byte
	selected  []int
	rateStart time.Time
	rateCount int
	rate      float64
}

func (s *fecSender) onFeedback(loss float64) {
	if !s.lossSet {
		s.loss = loss
		s.lossSet = true
	} else {
		s.loss = s.loss*0.5 + loss*0.5
	}
	s.updateLevel()
}

func (s *fecSender) updateLevel() {
	loss := s.loss
	if s.tooLossy {
		if loss < fecTooLossyExit {
			s.tooLossy = false
			s.level = 0
		}
	} else if loss > fecTooLossyEnter {
		s.tooLossy = true
		s.level = 0
	}
	if !s.tooLossy {
		for s.level < len(fecUpThresholds) && loss >= fecUpThresholds[s.level] {
			s.level++
		}
		for s.level > 0 && loss < fecUpThresholds[s.level-1]-fecLossDownMargin {
			s.level--
		}
	}
	previous := s.alpha
	s.alpha = fecAlphaLevels[s.level]
	if s.alpha == 0 && previous != 0 {
		s.pending = 0
		s.symbols = s.symbols[:0]
	}
}

func (s *fecSender) noteData(now time.Time) {
	if s.rateStart.IsZero() {
		s.rateStart = now
		s.rateCount = 1
		return
	}
	elapsed := now.Sub(s.rateStart)
	if elapsed >= fecRateInterval {
		sample := float64(s.rateCount) / elapsed.Seconds()
		if s.rate == 0 {
			s.rate = sample
		} else {
			s.rate = s.rate*0.5 + sample*0.5
		}
		s.rateStart = now
		s.rateCount = 1
		return
	}
	s.rateCount++
}

func (s *fecSender) active() bool {
	return s.alpha > 0 && s.rate >= fecMinRate
}

func (s *fecSender) reserve() int {
	if s.active() {
		return fecDataReserve
	}
	return 0
}

func (s *fecSender) window() int {
	window := int(math.Round(s.rate * fecWindowDuration))
	if window < fecMinWindow {
		window = fecMinWindow
	}
	if window > fecMaxWindow {
		window = fecMaxWindow
	}
	return window
}

func (s *fecSender) onDataSymbol(pn uint64, payload []byte, now time.Time) {
	s.noteData(now)
	if !s.active() || len(payload) > 65534 || len(payload)+2 > fecMaxSymbolSize {
		if !s.active() {
			s.symbols = s.symbols[:0]
			s.pending = 0
		}
		return
	}
	var reuse []byte
	for len(s.symbols) > 0 && (len(s.symbols) >= fecMaxSendSymbols || s.symbols[0].pn+fecWindowPN <= pn) {
		if reuse == nil {
			reuse = s.symbols[0].data
		}
		s.symbols[0] = fecSendSymbol{}
		s.symbols = s.symbols[1:]
	}
	size := 2 + len(payload)
	var data []byte
	if cap(reuse) >= size {
		data = reuse[:size]
	} else {
		data = make([]byte, size)
	}
	binary.BigEndian.PutUint16(data, uint16(len(payload)))
	copy(data[2:], payload)
	s.symbols = append(s.symbols, fecSendSymbol{pn: pn, data: data})
	s.pending += s.alpha
	if s.pending > 2 {
		s.pending = 2
	}
}

func (s *fecSender) buildRepair(repairPN uint64, maxPayload int) ([]byte, bool) {
	if !s.active() || len(s.symbols) == 0 {
		return nil, false
	}
	maxL := min(fecMaxRepairSymbol(maxPayload), fecMaxSymbolSize)
	if maxL < 2 {
		return nil, false
	}
	window := s.window()
	base := fecRepairBase(repairPN)
	s.selected = s.selected[:0]
	var mask uint64
	symbolLen := 0
	for i := len(s.symbols) - 1; i >= 0 && len(s.selected) < window; i-- {
		sym := &s.symbols[i]
		if sym.pn >= repairPN {
			continue
		}
		if sym.pn < base {
			break
		}
		if len(sym.data) > maxL {
			continue
		}
		bit := sym.pn - base
		if bit >= fecWindowPN {
			continue
		}
		mask |= 1 << bit
		s.selected = append(s.selected, i)
		if len(sym.data) > symbolLen {
			symbolLen = len(sym.data)
		}
	}
	if len(s.selected) == 0 || symbolLen == 0 {
		return nil, false
	}
	s.seed++
	seed := s.seed
	if cap(s.parity) < symbolLen {
		s.parity = make([]byte, symbolLen)
	} else {
		s.parity = s.parity[:symbolLen]
	}
	clear(s.parity)
	for _, index := range s.selected {
		sym := &s.symbols[index]
		coeff := fecCoefficient(seed, sym.pn)
		table := &gfMulTable[coeff]
		data := sym.data
		parity := s.parity
		for i, b := range data {
			parity[i] ^= table[b]
		}
	}
	frame := wire.AppendRepair(s.scratch[:0], wire.RepairFrame{
		Seed: seed,
		Mask: mask,
		Data: s.parity,
	})
	if len(frame) > maxPayload {
		return nil, false
	}
	s.scratch = frame
	return frame, true
}

const (
	lossStateMissing uint8 = iota
	lossStateNormal
	lossStateRecovered
)

type fecLossTracker struct {
	initialized bool
	base        uint64
	largest     uint64
	states      [fecLossWindow]uint8
}

func (t *fecLossTracker) record(pn uint64, state uint8) {
	if !t.initialized {
		t.initialized = true
		t.base = pn
		t.largest = pn
		clear(t.states[:])
		t.states[0] = state
		return
	}
	if pn < t.base {
		return
	}
	if pn >= t.base+fecLossWindow {
		delta := pn - t.base - fecLossWindow + 1
		if delta >= fecLossWindow {
			clear(t.states[:])
			t.base = pn
		} else {
			copy(t.states[:], t.states[int(delta):])
			clear(t.states[fecLossWindow-int(delta):])
			t.base += delta
		}
	}
	if pn > t.largest {
		t.largest = pn
	}
	index := int(pn - t.base)
	switch state {
	case lossStateNormal:
		if t.states[index] == lossStateMissing {
			t.states[index] = lossStateNormal
		}
	case lossStateRecovered:
		if t.states[index] == lossStateMissing {
			t.states[index] = lossStateRecovered
		}
	}
}

func (t *fecLossTracker) sample() (float64, bool) {
	if !t.initialized || t.largest < fecLossMargin {
		return 0, false
	}
	end := t.largest - fecLossMargin
	if end < t.base {
		return 0, false
	}
	total := int(end-t.base) + 1
	if total < fecLossMinSample {
		return 0, false
	}
	normal := 0
	for i := range total {
		if t.states[i] == lossStateNormal {
			normal++
		}
	}
	return 1 - float64(normal)/float64(total), true
}

func (t *fecLossTracker) check(pn uint64) (bool, bool) {
	if !t.initialized || pn < t.base || pn > t.largest {
		return false, false
	}
	return true, t.states[int(pn-t.base)] != lossStateMissing
}

type fecRow struct {
	pns    []uint64
	coeffs []byte
	rhs    []byte
}

func (r *fecRow) index(pn uint64) int {
	for i, value := range r.pns {
		if value == pn {
			return i
		}
		if value > pn {
			break
		}
	}
	return -1
}

func (r *fecRow) removeAt(index int) {
	copy(r.pns[index:], r.pns[index+1:])
	r.pns = r.pns[:len(r.pns)-1]
	copy(r.coeffs[index:], r.coeffs[index+1:])
	r.coeffs = r.coeffs[:len(r.coeffs)-1]
}

func (r *fecRow) xorCoeff(pn uint64, coeff byte) {
	index := 0
	for index < len(r.pns) && r.pns[index] < pn {
		index++
	}
	if index < len(r.pns) && r.pns[index] == pn {
		value := r.coeffs[index] ^ coeff
		if value == 0 {
			r.removeAt(index)
		} else {
			r.coeffs[index] = value
		}
		return
	}
	r.pns = append(r.pns, 0)
	copy(r.pns[index+1:], r.pns[index:])
	r.pns[index] = pn
	r.coeffs = append(r.coeffs, 0)
	copy(r.coeffs[index+1:], r.coeffs[index:])
	r.coeffs[index] = coeff
}

func (r *fecRow) normalize() {
	pivot := r.coeffs[0]
	if pivot == 1 {
		return
	}
	inv := gfInvTable[pivot]
	table := &gfMulTable[inv]
	for i := range r.coeffs {
		r.coeffs[i] = table[r.coeffs[i]]
	}
	for i := range r.rhs {
		r.rhs[i] = table[r.rhs[i]]
	}
}

type fecReceiver struct {
	tracker      fecLossTracker
	symbols      map[uint64][]byte
	rows         map[uint64]*fecRow
	scratch      []byte
	maxSymbolPN  uint64
	storeUntil   time.Time
	lastPacketAt time.Time
	nextFeedback time.Time
	feedbackLoss float64
	feedbackSet  bool
}

func (r *fecReceiver) expire(now time.Time) {
	if !r.storeUntil.IsZero() && !now.Before(r.storeUntil) {
		r.storeUntil = time.Time{}
		r.symbols = nil
		r.rows = nil
	}
}

func (r *fecReceiver) onPacket(pn uint64, now time.Time, recovered bool) {
	if recovered {
		r.tracker.record(pn, lossStateRecovered)
		return
	}
	r.tracker.record(pn, lossStateNormal)
	r.lastPacketAt = now
}

func (r *fecReceiver) storeSymbol(pn uint64, sym []byte) {
	if r.symbols == nil {
		r.symbols = make(map[uint64][]byte)
	}
	r.symbols[pn] = sym
	if pn > r.maxSymbolPN {
		r.maxSymbolPN = pn
	}
	for key := range r.symbols {
		if key+fecMaxStoredSymbol < r.maxSymbolPN && key != pn {
			delete(r.symbols, key)
		}
	}
	for len(r.symbols) > fecMaxStoredSymbol {
		var oldest uint64
		first := true
		for key := range r.symbols {
			if first || key < oldest {
				oldest = key
				first = false
			}
		}
		if oldest == pn {
			break
		}
		delete(r.symbols, oldest)
	}
}

func (r *fecReceiver) onSourceSymbol(pn uint64, payload []byte, now time.Time) []fecRecoveredSymbol {
	r.expire(now)
	if !now.Before(r.storeUntil) || len(payload) > 65534 || len(payload)+2 > fecMaxSymbolSize {
		return nil
	}
	sym := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(sym, uint16(len(payload)))
	copy(sym[2:], payload)
	r.storeSymbol(pn, sym)
	var out []fecRecoveredSymbol
	r.substitute(pn, sym, &out)
	return out
}

func (r *fecReceiver) onRepair(repairPN uint64, frame *wire.RepairFrame, now time.Time) ([]fecRecoveredSymbol, error) {
	r.expire(now)
	r.storeUntil = now.Add(fecStoreDuration)
	symbolLen := len(frame.Data)
	if symbolLen < 2 || symbolLen > fecMaxSymbolSize {
		return nil, errors.New("udpx: invalid repair symbol length")
	}
	base := fecRepairBase(repairPN)
	var pns []uint64
	var coeffs []byte
	rhs := append(r.scratch[:0], frame.Data...)
	r.scratch = rhs
	for bit := range fecWindowPN {
		if frame.Mask&(uint64(1)<<bit) == 0 {
			continue
		}
		pn := base + uint64(bit)
		if pn >= repairPN {
			return nil, errors.New("udpx: repair covers invalid packet number")
		}
		coeff := fecCoefficient(frame.Seed, pn)
		if sym, stored := r.symbols[pn]; stored {
			if len(sym) > symbolLen {
				return nil, nil
			}
			gfScaleXor(rhs, sym, coeff)
			continue
		}
		known, received := r.tracker.check(pn)
		if !known || received {
			return nil, nil
		}
		pns = append(pns, pn)
		coeffs = append(coeffs, coeff)
	}
	if len(pns) == 0 {
		return nil, nil
	}
	row := &fecRow{pns: pns, coeffs: coeffs, rhs: append([]byte(nil), rhs...)}
	var out []fecRecoveredSymbol
	r.insertRow(row, &out)
	return out, nil
}

func (r *fecReceiver) insertRow(row *fecRow, out *[]fecRecoveredSymbol) {
	for {
		substituted := false
		for index := 0; index < len(row.pns); {
			sym, stored := r.symbols[row.pns[index]]
			if !stored {
				index++
				continue
			}
			if len(sym) > len(row.rhs) {
				return
			}
			gfScaleXor(row.rhs, sym, row.coeffs[index])
			row.removeAt(index)
			substituted = true
		}
		if !substituted {
			break
		}
	}
	for len(row.pns) > 0 {
		pivot := row.pns[0]
		existing := r.rows[pivot]
		if existing == nil {
			row.normalize()
			if len(row.pns) == 1 {
				r.solveRow(row, out)
				return
			}
			if r.rows == nil {
				r.rows = make(map[uint64]*fecRow)
			}
			r.rows[pivot] = row
			r.trimRows()
			return
		}
		factor := row.coeffs[0]
		if len(row.rhs) < len(existing.rhs) {
			row.rhs = append(row.rhs, make([]byte, len(existing.rhs)-len(row.rhs))...)
		} else if len(existing.rhs) < len(row.rhs) {
			existing.rhs = append(existing.rhs, make([]byte, len(row.rhs)-len(existing.rhs))...)
		}
		gfScaleXor(row.rhs, existing.rhs, factor)
		row.removeAt(0)
		for i := 1; i < len(existing.pns); i++ {
			coeff := gfMulTable[factor][existing.coeffs[i]]
			if coeff != 0 {
				row.xorCoeff(existing.pns[i], coeff)
			}
		}
	}
}

func (r *fecReceiver) trimRows() {
	for pivot := range r.rows {
		if pivot+fecMaxStoredSymbol < r.maxSymbolPN {
			delete(r.rows, pivot)
		}
	}
	for len(r.rows) > fecMaxRows {
		var oldest uint64
		first := true
		for pivot := range r.rows {
			if first || pivot < oldest {
				oldest = pivot
				first = false
			}
		}
		delete(r.rows, oldest)
	}
}

func (r *fecReceiver) solveRow(row *fecRow, out *[]fecRecoveredSymbol) {
	pn := row.pns[0]
	inv := gfInvTable[row.coeffs[0]]
	table := &gfMulTable[inv]
	sym := make([]byte, len(row.rhs))
	for i := range row.rhs {
		sym[i] = table[row.rhs[i]]
	}
	payload, ok := fecDecodeSymbol(sym)
	if !ok {
		return
	}
	sym = sym[:2+len(payload)]
	r.tracker.record(pn, lossStateRecovered)
	r.storeSymbol(pn, sym)
	*out = append(*out, fecRecoveredSymbol{pn: pn, payload: sym[2:]})
	r.substitute(pn, sym, out)
}

func (r *fecReceiver) substitute(pn uint64, sym []byte, out *[]fecRecoveredSymbol) {
	if len(r.rows) == 0 {
		return
	}
	affected := make([]*fecRow, 0, 4)
	for pivot, row := range r.rows {
		if row.index(pn) < 0 {
			continue
		}
		delete(r.rows, pivot)
		affected = append(affected, row)
	}
	for _, row := range affected {
		index := row.index(pn)
		if index < 0 {
			continue
		}
		coeff := row.coeffs[index]
		if len(sym) > len(row.rhs) {
			continue
		}
		gfScaleXor(row.rhs, sym, coeff)
		row.removeAt(index)
		r.insertRow(row, out)
	}
}

func (r *fecReceiver) buildFeedback(now time.Time) ([]byte, bool) {
	r.expire(now)
	if now.Before(r.nextFeedback) {
		return nil, false
	}
	r.nextFeedback = now.Add(fecFeedbackPeriod)
	if now.Sub(r.lastPacketAt) > fecFeedbackIdle {
		return nil, false
	}
	sample, ok := r.tracker.sample()
	if !ok {
		return nil, false
	}
	if sample > fecStoreLossStart {
		r.storeUntil = now.Add(fecStoreDuration)
	}
	if !r.feedbackSet {
		r.feedbackLoss = sample
		r.feedbackSet = true
	} else {
		r.feedbackLoss = r.feedbackLoss*0.5 + sample*0.5
	}
	loss := min(max(r.feedbackLoss, 0), 1)
	return wire.AppendFECFeedback(nil, uint16(loss*65535+0.5)), true
}

func (c *Conn) fecDataReserve() int {
	if c.fec == nil {
		return 0
	}
	return c.fec.sender.reserve()
}

func (c *Conn) recordFECSymbol(pn uint64, payload []byte, now time.Time) {
	if c.fec == nil {
		return
	}
	c.fec.sender.onDataSymbol(pn, payload, now)
}

func (c *Conn) appendFECRepair(b *packetBuilder) {
	if c.fec == nil || c.closing || !b.canContinue() {
		return
	}
	s := &c.fec.sender
	if s.alpha == 0 || s.pending < 1 || !s.active() || !b.canContinue() {
		return
	}
	packetNumber := c.sendPN
	payload, ok := s.buildRepair(packetNumber, c.maxPayload(b.path, packetNumber))
	if !ok {
		s.pending = 0
		return
	}
	packet, meta, err := c.sealPacket(b.path, packetNumber, payload)
	if err != nil {
		return
	}
	meta.trace = c.traceFrames(payload)
	meta.ackEliciting = true
	meta.repairs = 1
	c.sendPN++
	b.packets = append(b.packets, packet)
	b.metas = append(b.metas, meta)
	c.trackSentPacket(meta, b.now)
	c.statsFECRepairsSent.Add(1)
	c.statsFECRepairBytesSent.Add(uint64(len(payload)))
	s.pending -= 1
}

func (c *Conn) queueFECRecovered(items []fecRecoveredSymbol) {
	if len(items) == 0 {
		return
	}
	c.fec.queue = append(c.fec.queue, items...)
}

func (c *Conn) drainFECRecovered(now time.Time) {
	if c.fec == nil {
		return
	}
	for {
		queue := c.fec.queue
		if len(queue) == 0 {
			return
		}
		c.fec.queue = nil
		for _, item := range queue {
			if c.closing {
				return
			}
			c.handleRecoveredPayload(item.pn, item.payload, now)
		}
	}
}

func (c *Conn) handleRecoveredPayload(pn uint64, payload []byte, now time.Time) {
	if c.closing {
		return
	}
	if !c.rx.acceptable(pn) {
		return
	}
	c.recvPN.Update(pn)
	outOfOrder := c.rx.accept(pn, now)
	c.statsFECRecovered.Add(1)
	c.traceFECRecovered(pn, len(payload))
	if c.fec != nil {
		c.fec.receiver.onPacket(pn, now, true)
	}
	_, _, closeFrame, aborted := c.processFrames(nil, payload, pn, now)
	if aborted || c.closing {
		return
	}
	if closeFrame != nil {
		cause := closeErrorOfFrame(*closeFrame)
		chosen, notify := c.decideClose(cause, false)
		c.beginClose(chosen, notify, now)
		return
	}
	c.rx.noteAckEliciting(outOfOrder, now, c.delayedAck())
}
