package faketcp

import (
	"crypto/rand"
	"encoding/binary"
	"time"
)

// Linux TCP stack profile shared by both ends: the dialer runs on Android and
// the listener on Linux. Values follow a stock Linux stack with default
// sysctls and timestamps enabled.
const (
	linuxTTL              = 64
	linuxWindowScale      = 7
	linuxWindow           = 64128
	linuxMaxWindow        = 3 << 20
	tcpTimestampOptionLen = 12
)

type tcpStack struct {
	ttl       uint8
	scale     uint8
	window    uint32
	maxWindow uint32
}

var linuxStackProfile = tcpStack{
	ttl:       linuxTTL,
	scale:     linuxWindowScale,
	window:    linuxWindow,
	maxWindow: linuxMaxWindow,
}

type synOffer struct {
	mss   uint16
	scale int8
	sack  bool
	ts    bool
	tsVal uint32
}

func parseSynOptions(options []byte) synOffer {
	offer := synOffer{scale: -1}
	for index := 0; index < len(options); {
		kind := options[index]
		if kind == tcpOptionEOL {
			break
		}
		if kind == tcpOptionNOP {
			index++
			continue
		}
		if index+1 >= len(options) {
			break
		}
		length := int(options[index+1])
		if length < 2 || index+length > len(options) {
			break
		}
		switch {
		case kind == tcpOptionMSS && length == 4:
			offer.mss = binary.BigEndian.Uint16(options[index+2 : index+4])
		case kind == tcpOptionWindowScale && length == 3:
			offer.scale = int8(min(options[index+2], 14))
		case kind == tcpOptionSACKPermitted && length == 2:
			offer.sack = true
		case kind == tcpOptionTimestamp && length == 10:
			offer.ts = true
			offer.tsVal = binary.BigEndian.Uint32(options[index+2 : index+6])
		}
		index += length
	}
	return offer
}

func parseTimestampOption(options []byte) (value uint32, echo uint32, present bool) {
	for index := 0; index < len(options); {
		kind := options[index]
		if kind == tcpOptionEOL {
			break
		}
		if kind == tcpOptionNOP {
			index++
			continue
		}
		if index+1 >= len(options) {
			break
		}
		length := int(options[index+1])
		if length < 2 || index+length > len(options) {
			break
		}
		if kind == tcpOptionTimestamp && length == 10 {
			return binary.BigEndian.Uint32(options[index+2 : index+6]), binary.BigEndian.Uint32(options[index+6 : index+10]), true
		}
		index += length
	}
	return 0, 0, false
}

var (
	timestampBase  = randomTimestampBase()
	timestampStart = time.Now()
)

func randomTimestampBase() uint32 {
	var buffer [4]byte
	_, _ = rand.Read(buffer[:])
	return binary.BigEndian.Uint32(buffer[:])
}

func currentTimestamp() uint32 {
	return timestampBase + uint32(time.Since(timestampStart).Milliseconds())
}

func appendTimestampOption(options []byte, value, echo uint32) []byte {
	options = append(options, tcpOptionTimestamp, 10)
	options = binary.BigEndian.AppendUint32(options, value)
	options = binary.BigEndian.AppendUint32(options, echo)
	return options
}

func clientSynOptions(mss uint16, tsVal uint32) []byte {
	options := make([]byte, 0, 20)
	options = append(options, tcpOptionMSS, 4, byte(mss>>8), byte(mss))
	options = append(options, tcpOptionSACKPermitted, 2)
	options = appendTimestampOption(options, tsVal, 0)
	options = append(options, tcpOptionNOP, tcpOptionWindowScale, 3, linuxWindowScale)
	return options
}

func serverSynOptions(mss uint16, offer synOffer, tsVal uint32) []byte {
	options := make([]byte, 0, 20)
	options = append(options, tcpOptionMSS, 4, byte(mss>>8), byte(mss))
	if offer.sack {
		options = append(options, tcpOptionSACKPermitted, 2)
	}
	if offer.ts {
		options = appendTimestampOption(options, tsVal, offer.tsVal)
	}
	if offer.scale >= 0 {
		options = append(options, tcpOptionNOP, tcpOptionWindowScale, 3, linuxWindowScale)
	}
	for len(options)%4 != 0 {
		options = append(options, tcpOptionEOL)
	}
	return options
}

type resetVerdict uint8

const (
	resetDrop resetVerdict = iota
	resetExact
	resetChallenge
)

type tcpWindow struct {
	stack         tcpStack
	scale         uint8
	size          uint32
	unread        uint32
	tuned         uint32
	ipID          uint16
	mss           uint16
	timestamp     bool
	peerTimestamp uint32
}

func newTCPWindow(stack tcpStack, isn uint32, mss uint16) tcpWindow {
	return tcpWindow{
		stack: stack,
		size:  stack.window,
		ipID:  uint16(isn>>16) ^ uint16(isn),
		mss:   mss,
	}
}

func (w *tcpWindow) negotiate(offer synOffer) {
	if offer.scale >= 0 {
		w.scale = w.stack.scale
	} else {
		w.scale = 0
	}
	w.timestamp = offer.ts
	if offer.ts {
		w.peerTimestamp = offer.tsVal
	}
}

func (w *tcpWindow) observeTimestamp(seg segment) {
	if w.timestamp && seg.tsPresent {
		w.peerTimestamp = seg.tsVal
	}
}

func (w *tcpWindow) receiveWindow() uint32 {
	if w.size == 0 {
		return w.stack.window
	}
	return w.size
}

func synWindowField(mss uint16, server bool, timestamp bool) uint16 {
	value := uint32(mss)
	if server && timestamp && value > tcpTimestampOptionLen {
		value -= tcpTimestampOptionLen
	}
	if value == 0 {
		return 0xffff
	}
	return uint16(65535 - 65535%value)
}

func (w *tcpWindow) field(flags uint8, server bool) uint16 {
	if flags&tcpFlagSYN != 0 {
		return synWindowField(w.mss, server, w.timestamp)
	}
	size := w.receiveWindow()
	free := size - min(w.unread, size/4)
	w.unread = 0
	if w.scale > 0 {
		return uint16(free >> w.scale)
	}
	return uint16(min(free, 0xffff))
}

func (w *tcpWindow) arrived(length int) {
	if length <= 0 {
		return
	}
	size := w.receiveWindow()
	arrived := uint32(length)
	w.unread += arrived
	w.tuned += arrived
	if w.tuned < size/2 {
		return
	}
	limit := w.stack.maxWindow
	if w.scale == 0 {
		limit = 0xffff
	}
	w.size = min(2*size, limit)
	w.tuned = 0
}

func (w *tcpWindow) nextHeader(flags uint8, server bool, options []byte) segmentHeader {
	var ipID uint16
	if !(server && flags&tcpFlagSYN != 0) {
		w.ipID++
		ipID = w.ipID
	}
	header := segmentHeader{
		ttl:     w.stack.ttl,
		ipID:    ipID,
		window:  w.field(flags, server),
		options: options,
	}
	if flags&tcpFlagSYN == 0 && w.timestamp {
		header.timestamp = segmentTimestamp{
			enabled: true,
			value:   currentTimestamp(),
			echo:    w.peerTimestamp,
		}
	}
	return header
}

func (w *tcpWindow) checkReset(seq, next uint32) resetVerdict {
	delta := int32(seq - next)
	switch {
	case delta == 0:
		return resetExact
	case delta > 0 && uint32(delta) < w.receiveWindow():
		return resetChallenge
	default:
		return resetDrop
	}
}

func (w *tcpWindow) inReceiveWindow(seq, next uint32) bool {
	delta := int32(seq - next)
	return delta >= 0 && uint32(delta) < w.receiveWindow()
}
