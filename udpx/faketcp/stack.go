package faketcp

const (
	synWindow         = 64240
	clientTTL         = 128
	serverTTL         = 64
	clientWindowScale = 8
	serverWindowScale = 7
	clientWindow      = 262656
	clientMaxWindow   = 65535 << 8
	serverWindow      = 64128
	serverMaxWindow   = 3 << 20
)

type tcpStack struct {
	ttl       uint8
	scale     uint8
	window    uint32
	maxWindow uint32
}

var (
	clientStackProfile = tcpStack{
		ttl:       clientTTL,
		scale:     clientWindowScale,
		window:    clientWindow,
		maxWindow: clientMaxWindow,
	}
	serverStackProfile = tcpStack{
		ttl:       serverTTL,
		scale:     serverWindowScale,
		window:    serverWindow,
		maxWindow: serverMaxWindow,
	}
)

type synOffer struct {
	scale int8
	sack  bool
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
		case kind == tcpOptionWindowScale && length == 3:
			offer.scale = int8(min(options[index+2], 14))
		case kind == tcpOptionSACKPermitted && length == 2:
			offer.sack = true
		}
		index += length
	}
	return offer
}

func clientSynOptions(mss uint16) []byte {
	return []byte{
		tcpOptionMSS, 4, byte(mss >> 8), byte(mss),
		tcpOptionNOP, tcpOptionWindowScale, 3, clientWindowScale,
		tcpOptionNOP, tcpOptionNOP, tcpOptionSACKPermitted, 2,
	}
}

func serverSynOptions(mss uint16, offer synOffer) []byte {
	options := []byte{tcpOptionMSS, 4, byte(mss >> 8), byte(mss)}
	if offer.sack {
		options = append(options, tcpOptionNOP, tcpOptionNOP, tcpOptionSACKPermitted, 2)
	}
	if offer.scale >= 0 {
		options = append(options, tcpOptionNOP, tcpOptionWindowScale, 3, serverWindowScale)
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
	stack  tcpStack
	scale  uint8
	size   uint32
	unread uint32
	tuned  uint32
	ipID   uint16
}

func newTCPWindow(stack tcpStack, isn uint32) tcpWindow {
	return tcpWindow{
		stack: stack,
		size:  stack.window,
		ipID:  uint16(isn>>16) ^ uint16(isn),
	}
}

func (w *tcpWindow) negotiate(offer synOffer) {
	if offer.scale >= 0 {
		w.scale = w.stack.scale
	} else {
		w.scale = 0
	}
}

func (w *tcpWindow) receiveWindow() uint32 {
	if w.size == 0 {
		return w.stack.window
	}
	return w.size
}

func (w *tcpWindow) field(flags uint8) uint16 {
	if flags&tcpFlagSYN != 0 {
		return synWindow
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
	return segmentHeader{
		ttl:     w.stack.ttl,
		ipID:    ipID,
		window:  w.field(flags),
		options: options,
	}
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
