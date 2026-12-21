package engine

import (
	"github.com/sagernet/sing-quic/udpx/internal/trace"
	"github.com/sagernet/sing-quic/udpx/udpio"
)

type sentMeta struct {
	packetNumber uint64
	size         int
	ack          bool
	ackEliciting bool
	ranges       []streamRange
	arena        *rangeArena
	controls     [][]byte
	datagrams    int
	trace        []trace.Frame
	traceRanges  [][2]uint64
}

type writeBatch struct {
	path    *Path
	packets []udpio.Packet
	sent    []sentMeta
}

type writeResult struct {
	batch   writeBatch
	written int
	err     error
}

func (c *Conn) writerLoop() {
	defer close(c.writerDone)
	for {
		batch, ok := <-c.writeCh
		if !ok {
			return
		}
		written, err := batch.path.IO.WritePackets(batch.packets)
		result := writeResult{batch: batch, written: written, err: err}
		select {
		case c.writeResult <- result:
		case <-c.writerAbort:
			return
		}
	}
}
