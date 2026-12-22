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
}

type writeBatch struct {
	path    *Path
	io      udpio.Conn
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
		written, err := batch.io.WritePackets(batch.packets)
		result := writeResult{batch: batch, written: written, err: err}
		select {
		case c.writeResult <- result:
		case <-c.writerAbort:
			return
		}
	}
}
