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
	repairs      int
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
		select {
		case batch, ok := <-c.writeCh:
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
		case send := <-c.probeWrites:
			c.writePathProbe(send)
		}
	}
}

func (c *Conn) writePathProbe(send pathProbeWrite) {
	if send.entry == nil || send.entry.io == nil || len(send.data) == 0 {
		return
	}
	_, err := send.entry.io.WritePackets([]udpio.Packet{{Data: send.data, Addr: send.addr}})
	if err != nil {
		c.reportReadError(readError{entry: send.entry, err: err, probe: true})
	}
}
