package udpx

import "github.com/sagernet/sing-quic/udpx/engine"

type TraceOptions = engine.TraceOptions

type channelEvent struct {
	Channel     uint32 `json:"channel"`
	Action      string `json:"action"`
	Destination string `json:"destination,omitempty"`
	Length      int    `json:"length,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

func traceChannel(conn *engine.Conn, event channelEvent) {
	if conn.Tracing() {
		conn.Trace("udpx:channel", event)
	}
}
