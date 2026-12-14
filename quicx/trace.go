package quicx

import "github.com/sagernet/sing-quic/udpx"

type TraceOptions = udpx.TraceOptions

type channelEvent struct {
	Channel     uint32 `json:"channel"`
	Action      string `json:"action"`
	Destination string `json:"destination,omitempty"`
	Length      int    `json:"length,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

func traceChannel(conn *udpx.Conn, event channelEvent) {
	if conn.Tracing() {
		conn.Trace("quicx:channel", event)
	}
}
