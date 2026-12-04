package quicx

import "github.com/sagernet/sing-quic/udpx"

// TraceOptions 控制 qlog 输出。
type TraceOptions struct {
	// Path 是输出目录，空表示不记录。
	Path string
	// Capacity 是这个目录里全部 qlog 的合计上限，单位 MB，零值使用默认值 384；
	// 写满后按最旧优先淘汰已经写完的文件，目录里已有的文件也计入占用。
	Capacity int
}

// channelEvent 是 qlog 里的 quicx 层事件：通道的建立、关闭与丢弃。
// 每条 UDP 消息不再单独记事件，否则高包率下 qlog 配额全被它们吃掉。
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
