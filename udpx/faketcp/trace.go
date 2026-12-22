package faketcp

import (
	"strings"

	"github.com/sagernet/sing-quic/udpx/udpio"
)

type traceEvent struct {
	Source         string `json:"source,omitempty"`
	Destination    string `json:"destination,omitempty"`
	Local          string `json:"local,omitempty"`
	Remote         string `json:"remote,omitempty"`
	Flags          string `json:"flags,omitempty"`
	Sequence       uint32 `json:"seq,omitempty"`
	Acknowledgment uint32 `json:"ack,omitempty"`
	Window         uint16 `json:"window,omitempty"`
	Length         int    `json:"length,omitempty"`
	TTL            uint8  `json:"ttl,omitempty"`
	IPID           uint16 `json:"ip_id,omitempty"`
	Timestamp      uint32 `json:"ts,omitempty"`
	Echo           uint32 `json:"ts_echo,omitempty"`
	State          string `json:"state,omitempty"`
	Trigger        string `json:"trigger,omitempty"`
	Reason         string `json:"reason,omitempty"`
	Detail         string `json:"detail,omitempty"`
	Address        string `json:"address,omitempty"`
	Port           uint16 `json:"port,omitempty"`
	ISN            uint32 `json:"isn,omitempty"`
	MSS            uint16 `json:"mss,omitempty"`
	PathMTU        int    `json:"path_mtu,omitempty"`
	MaxPayload     int    `json:"max_payload,omitempty"`
	Scale          uint8  `json:"scale,omitempty"`
	Timestamped    bool   `json:"timestamped,omitempty"`
}

type tracerRef struct {
	tracer udpio.Tracer
}

func tcpFlagsString(flags uint8) string {
	if flags == 0 {
		return "NONE"
	}
	var builder strings.Builder
	add := func(flag uint8, name string) {
		if flags&flag == 0 {
			return
		}
		if builder.Len() > 0 {
			builder.WriteByte(',')
		}
		builder.WriteString(name)
	}
	add(tcpFlagSYN, "SYN")
	add(tcpFlagACK, "ACK")
	add(tcpFlagPSH, "PSH")
	add(tcpFlagFIN, "FIN")
	add(tcpFlagRST, "RST")
	return builder.String()
}

func eventOfSegment(seg *segment) traceEvent {
	event := traceEvent{
		Source:         seg.src.String(),
		Destination:    seg.dst.String(),
		Flags:          tcpFlagsString(seg.flags),
		Sequence:       seg.seq,
		Acknowledgment: seg.ack,
		Window:         seg.window,
		Length:         len(seg.payload),
		TTL:            seg.ttl,
		IPID:           seg.ipID,
	}
	if seg.tsPresent {
		event.Timestamp = seg.tsVal
		event.Echo = seg.tsEcho
		event.Timestamped = true
	}
	if len(seg.options) > 0 {
		offer := parseSynOptions(seg.options)
		event.MSS = offer.mss
		if offer.scale >= 0 {
			event.Scale = uint8(offer.scale)
		}
	}
	return event
}

func eventOfSpec(spec *segmentSpec) traceEvent {
	event := traceEvent{
		Source:         spec.src.String(),
		Destination:    spec.dst.String(),
		Flags:          tcpFlagsString(spec.flags),
		Sequence:       spec.seq,
		Acknowledgment: spec.ack,
		Window:         spec.header.window,
		Length:         len(spec.payload),
		TTL:            spec.header.ttl,
		IPID:           spec.header.ipID,
	}
	if spec.header.timestamp.enabled {
		event.Timestamp = spec.header.timestamp.value
		event.Echo = spec.header.timestamp.echo
		event.Timestamped = true
	}
	if len(spec.header.options) > 0 {
		offer := parseSynOptions(spec.header.options)
		event.MSS = offer.mss
		if offer.scale >= 0 {
			event.Scale = uint8(offer.scale)
		}
		if offer.ts {
			event.Timestamped = true
			event.Timestamp = offer.tsVal
			_, echo, _ := parseTimestampOption(spec.header.options)
			event.Echo = echo
		}
	}
	return event
}

func recordSegment(tracer udpio.Tracer, name string, spec *segmentSpec) {
	if tracer == nil {
		return
	}
	tracer.Record(name, eventOfSpec(spec))
}

func recordDrop(tracer udpio.Tracer, seg *segment, trigger string) {
	if tracer == nil {
		return
	}
	event := traceEvent{Trigger: trigger}
	if seg != nil {
		event = eventOfSegment(seg)
		event.Trigger = trigger
	}
	tracer.Record("faketcp:segment_dropped", event)
}

func recordMalformed(tracer udpio.Tracer, length int) {
	if tracer == nil {
		return
	}
	tracer.Record("faketcp:segment_dropped", traceEvent{Length: length, Trigger: "malformed"})
}

func recordSendFailure(tracer udpio.Tracer, trigger string, err error) {
	if tracer == nil || err == nil {
		return
	}
	tracer.Record("faketcp:send_failed", traceEvent{Trigger: trigger, Detail: err.Error()})
}

func recordState(tracer udpio.Tracer, state string, reason string, extra traceEvent) {
	if tracer == nil {
		return
	}
	extra.State = state
	extra.Reason = reason
	tracer.Record("faketcp:state", extra)
}

func recordStreamEvent(tracer udpio.Tracer, name string, stream *serverStream, state, reason string) {
	if tracer == nil {
		return
	}
	tracer.Record(name, traceEvent{
		Source:      stream.remote.String(),
		Destination: stream.localIP.String(),
		State:       state,
		Reason:      reason,
		ISN:         stream.localISN,
		MSS:         stream.mss,
		MaxPayload:  stream.maxPayload,
		Timestamped: stream.offer.ts,
	})
}
