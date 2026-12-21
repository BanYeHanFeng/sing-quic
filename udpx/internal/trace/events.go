package trace

import (
	"encoding/json"
	"strconv"
	"time"
	"unicode/utf8"
)

const hexDigits = "0123456789abcdef"

type Event interface {
	AppendTraceJSON(dst []byte) []byte
}

func appendJSONString(dst []byte, value string) []byte {
	dst = append(dst, '"')
	start := 0
	for index := 0; index < len(value); {
		c := value[index]
		if c < utf8.RuneSelf {
			if c >= 0x20 && c != '"' && c != '\\' {
				index++
				continue
			}
			dst = append(dst, value[start:index]...)
			switch c {
			case '"':
				dst = append(dst, '\\', '"')
			case '\\':
				dst = append(dst, '\\', '\\')
			case '\n':
				dst = append(dst, '\\', 'n')
			case '\r':
				dst = append(dst, '\\', 'r')
			case '\t':
				dst = append(dst, '\\', 't')
			default:
				dst = append(dst, '\\', 'u', '0', '0', hexDigits[c>>4], hexDigits[c&0x0f])
			}
			index++
			start = index
			continue
		}
		runeValue, size := utf8.DecodeRuneInString(value[index:])
		if runeValue == utf8.RuneError && size == 1 {
			dst = append(dst, value[start:index]...)
			dst = append(dst, '\\', 'u', 'f', 'f', 'f', 'd')
			index++
			start = index
			continue
		}
		index += size
	}
	dst = append(dst, value[start:]...)
	return append(dst, '"')
}

func appendKey(dst []byte, comma bool, key string) []byte {
	if comma {
		dst = append(dst, ',')
	}
	dst = append(dst, '"')
	dst = append(dst, key...)
	return append(dst, '"', ':')
}

func appendStringField(dst []byte, comma bool, key, value string) []byte {
	dst = appendKey(dst, comma, key)
	return appendJSONString(dst, value)
}

func appendUintField(dst []byte, comma bool, key string, value uint64) []byte {
	dst = appendKey(dst, comma, key)
	return strconv.AppendUint(dst, value, 10)
}

func appendIntField(dst []byte, comma bool, key string, value int) []byte {
	dst = appendKey(dst, comma, key)
	return strconv.AppendInt(dst, int64(value), 10)
}

func appendFloatField(dst []byte, comma bool, key string, value float64) []byte {
	dst = appendKey(dst, comma, key)
	return strconv.AppendFloat(dst, value, 'f', -1, 64)
}

func appendBoolField(dst []byte, comma bool, key string, value bool) []byte {
	dst = appendKey(dst, comma, key)
	if value {
		return append(dst, "true"...)
	}
	return append(dst, "false"...)
}

func asMillis(duration time.Duration) float64 {
	return float64(duration) / float64(time.Millisecond)
}

func appendRecord(dst []byte, at time.Duration, name string, data any) []byte {
	dst = append(dst, '{')
	dst = appendFloatField(dst, false, "time", asMillis(at))
	dst = appendStringField(dst, true, "name", name)
	dst = appendKey(dst, true, "data")
	dst = appendData(dst, data)
	return append(dst, '}')
}

func appendData(dst []byte, data any) []byte {
	switch value := data.(type) {
	case Event:
		return value.AppendTraceJSON(dst)
	default:
		line, err := json.Marshal(data)
		if err != nil {
			return append(dst, "null"...)
		}
		return append(dst, line...)
	}
}

type ConnectionStarted struct {
	Role        string  `json:"role"`
	LocalID     string  `json:"local_id"`
	PeerID      string  `json:"peer_id"`
	Remote      string  `json:"remote"`
	MTU         int     `json:"mtu"`
	Version     int     `json:"version"`
	Features    uint64  `json:"features,omitempty"`
	IdleTimeout float64 `json:"idle_timeout,omitempty"`
	KeepAlive   float64 `json:"keep_alive,omitempty"`
}

func (e ConnectionStarted) AppendTraceJSON(dst []byte) []byte {
	dst = append(dst, '{')
	dst = appendStringField(dst, false, "role", e.Role)
	dst = appendStringField(dst, true, "local_id", e.LocalID)
	dst = appendStringField(dst, true, "peer_id", e.PeerID)
	dst = appendStringField(dst, true, "remote", e.Remote)
	dst = appendIntField(dst, true, "mtu", e.MTU)
	dst = appendIntField(dst, true, "version", e.Version)
	if e.Features != 0 {
		dst = appendUintField(dst, true, "features", e.Features)
	}
	if e.IdleTimeout != 0 {
		dst = appendFloatField(dst, true, "idle_timeout", e.IdleTimeout)
	}
	if e.KeepAlive != 0 {
		dst = appendFloatField(dst, true, "keep_alive", e.KeepAlive)
	}
	return append(dst, '}')
}

type ConnectionClosed struct {
	Initiator string `json:"initiator"`
	Trigger   string `json:"trigger,omitempty"`
	ErrorCode uint64 `json:"error_code,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

func (e ConnectionClosed) AppendTraceJSON(dst []byte) []byte {
	dst = append(dst, '{')
	dst = appendStringField(dst, false, "initiator", e.Initiator)
	if e.Trigger != "" {
		dst = appendStringField(dst, true, "trigger", e.Trigger)
	}
	if e.ErrorCode != 0 {
		dst = appendUintField(dst, true, "error_code", e.ErrorCode)
	}
	if e.Reason != "" {
		dst = appendStringField(dst, true, "reason", e.Reason)
	}
	return append(dst, '}')
}

type Packet struct {
	PacketNumber uint64      `json:"packet_number"`
	Length       int         `json:"length"`
	Frames       []Frame     `json:"frames,omitempty"`
	AckRanges    [][2]uint64 `json:"-"`
}

func (e Packet) AppendTraceJSON(dst []byte) []byte {
	dst = append(dst, '{')
	dst = appendKey(dst, false, "header")
	dst = append(dst, '{')
	dst = appendStringField(dst, false, "packet_type", "1RTT")
	dst = appendUintField(dst, true, "packet_number", e.PacketNumber)
	dst = append(dst, '}')
	dst = appendKey(dst, true, "raw")
	dst = append(dst, '{')
	dst = appendIntField(dst, false, "length", e.Length)
	dst = append(dst, '}')
	if len(e.Frames) > 0 {
		dst = appendKey(dst, true, "frames")
		dst = append(dst, '[')
		for index := range e.Frames {
			if index > 0 {
				dst = append(dst, ',')
			}
			dst = e.Frames[index].appendTraceJSON(dst, e.AckRanges)
		}
		dst = append(dst, ']')
	}
	return append(dst, '}')
}

type PacketDropped struct {
	PacketNumber uint64 `json:"packet_number"`
	Length       int    `json:"length"`
	Trigger      string `json:"trigger"`
}

func (e PacketDropped) AppendTraceJSON(dst []byte) []byte {
	dst = append(dst, '{')
	dst = appendPacketHeader(dst, e.PacketNumber)
	dst = appendKey(dst, true, "raw")
	dst = append(dst, '{')
	dst = appendIntField(dst, false, "length", e.Length)
	dst = append(dst, '}')
	dst = appendStringField(dst, true, "trigger", e.Trigger)
	return append(dst, '}')
}

type PacketLost struct {
	PacketNumber uint64 `json:"packet_number"`
	Trigger      string `json:"trigger"`
	Size         int    `json:"size,omitempty"`
}

func (e PacketLost) AppendTraceJSON(dst []byte) []byte {
	dst = append(dst, '{')
	dst = appendPacketHeader(dst, e.PacketNumber)
	dst = appendStringField(dst, true, "trigger", e.Trigger)
	if e.Size != 0 {
		dst = appendIntField(dst, true, "size", e.Size)
	}
	return append(dst, '}')
}

func appendPacketHeader(dst []byte, packetNumber uint64) []byte {
	dst = appendKey(dst, false, "header")
	dst = append(dst, '{')
	dst = appendStringField(dst, false, "packet_type", "1RTT")
	dst = appendUintField(dst, true, "packet_number", packetNumber)
	return append(dst, '}')
}

type Metrics struct {
	MinRTT               float64 `json:"min_rtt,omitempty"`
	SmoothedRTT          float64 `json:"smoothed_rtt,omitempty"`
	LatestRTT            float64 `json:"latest_rtt,omitempty"`
	RTTVariance          float64 `json:"rtt_variance,omitempty"`
	CongestionWindow     uint64  `json:"congestion_window,omitempty"`
	BytesInFlight        uint64  `json:"bytes_in_flight,omitempty"`
	PacketsInFlight      int     `json:"packets_in_flight,omitempty"`
	PTO                  float64 `json:"pto,omitempty"`
	ProbeCount           int     `json:"probe_count,omitempty"`
	ReorderThreshold     uint64  `json:"reorder_threshold,omitempty"`
	BandwidthEstimate    uint64  `json:"bandwidth_estimate,omitempty"`
	PacingRate           uint64  `json:"pacing_rate,omitempty"`
	MaxAckHeight         uint64  `json:"max_ack_height,omitempty"`
	PacingGain           float64 `json:"pacing_gain,omitempty"`
	CongestionWindowGain float64 `json:"congestion_window_gain,omitempty"`
	AtFullBandwidth      bool    `json:"is_at_full_bandwidth,omitempty"`
}

func (e Metrics) AppendTraceJSON(dst []byte) []byte {
	dst = append(dst, '{')
	first := true
	floatField := func(key string, value float64) {
		if value == 0 {
			return
		}
		dst = appendFloatField(dst, !first, key, value)
		first = false
	}
	uintField := func(key string, value uint64) {
		if value == 0 {
			return
		}
		dst = appendUintField(dst, !first, key, value)
		first = false
	}
	intField := func(key string, value int) {
		if value == 0 {
			return
		}
		dst = appendIntField(dst, !first, key, value)
		first = false
	}
	floatField("min_rtt", e.MinRTT)
	floatField("smoothed_rtt", e.SmoothedRTT)
	floatField("latest_rtt", e.LatestRTT)
	floatField("rtt_variance", e.RTTVariance)
	uintField("congestion_window", e.CongestionWindow)
	uintField("bytes_in_flight", e.BytesInFlight)
	intField("packets_in_flight", e.PacketsInFlight)
	floatField("pto", e.PTO)
	intField("probe_count", e.ProbeCount)
	uintField("reorder_threshold", e.ReorderThreshold)
	uintField("bandwidth_estimate", e.BandwidthEstimate)
	uintField("pacing_rate", e.PacingRate)
	uintField("max_ack_height", e.MaxAckHeight)
	floatField("pacing_gain", e.PacingGain)
	floatField("congestion_window_gain", e.CongestionWindowGain)
	if e.AtFullBandwidth {
		dst = appendBoolField(dst, !first, "is_at_full_bandwidth", true)
		first = false
	}
	return append(dst, '}')
}

type CongestionState struct {
	Old string `json:"old,omitempty"`
	New string `json:"new"`
}

func (e CongestionState) AppendTraceJSON(dst []byte) []byte {
	dst = append(dst, '{')
	if e.Old != "" {
		dst = appendStringField(dst, false, "old", e.Old)
		dst = appendStringField(dst, true, "new", e.New)
	} else {
		dst = appendStringField(dst, false, "new", e.New)
	}
	return append(dst, '}')
}

type MTU struct {
	MTU int `json:"mtu"`
}

func (e MTU) AppendTraceJSON(dst []byte) []byte {
	dst = append(dst, '{')
	dst = appendIntField(dst, false, "mtu", e.MTU)
	return append(dst, '}')
}

type MTUProbe struct {
	Candidate    int    `json:"candidate"`
	PacketNumber uint64 `json:"packet_number,omitempty"`
	Confirmed    bool   `json:"confirmed,omitempty"`
}

func (e MTUProbe) AppendTraceJSON(dst []byte) []byte {
	dst = append(dst, '{')
	dst = appendIntField(dst, false, "candidate", e.Candidate)
	if e.PacketNumber != 0 {
		dst = appendUintField(dst, true, "packet_number", e.PacketNumber)
	}
	if e.Confirmed {
		dst = appendBoolField(dst, true, "confirmed", true)
	}
	return append(dst, '}')
}

type MTUProbeFailed struct {
	Candidate int    `json:"candidate"`
	Reason    string `json:"reason"`
}

func (e MTUProbeFailed) AppendTraceJSON(dst []byte) []byte {
	dst = append(dst, '{')
	dst = appendIntField(dst, false, "candidate", e.Candidate)
	dst = appendStringField(dst, true, "reason", e.Reason)
	return append(dst, '}')
}

type MTUReduced struct {
	MTU     int `json:"mtu"`
	Refused int `json:"refused,omitempty"`
}

func (e MTUReduced) AppendTraceJSON(dst []byte) []byte {
	dst = append(dst, '{')
	dst = appendIntField(dst, false, "mtu", e.MTU)
	if e.Refused != 0 {
		dst = appendIntField(dst, true, "refused", e.Refused)
	}
	return append(dst, '}')
}

type PathChanged struct {
	Remote     string `json:"remote"`
	Reason     string `json:"reason"`
	Generation uint64 `json:"generation,omitempty"`
}

func (e PathChanged) AppendTraceJSON(dst []byte) []byte {
	dst = append(dst, '{')
	dst = appendStringField(dst, false, "remote", e.Remote)
	dst = appendStringField(dst, true, "reason", e.Reason)
	if e.Generation != 0 {
		dst = appendUintField(dst, true, "generation", e.Generation)
	}
	return append(dst, '}')
}

type PathRepath struct {
	Remote string `json:"remote"`
}

func (e PathRepath) AppendTraceJSON(dst []byte) []byte {
	dst = append(dst, '{')
	dst = appendStringField(dst, false, "remote", e.Remote)
	return append(dst, '}')
}

type ProbeTimeout struct {
	Action string `json:"action"`
}

func (e ProbeTimeout) AppendTraceJSON(dst []byte) []byte {
	dst = append(dst, '{')
	dst = appendStringField(dst, false, "action", e.Action)
	return append(dst, '}')
}

type PathValidated struct {
	Generation uint64 `json:"generation"`
}

func (e PathValidated) AppendTraceJSON(dst []byte) []byte {
	dst = append(dst, '{')
	dst = appendUintField(dst, false, "generation", e.Generation)
	return append(dst, '}')
}

type DatagramDropped struct {
	MessageID uint32 `json:"message_id,omitempty"`
	Size      int    `json:"size,omitempty"`
	Reason    string `json:"reason"`
}

func (e DatagramDropped) AppendTraceJSON(dst []byte) []byte {
	dst = append(dst, '{')
	first := true
	if e.MessageID != 0 {
		dst = appendUintField(dst, !first, "message_id", uint64(e.MessageID))
		first = false
	}
	if e.Size != 0 {
		dst = appendIntField(dst, !first, "size", e.Size)
		first = false
	}
	dst = appendStringField(dst, !first, "reason", e.Reason)
	return append(dst, '}')
}

type DatagramRefragmented struct {
	MessageID uint32 `json:"message_id"`
}

func (e DatagramRefragmented) AppendTraceJSON(dst []byte) []byte {
	dst = append(dst, '{')
	dst = appendUintField(dst, false, "message_id", uint64(e.MessageID))
	return append(dst, '}')
}

type Closed struct {
	Events  int `json:"events"`
	Dropped int `json:"dropped"`
	Bytes   int `json:"bytes"`
}

func (e Closed) AppendTraceJSON(dst []byte) []byte {
	dst = append(dst, '{')
	dst = appendIntField(dst, false, "events", e.Events)
	dst = appendIntField(dst, true, "dropped", e.Dropped)
	dst = appendIntField(dst, true, "bytes", e.Bytes)
	return append(dst, '}')
}
