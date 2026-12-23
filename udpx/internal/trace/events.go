package trace

type TraceStarted struct {
	Format  string `json:"format"`
	Version int    `json:"version"`
	Role    string `json:"role"`
	ID      string `json:"id"`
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

type ConnectionClosed struct {
	Initiator string `json:"initiator"`
	Trigger   string `json:"trigger,omitempty"`
	ErrorCode uint64 `json:"error_code,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

type Packet struct {
	PacketNumber uint64  `json:"packet_number"`
	Source       string  `json:"source,omitempty"`
	Length       int     `json:"length"`
	Frames       []Frame `json:"frames,omitempty"`
}

type PacketDropped struct {
	PacketNumber uint64 `json:"packet_number,omitempty"`
	Source       string `json:"source,omitempty"`
	Length       int    `json:"length,omitempty"`
	Trigger      string `json:"trigger"`
}

type PacketLost struct {
	PacketNumber uint64 `json:"packet_number"`
	Trigger      string `json:"trigger"`
	Size         int    `json:"size,omitempty"`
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

type CongestionState struct {
	Old string `json:"old,omitempty"`
	New string `json:"new"`
}

type MTU struct {
	MTU int `json:"mtu"`
}

type MTUProbe struct {
	Candidate    int    `json:"candidate"`
	PacketNumber uint64 `json:"packet_number,omitempty"`
	Confirmed    bool   `json:"confirmed,omitempty"`
}

type MTUProbeFailed struct {
	Candidate int    `json:"candidate"`
	Reason    string `json:"reason"`
}

type MTUReduced struct {
	MTU     int `json:"mtu"`
	Refused int `json:"refused,omitempty"`
}

type PathChanged struct {
	Remote     string `json:"remote"`
	Reason     string `json:"reason"`
	Generation uint64 `json:"generation,omitempty"`
}

type PathRepath struct {
	Remote string `json:"remote"`
}

type PathProbe struct {
	Remote       string  `json:"remote,omitempty"`
	PreviousLoss float64 `json:"previous_loss,omitempty"`
	Loss         float64 `json:"loss,omitempty"`
}

type ProbeTimeout struct {
	Action string `json:"action"`
}

type PTOProbe struct {
	PacketNumber uint64 `json:"packet_number,omitempty"`
	ProbeCount   int    `json:"probe_count,omitempty"`
}

type PathValidated struct {
	Generation uint64 `json:"generation"`
}

type DatagramDropped struct {
	MessageID uint32 `json:"message_id,omitempty"`
	Size      int    `json:"size,omitempty"`
	Reason    string `json:"reason"`
}

type DatagramRefragmented struct {
	MessageID uint32 `json:"message_id"`
}

type Closed struct {
	Events  int `json:"events"`
	Dropped int `json:"dropped"`
	Bytes   int `json:"bytes"`
}

type HandshakeFailed struct {
	Source string `json:"source,omitempty"`
	Remote string `json:"remote,omitempty"`
	Reason string `json:"reason"`
}

type HandshakeEvent struct {
	Source  string `json:"source,omitempty"`
	Remote  string `json:"remote,omitempty"`
	LocalID string `json:"local_id,omitempty"`
	PeerID  string `json:"peer_id,omitempty"`
}

type HandshakePacket struct {
	Direction string `json:"direction"`
	Length    int    `json:"length"`
}

type ListenerStarted struct {
	LocalAddress string `json:"local_address"`
}

type FailureEvent struct {
	Operation string `json:"operation"`
	Target    string `json:"target,omitempty"`
	Reason    string `json:"reason"`
}

type SessionResetSent struct {
	Source string `json:"source,omitempty"`
	ID     string `json:"id"`
}

type StreamEvent struct {
	StreamID uint64 `json:"stream_id"`
	Reason   string `json:"reason,omitempty"`
}

type FECRecovered struct {
	PacketNumber uint64 `json:"packet_number"`
	Length       int    `json:"length"`
}

type FECState struct {
	Loss  float64 `json:"loss"`
	Alpha float64 `json:"alpha"`
	Rate  float64 `json:"rate"`
}
