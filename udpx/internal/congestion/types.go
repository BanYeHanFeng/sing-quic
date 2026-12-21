package congestion

import "time"

type ByteCount uint64

type PacketNumber int64

type SendState struct {
	priorAckTime time.Time
	delivered    ByteCount
	sentTotal    ByteCount
	sendRate     Bandwidth
	sendElapsed  time.Duration
	appLimited   bool
}

type AckedPacketInfo struct {
	SendState
	TimeSent     time.Time
	AckDelay     time.Duration
	BytesAcked   ByteCount
	PacketNumber PacketNumber
}

type LostPacketInfo struct {
	SendState
	TimeSent     time.Time
	BytesLost    ByteCount
	PacketNumber PacketNumber
}

type State struct {
	Mode                 string
	BandwidthEstimate    Bandwidth
	PacingRate           Bandwidth
	MaxAckHeight         ByteCount
	IsAtFullBandwidth    bool
	PacingGain           float64
	CongestionWindowGain float64
}

type Controller interface {
	OnPacketSent(sentTime time.Time, bytesInFlight ByteCount, packetNumber PacketNumber, bytes ByteCount) SendState
	OnCongestionEvent(priorInFlight ByteCount, eventTime time.Time, ackedPackets []AckedPacketInfo, lostPackets []LostPacketInfo)
	OnAppLimited()
	OnTimePassed(now time.Time)
	CanSend(bytesInFlight ByteCount) bool
	PacingWait(now time.Time) time.Duration
	GetCongestionWindow() ByteCount
	SetMinRTTProvider(provider MinRTTProvider)
	NextDeadline() time.Time
	State() State
}

type MinRTTProvider interface {
	MinRTT() time.Duration
}

func NewBbrController(initialMaxDatagramSize ByteCount, initialWindowPackets int64) Controller {
	return newBbrSender(initialMaxDatagramSize, initialWindowPackets)
}
