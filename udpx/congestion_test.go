package udpx

import (
	"testing"

	"github.com/sagernet/sing-quic/udpx/internal/congestion"
)

func TestInitialCongestionWindow(t *testing.T) {
	window := newCongestionController().GetCongestionWindow()
	expected := congestion.ByteCount(initialCongestionWindowPackets * maxPacketSize)
	if window != expected {
		t.Fatalf("initial window %d, expected %d", window, expected)
	}
}
