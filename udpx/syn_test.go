package udpx

import (
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/udpx/faketcp"
	"github.com/sagernet/sing-quic/udpx/handshake"
)

func TestSynGateAdmitsOnlyFreshTokens(t *testing.T) {
	gate := newSynGate()
	credential := handshake.NewCredential("password")
	gate.setCredentials([]handshake.Credential{credential})
	now := time.Unix(6000*60, 0)
	key := credential.SynKey()
	from := netip.MustParseAddrPort("192.0.2.1:40000")
	token := faketcp.NewSynToken(key[:], now, 0x1234)
	if !gate.admit(token, from, now) {
		t.Fatal("a fresh token was rejected")
	}
	if !gate.admit(token, from, now.Add(time.Second)) {
		t.Fatal("a retransmitted SYN from the same address was rejected")
	}
	if gate.admit(token, netip.MustParseAddrPort("192.0.2.2:40000"), now.Add(2*time.Second)) {
		t.Fatal("a token replayed from another address was admitted")
	}
	random := uint32(0xdeadbeef)
	if gate.admit(random, from, now) {
		t.Fatal("a random ISN was admitted")
	}
	other := handshake.NewCredential("another password")
	otherKey := other.SynKey()
	if gate.admit(faketcp.NewSynToken(otherKey[:], now, 0x1234), from, now.Add(3*time.Second)) {
		t.Fatal("a token from another credential was admitted")
	}
	gate.setCredentials([]handshake.Credential{other})
	fresh := faketcp.NewSynToken(otherKey[:], now, 0x4321)
	if !gate.admit(fresh, from, now.Add(4*time.Second)) {
		t.Fatal("a token of the updated credential was rejected")
	}
	stale := faketcp.NewSynToken(key[:], now, 0x5678)
	if gate.admit(stale, from, now.Add(5*time.Second)) {
		t.Fatal("a token of a removed credential was admitted")
	}
	gate.setCredentials(nil)
	empty := faketcp.NewSynToken(otherKey[:], now, 0x9999)
	if gate.admit(empty, from, now.Add(6*time.Second)) {
		t.Fatal("an empty key set admitted an ISN")
	}
}
