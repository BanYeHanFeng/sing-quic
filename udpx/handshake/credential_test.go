package handshake

import (
	"crypto/hmac"
	"crypto/sha256"
	"testing"
)

func TestCredentialDerivation(t *testing.T) {
	credential := NewCredential("password")
	other := NewCredential("password2")
	if credential.KeyID() == other.KeyID() {
		t.Fatal("different passwords share a key id")
	}
	mac := hmac.New(sha256.New, credential.prk[:])
	mac.Write([]byte("udpx key id"))
	expectedKeyID := mac.Sum(nil)[:KeyIDLen]
	gotKeyID := credential.KeyID()
	if string(gotKeyID[:]) != string(expectedKeyID) {
		t.Fatalf("key id = %x, want %x", credential.KeyID(), expectedKeyID)
	}
	transcript := []byte("transcript")
	signature := credential.Sign(transcript)
	if !credential.Verify(transcript, signature) {
		t.Fatal("own signature rejected")
	}
	if credential.Verify([]byte("other"), signature) {
		t.Fatal("signature accepted for another transcript")
	}
	tampered := append([]byte(nil), signature...)
	tampered[0] ^= 0x01
	if credential.Verify(transcript, tampered) {
		t.Fatal("tampered signature accepted")
	}
	if credential.Verify(transcript, signature[:len(signature)-1]) {
		t.Fatal("truncated signature accepted")
	}
	cleared := credential
	cleared.Zero()
	if cleared.KeyID() != [KeyIDLen]byte{} || cleared.prk != [sha256.Size]byte{} {
		t.Fatal("Zero left key material behind")
	}
}

func TestMemoryVerifier(t *testing.T) {
	credentialA := NewCredential("a")
	credentialB := NewCredential("b")
	verifier := NewMemoryVerifier(credentialA)
	if got, loaded := verifier.Lookup(credentialA.KeyID()); !loaded || got.KeyID() != credentialA.KeyID() {
		t.Fatal("credential A not found")
	}
	if _, loaded := verifier.Lookup(credentialB.KeyID()); loaded {
		t.Fatal("credential B unexpectedly found")
	}
	verifier.Replace(credentialB)
	if _, loaded := verifier.Lookup(credentialA.KeyID()); loaded {
		t.Fatal("credential A survived replace")
	}
	if _, loaded := verifier.Lookup(credentialB.KeyID()); !loaded {
		t.Fatal("credential B missing after replace")
	}
	empty := NewMemoryVerifier()
	if _, loaded := empty.Lookup(credentialA.KeyID()); loaded {
		t.Fatal("empty verifier returned a credential")
	}
}
