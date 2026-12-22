package handshake

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"sync/atomic"

	"golang.org/x/crypto/argon2"
)

const (
	credentialSalt        = "udpx credential"
	argonTime      uint32 = 2
	argonMemory    uint32 = 16 * 1024
	argonThreads   uint8  = 2
	keyIDLabel            = "udpx key id"
	synKeyLabel           = "udpx fake TCP SYN"
)

type Credential struct {
	prk   [sha256.Size]byte
	keyID [KeyIDLen]byte
}

func NewCredential(password string) Credential {
	prk := argon2.IDKey([]byte(password), []byte(credentialSalt), argonTime, argonMemory, argonThreads, sha256.Size)
	var credential Credential
	copy(credential.prk[:], prk)
	clear(prk)
	mac := hmac.New(sha256.New, credential.prk[:])
	mac.Write([]byte(keyIDLabel))
	copy(credential.keyID[:], mac.Sum(nil))
	return credential
}

func (c Credential) KeyID() [KeyIDLen]byte {
	return c.keyID
}

func (c Credential) SynKey() [32]byte {
	key, err := hkdf.Expand(sha256.New, c.prk[:], synKeyLabel, 32)
	if err != nil {
		panic(err)
	}
	var result [32]byte
	copy(result[:], key)
	return result
}

func (c Credential) Sign(transcript []byte) []byte {
	mac := hmac.New(sha256.New, c.prk[:])
	mac.Write(transcript)
	return mac.Sum(nil)
}

func (c Credential) Verify(transcript, signature []byte) bool {
	return hmac.Equal(signature, c.Sign(transcript))
}

func (c *Credential) Zero() {
	clear(c.prk[:])
	c.keyID = [KeyIDLen]byte{}
}

type Verifier interface {
	Lookup(keyID [KeyIDLen]byte) (Credential, bool)
}

type MemoryVerifier struct {
	users atomic.Pointer[map[[KeyIDLen]byte]Credential]
}

func NewMemoryVerifier(credentials ...Credential) *MemoryVerifier {
	verifier := &MemoryVerifier{}
	verifier.Replace(credentials...)
	return verifier
}

func (v *MemoryVerifier) Replace(credentials ...Credential) {
	users := make(map[[KeyIDLen]byte]Credential, len(credentials))
	for _, credential := range credentials {
		users[credential.keyID] = credential
	}
	v.users.Store(&users)
}

func (v *MemoryVerifier) Lookup(keyID [KeyIDLen]byte) (Credential, bool) {
	users := v.users.Load()
	if users == nil {
		return Credential{}, false
	}
	credential, loaded := (*users)[keyID]
	return credential, loaded
}
