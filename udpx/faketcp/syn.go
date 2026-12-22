package faketcp

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"time"
)

const (
	synTokenMinute   = 60
	synTokenSkew     = 2
	SynTokenLifetime = (2*synTokenSkew + 1) * time.Minute
)

func NewSynToken(key []byte, now time.Time, nonce uint16) uint32 {
	return synToken(key, now.Unix()/synTokenMinute, nonce)
}

func VerifySynToken(key []byte, isn uint32, now time.Time) bool {
	nonce := uint16(isn >> 16)
	minute := now.Unix() / synTokenMinute
	for delta := int64(-synTokenSkew); delta <= synTokenSkew; delta++ {
		if subtle.ConstantTimeEq(int32(synToken(key, minute+delta, nonce)), int32(isn)) == 1 {
			return true
		}
	}
	return false
}

func synToken(key []byte, minute int64, nonce uint16) uint32 {
	mac := hmac.New(sha256.New, key)
	var input [10]byte
	binary.BigEndian.PutUint64(input[:8], uint64(minute))
	binary.BigEndian.PutUint16(input[8:], nonce)
	mac.Write(input[:])
	sum := mac.Sum(nil)
	return uint32(nonce)<<16 | uint32(binary.BigEndian.Uint16(sum[:2]))
}
