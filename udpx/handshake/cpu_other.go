//go:build !amd64 && !386 && !arm64

package handshake

func aesGCMHardwareAvailable() bool {
	return false
}
