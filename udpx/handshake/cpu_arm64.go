//go:build arm64

package handshake

import "golang.org/x/sys/cpu"

func aesGCMHardwareAvailable() bool {
	return cpu.ARM64.HasAES && cpu.ARM64.HasPMULL
}
