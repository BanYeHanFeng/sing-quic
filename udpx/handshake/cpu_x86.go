//go:build amd64 || 386

package handshake

import "golang.org/x/sys/cpu"

func aesGCMHardwareAvailable() bool {
	return cpu.X86.HasAES && cpu.X86.HasPCLMULQDQ
}
