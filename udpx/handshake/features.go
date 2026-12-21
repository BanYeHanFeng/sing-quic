package handshake

import "github.com/sagernet/sing-quic/udpx/wire"

type Features uint64

const (
	FeatureAESGCM Features = 1 << 0
)

func SupportedFeatures() Features {
	if aesGCMHardwareAvailable() {
		return FeatureAESGCM
	}
	return 0
}

func (f Features) Suite() wire.Suite {
	if f&FeatureAESGCM != 0 {
		return wire.SuiteAES256GCM
	}
	return wire.SuiteChaCha20Poly1305
}
