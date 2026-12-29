package udpx

import (
	"context"
	"errors"
	"net"
	"os"

	"github.com/sagernet/sing-quic/udpx/engine"
)

func normalizeCloseError(err error) error {
	if err == nil || !engine.IsNormalClose(err) {
		return err
	}
	if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return net.ErrClosed
}
