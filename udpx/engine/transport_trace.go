package engine

import (
	"net"

	"github.com/sagernet/sing-quic/udpx/udpio"
)

type transportTracerSetter interface {
	SetTracer(udpio.Tracer)
}

type transportListenerTracerSetter interface {
	SetListenerTracer(udpio.Tracer)
}

type transportRemoteTracerSetter interface {
	SetRemoteTracer(net.Addr, udpio.Tracer)
}

func eachTransport(socket net.PacketConn, fn func(net.PacketConn) bool) {
	for range 8 {
		if socket == nil {
			return
		}
		if fn(socket) {
			return
		}
		provider, loaded := socket.(interface{ Upstream() any })
		if !loaded {
			return
		}
		next, loaded := provider.Upstream().(net.PacketConn)
		if !loaded {
			return
		}
		socket = next
	}
}

func attachConnectionTracer(socket net.PacketConn, remote net.Addr, initiator bool, tracer udpio.Tracer) func() {
	if tracer == nil {
		return func() {}
	}
	var detach func()
	eachTransport(socket, func(conn net.PacketConn) bool {
		if initiator {
			setter, loaded := conn.(transportTracerSetter)
			if !loaded {
				return false
			}
			setter.SetTracer(tracer)
			detach = func() { setter.SetTracer(nil) }
			return true
		}
		setter, loaded := conn.(transportRemoteTracerSetter)
		if !loaded {
			return false
		}
		setter.SetRemoteTracer(remote, tracer)
		detach = func() { setter.SetRemoteTracer(remote, nil) }
		return true
	})
	if detach == nil {
		return func() {}
	}
	return detach
}

func attachPathTracer(path *Path, remote net.Addr, initiator bool, tracer udpio.Tracer) func() {
	detachSend := attachConnectionTracer(path.Send.socket, remote, initiator, tracer)
	detachOther := func() {}
	if path.Recv.socket != nil && !sameSocket(path.Recv.socket, path.Send.socket) {
		detachOther = attachConnectionTracer(path.Recv.socket, remote, initiator, tracer)
	}
	return func() {
		detachSend()
		detachOther()
	}
}

func attachListenerTracer(socket net.PacketConn, tracer udpio.Tracer) func() {
	if tracer == nil {
		return func() {}
	}
	var detach func()
	eachTransport(socket, func(conn net.PacketConn) bool {
		setter, loaded := conn.(transportListenerTracerSetter)
		if !loaded {
			return false
		}
		setter.SetListenerTracer(tracer)
		detach = func() { setter.SetListenerTracer(nil) }
		return true
	})
	if detach == nil {
		return func() {}
	}
	return detach
}
