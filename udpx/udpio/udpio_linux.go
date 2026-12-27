//go:build linux

package udpio

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	udpGRO               = 104
	oobSize              = 64
	maxSegmentTotal      = 65507
	recvNameSize         = 128
	desiredReceiveBuffer = 8 * 1024 * 1024
	desiredSendBuffer    = 1 * 1024 * 1024
)

type batchedConn struct {
	net.PacketConn
	connected    bool
	raw          syscall.RawConn
	gso          bool
	gro          bool
	writeMu      sync.Mutex
	coalesce     []byte
	cmsg         []byte
	oob          [oobSize]byte
	receive      []byte
	recvName     [recvNameSize]byte
	recvIov      unix.Iovec
	recvMsg      unix.Msghdr
	recvKey      sockaddrKey
	recvAddr     net.Addr
	recvReceived int
	recvOOBBytes int
	recvNameLen  int
	recvErrno    syscall.Errno
	sendBuf      []byte
	sendOOB      []byte
	sendAddr     unix.Sockaddr
	sendN        int
	sendErr      error
	writeFn      func(fd uintptr) bool
	destSockaddr unix.Sockaddr
	destAddr     net.Addr
	readFn       func(fd uintptr) bool
}

type sockaddrKey struct {
	family  uint16
	port    int
	address [16]byte
}

func newBatched(conn net.PacketConn) Conn {
	syscallConn, isSyscallConn := conn.(syscall.Conn)
	if !isSyscallConn {
		return nil
	}
	raw, err := syscallConn.SyscallConn()
	if err != nil || raw == nil {
		return nil
	}
	c := &batchedConn{PacketConn: conn, raw: raw, receive: make([]byte, maxReceiveSize)}
	c.writeFn = c.write
	c.readFn = c.read
	var gso, gro, connected bool
	err = raw.Control(func(fd uintptr) {
		setBuffer(int(fd), unix.SO_RCVBUF, unix.SO_RCVBUFFORCE, desiredReceiveBuffer)
		setBuffer(int(fd), unix.SO_SNDBUF, unix.SO_SNDBUFFORCE, desiredSendBuffer)
		_, gsoErr := unix.GetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_SEGMENT)
		gso = gsoErr == nil
		gro = unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, udpGRO, 1) == nil
		if peer, peerErr := unix.Getpeername(int(fd)); peerErr == nil && peer != nil {
			connected = true
		}
	})
	if err != nil {
		return nil
	}
	c.gso = gso
	c.gro = gro
	c.connected = connected
	return c
}

func setBuffer(fd int, option int, force int, size int) {
	current, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, option)
	if err == nil && current >= size {
		return
	}
	if unix.SetsockoptInt(fd, unix.SOL_SOCKET, option, size) == nil {
		return
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, force, size)
}

func (c *batchedConn) ReadPacket() (Packet, error) {
	waitErr := c.raw.Read(c.readFn)
	if waitErr != nil {
		return Packet{}, waitErr
	}
	if c.recvErrno != 0 {
		return Packet{}, os.NewSyscallError("recvmsg", c.recvErrno)
	}
	return receivedPacket(c.receive[:c.recvReceived], c.oob[:c.recvOOBBytes], c.sourceAddr(c.recvNameLen)), nil
}

func (c *batchedConn) read(fd uintptr) bool {
	for {
		received, oobLen, nameLen, errno := c.receivePacket(fd)
		if errno == unix.EINTR {
			continue
		}
		c.recvReceived, c.recvOOBBytes, c.recvNameLen, c.recvErrno = received, oobLen, nameLen, errno
		return errno != unix.EAGAIN
	}
}

func (c *batchedConn) receivePacket(fd uintptr) (received int, oobLen int, nameLen int, errno syscall.Errno) {
	c.recvIov.Base = &c.receive[0]
	c.recvIov.Len = uint64(len(c.receive))
	c.recvMsg = unix.Msghdr{
		Name:       &c.recvName[0],
		Namelen:    recvNameSize,
		Iov:        &c.recvIov,
		Iovlen:     1,
		Control:    &c.oob[0],
		Controllen: uint64(len(c.oob)),
	}
	n, _, callErrno := syscall.Syscall6(syscall.SYS_RECVMSG, fd, uintptr(unsafe.Pointer(&c.recvMsg)), 0, 0, 0, 0)
	runtime.KeepAlive(c)
	if callErrno != 0 {
		return 0, 0, 0, callErrno
	}
	return int(n), int(c.recvMsg.Controllen), int(c.recvMsg.Namelen), 0
}

func (c *batchedConn) sourceAddr(nameLen int) net.Addr {
	if nameLen < 2 {
		return nil
	}
	var key sockaddrKey
	var length int
	switch binary.NativeEndian.Uint16(c.recvName[:2]) {
	case unix.AF_INET:
		if nameLen < unix.SizeofSockaddrInet4 {
			return nil
		}
		address := (*unix.RawSockaddrInet4)(unsafe.Pointer(&c.recvName[0]))
		key.family = unix.AF_INET
		key.port = sockaddrPort(&address.Port)
		copy(key.address[:4], address.Addr[:])
		length = 4
	case unix.AF_INET6:
		if nameLen < unix.SizeofSockaddrInet6 {
			return nil
		}
		address := (*unix.RawSockaddrInet6)(unsafe.Pointer(&c.recvName[0]))
		key.family = unix.AF_INET6
		key.port = sockaddrPort(&address.Port)
		copy(key.address[:], address.Addr[:])
		length = 16
	default:
		return nil
	}
	if c.recvAddr != nil && key == c.recvKey {
		return c.recvAddr
	}
	ip := make(net.IP, length)
	copy(ip, key.address[:length])
	addr := &net.UDPAddr{IP: ip, Port: key.port}
	c.recvKey = key
	c.recvAddr = addr
	return addr
}

func sockaddrPort(port *uint16) int {
	raw := (*[2]byte)(unsafe.Pointer(port))
	return int(raw[0])<<8 | int(raw[1])
}

func receivedPacket(data []byte, oob []byte, from net.Addr) Packet {
	packet := Packet{Data: data, Addr: from, Segments: 1}
	if len(oob) == 0 {
		return packet
	}
	size, ok := segmentSizeOf(oob)
	if !ok || size <= 0 || len(data) <= size {
		return packet
	}
	packet.SegmentSize = size
	packet.Segments = (len(data) + size - 1) / size
	return packet
}

func (c *batchedConn) MaxPayload(remote net.Addr) int {
	return maxPayloadOf(c.PacketConn, remote)
}

func (c *batchedConn) WritePackets(packets []Packet) (int, error) {
	if len(packets) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	for start := 0; start < len(packets); {
		count := c.segmentCount(packets, start)
		if count > 1 {
			err := c.writeSegments(packets[start : start+count])
			if err == nil {
				start += count
				continue
			}
			if !isGSOError(err) {
				return start, err
			}
			c.gso = false
		}
		if err := c.send(packets[start].Data, packets[start].Addr, 0); err != nil {
			return start, err
		}
		start++
	}
	return len(packets), nil
}

func (c *batchedConn) segmentCount(packets []Packet, start int) int {
	if !c.gso || start >= len(packets) {
		return 1
	}
	size := len(packets[start].Data)
	if size == 0 || size > maxSegmentTotal {
		return 1
	}
	total := size
	end := start + 1
	for end < len(packets) {
		length := len(packets[end].Data)
		if length == 0 || length > size || total+length > maxSegmentTotal {
			break
		}
		if !sameAddr(packets[start].Addr, packets[end].Addr) {
			break
		}
		total += length
		end++
		if length < size {
			break
		}
	}
	return end - start
}

func (c *batchedConn) writeSegments(packets []Packet) error {
	total := 0
	for _, packet := range packets {
		total += len(packet.Data)
	}
	if cap(c.coalesce) < total {
		c.coalesce = make([]byte, 0, total)
	}
	buffer := c.coalesce[:0]
	for _, packet := range packets {
		buffer = append(buffer, packet.Data...)
	}
	c.coalesce = buffer
	return c.send(buffer, packets[0].Addr, len(packets[0].Data))
}

func (c *batchedConn) send(data []byte, addr net.Addr, segmentSize int) error {
	var sockaddr unix.Sockaddr
	if !c.connected {
		var err error
		sockaddr, err = c.sockaddrFor(addr)
		if err != nil {
			return err
		}
	}
	oob := c.cmsg[:0]
	if segmentSize > 0 && len(data) > segmentSize {
		oob = appendSegmentSize(oob, uint16(segmentSize))
	}
	c.cmsg = oob
	c.sendBuf = data
	c.sendOOB = oob
	c.sendAddr = sockaddr
	c.sendN, c.sendErr = 0, nil
	_ = c.SetWriteDeadline(time.Now().Add(writeStallTimeout))
	waitErr := c.raw.Write(c.writeFn)
	_ = c.SetWriteDeadline(time.Time{})
	written, sendErr := c.sendN, c.sendErr
	c.sendBuf, c.sendOOB, c.sendAddr = nil, nil, nil
	c.sendN, c.sendErr = 0, nil
	if waitErr != nil {
		return wrapStall(waitErr)
	}
	if sendErr != nil {
		return os.NewSyscallError("sendmsg", sendErr)
	}
	if written != len(data) {
		return io.ErrShortWrite
	}
	return nil
}

func (c *batchedConn) write(fd uintptr) bool {
	for {
		written, err := unix.SendmsgN(int(fd), c.sendBuf, c.sendOOB, c.sendAddr, 0)
		if err == unix.EINTR {
			continue
		}
		c.sendN, c.sendErr = written, err
		return err != unix.EAGAIN
	}
}

func (c *batchedConn) sockaddrFor(addr net.Addr) (unix.Sockaddr, error) {
	if c.destSockaddr != nil && sameAddr(c.destAddr, addr) {
		return c.destSockaddr, nil
	}
	sockaddr, err := addrSockaddrOf(addr)
	if err != nil {
		return nil, err
	}
	c.destSockaddr = sockaddr
	c.destAddr = addr
	return sockaddr, nil
}

func segmentSizeOf(oob []byte) (int, bool) {
	for len(oob) > 0 {
		headerLen := unix.CmsgLen(0)
		if len(oob) < headerLen {
			return 0, false
		}
		header := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
		length := int(header.Len)
		if length < headerLen || length > len(oob) {
			return 0, false
		}
		if header.Level == unix.IPPROTO_UDP && header.Type == udpGRO && length-headerLen >= 4 {
			return int(binary.NativeEndian.Uint32(oob[headerLen:])), true
		}
		step := unix.CmsgSpace(length - headerLen)
		if step <= 0 || step > len(oob) {
			return 0, false
		}
		oob = oob[step:]
	}
	return 0, false
}

func sockaddrOf(addr *net.UDPAddr) (unix.Sockaddr, error) {
	if ip := addr.IP.To4(); ip != nil {
		sockaddr := &unix.SockaddrInet4{Port: addr.Port}
		copy(sockaddr.Addr[:], ip)
		return sockaddr, nil
	}
	if ip := addr.IP.To16(); ip != nil {
		sockaddr := &unix.SockaddrInet6{Port: addr.Port}
		copy(sockaddr.Addr[:], ip)
		return sockaddr, nil
	}
	return nil, errors.New("udpio: " + addr.String() + " is not an IP address")
}

func addrSockaddrOf(addr net.Addr) (unix.Sockaddr, error) {
	udpAddr, isUDPAddr := addr.(*net.UDPAddr)
	if !isUDPAddr {
		return nil, &net.OpError{Op: "write", Net: "udp", Addr: addr, Err: errors.New("unsupported address type")}
	}
	return sockaddrOf(udpAddr)
}

func sameAddr(a, b net.Addr) bool {
	if a == b {
		return true
	}
	first, isUDPAddr := a.(*net.UDPAddr)
	if !isUDPAddr {
		return false
	}
	second, isUDPAddr := b.(*net.UDPAddr)
	if !isUDPAddr {
		return false
	}
	return first.Port == second.Port && first.Zone == second.Zone && first.IP.Equal(second.IP)
}

func appendSegmentSize(oob []byte, size uint16) []byte {
	start := len(oob)
	const dataLen = 2
	oob = append(oob, make([]byte, unix.CmsgSpace(dataLen))...)
	header := (*unix.Cmsghdr)(unsafe.Pointer(&oob[start]))
	header.Level = unix.IPPROTO_UDP
	header.Type = unix.UDP_SEGMENT
	header.SetLen(unix.CmsgLen(dataLen))
	offset := start + unix.CmsgSpace(0)
	*(*uint16)(unsafe.Pointer(&oob[offset])) = size
	return oob
}

func isGSOError(err error) bool {
	var syscallErr *os.SyscallError
	if errors.As(err, &syscallErr) {
		return syscallErr.Err == unix.EIO || syscallErr.Err == unix.EINVAL || syscallErr.Err == unix.EMSGSIZE
	}
	return false
}
