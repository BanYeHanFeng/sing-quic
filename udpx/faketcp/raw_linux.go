//go:build linux

package faketcp

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/sagernet/sing-quic/udpx/udpio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"

	"golang.org/x/sys/unix"
)

const Supported = true

const (
	rawBatchSize             = 64
	rawSocketBufferSize      = 1 << 20
	maxSegmentHeaderLen      = 128
	rawOOBLength             = 128
	routeLookupPort          = 9
	defaultEphemeralPortLow  = 32768
	defaultEphemeralPortHigh = 60999
)

type bpfFilter struct {
	ipv6    bool
	srcIP   netip.Addr
	dstIP   netip.Addr
	srcPort uint16
	dstPort uint16
}

func buildFilter(filter bpfFilter) []unix.SockFilter {
	if filter.ipv6 {
		return buildFilterIPv6(filter)
	}
	return buildFilterIPv4(filter)
}

func buildFilterIPv4(filter bpfFilter) []unix.SockFilter {
	var (
		insns     []unix.SockFilter
		failJumps []int
	)
	addCheck := func(load []unix.SockFilter, expected uint32) {
		insns = append(insns, load...)
		failJumps = append(failJumps, len(insns))
		insns = append(insns, unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: expected})
	}
	insns = append(insns,
		unix.SockFilter{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: 0},
		unix.SockFilter{Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: 0x0f},
		unix.SockFilter{Code: unix.BPF_ALU | unix.BPF_LSH | unix.BPF_K, K: 2},
		unix.SockFilter{Code: unix.BPF_MISC | unix.BPF_TAX},
	)
	addCheck([]unix.SockFilter{{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: 9}}, ipProtocolTCP)
	addCheck([]unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 6},
		{Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: 0x3fff},
	}, 0)
	if filter.dstPort != 0 {
		addCheck([]unix.SockFilter{{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_IND, K: 2}}, uint32(filter.dstPort))
	}
	if filter.srcPort != 0 {
		addCheck([]unix.SockFilter{{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_IND, K: 0}}, uint32(filter.srcPort))
	}
	if filter.srcIP.IsValid() {
		address := filter.srcIP.Unmap().As4()
		addCheck([]unix.SockFilter{{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 12}}, binary.BigEndian.Uint32(address[:]))
	}
	if filter.dstIP.IsValid() {
		address := filter.dstIP.Unmap().As4()
		addCheck([]unix.SockFilter{{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 16}}, binary.BigEndian.Uint32(address[:]))
	}
	insns = append(insns, unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: 0xffff})
	rejectIndex := len(insns)
	insns = append(insns, unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: 0})
	applyFailJumps(insns, failJumps, rejectIndex)
	return insns
}

func buildFilterIPv6(filter bpfFilter) []unix.SockFilter {
	var (
		insns     []unix.SockFilter
		failJumps []int
	)
	addCheck := func(load []unix.SockFilter, expected uint32) {
		insns = append(insns, load...)
		failJumps = append(failJumps, len(insns))
		insns = append(insns, unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: expected})
	}
	if filter.dstPort != 0 {
		addCheck([]unix.SockFilter{{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 2}}, uint32(filter.dstPort))
	}
	if filter.srcPort != 0 {
		addCheck([]unix.SockFilter{{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 0}}, uint32(filter.srcPort))
	}
	insns = append(insns, unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: 0xffff})
	rejectIndex := len(insns)
	insns = append(insns, unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: 0})
	applyFailJumps(insns, failJumps, rejectIndex)
	return insns
}

func applyFailJumps(insns []unix.SockFilter, failJumps []int, rejectIndex int) {
	for _, index := range failJumps {
		offset := rejectIndex - index - 1
		if offset < 0 || offset > 255 {
			insns[index].Jf = 255
			continue
		}
		insns[index].Jf = uint8(offset)
	}
}

type rawSocket struct {
	fd        int
	epfd      int
	wakeRead  int
	wakeWrite int
	ipv6      bool
	boundIP   netip.Addr
	recvBatch int
	mu        sync.RWMutex
	closed    bool
	started   bool
	done      chan struct{}
	closeOnce sync.Once
}

type sendScratch struct {
	headers []byte
	iovs    []unix.Iovec
	msgs    []mmsghdr
	addrs4  []unix.RawSockaddrInet4
	addrs6  []unix.RawSockaddrInet6
}

// Android kernels reject concurrent raw sends from one process with EPERM,
// so every raw send is serialized. That also keeps segments on the wire in
// sequence order.
var rawSendMutex sync.Mutex

var sendScratchPool = sync.Pool{
	New: func() any {
		return &sendScratch{
			headers: make([]byte, rawBatchSize*maxSegmentHeaderLen),
			iovs:    make([]unix.Iovec, rawBatchSize*2),
			msgs:    make([]mmsghdr, rawBatchSize),
			addrs4:  make([]unix.RawSockaddrInet4, rawBatchSize),
			addrs6:  make([]unix.RawSockaddrInet6, rawBatchSize),
		}
	},
}

type mmsghdr struct {
	Hdr unix.Msghdr
	Len uint32
}

type recvSlot struct {
	buf  *rawBuffer
	addr unix.RawSockaddrInet6
	oob  [rawOOBLength]byte
}

type segmentSpec struct {
	src     netip.AddrPort
	dst     netip.AddrPort
	seq     uint32
	ack     uint32
	flags   uint8
	header  segmentHeader
	payload []byte
}

func socketFamily(ipv6 bool) int {
	if ipv6 {
		return unix.AF_INET6
	}
	return unix.AF_INET
}

func setSocketBuffer(fd int, option int, forceOption int, size int) {
	if current, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, option); err == nil && current >= size {
		return
	}
	if unix.SetsockoptInt(fd, unix.SOL_SOCKET, forceOption, size) == nil {
		return
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, option, size)
}

func newRawSocket(localIP netip.Addr, bindInterface string, routingMark uint32, filter bpfFilter, recvBatch int) (*rawSocket, error) {
	fd, err := unix.Socket(socketFamily(filter.ipv6), unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		return nil, E.Cause(err, "open raw socket")
	}
	cleanup := func(cause error) (*rawSocket, error) {
		_ = unix.Close(fd)
		return nil, cause
	}
	if filter.ipv6 {
		err = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_HDRINCL, 1)
		if err != nil {
			return cleanup(E.Cause(err, "set IPV6_HDRINCL"))
		}
		err = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
		if err != nil {
			return cleanup(E.Cause(err, "set IPV6_RECVPKTINFO"))
		}
	} else {
		err = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_HDRINCL, 1)
		if err != nil {
			return cleanup(E.Cause(err, "set IP_HDRINCL"))
		}
	}
	setSocketBuffer(fd, unix.SO_RCVBUF, unix.SO_RCVBUFFORCE, rawSocketBufferSize)
	setSocketBuffer(fd, unix.SO_SNDBUF, unix.SO_SNDBUFFORCE, rawSocketBufferSize)
	if bindInterface != "" {
		err = unix.BindToDevice(fd, bindInterface)
		if err != nil {
			return cleanup(E.Cause(err, "bind raw socket to interface ", bindInterface))
		}
	}
	if routingMark != 0 {
		err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, int(routingMark))
		if err != nil {
			return cleanup(E.Cause(err, "set raw socket SO_MARK"))
		}
	}
	boundIP := netip.Addr{}
	if localIP.IsValid() && !localIP.IsUnspecified() {
		localIP = localIP.Unmap()
		boundIP = localIP
		if filter.ipv6 {
			err = unix.Bind(fd, &unix.SockaddrInet6{Addr: localIP.As16()})
		} else {
			err = unix.Bind(fd, &unix.SockaddrInet4{Addr: localIP.As4()})
		}
		if err != nil {
			return cleanup(E.Cause(err, "bind raw socket to ", localIP))
		}
	}
	program := buildFilter(filter)
	prog := unix.SockFprog{Len: uint16(len(program)), Filter: &program[0]}
	err = unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &prog)
	if err != nil {
		return cleanup(E.Cause(err, "attach raw socket filter"))
	}
	epfd, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	if err != nil {
		return cleanup(E.Cause(err, "create epoll"))
	}
	var pipefd [2]int
	err = unix.Pipe2(pipefd[:], unix.O_CLOEXEC|unix.O_NONBLOCK)
	if err != nil {
		_ = unix.Close(epfd)
		return cleanup(E.Cause(err, "create wake pipe"))
	}
	cleanupFds := func(cause error) (*rawSocket, error) {
		_ = unix.Close(pipefd[0])
		_ = unix.Close(pipefd[1])
		_ = unix.Close(epfd)
		return cleanup(cause)
	}
	event := unix.EpollEvent{Events: unix.EPOLLIN, Fd: int32(fd)}
	err = unix.EpollCtl(epfd, unix.EPOLL_CTL_ADD, fd, &event)
	if err != nil {
		return cleanupFds(E.Cause(err, "watch raw socket"))
	}
	wakeEvent := unix.EpollEvent{Events: unix.EPOLLIN, Fd: int32(pipefd[0])}
	err = unix.EpollCtl(epfd, unix.EPOLL_CTL_ADD, pipefd[0], &wakeEvent)
	if err != nil {
		return cleanupFds(E.Cause(err, "watch wake pipe"))
	}
	return &rawSocket{
		fd:        fd,
		epfd:      epfd,
		wakeRead:  pipefd[0],
		wakeWrite: pipefd[1],
		ipv6:      filter.ipv6,
		boundIP:   boundIP,
		recvBatch: min(max(recvBatch, 1), rawBatchSize),
		done:      make(chan struct{}),
	}, nil
}

type rawPacketHandler func(data []byte, owner *rawBuffer, arrivalIndex uint32, now time.Time) bool

func (s *rawSocket) start(handler rawPacketHandler, onError func(error)) {
	s.mu.Lock()
	s.started = true
	s.mu.Unlock()
	go s.readLoop(handler, onError)
}

func (s *rawSocket) reportReadFailure(onError func(error), cause error) {
	if onError == nil {
		return
	}
	s.mu.RLock()
	closed := s.closed
	s.mu.RUnlock()
	if closed {
		return
	}
	onError(os.NewSyscallError("recv", cause))
}

func (s *rawSocket) readLoop(handler rawPacketHandler, onError func(error)) {
	defer close(s.done)
	events := make([]unix.EpollEvent, 32)
	slots := make([]recvSlot, s.recvBatch)
	iovs := make([]unix.Iovec, s.recvBatch)
	msgs := make([]mmsghdr, s.recvBatch)
	defer func() {
		for index := range slots {
			if slots[index].buf != nil {
				rawBufferPool.Put(slots[index].buf)
				slots[index].buf = nil
			}
		}
	}()
	for {
		count, err := unix.EpollWait(s.epfd, events, -1)
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			s.reportReadFailure(onError, err)
			return
		}
		for index := range count {
			fd := int(events[index].Fd)
			if fd == s.wakeRead {
				return
			}
			if fd != s.fd {
				continue
			}
			for {
				received, recvErr := s.receiveBatch(slots, iovs, msgs, handler)
				if recvErr != 0 {
					if recvErr == unix.EINTR {
						continue
					}
					if recvErr == unix.EAGAIN || recvErr == unix.EWOULDBLOCK {
						break
					}
					s.reportReadFailure(onError, recvErr)
					return
				}
				if received == 0 {
					break
				}
			}
		}
	}
}

func recvmmsg(fd int, msgs []mmsghdr) (int, syscall.Errno) {
	r1, _, errno := unix.Syscall6(unix.SYS_RECVMMSG, uintptr(fd), uintptr(unsafe.Pointer(&msgs[0])), uintptr(len(msgs)), unix.MSG_DONTWAIT, 0, 0)
	runtime.KeepAlive(msgs)
	if errno != 0 {
		return 0, errno
	}
	return int(r1), 0
}

func sendmmsg(fd int, msgs []mmsghdr) (int, syscall.Errno) {
	r1, _, errno := unix.Syscall6(unix.SYS_SENDMMSG, uintptr(fd), uintptr(unsafe.Pointer(&msgs[0])), uintptr(len(msgs)), 0, 0, 0)
	runtime.KeepAlive(msgs)
	if errno != 0 {
		return 0, errno
	}
	return int(r1), 0
}

func (s *rawSocket) receiveBatch(slots []recvSlot, iovs []unix.Iovec, msgs []mmsghdr, handler rawPacketHandler) (int, syscall.Errno) {
	for index := range slots {
		slot := &slots[index]
		if slot.buf == nil {
			slot.buf = rawBufferPool.Get().(*rawBuffer)
		}
		if s.ipv6 {
			iovs[index] = unix.Iovec{Base: &slot.buf.data[ipv6HeaderLen], Len: uint64(rawBufferSize - ipv6HeaderLen)}
			slot.addr = unix.RawSockaddrInet6{}
			msgs[index] = mmsghdr{Hdr: unix.Msghdr{
				Name:       (*byte)(unsafe.Pointer(&slot.addr)),
				Namelen:    uint32(unsafe.Sizeof(slot.addr)),
				Iov:        &iovs[index],
				Iovlen:     1,
				Control:    &slot.oob[0],
				Controllen: rawOOBLength,
			}}
		} else {
			iovs[index] = unix.Iovec{Base: &slot.buf.data[0], Len: rawBufferSize}
			msgs[index] = mmsghdr{Hdr: unix.Msghdr{
				Iov:    &iovs[index],
				Iovlen: 1,
			}}
		}
	}
	received, errno := recvmmsg(s.fd, msgs)
	if errno != 0 || received == 0 {
		return received, errno
	}
	maxLength := rawBufferSize
	if s.ipv6 {
		maxLength -= ipv6HeaderLen
	}
	now := time.Now()
	for index := range received {
		slot := &slots[index]
		buffer := slot.buf
		slot.buf = nil
		length := int(msgs[index].Len)
		if length <= 0 {
			rawBufferPool.Put(buffer)
			continue
		}
		if length > maxLength {
			length = maxLength
		}
		var data []byte
		var arrivalIndex uint32
		if !s.ipv6 {
			data = buffer.data[:length]
		} else {
			srcAddr := netip.AddrFrom16(slot.addr.Addr)
			dstAddr := s.boundIP
			if controllen := min(int(msgs[index].Hdr.Controllen), rawOOBLength); controllen > 0 {
				remainder := slot.oob[:controllen]
				for len(remainder) > 0 {
					messageHeader, messageData, rest, parseErr := unix.ParseOneSocketControlMessage(remainder)
					if parseErr != nil {
						break
					}
					remainder = rest
					if messageHeader.Level != unix.IPPROTO_IPV6 || messageHeader.Type != unix.IPV6_PKTINFO || len(messageData) < 20 {
						continue
					}
					dstAddr = netip.AddrFrom16([16]byte(messageData[:16]))
					arrivalIndex = binary.NativeEndian.Uint32(messageData[16:20])
					break
				}
			}
			if !dstAddr.IsValid() {
				rawBufferPool.Put(buffer)
				continue
			}
			header := buffer.data[:ipv6HeaderLen]
			header[0] = 0x60
			binary.BigEndian.PutUint16(header[4:6], uint16(length))
			header[6] = ipProtocolTCP
			header[7] = linuxTTL
			srcBytes := srcAddr.As16()
			copy(header[8:24], srcBytes[:])
			dstBytes := dstAddr.As16()
			copy(header[24:40], dstBytes[:])
			data = buffer.data[:ipv6HeaderLen+length]
		}
		if retained := handler(data, buffer, arrivalIndex, now); !retained {
			rawBufferPool.Put(buffer)
		}
	}
	return received, 0
}

func (s *rawSocket) validateDestination(addr netip.Addr) error {
	addr = addr.Unmap()
	if s.ipv6 {
		if !addr.Is6() {
			return E.New("faketcp: cannot send IPv4 destination ", addr, " over IPv6 socket")
		}
		return nil
	}
	if !addr.Is4() {
		return E.New("faketcp: cannot send IPv6 destination ", addr, " over IPv4 socket")
	}
	return nil
}

func rawSockaddrPort(port uint16) uint16 {
	var buffer [2]byte
	binary.BigEndian.PutUint16(buffer[:], port)
	return *(*uint16)(unsafe.Pointer(&buffer[0]))
}

func (s *rawSocket) sendFrames(segments []segmentSpec) (int, error) {
	if len(segments) == 0 {
		return 0, nil
	}
	rawSendMutex.Lock()
	defer rawSendMutex.Unlock()
	scratch := sendScratchPool.Get().(*sendScratch)
	defer sendScratchPool.Put(scratch)
	sent := 0
	for start := 0; start < len(segments); {
		prepared, prepareErr := s.prepareSend(scratch, segments[start:])
		if prepared == 0 {
			if prepareErr != nil {
				return sent, prepareErr
			}
			return sent, E.New("faketcp: no segment to send")
		}
		chunkSent, sendErr := s.sendPrepared(scratch, prepared)
		sent += chunkSent
		if sendErr != nil {
			return sent, sendErr
		}
		start += prepared
		if prepareErr != nil {
			return sent, prepareErr
		}
	}
	return sent, nil
}

func (s *rawSocket) prepareSend(scratch *sendScratch, segments []segmentSpec) (int, error) {
	prepared := 0
	for index := 0; index < min(len(segments), rawBatchSize); index++ {
		spec := &segments[index]
		if err := s.validateDestination(spec.dst.Addr()); err != nil {
			return prepared, err
		}
		headerBuffer := scratch.headers[index*maxSegmentHeaderLen : (index+1)*maxSegmentHeaderLen]
		header, ok := buildSegmentHeader(headerBuffer, spec.src, spec.dst, spec.seq, spec.ack, spec.flags, spec.header, spec.payload)
		if !ok {
			return prepared, E.New("faketcp: invalid segment for ", spec.dst)
		}
		iovIndex := index * 2
		scratch.iovs[iovIndex] = unix.Iovec{Base: &header[0], Len: uint64(len(header))}
		iovLen := uint64(1)
		if len(spec.payload) > 0 {
			scratch.iovs[iovIndex+1] = unix.Iovec{Base: &spec.payload[0], Len: uint64(len(spec.payload))}
			iovLen = 2
		}
		var namePtr *byte
		var nameLen uint32
		if s.ipv6 {
			addr := &scratch.addrs6[index]
			*addr = unix.RawSockaddrInet6{
				Family:   unix.AF_INET6,
				Addr:     spec.dst.Addr().Unmap().As16(),
				Scope_id: zoneIndex(spec.dst.Addr().Zone()),
			}
			namePtr = (*byte)(unsafe.Pointer(addr))
			nameLen = uint32(unsafe.Sizeof(*addr))
		} else {
			addr := &scratch.addrs4[index]
			*addr = unix.RawSockaddrInet4{
				Family: unix.AF_INET,
				Port:   rawSockaddrPort(spec.dst.Port()),
				Addr:   spec.dst.Addr().Unmap().As4(),
			}
			namePtr = (*byte)(unsafe.Pointer(addr))
			nameLen = uint32(unsafe.Sizeof(*addr))
		}
		scratch.msgs[index] = mmsghdr{Hdr: unix.Msghdr{
			Name:    namePtr,
			Namelen: nameLen,
			Iov:     &scratch.iovs[iovIndex],
			Iovlen:  iovLen,
		}}
		prepared++
	}
	return prepared, nil
}

func (s *rawSocket) sendPrepared(scratch *sendScratch, prepared int) (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return 0, net.ErrClosed
	}
	chunkSent := 0
	for chunkSent < prepared {
		count, errno := sendmmsg(s.fd, scratch.msgs[chunkSent:prepared])
		runtime.KeepAlive(s)
		runtime.KeepAlive(scratch)
		if errno != 0 {
			if errno == unix.EINTR {
				continue
			}
			return chunkSent, os.NewSyscallError("sendmmsg", errno)
		}
		if count == 0 {
			return chunkSent, os.NewSyscallError("sendmmsg", unix.EIO)
		}
		chunkSent += count
	}
	return prepared, nil
}

func (s *rawSocket) close() {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		started := s.started
		s.mu.Unlock()
		_, _ = unix.Write(s.wakeWrite, []byte{0})
		if started {
			<-s.done
		}
		_ = unix.Close(s.fd)
		_ = unix.Close(s.epfd)
		_ = unix.Close(s.wakeRead)
		_ = unix.Close(s.wakeWrite)
	})
}

func (s *rawSocket) syscallConn() syscall.RawConn {
	return &rawSyscallConn{socket: s}
}

type rawSyscallConn struct {
	socket *rawSocket
}

func (c *rawSyscallConn) Control(callback func(fd uintptr)) error {
	c.socket.mu.RLock()
	defer c.socket.mu.RUnlock()
	if c.socket.closed {
		return net.ErrClosed
	}
	callback(uintptr(c.socket.fd))
	return nil
}

func (c *rawSyscallConn) Read(func(fd uintptr) (done bool)) error {
	return unix.EINVAL
}

func (c *rawSyscallConn) Write(func(fd uintptr) (done bool)) error {
	return unix.EINVAL
}

func RouteFromConn(conn net.Conn) (Route, error) {
	server, ok := AddrPortFromUDPAddr(conn.RemoteAddr())
	if !ok {
		return Route{}, E.New("faketcp: unsupported remote address ", conn.RemoteAddr())
	}
	local, ok := AddrPortFromUDPAddr(conn.LocalAddr())
	if !ok {
		return Route{}, E.New("faketcp: unsupported local address ", conn.LocalAddr())
	}
	route := Route{
		Local:  local,
		Server: server,
	}
	syscallConn, hasSyscall := conn.(interface {
		SyscallConn() (syscall.RawConn, error)
	})
	if !hasSyscall {
		return route, nil
	}
	rawConn, err := syscallConn.SyscallConn()
	if err != nil {
		return Route{}, E.Cause(err, "open route socket control")
	}
	var controlErr error
	rawConn.Control(func(fd uintptr) {
		interfaceName, getsockoptErr := unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
		if getsockoptErr != nil {
			controlErr = E.Cause(getsockoptErr, "read SO_BINDTODEVICE")
			return
		}
		route.BindInterface = interfaceName
		mark, getsockoptErr := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
		if getsockoptErr != nil {
			controlErr = E.Cause(getsockoptErr, "read SO_MARK")
			return
		}
		route.RoutingMark = uint32(mark)
		if mtu, mtuErr := connPathMTU(int(fd), route.Server.Addr()); mtuErr == nil {
			route.PathMTU = clampPathMTU(route.Server.Addr(), mtu)
		}
	})
	if controlErr != nil {
		return Route{}, controlErr
	}
	return route, nil
}

func DefaultSourcePortRange() (uint16, uint16) {
	low, high := kernelEphemeralPortRange()
	candidates := [][2]uint16{
		{40000, 40999},
		{20000, 20999},
		{10000, 10999},
		{45000, 45999},
		{55000, 55999},
		{15000, 15999},
		{30000, 30999},
	}
	for _, candidate := range candidates {
		if candidate[1] < low || candidate[0] > high {
			return candidate[0], candidate[1]
		}
	}
	return 40000, 40999
}

func kernelEphemeralPortRange() (uint16, uint16) {
	content, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err != nil {
		return defaultEphemeralPortLow, defaultEphemeralPortHigh
	}
	fields := strings.Fields(string(content))
	if len(fields) != 2 {
		return defaultEphemeralPortLow, defaultEphemeralPortHigh
	}
	low, errLow := strconv.ParseUint(fields[0], 10, 16)
	high, errHigh := strconv.ParseUint(fields[1], 10, 16)
	if errLow != nil || errHigh != nil || low > high {
		return defaultEphemeralPortLow, defaultEphemeralPortHigh
	}
	return uint16(low), uint16(high)
}

func zoneIndex(zone string) uint32 {
	if zone == "" {
		return 0
	}
	if index, err := strconv.ParseUint(zone, 10, 32); err == nil {
		return uint32(index)
	}
	device, err := net.InterfaceByName(zone)
	if err != nil {
		return 0
	}
	return uint32(device.Index)
}

func connPathMTU(fd int, remote netip.Addr) (int, error) {
	if remote.Unmap().Is4() {
		return unix.GetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MTU)
	}
	return unix.GetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MTU)
}

func queryPathMTU(local, remote netip.Addr, bindInterface string, routingMark uint32) int {
	remote = remote.Unmap()
	network := "udp4"
	if remote.Is6() {
		network = "udp6"
	}
	dialer := net.Dialer{}
	if local.IsValid() && !local.IsUnspecified() {
		local = local.Unmap()
		dialer.LocalAddr = &net.UDPAddr{IP: local.AsSlice(), Zone: local.Zone()}
	}
	if bindInterface != "" || routingMark != 0 {
		dialer.Control = func(_, _ string, rawConn syscall.RawConn) error {
			var controlErr error
			err := rawConn.Control(func(fd uintptr) {
				if bindInterface != "" {
					if controlErr = unix.BindToDevice(int(fd), bindInterface); controlErr != nil {
						return
					}
				}
				if routingMark != 0 {
					controlErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(routingMark))
				}
			})
			if err != nil {
				return err
			}
			return controlErr
		}
	}
	conn, err := dialer.Dial(network, netip.AddrPortFrom(remote, routeLookupPort).String())
	if err != nil {
		return udpio.StandardPathMTU
	}
	defer conn.Close()
	syscallConn, loaded := conn.(syscall.Conn)
	if !loaded {
		return udpio.StandardPathMTU
	}
	rawConn, err := syscallConn.SyscallConn()
	if err != nil {
		return udpio.StandardPathMTU
	}
	pathMTU := udpio.StandardPathMTU
	var mtuErr error
	controlErr := rawConn.Control(func(fd uintptr) {
		pathMTU, mtuErr = connPathMTU(int(fd), remote)
	})
	if controlErr != nil || mtuErr != nil || pathMTU <= 0 {
		return udpio.StandardPathMTU
	}
	return clampPathMTU(remote, pathMTU)
}

func discoverLocalAddress(ctx context.Context, server netip.AddrPort) (Route, error) {
	network := "udp4"
	if server.Addr().Unmap().Is6() {
		network = "udp6"
	}
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, network, server.String())
	if err != nil {
		return Route{}, E.Cause(err, "discover local address")
	}
	defer conn.Close()
	return RouteFromConn(conn)
}

func newLogger(configured logger.Logger) logger.Logger {
	if configured == nil {
		return logger.NOP()
	}
	return configured
}
