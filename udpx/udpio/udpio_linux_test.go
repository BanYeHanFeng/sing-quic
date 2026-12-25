//go:build linux

package udpio

import (
	"bytes"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func appendGROSize(oob []byte, size int) []byte {
	start := len(oob)
	const dataLen = 4
	oob = append(oob, make([]byte, unix.CmsgSpace(dataLen))...)
	header := (*unix.Cmsghdr)(unsafe.Pointer(&oob[start]))
	header.Level = unix.IPPROTO_UDP
	header.Type = udpGRO
	header.SetLen(unix.CmsgLen(dataLen))
	*(*int32)(unsafe.Pointer(&oob[start+unix.CmsgSpace(0)])) = int32(size)
	return oob
}

func TestSegmentSizeMessage(t *testing.T) {
	size, ok := segmentSizeOf(appendGROSize(nil, 1400))
	if !ok {
		t.Fatal("the segment size did not survive the control message")
	}
	if size != 1400 {
		t.Fatalf("segment size is %d, want 1400", size)
	}
	oob := appendGROSize(nil, 1400)
	if size, ok := segmentSizeOf(oob[:unix.CmsgLen(4)-1]); ok {
		t.Fatalf("a truncated control message reported %d", size)
	}
	if size, ok := segmentSizeOf(appendSegmentSize(nil, 1400)); ok {
		t.Fatalf("a segment size request was read as a report of %d", size)
	}
	if _, ok := segmentSizeOf(nil); ok {
		t.Fatal("an empty control message reported a segment size")
	}
}

func TestMergedRead(t *testing.T) {
	from := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5000}
	data := make([]byte, 0, 3*1400+40)
	for index := range 3 {
		for range 1400 {
			data = append(data, byte(index))
		}
	}
	for range 40 {
		data = append(data, 9)
	}
	packet := receivedPacket(data, appendGROSize(nil, 1400), from)
	if packet.Segments != 4 {
		t.Fatalf("read holds %d datagrams, want 4", packet.Segments)
	}
	if packet.SegmentSize != 1400 {
		t.Fatalf("segment size is %d, want 1400", packet.SegmentSize)
	}
	var lengths []int
	packet.ForEach(func(datagram []byte) { lengths = append(lengths, len(datagram)) })
	want := []int{1400, 1400, 1400, 40}
	if len(lengths) != len(want) {
		t.Fatalf("got %d datagrams %v, want %v", len(lengths), lengths, want)
	}
	for index := range lengths {
		if lengths[index] != want[index] {
			t.Fatalf("datagram %d is %d bytes, want %d", index, lengths[index], want[index])
		}
	}
	if alone := receivedPacket(data[:1400], nil, from); alone.Segments != 1 {
		t.Fatalf("a single datagram reports %d segments", alone.Segments)
	}
}

func TestSegmentCount(t *testing.T) {
	first := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1000}
	second := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2000}
	for _, testCase := range []struct {
		name    string
		gso     bool
		packets []Packet
		start   int
		want    int
	}{
		{
			name: "run of equal packets",
			gso:  true,
			packets: []Packet{
				{Data: make([]byte, 100), Addr: first},
				{Data: make([]byte, 100), Addr: first},
				{Data: make([]byte, 100), Addr: first},
			},
			want: 3,
		},
		{
			name: "shorter packet ends the run",
			gso:  true,
			packets: []Packet{
				{Data: make([]byte, 100), Addr: first},
				{Data: make([]byte, 100), Addr: first},
				{Data: make([]byte, 40), Addr: first},
				{Data: make([]byte, 100), Addr: first},
			},
			want: 3,
		},
		{
			name: "longer packet is not a tail",
			gso:  true,
			packets: []Packet{
				{Data: make([]byte, 100), Addr: first},
				{Data: make([]byte, 120), Addr: first},
			},
			want: 1,
		},
		{
			name: "another address ends the run",
			gso:  true,
			packets: []Packet{
				{Data: make([]byte, 100), Addr: first},
				{Data: make([]byte, 100), Addr: first},
				{Data: make([]byte, 100), Addr: second},
			},
			want: 2,
		},
		{
			name: "without gso nothing is merged",
			gso:  false,
			packets: []Packet{
				{Data: make([]byte, 100), Addr: first},
				{Data: make([]byte, 100), Addr: first},
			},
			want: 1,
		},
		{
			name: "a single packet stays a single packet",
			gso:  true,
			packets: []Packet{
				{Data: make([]byte, 100), Addr: first},
			},
			want: 1,
		},
		{
			name: "empty packet is never merged",
			gso:  true,
			packets: []Packet{
				{Data: nil, Addr: first},
				{Data: nil, Addr: first},
			},
			want: 1,
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			conn := &batchedConn{gso: testCase.gso}
			if got := conn.segmentCount(testCase.packets, testCase.start); got != testCase.want {
				t.Fatalf("got %d packets in one send, want %d", got, testCase.want)
			}
		})
	}
}

func TestUnequalSend(t *testing.T) {
	for _, testCase := range []struct {
		name  string
		sizes []int
	}{
		{name: "runs and singles", sizes: []int{60, 100, 140, 180, 1400, 1400, 200, 0, 1200, 900}},
		{name: "only increasing", sizes: []int{200, 400, 600, 800, 1000, 1400}},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			sender := listenPacket(t)
			receiver := listenPacket(t)
			senderConn := New(sender)
			receiverAddr, isUDPAddr := receiver.LocalAddr().(*net.UDPAddr)
			if !isUDPAddr {
				t.Fatalf("local address is %T", receiver.LocalAddr())
			}
			payloads := makePayloadsOfSizes(testCase.sizes)
			packets := make([]Packet, 0, len(payloads))
			for _, payload := range payloads {
				packets = append(packets, Packet{Data: payload, Addr: receiverAddr})
			}
			if _, err := senderConn.WritePackets(packets); err != nil {
				t.Fatalf("write: %v", err)
			}
			if err := receiver.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatalf("set deadline: %v", err)
			}
			buffer := make([]byte, 2048)
			for index, payload := range payloads {
				read, addr, err := receiver.ReadFrom(buffer)
				if err != nil {
					t.Fatalf("read datagram %d: %v", index, err)
				}
				if addr.String() != sender.LocalAddr().String() {
					t.Fatalf("datagram %d came from %s", index, addr)
				}
				if read != len(payload) {
					t.Fatalf("datagram %d is %d bytes, want %d", index, read, len(payload))
				}
				if !bytes.Equal(buffer[:read], payload) {
					t.Fatalf("datagram %d does not match what was sent", index)
				}
			}
		})
	}
}

func makePayloadsOfSizes(sizes []int) [][]byte {
	payloads := make([][]byte, 0, len(sizes))
	for index, size := range sizes {
		payload := make([]byte, size)
		for position := range payload {
			payload[position] = byte(index)
		}
		payloads = append(payloads, payload)
	}
	return payloads
}

func TestBatchToSeveralAddresses(t *testing.T) {
	first := listenPacket(t)
	second := listenPacket(t)
	sender := listenPacket(t)
	senderConn := New(sender)
	payloads := makePayloadsOfSizes([]int{300, 400, 500, 600})
	packets := []Packet{
		{Data: payloads[0], Addr: first.LocalAddr()},
		{Data: payloads[1], Addr: second.LocalAddr()},
		{Data: payloads[2], Addr: first.LocalAddr()},
		{Data: payloads[3], Addr: second.LocalAddr()},
	}
	if _, err := senderConn.WritePackets(packets); err != nil {
		t.Fatalf("write: %v", err)
	}
	for _, testCase := range []struct {
		name     string
		receiver net.PacketConn
		want     [][]byte
	}{
		{name: "first", receiver: first, want: [][]byte{payloads[0], payloads[2]}},
		{name: "second", receiver: second, want: [][]byte{payloads[1], payloads[3]}},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			if err := testCase.receiver.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatalf("set deadline: %v", err)
			}
			buffer := make([]byte, 2048)
			for index, want := range testCase.want {
				read, _, err := testCase.receiver.ReadFrom(buffer)
				if err != nil {
					t.Fatalf("read datagram %d: %v", index, err)
				}
				if !bytes.Equal(buffer[:read], want) {
					t.Fatalf("datagram %d is %d bytes, want %d", index, read, len(want))
				}
			}
		})
	}
}

func TestSegmentedSend(t *testing.T) {
	sender := listenPacket(t)
	receiver := listenPacket(t)
	senderConn := New(sender)
	batched, isBatched := senderConn.(*batchedConn)
	if !isBatched || !batched.gso {
		t.Skip("this kernel does not offer UDP_SEGMENT")
	}
	receiverAddr, isUDPAddr := receiver.LocalAddr().(*net.UDPAddr)
	if !isUDPAddr {
		t.Fatalf("local address is %T", receiver.LocalAddr())
	}
	payloads := makePayloads()
	packets := make([]Packet, 0, len(payloads))
	for _, payload := range payloads {
		packets = append(packets, Packet{Data: payload, Addr: receiverAddr})
	}
	if _, err := senderConn.WritePackets(packets); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := receiver.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	buffer := make([]byte, 2048)
	for index, payload := range payloads {
		read, addr, err := receiver.ReadFrom(buffer)
		if err != nil {
			t.Fatalf("read datagram %d: %v", index, err)
		}
		if addr.String() != sender.LocalAddr().String() {
			t.Fatalf("datagram %d came from %s", index, addr)
		}
		if read != len(payload) {
			t.Fatalf("datagram %d is %d bytes, want %d", index, read, len(payload))
		}
		if !bytes.Equal(buffer[:read], payload) {
			t.Fatalf("datagram %d does not match what was sent", index)
		}
	}
}

func socketBuffer(t *testing.T, conn net.PacketConn, option int) int {
	t.Helper()
	syscallConn, isSyscallConn := conn.(syscall.Conn)
	if !isSyscallConn {
		t.Fatal("socket has no file descriptor")
	}
	raw, err := syscallConn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var size int
	var getErr error
	if err = raw.Control(func(fd uintptr) {
		size, getErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, option)
	}); err != nil {
		t.Fatal(err)
	}
	if getErr != nil {
		t.Fatal(getErr)
	}
	return size
}

func TestSocketBuffers(t *testing.T) {
	conn := listenPacket(t)
	before := socketBuffer(t, conn, unix.SO_RCVBUF)
	if New(conn) == nil {
		t.Skip("this kernel offers no batched path")
	}
	after := socketBuffer(t, conn, unix.SO_RCVBUF)
	if after < before {
		t.Fatalf("receive buffer shrank from %d to %d", before, after)
	}
	t.Logf("receive buffer %d -> %d (asked for %d)", before, after, desiredReceiveBuffer)
	if after < desiredReceiveBuffer {
		t.Logf("the host capped the buffer, so only %d bytes are usable", after)
	}
}

func TestIsGSOError(t *testing.T) {
	for _, errno := range []syscall.Errno{unix.EIO, unix.EINVAL, unix.EMSGSIZE} {
		if !isGSOError(os.NewSyscallError("sendmsg", errno)) {
			t.Fatalf("%v was not reported as a segmentation failure", errno)
		}
	}
	if isGSOError(os.NewSyscallError("sendmsg", unix.ECONNREFUSED)) {
		t.Fatal("a refused connection was reported as a segmentation failure")
	}
	if isGSOError(nil) {
		t.Fatal("no error was reported as a segmentation failure")
	}
}

func TestConnectedSendIgnoresDestination(t *testing.T) {
	receiver := listenPacket(t)
	other := listenPacket(t)
	receiverAddr, isUDPAddr := receiver.LocalAddr().(*net.UDPAddr)
	if !isUDPAddr {
		t.Fatalf("local address is %T", receiver.LocalAddr())
	}
	connected, err := net.DialUDP("udp", nil, receiverAddr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer connected.Close()
	senderConn := New(connected)
	if senderConn == nil {
		t.Fatal("udpio did not wrap the connected socket")
	}
	payload := []byte("connected send keeps the peer mapping")
	if _, err = senderConn.WritePackets([]Packet{{Data: payload, Addr: other.LocalAddr()}}); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err = receiver.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	buffer := make([]byte, 2048)
	read, _, err := receiver.ReadFrom(buffer)
	if err != nil {
		t.Fatalf("connected peer did not receive the datagram: %v", err)
	}
	if !bytes.Equal(buffer[:read], payload) {
		t.Fatal("payload mismatch")
	}
	if err = other.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	if _, _, err = other.ReadFrom(buffer); err == nil {
		t.Fatal("datagram was sent to the explicit destination instead of the connected peer")
	}
}
