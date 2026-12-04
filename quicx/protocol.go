package quicx

import (
	"bytes"
	"encoding/binary"
	"io"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

const (
	CommandConnect = iota

	CommandPacket

	CommandDissociate
)

// addressSerializer 是线上地址的编解码：SOCKS5 的地址族字节加端口，和 sing 里其它协议共用一套。
var addressSerializer = M.NewSerializer(
	M.AddressFamilyByte(0x01, M.AddressFamilyIPv4),
	M.AddressFamilyByte(0x03, M.AddressFamilyFqdn),
	M.AddressFamilyByte(0x04, M.AddressFamilyIPv6),
	M.AddressFamilyByte(0xff, M.AddressFamilyEmpty),
)

type udpMessage struct {
	destination M.Socksaddr
	data        []byte
}

// pack 编成数据报负载：channel u32 | command | address | data。
func (m udpMessage) pack(channel uint32) (*buf.Buffer, error) {
	message := buf.NewSize(4 + 1 + addressSerializer.AddrPortLen(m.destination) + len(m.data))
	binary.BigEndian.PutUint32(message.Extend(4), channel)
	_ = message.WriteByte(CommandPacket)
	err := addressSerializer.WriteAddrPort(message, m.destination)
	if err != nil {
		message.Release()
		return nil, err
	}
	_, _ = message.Write(m.data)
	return message, nil
}

// packChannel 编成只有通道与命令的负载。
func packChannel(channel uint32, command byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, channel), command)
}

func parseMessage(data []byte) (command byte, destination M.Socksaddr, payload []byte, err error) {
	if len(data) < 1 {
		return 0, M.Socksaddr{}, nil, io.ErrUnexpectedEOF
	}
	command = data[0]
	switch command {
	case CommandPacket:
		var reader bytes.Reader
		reader.Reset(data[1:])
		destination, err = addressSerializer.ReadAddrPort(&reader)
		if err != nil {
			return 0, M.Socksaddr{}, nil, E.Cause(err, "parse destination")
		}
		return command, destination, data[len(data)-reader.Len():], nil
	case CommandDissociate:
		return command, M.Socksaddr{}, nil, nil
	default:
		return 0, M.Socksaddr{}, nil, E.New("unknown command ", command)
	}
}

func writeStreamRequest(buffer *buf.Buffer, destination M.Socksaddr) error {
	err := buffer.WriteByte(CommandConnect)
	if err != nil {
		return err
	}
	return addressSerializer.WriteAddrPort(buffer, destination)
}

func readStreamRequest(reader io.Reader) (M.Socksaddr, error) {
	var command [1]byte
	if _, err := io.ReadFull(reader, command[:]); err != nil {
		return M.Socksaddr{}, E.Cause(err, "read request")
	}
	if command[0] != CommandConnect {
		return M.Socksaddr{}, E.New("unknown stream command ", command[0])
	}
	destination, err := addressSerializer.ReadAddrPort(reader)
	if err != nil {
		return M.Socksaddr{}, E.Cause(err, "read destination")
	}
	return destination, nil
}
