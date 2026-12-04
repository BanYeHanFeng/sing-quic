package quicx

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

var testDestinations = []struct {
	destination M.Socksaddr
	family      byte
}{
	{M.ParseSocksaddr("1.2.3.4:53"), 0x01},
	{M.ParseSocksaddr("[2001:db8::1]:443"), 0x04},
	{M.ParseSocksaddr("example.com:53"), 0x03},
	{M.Socksaddr{}, 0xff},
}

func TestMessageRoundTrip(t *testing.T) {
	for _, testCase := range testDestinations {
		message := udpMessage{destination: testCase.destination, data: []byte("payload")}
		buffer, err := message.pack(7)
		if err != nil {
			t.Fatal(err)
		}
		packed := buffer.Bytes()
		if channel := binary.BigEndian.Uint32(packed); channel != 7 {
			t.Fatalf("channel %d", channel)
		}
		if packed[4] != CommandPacket || packed[5] != testCase.family {
			t.Fatalf("%v is packed as command %d family 0x%02x", testCase.destination, packed[4], packed[5])
		}
		command, destination, payload, err := parseMessage(packed[4:])
		buffer.Release()
		if err != nil {
			t.Fatal(err)
		}
		if command != CommandPacket {
			t.Fatalf("command %d", command)
		}
		if destination.String() != testCase.destination.String() {
			t.Fatalf("%v came back as %v", testCase.destination, destination)
		}
		if !bytes.Equal(payload, []byte("payload")) {
			t.Fatalf("payload %q", payload)
		}
	}
}

func TestDissociateMessage(t *testing.T) {
	command, _, payload, err := parseMessage([]byte{CommandDissociate})
	if err != nil {
		t.Fatal(err)
	}
	if command != CommandDissociate || len(payload) != 0 {
		t.Fatalf("command %d with %d bytes", command, len(payload))
	}
}

func TestParseMessageRejects(t *testing.T) {
	for _, message := range [][]byte{
		nil,
		{42},
		{CommandPacket},
		{CommandPacket, 0x7f},
		{CommandPacket, 0x01, 1, 2, 3},
		{CommandPacket, 0x03, 4, 'a'},
	} {
		if _, _, _, err := parseMessage(message); err == nil {
			t.Fatalf("parsed a message of %d bytes", len(message))
		}
	}
}

func TestStreamRequestRoundTrip(t *testing.T) {
	for _, testCase := range testDestinations {
		buffer := buf.NewSize(1 + addressSerializer.AddrPortLen(testCase.destination))
		if err := writeStreamRequest(buffer, testCase.destination); err != nil {
			t.Fatal(err)
		}
		request := buffer.Bytes()
		if request[0] != CommandConnect || request[1] != testCase.family {
			t.Fatalf("%v is requested as command %d family 0x%02x", testCase.destination, request[0], request[1])
		}
		parsed, err := readStreamRequest(bytes.NewReader(request))
		buffer.Release()
		if err != nil {
			t.Fatal(err)
		}
		if parsed.String() != testCase.destination.String() {
			t.Fatalf("request destination %v", parsed)
		}
	}
}

func TestStreamRequestRejects(t *testing.T) {
	for _, request := range [][]byte{
		nil,
		{CommandPacket},
		{CommandConnect},
		{CommandConnect, 0x7f},
		{CommandConnect, 0x04, 1, 2, 3},
	} {
		if _, err := readStreamRequest(bytes.NewReader(request)); err == nil {
			t.Fatalf("read a request of %d bytes", len(request))
		}
	}
}

func FuzzMessage(f *testing.F) {
	for _, testCase := range testDestinations {
		message, err := udpMessage{destination: testCase.destination, data: []byte("payload")}.pack(1)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(message.Bytes())
		request := buf.New()
		if err = writeStreamRequest(request, testCase.destination); err != nil {
			f.Fatal(err)
		}
		f.Add(request.Bytes())
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		_, destination, payload, err := parseMessage(data)
		if err == nil {
			_ = destination.String()
			_ = len(payload)
		}
		if len(data) > 0 && data[0] == CommandConnect {
			_, _ = readStreamRequest(bytes.NewReader(data))
		}
	})
}

func TestDissociateClosesTheChannel(t *testing.T) {
	client, handler := testSetup(t, "password")
	ctx := testContext(t, 20*time.Second)
	packetConn, err := client.ListenPacket(ctx)
	if err != nil {
		t.Fatal(err)
	}
	destination := M.ParseSocksaddr("1.1.1.1:53")
	if _, err = packetConn.WriteTo([]byte("query"), destination); err != nil {
		t.Fatal(err)
	}
	serverConn := handler.packetConnection(t, ctx)
	if err = serverConn.conn.Close(); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 64)
	_ = packetConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		_, _, err = packetConn.ReadFrom(buffer)
		if err != nil {
			break
		}
	}
	if err == nil {
		t.Fatal("the channel survived the dissociate")
	}
	_ = packetConn.Close()
}

func TestNewClientRequiresOptions(t *testing.T) {
	if _, err := NewClient(ClientOptions{}); err == nil {
		t.Fatal("a client without a dialer was created")
	}
	if _, err := NewService[int](ServiceOptions{}); err == nil {
		t.Fatal("a service without a handler was created")
	}
}

func TestClosedClientRefusesConnections(t *testing.T) {
	client, _ := testSetup(t, "password")
	if err := client.CloseWithError(nil); err != nil {
		t.Fatal(err)
	}
	ctx := testContext(t, 5*time.Second)
	if _, err := client.DialConn(ctx, M.ParseSocksaddr("example.com:80")); err == nil {
		t.Fatal("a closed client dialed")
	}
}
