package agent

import (
	"net"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/nicocha30/ligolo-ng/pkg/protocol"
)

func TestRejectedConnectRequestsReleaseYamuxStreams(t *testing.T) {
	left, right := net.Pipe()
	proxySession, err := yamux.Client(left, nil)
	if err != nil {
		t.Fatal(err)
	}
	agentSession, err := yamux.Server(right, nil)
	if err != nil {
		_ = proxySession.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = proxySession.Close()
		_ = agentSession.Close()
	})

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}

	const requests = 32
	for i := 0; i < requests; i++ {
		proxyStream, err := proxySession.Open()
		if err != nil {
			t.Fatalf("open stream %d: %v", i, err)
		}
		agentStream, err := agentSession.Accept()
		if err != nil {
			t.Fatalf("accept stream %d: %v", i, err)
		}
		go HandleConn(agentStream)

		encoder := protocol.NewEncoder(proxyStream)
		if err := encoder.Encode(protocol.ConnectRequestPacket{
			Net:       protocol.Networkv4,
			Transport: protocol.TransportTCP,
			Address:   "127.0.0.1",
			Port:      uint16(port),
		}); err != nil {
			t.Fatalf("encode request %d: %v", i, err)
		}
		decoder := protocol.NewDecoder(proxyStream)
		if err := decoder.Decode(); err != nil {
			t.Fatalf("decode response %d: %v", i, err)
		}
		response, err := protocol.PayloadAs[protocol.ConnectResponsePacket](decoder.Payload)
		if err != nil {
			t.Fatalf("decode response payload %d: %v", i, err)
		}
		if response.Established {
			t.Fatalf("request %d unexpectedly connected to a closed local port", i)
		}
		_ = proxyStream.Close()

		deadline := time.Now().Add(time.Second)
		for agentSession.NumStreams() != 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if n := agentSession.NumStreams(); n != 0 {
			t.Fatalf("request %d retained %d agent-side Yamux streams", i, n)
		}
	}

	if proxySession.IsClosed() || agentSession.IsClosed() {
		t.Fatal("rejected requests unexpectedly shut down a healthy Yamux session")
	}
}
