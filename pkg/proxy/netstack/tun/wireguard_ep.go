//go:build !linux
// +build !linux

package tun

import (
	"github.com/nicocha30/gvisor-ligolo/pkg/buffer"
	"github.com/nicocha30/gvisor-ligolo/pkg/tcpip"
	"github.com/nicocha30/gvisor-ligolo/pkg/tcpip/header"
	"github.com/nicocha30/gvisor-ligolo/pkg/tcpip/stack"
	wgtun "golang.zx2c4.com/wireguard/tun"
	"sync"
)

type RWEndpoint struct {
	wgdev      wgtun.Device
	dispatcher stack.NetworkDispatcher
	mtu        uint32
	mu         sync.RWMutex
	started    bool
	done       chan struct{}
	errors     chan error
}

func NewRWEndpoint(dev wgtun.Device, mtu uint32) *RWEndpoint {
	return &RWEndpoint{
		wgdev:  dev,
		mtu:    mtu,
		done:   make(chan struct{}),
		errors: make(chan error, 1),
	}
}

// MTU implements stack.LinkEndpoint.
func (m *RWEndpoint) MTU() uint32 {
	return m.mtu
}

// Capabilities implements stack.LinkEndpoint.
func (m *RWEndpoint) Capabilities() stack.LinkEndpointCapabilities {
	return stack.CapabilityNone
}

// MaxHeaderLength implements stack.LinkEndpoint.
func (m *RWEndpoint) MaxHeaderLength() uint16 {
	return 0
}

// LinkAddress implements stack.LinkEndpoint.
func (m *RWEndpoint) LinkAddress() tcpip.LinkAddress {
	return ""
}

// Attach implements stack.LinkEndpoint.
func (m *RWEndpoint) Attach(dispatcher stack.NetworkDispatcher) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dispatcher = dispatcher
	if dispatcher != nil && !m.started {
		m.started = true
		go m.dispatchLoop()
	}
}

// Errors reports the terminal read error. The owner must close the device
// before Wait, since a blocked device Read cannot be canceled by detaching.
func (m *RWEndpoint) Errors() <-chan error { return m.errors }

func (m *RWEndpoint) dispatchLoop() {
	defer close(m.done)
	for {
		packet := make([]byte, m.mtu)
		// Complying with macOS bullshit - I bought a Mac Mini to solve this nonsense. @phocean you lied, it sucks
		n, err := m.wgdev.Read(packet, offset)
		if err != nil {
			m.errors <- err
			break
		}
		if n > int(m.mtu) {
			// Not sure why it happens, discard packet - https://github.com/nicocha30/ligolo-ng/issues/54
			continue
		}
		m.mu.RLock()
		if m.dispatcher == nil {
			m.mu.RUnlock()
			continue
		}

		pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(packet[offset : n+offset]),
		})

		switch header.IPVersion(packet[offset:]) {
		case header.IPv4Version:
			m.dispatcher.DeliverNetworkPacket(header.IPv4ProtocolNumber, pkb)
		case header.IPv6Version:
			m.dispatcher.DeliverNetworkPacket(header.IPv6ProtocolNumber, pkb)
		}
		m.mu.RUnlock()
	}
}

// IsAttached implements stack.LinkEndpoint.
func (m *RWEndpoint) IsAttached() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.dispatcher != nil
}

// WritePackets writes outbound packets
func (m *RWEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	n := 0
	for _, pkt := range pkts.AsSlice() {
		if err := m.WritePacket(pkt); err != nil {
			break
		}
		n++
	}
	return n, nil
}

// WritePacket writes outbound packets
func (m *RWEndpoint) WritePacket(pkt stack.PacketBufferPtr) tcpip.Error {
	var buf buffer.Buffer
	pktBuf := pkt.ToBuffer()
	buf.Merge(&pktBuf)

	// Complying with macOS bullshit
	offsetBuf := make([]byte, offset)

	if _, err := m.wgdev.Write(append(offsetBuf, buf.Flatten()...), offset); err != nil {
		return &tcpip.ErrInvalidEndpointState{}
	}
	return nil
}

// Wait implements stack.LinkEndpoint.Wait.
func (m *RWEndpoint) Wait() {
	m.mu.RLock()
	started := m.started
	m.mu.RUnlock()
	if started {
		<-m.done
	}
}

// ARPHardwareType implements stack.LinkEndpoint.ARPHardwareType.
func (*RWEndpoint) ARPHardwareType() header.ARPHardwareType {
	return header.ARPHardwareNone
}

// AddHeader implements stack.LinkEndpoint.AddHeader.
func (*RWEndpoint) AddHeader(pkt stack.PacketBufferPtr) {
}

// WriteRawPacket implements stack.LinkEndpoint.
func (*RWEndpoint) WriteRawPacket(stack.PacketBufferPtr) tcpip.Error {
	return &tcpip.ErrNotSupported{}
}

func (*RWEndpoint) ParseHeader(stack.PacketBufferPtr) bool { return true }
