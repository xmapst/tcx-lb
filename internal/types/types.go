// Package types defines the data layouts shared by Go and the TCX programs.
package types

import (
	"encoding/binary"
	"net/netip"
)

// Address family numbers match AF_INET and AF_INET6 in the BPF programs.
const (
	FamilyIPv4 = 2
	FamilyIPv6 = 10
)

// Transport protocol numbers match the IP protocol field.
const (
	ProtocolTCP = 6
	ProtocolUDP = 17
)

// Address stores an IPv6 address or an IPv4 address followed by twelve zero bytes.
type Address [16]byte

// Set encodes ip in the address layout used by BPF maps.
func (a *Address) Set(ip netip.Addr) {
	if ip.Is4() {
		v4 := ip.As4()
		*a = Address{v4[0], v4[1], v4[2], v4[3]}
		return
	}
	*a = ip.As16()
}

// Endpoint combines the address and network-order port into a host endpoint.
func (a Address) Endpoint(family uint8, port Port) netip.AddrPort {
	ip := netip.AddrFrom16(a)
	if family == FamilyIPv4 {
		ip = netip.AddrFrom4([4]byte(a[:4]))
	}
	return netip.AddrPortFrom(ip, binary.BigEndian.Uint16(port[:]))
}

// Port stores a transport port in network byte order.
type Port [2]byte

// Set encodes a host-order port for a BPF map.
func (p *Port) Set(port uint16) {
	binary.BigEndian.PutUint16(p[:], port)
}

// ListenerKey identifies a listener within one ingress interface.
type ListenerKey struct {
	Port   Port
	Proto  uint8
	Family uint8
	IP     Address
}

// ListenerService selects a fixed backend or a table of backend IDs or load slots.
type ListenerService struct {
	Whitelist uint32 // Zero disables source filtering for this listener.
	BackendID uint32 // A nonzero ID bypasses the selection table.
	TableID   uint32
	Cursor    uint32 // Atomic cursor for round robin and load-based tie breaking.
	Algorithm uint32
	ProxyV2   uint32
}

// Backend selection algorithms match the enum in bpf/backend.h.
const (
	AlgorithmRandom uint32 = iota
	AlgorithmMaglev
	AlgorithmRoundRobin
	AlgorithmSourceIP
	AlgorithmLeastConnections
	AlgorithmWeightedLeastConnections
	AlgorithmPowerOfTwoChoices
	AlgorithmShortestExpectedDelay
)

// Backend matches struct backend_entry in bpf/backend.h.
type Backend struct {
	IP   Address
	Port Port
	Pad  uint16
}

// Set encodes an endpoint in the backend map layout.
func (b *Backend) Set(endpoint netip.AddrPort) {
	b.IP.Set(endpoint.Addr())
	b.Port.Set(endpoint.Port())
	b.Pad = 0
}

// LoadKey identifies a backend's connection counter within an ingress.
type LoadKey struct {
	Listener ListenerKey
	Backend  Backend
	ProxyV2  uint32
}

// LoadMember matches struct load_member. BPF updates Delta atomically and
// the daemon writes only Adjustment when reconciling expired or restored flows.
type LoadMember struct {
	BackendID  uint32
	Weight     uint32
	Delta      int64
	Adjustment int64
}

// WhitelistKey matches the listener ID and address family before the source prefix.
type WhitelistKey struct {
	PrefixLen uint32
	Scope     uint32
	IP        Address
}
