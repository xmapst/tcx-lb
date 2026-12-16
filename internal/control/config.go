// Package control validates forwarding configurations and populates BPF maps.
package control

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/xmapst/xvs/internal/types"
)

const (
	maxListeners         = 1024
	maxBackends          = 4096
	defaultBackendWeight = 100

	algorithmRandom                   = "random"
	algorithmMaglev                   = "maglev"
	algorithmRoundRobin               = "round_robin"
	algorithmWeightedRoundRobin       = "weighted_round_robin"
	algorithmSourceIP                 = "source_ip"
	algorithmLeastConnections         = "least_connections"
	algorithmWeightedLeastConnections = "weighted_least_connections"
	algorithmPowerOfTwoChoices        = "power_of_two_choices"
	algorithmShortestExpectedDelay    = "shortest_expected_delay"
)

var algorithms = map[string]uint32{
	algorithmRandom:                   types.AlgorithmRandom,
	algorithmRoundRobin:               types.AlgorithmRoundRobin,
	algorithmWeightedRoundRobin:       types.AlgorithmRoundRobin,
	algorithmMaglev:                   types.AlgorithmMaglev,
	algorithmSourceIP:                 types.AlgorithmSourceIP,
	algorithmLeastConnections:         types.AlgorithmLeastConnections,
	algorithmWeightedLeastConnections: types.AlgorithmWeightedLeastConnections,
	algorithmPowerOfTwoChoices:        types.AlgorithmPowerOfTwoChoices,
	algorithmShortestExpectedDelay:    types.AlgorithmShortestExpectedDelay,
}

// Config holds the shared connection settings and all ingress rules.
type Config struct {
	Conntrack  *ConntrackConfig  `yaml:"conntrack,omitempty"`
	Interfaces []InterfaceConfig `yaml:"interfaces"`
}

// InterfaceConfig describes the rules and addresses for one ingress interface.
type InterfaceConfig struct {
	Iface     string       `yaml:"iface"`
	Maglev    MaglevConfig `yaml:"maglev"`
	Listeners []Listener   `yaml:"listeners"`
}

// SameForwarding reports whether two configurations use the same dataplane settings.
func (cfg *InterfaceConfig) SameForwarding(other *InterfaceConfig) bool {
	return cfg.Iface == other.Iface &&
		cfg.Maglev == other.Maglev &&
		slices.EqualFunc(cfg.Listeners, other.Listeners, Listener.sameForwarding)
}

// Listener describes a TCP or UDP listener at an IPv4 or IPv6 address.
type Listener struct {
	Name          string           `yaml:"name,omitempty"`
	Description   string           `yaml:"description,omitempty"`
	IP            netip.Addr       `yaml:"ip"`
	Port          uint16           `yaml:"port"`
	Protocol      string           `yaml:"protocol"`
	Algorithm     string           `yaml:"algorithm"`
	ProxyProtocol string           `yaml:"proxy_protocol,omitempty"`
	Whitelist     Whitelist        `yaml:"whitelist,omitempty"`
	Health        *HealthCheck     `yaml:"health,omitempty"`
	Backends      []BackendAddress `yaml:"backends"`

	ipv4Count int
}

// BackendAddress holds the address and weight for one listener.
type BackendAddress struct {
	Addr   netip.AddrPort `yaml:"addr"`
	Weight uint16         `yaml:"weight"`
}

// BackendKey identifies a probe target within an ingress. Listener names
// are optional and can change independently of the forwarding rule.
type BackendKey struct {
	Listener netip.AddrPort
	Protocol string
	Addr     netip.AddrPort
}

func (listener *Listener) tracksLoad() bool {
	return algorithms[listener.Algorithm] >= types.AlgorithmLeastConnections
}

// BackendKey identifies addr within the listener, independent of its display name.
func (listener *Listener) BackendKey(addr netip.AddrPort) BackendKey {
	return BackendKey{Listener: netip.AddrPortFrom(listener.IP, listener.Port), Protocol: listener.Protocol, Addr: addr}
}

// Targets returns the validated endpoints usable by this listener. Full NAT
// requires the same address family on the client and backend sides.
func (listener *Listener) Targets() []BackendAddress {
	if listener.IP.Is4() {
		return listener.Backends[:listener.ipv4Count]
	}
	return listener.Backends[listener.ipv4Count:]
}

func (listener Listener) sameForwarding(other Listener) bool {
	if (listener.Health == nil) != (other.Health == nil) {
		return false
	}
	return listener.IP == other.IP && listener.Port == other.Port && listener.Protocol == other.Protocol &&
		listener.Whitelist.Equal(other.Whitelist) && listener.Algorithm == other.Algorithm && listener.ProxyProtocol == other.ProxyProtocol &&
		(listener.Health == nil || *listener.Health == *other.Health) && slices.Equal(listener.Targets(), other.Targets())
}

// InterfacePlan holds the validated rules and BPF map inputs for one ingress.
type InterfacePlan struct {
	Conntrack  ConntrackConfig
	Config     InterfaceConfig
	LoadCount  uint32
	IPv4Seed   uint32
	IPv6Seed   uint32
	murmurSeed uint32
	routes     map[types.ListenerKey]int
	endpoints  []netip.AddrPort
}

// Compile validates every interface and indexes listeners by address, port and protocol.
func (cfg *Config) Compile() ([]InterfacePlan, error) {
	if cfg.Interfaces == nil {
		return nil, fmt.Errorf("interfaces must be an array")
	}
	cfg.initConntrack()
	if err := cfg.Conntrack.Validate(); err != nil {
		return nil, fmt.Errorf("conntrack: %w", err)
	}
	plans := make([]InterfacePlan, 0, len(cfg.Interfaces))
	seen := make(map[string]bool, len(cfg.Interfaces))
	for i := range cfg.Interfaces {
		entry := &cfg.Interfaces[i]
		entry.Iface = strings.TrimSpace(entry.Iface)
		if entry.Iface == "" {
			return nil, fmt.Errorf("interfaces[%d].iface is required", i)
		}
		if seen[entry.Iface] {
			return nil, fmt.Errorf("interfaces[%d] repeats interface %q", i, entry.Iface)
		}
		seen[entry.Iface] = true
		plan, err := entry.compile()
		if err != nil {
			return nil, fmt.Errorf("interface %q: %w", entry.Iface, err)
		}
		plan.Conntrack = *cfg.Conntrack
		plans = append(plans, plan)
	}
	return plans, nil
}

func (cfg *InterfaceConfig) compile() (InterfacePlan, error) {
	if len(cfg.Listeners) > maxListeners {
		return InterfacePlan{}, fmt.Errorf("listeners accepts at most %d entries", maxListeners)
	}
	murmurSeed, ipv4Seed, ipv6Seed, err := cfg.Maglev.normalize()
	if err != nil {
		return InterfacePlan{}, err
	}
	endpoints := make(map[netip.AddrPort]struct{})
	var loadCount uint32
	routes := make(map[types.ListenerKey]int, len(cfg.Listeners))
	for i := range cfg.Listeners {
		listener := &cfg.Listeners[i]
		if err := listener.normalize(); err != nil {
			return InterfacePlan{}, fmt.Errorf("listeners[%d]: %w", i, err)
		}
		if listener.tracksLoad() {
			loadCount += uint32(len(listener.Targets()))
		}
		for _, member := range listener.Targets() {
			endpoints[member.Addr] = struct{}{}
		}
		if len(endpoints) > maxBackends {
			return InterfacePlan{}, fmt.Errorf("at most %d distinct backend endpoints per interface", maxBackends)
		}

		key := listener.key()
		if _, exists := routes[key]; exists {
			return InterfacePlan{}, fmt.Errorf("listeners[%d] repeats %s with the same port and protocol", i, listener.IP)
		}
		routes[key] = i
	}
	return InterfacePlan{
		Config: *cfg, LoadCount: loadCount, IPv4Seed: ipv4Seed, IPv6Seed: ipv6Seed, murmurSeed: murmurSeed, routes: routes,
		endpoints: slices.SortedFunc(maps.Keys(endpoints), netip.AddrPort.Compare),
	}, nil
}

func (listener *Listener) normalize() error {
	if err := listener.Whitelist.normalize(); err != nil {
		return err
	}
	if listener.Port == 0 {
		return fmt.Errorf("port must be between 1 and 65535")
	}
	listener.Protocol = strings.ToLower(strings.TrimSpace(listener.Protocol))
	if listener.Protocol != "tcp" && listener.Protocol != "udp" {
		return fmt.Errorf("protocol must be tcp or udp")
	}
	listener.ProxyProtocol = strings.ToLower(strings.TrimSpace(listener.ProxyProtocol))
	if listener.ProxyProtocol != "" && listener.ProxyProtocol != "v2" {
		return fmt.Errorf("proxy_protocol must be empty or v2")
	}
	listener.Algorithm = strings.ToLower(strings.TrimSpace(listener.Algorithm))
	if listener.Algorithm == "" {
		listener.Algorithm = algorithmRandom
	}
	if _, ok := algorithms[listener.Algorithm]; !ok {
		return fmt.Errorf("algorithm must be one of %s", strings.Join(slices.Sorted(maps.Keys(algorithms)), ", "))
	}
	if !usableAddress(listener.IP) {
		return fmt.Errorf("ip must be an ipv4, global ipv6, or unique local ipv6 address")
	}
	listener.Name = strings.TrimSpace(listener.Name)
	listener.Description = strings.TrimSpace(listener.Description)
	if listener.Health != nil {
		if err := listener.Health.normalize(listener.Protocol); err != nil {
			return fmt.Errorf("health: %w", err)
		}
	}
	if len(listener.Backends) == 0 || len(listener.Backends) > maxBackends {
		return fmt.Errorf("backends must contain 1-%d endpoints", maxBackends)
	}
	seen := make(map[netip.AddrPort]bool, len(listener.Backends))
	listener.ipv4Count = 0
	for i, member := range listener.Backends {
		addr := member.Addr
		if !usableAddress(addr.Addr()) || addr.Port() == 0 {
			return fmt.Errorf("backends[%d].addr requires an IPv4, global IPv6, or unique local IPv6 address and a nonzero port", i)
		}
		if seen[addr] {
			return fmt.Errorf("backends[%d] repeats %s", i, addr)
		}
		seen[addr] = true
		if member.Weight == 0 {
			return fmt.Errorf("backends[%d].weight must be between 1 and 65535", i)
		}
		if addr.Addr().Is4() {
			listener.ipv4Count++
		}
	}
	// Targets uses the IPv4/IPv6 boundary in this sorted slice.
	slices.SortFunc(listener.Backends, func(a, b BackendAddress) int { return a.Addr.Compare(b.Addr) })
	if len(listener.Targets()) == 0 {
		return fmt.Errorf("backends must contain an endpoint matching the address family of %s", listener.IP)
	}
	return nil
}

func (listener *Listener) key() types.ListenerKey {
	key := types.ListenerKey{Family: types.FamilyIPv6, Proto: types.ProtocolTCP}
	key.IP.Set(listener.IP)
	key.Port.Set(listener.Port)
	if listener.IP.Is4() {
		key.Family = types.FamilyIPv4
	}
	if listener.Protocol == "udp" {
		key.Proto = types.ProtocolUDP
	}
	return key
}

func usableAddress(ip netip.Addr) bool {
	return ip.Is4() || (ip.Is6() && !ip.Is4In6() && ip.Zone() == "" && ip.IsGlobalUnicast())
}
