package control

import (
	"fmt"
	"path/filepath"
	"strings"
)

// ConntrackConfig applies to the entire shared connection table.
type ConntrackConfig struct {
	TCPCapacity  uint32 `yaml:"tcp_capacity"`
	UDPCapacity  uint32 `yaml:"udp_capacity"`
	SYNTimeout   uint32 `yaml:"tcp_syn_timeout_seconds"`
	TCPTimeout   uint32 `yaml:"tcp_timeout_seconds"`
	UDPTimeout   uint32 `yaml:"udp_timeout_seconds"`
	CloseTimeout uint32 `yaml:"close_timeout_seconds"`
	GCInterval   uint32 `yaml:"gc_interval_seconds"`
	PinPath      string `yaml:"pin_path,omitempty"`
}

// initConntrack supplies defaults before decoding so an explicit zero can
// still be rejected during validation.
func (cfg *Config) initConntrack() {
	if cfg.Conntrack != nil {
		return
	}
	cfg.Conntrack = &ConntrackConfig{
		TCPCapacity: 524288, UDPCapacity: 262144,
		SYNTimeout: 60, TCPTimeout: 8000, UDPTimeout: 60, CloseTimeout: 10,
		GCInterval: 5,
	}
}

// Validate checks table capacities, timeouts and the optional bpffs path.
func (c ConntrackConfig) Validate() error {
	if c.TCPCapacity == 0 || c.UDPCapacity == 0 || uint64(c.TCPCapacity)+uint64(c.UDPCapacity) > 1<<31-1 {
		return fmt.Errorf("tcp_capacity and udp_capacity must be positive and total at most 2147483647")
	}
	if c.SYNTimeout == 0 || c.TCPTimeout == 0 || c.UDPTimeout == 0 || c.CloseTimeout == 0 || c.GCInterval == 0 {
		return fmt.Errorf("timeouts and gc_interval_seconds must be positive")
	}
	if c.PinPath != "" && (!filepath.IsAbs(c.PinPath) || filepath.Clean(c.PinPath) != c.PinPath || c.PinPath == "/" || strings.ContainsRune(c.PinPath, 0)) {
		return fmt.Errorf("pin_path must be an absolute path to a dedicated directory on bpffs")
	}
	return nil
}

// SameStorage reports whether a reload can reuse the shared maps.
func (c ConntrackConfig) SameStorage(other ConntrackConfig) bool {
	return c.PinPath == other.PinPath && c.TCPCapacity == other.TCPCapacity && c.UDPCapacity == other.UDPCapacity
}

// SameTimeouts compares the timeout constants compiled into the TCX programs.
func (c ConntrackConfig) SameTimeouts(other ConntrackConfig) bool {
	return c.TCPTimeout == other.TCPTimeout && c.UDPTimeout == other.UDPTimeout &&
		c.SYNTimeout == other.SYNTimeout && c.CloseTimeout == other.CloseTimeout
}
