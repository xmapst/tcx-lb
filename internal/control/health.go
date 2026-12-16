package control

import "fmt"

// HealthCheck probes each backend using the listener protocol.
type HealthCheck struct {
	Payload    string `yaml:"payload,omitempty"`
	IntervalMS int    `yaml:"interval_ms"`
	TimeoutMS  int    `yaml:"timeout_ms"`
	Fall       int    `yaml:"fall"`
	Rise       int    `yaml:"rise"`
}

func (c *HealthCheck) normalize(protocol string) error {
	switch protocol {
	case "tcp":
		if c.Payload != "" {
			return fmt.Errorf("payload only applies to udp listeners")
		}
	case "udp":
		if c.Payload == "" {
			c.Payload = "ping"
		}
		if len(c.Payload) > 65507 {
			return fmt.Errorf("udp payload exceeds 65507 bytes")
		}
	}
	if c.IntervalMS == 0 {
		c.IntervalMS = 5000
	}
	if c.TimeoutMS == 0 {
		c.TimeoutMS = min(c.IntervalMS, 1500)
	}
	if c.Fall == 0 {
		c.Fall = 3
	}
	if c.Rise == 0 {
		c.Rise = 2
	}
	if c.IntervalMS < 250 || c.IntervalMS > 3600000 {
		return fmt.Errorf("interval_ms must be 250-3600000")
	}
	if c.TimeoutMS < 1 || c.TimeoutMS > min(c.IntervalMS, 60000) {
		return fmt.Errorf("timeout_ms must be 1-60000 and no greater than interval_ms")
	}
	if c.Fall < 1 || c.Fall > 100 || c.Rise < 1 || c.Rise > 100 {
		return fmt.Errorf("fall and rise must be 1-100")
	}
	return nil
}
