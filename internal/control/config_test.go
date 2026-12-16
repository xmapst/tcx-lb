package control

import (
	"os"
	"strings"
	"testing"
)

func TestRoutingConfig(t *testing.T) {
	const config = `interfaces:
  - iface: eth0
    listeners:
      - ip: 198.51.100.100
        port: 80
        protocol: tcp
        health: {}
        backends: [{addr: "192.0.2.10:8080"}]
`
	path := t.TempDir() + "/xvs.yaml"
	var cfg Config
	load := func(s string) error {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := cfg.LoadFile(path)
		return err
	}
	if err := load(config); err != nil {
		t.Fatal(err)
	}
	for _, tc := range [][2]string{
		{"iface: eth0", "iface: eth0\n    egress_ipv4: 192.0.2.1"},
		{"iface: eth0", "iface: eth0\n    egress_ipv6: 2001:db8::1"},
	} {
		if err := load(strings.Replace(config, tc[0], tc[1], 1)); err == nil {
			t.Errorf("accepted %q", tc[1])
		}
	}
	if cfg.Interfaces[0].Listeners[0].Health.Fall != 3 {
		t.Fatal("invalid reload changed previous settings")
	}
}
