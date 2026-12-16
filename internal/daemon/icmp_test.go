package daemon

import (
	"bytes"
	"encoding/binary"
	"golang.org/x/sys/unix"
	"testing"
)

func TestICMPFeedback(t *testing.T) {
	for _, tc := range []struct {
		src, dst string
		h        int
		ttl, mtu byte
	}{
		{"198.51.100.2:2000", "198.51.100.100:80", 20, 11, 3},
		{"[2001:db8::2]:2000", "[2001:db8::100]:80", 40, 3, 2},
	} {
		ip := testFrame(endpoint(tc.src), endpoint(tc.dst), 0, 1400)[14:]
		for _, kind := range []byte{slowMTU, slowTTL} {
			meta := slowInfo{Kind: kind, OuterL4: uint16(tc.h), MTU: 1280}
			out := meta.icmpPacket(ip)
			want := tc.ttl
			if kind == slowMTU {
				want = tc.mtu
			}
			if len(out) < tc.h+8 || out[tc.h] != want || icmpChecksum(out, out[tc.h:]) != 0 || !bytes.HasPrefix(ip, out[tc.h+8:]) {
				t.Fatalf("bad ICMP for %s", tc.src)
			}
			if kind == slowMTU && network.Uint32(out[tc.h+4:]) != 1280 {
				t.Fatal("wrong MTU")
			}
			if tc.h == 20 && checksum(out[:20]) != 0 {
				t.Fatal("bad IPv4 checksum")
			}
		}
	}
}

func TestFragmentIPv4(t *testing.T) {
	ip := testFrame(endpoint("192.0.2.11:50000"), endpoint("192.0.2.1:8080"), 0, 3001)[14:]
	var payload []byte
	err := fragmentIPv4(ip, 1280, func(f []byte) error {
		flags := network.Uint16(f[6:])
		if int(flags&8191)*8 != len(payload) || len(f) > 1280 || checksum(f[:20]) != 0 || int(network.Uint16(f[2:])) != len(f) {
			t.Fatal("invalid fragment")
		}
		payload = append(payload, f[20:]...)
		if (flags&0x2000 != 0) != (len(payload) < len(ip)-20) {
			t.Fatal("bad MF")
		}
		return nil
	})
	if err != nil || !bytes.Equal(payload, ip[20:]) || transportChecksum(ip, 20, unix.IPPROTO_UDP) != 0 {
		t.Fatal(err)
	}
	ip[6] = 64
	if fragmentIPv4(ip, 1280, func([]byte) error { return nil }) == nil {
		t.Fatal("fragmented DF")
	}
}

func TestMapLayouts(t *testing.T) {
	spec, err := loadBpf()
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]int{bpfMapCtTcp: binary.Size(clientIndex{}), bpfMapNatReverse: binary.Size(natIndex{})} {
		if got := int(spec.Maps[name].KeySize); got != want {
			t.Fatalf("%s key: %d != %d", name, got, want)
		}
	}
	if int(spec.Maps[bpfMapCtEntries].ValueSize) != binary.Size(connectionRecord{}) || binary.Size(slowInfo{}) != 56 {
		t.Fatal("BPF wire layout mismatch")
	}
}
