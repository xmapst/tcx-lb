package daemon

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/xmapst/xvs/internal/control"
)

func testIP(s string) netip.Addr       { return netip.MustParseAddr(s) }
func endpoint(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func testFrame(src, dst netip.AddrPort, flags byte, payload int) []byte {
	v4 := src.Addr().Is4()
	h, l, proto := 40, 8, byte(unix.IPPROTO_UDP)
	if flags != 0 {
		l = 20
		proto = unix.IPPROTO_TCP
	}
	if v4 {
		h = 20
	}
	frame := make([]byte, 14+h+l+payload)
	ip := frame[14:]
	if v4 {
		frame[12] = 8
		ip[0] = 0x45
		ip[8] = 64
		ip[9] = proto
		network.PutUint16(ip[2:], uint16(len(ip)))
		network.PutUint16(ip[4:], 1234)
		copy(ip[12:], src.Addr().AsSlice())
		copy(ip[16:], dst.Addr().AsSlice())
		ipChecksum(ip)
	} else {
		frame[12], frame[13] = 0x86, 0xdd
		ip[0] = 0x60
		ip[6] = proto
		ip[7] = 64
		network.PutUint16(ip[4:], uint16(l+payload))
		copy(ip[8:], src.Addr().AsSlice())
		copy(ip[24:], dst.Addr().AsSlice())
	}
	seg := ip[h:]
	network.PutUint16(seg, src.Port())
	network.PutUint16(seg[2:], dst.Port())
	check := 6
	if flags != 0 {
		seg[12] = 0x50
		seg[13] = flags
		network.PutUint32(seg[4:], 12345)
		check = 16
	} else {
		network.PutUint16(seg[4:], uint16(len(seg)))
	}
	for i := l; i < len(seg); i++ {
		seg[i] = byte(i)
	}
	network.PutUint16(seg[check:], transportChecksum(ip, h, proto))
	return frame
}

func transportChecksum(ip []byte, h int, proto byte) uint16 {
	start := 8
	if h == 20 {
		start = 12
	}
	n := len(ip) - h
	return checksum(ip[start:h], []byte{0, proto, byte(n >> 8), byte(n)}, ip[h:])
}

func checkFrame(t *testing.T, frame []byte) (netip.AddrPort, netip.AddrPort) {
	t.Helper()
	ip := frame[14:]
	h, start, size, proto := 40, 8, 16, ip[6]
	if ip[0]>>4 == 4 {
		h, start, size, proto = 20, 12, 4, ip[9]
		if checksum(ip[:20]) != 0 {
			t.Fatalf("bad IP checksum %x", ip)
		}
	}
	if transportChecksum(ip, h, proto) != 0 {
		t.Fatalf("bad transport checksum %x", ip)
	}
	src, _ := netip.AddrFromSlice(ip[start : start+size])
	dst, _ := netip.AddrFromSlice(ip[start+size : h])
	return netip.AddrPortFrom(src, network.Uint16(ip[h:])), netip.AddrPortFrom(dst, network.Uint16(ip[h+2:]))
}

func runFrame(t *testing.T, p *ebpf.Program, iface string, frame []byte, want uint32) []byte {
	t.Helper()
	dev, err := net.InterfaceByName(iface)
	if err != nil {
		t.Fatal(err)
	}
	var ctx [48]uint32
	ctx[10] = uint32(dev.Index)
	opts := ebpf.RunOptions{Data: frame, DataOut: make([]byte, len(frame)+128), Context: ctx}
	action, err := p.Run(&opts)
	if err != nil || action != want {
		t.Fatalf("%s action=%d want=%d err=%v frame=%x", iface, action, want, err, frame[:min(len(frame), 64)])
	}
	return opts.DataOut
}

func testDaemon(t *testing.T, iface string) *Daemon {
	t.Helper()
	var list []control.Listener
	for i, algorithm := range []string{"round_robin", "weighted_round_robin", "least_connections", "weighted_least_connections", "power_of_two_choices", "shortest_expected_delay", "maglev", "source_ip", "random"} {
		list = append(list, control.Listener{IP: testIP("198.51.100.100"), Port: uint16(8000 + i), Algorithm: algorithm, Protocol: "udp", Backends: []control.BackendAddress{
			{Addr: endpoint("192.0.2.10:8080"), Weight: 1}, {Addr: endpoint("192.0.2.11:8080"), Weight: 3},
		}})
	}
	list = append(list, control.Listener{IP: testIP("198.51.100.100"), Port: 9000, Protocol: "tcp", Backends: []control.BackendAddress{{Addr: endpoint("192.0.2.10:8080"), Weight: 1}}},
		control.Listener{IP: testIP("2001:db8:1::100"), Port: 8000, Protocol: "udp", Backends: []control.BackendAddress{{Addr: endpoint("[2001:db8:2::10]:8080"), Weight: 1}}})
	cfg := control.Config{Interfaces: []control.InterfaceConfig{{Iface: iface, Listeners: list}}}
	plans, err := cfg.Compile()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Conntrack.TCPCapacity = 64
	cfg.Conntrack.UDPCapacity = 512
	plans[0].Conntrack = *cfg.Conntrack
	d := new(Daemon)
	t.Cleanup(d.close)
	if err := d.apply(plans, *cfg.Conntrack); err != nil {
		t.Fatal(err)
	}
	return d
}
func onlyDP(d *Daemon) *dataplane {
	for _, dp := range d.dataplanes {
		return dp
	}
	panic("no dataplane")
}

func TestKernelDataplane(t *testing.T) {
	if os.Getenv("XVS_KERNEL_TEST") != "1" {
		t.Skip("run make test-kernel in a privileged Linux environment")
	}
	d := testDaemon(t, "front")
	dp := onlyDP(d)
	o := &dp.objects
	client := endpoint("198.51.100.20:45000")
	vip := endpoint("198.51.100.100:8000")
	send := func(frame []byte) []byte { return runFrame(t, o.XvsIngress, "front", frame, 7) }
	first := testFrame(client, vip, 0, 20)
	translated := send(first)
	src, backend := checkFrame(t, translated)
	if src != endpoint("192.0.2.1:45000") || backend.Port() != 8080 || translated[22] != 63 {
		t.Fatalf("unexpected route/NAT %v %v", src, backend)
	}
	if !bytes.Equal(send(first), translated) {
		t.Fatal("NAT mapping changed")
	}
	response := testFrame(backend, src, 0, 20)
	s, b := checkFrame(t, runFrame(t, o.XvsReply, "back", response, 7))
	if s != vip || b != client {
		t.Fatalf("bad reverse mapping %v %v", s, b)
	}
	other := endpoint("198.51.100.21:45000")
	send(testFrame(endpoint("198.51.100.22:45001"), vip, 0, 20))
	alt, be := checkFrame(t, send(testFrame(other, vip, 0, 20)))
	if be != backend || alt.Port() == src.Port() || alt.Port() < 32768 {
		t.Fatalf("port collision: %v %v", alt, be)
	}

	t.Run("scheduling", func(t *testing.T) {
		for i, l := range dp.config.Listeners[:9] {
			var counts [2]int
			for j := 0; j < 8; j++ {
				from := netip.AddrPortFrom(client.Addr(), uint16(50000+10*i+j))
				_, to := checkFrame(t, send(testFrame(from, netip.AddrPortFrom(vip.Addr(), l.Port), 0, 0)))
				switch to.Addr() {
				case testIP("192.0.2.10"):
					counts[0]++
				case testIP("192.0.2.11"):
					counts[1]++
				default:
					t.Fatal(to)
				}
			}
			switch l.Algorithm {
			case "round_robin", "least_connections", "power_of_two_choices":
				if counts[0] != 4 {
					t.Errorf("%s: %v", l.Algorithm, counts)
				}
			case "weighted_round_robin", "weighted_least_connections", "shortest_expected_delay":
				if counts[0] != 2 {
					t.Errorf("%s: %v", l.Algorithm, counts)
				}
			case "source_ip":
				if counts[0] != 0 && counts[0] != 8 {
					t.Errorf("lost source affinity: %v", counts)
				}
			}
		}
	})
	t.Run("tcp", func(t *testing.T) {
		target := endpoint("198.51.100.100:9000")
		s, b := checkFrame(t, send(testFrame(client, target, 2, 0)))
		runFrame(t, o.XvsReply, "back", testFrame(b, s, 18, 0), 7)
		send(testFrame(client, target, 16, 0))
		var id uint64
		var key clientIndex
		it := o.CtTcp.Iterate()
		if !it.Next(&key, &id) {
			t.Fatal("missing TCP mapping", it.Err())
		}
		var r connectionRecord
		if err := o.CtEntries.Lookup(id, &r); err != nil || r.State&7 != 1 {
			t.Fatalf("TCP not established %v %v", r, err)
		}
		send(testFrame(client, target, 17, 0))
		runFrame(t, o.XvsReply, "back", testFrame(b, s, 17, 0), 7)
		if err := o.CtEntries.Lookup(id, &r); err != nil || r.State&closedFlags != closedFlags {
			t.Fatal("missing FIN state", err)
		}
		if n, err := o.collectExpired([]uint64{id}); err != nil || n != 0 {
			t.Fatal("premature GC", n, err)
		}
		r.State = 1
		if err := o.CtEntries.Put(id, r); err != nil {
			t.Fatal(err)
		}
		if n, err := o.collectExpired([]uint64{id}); err != nil || n != 1 {
			t.Fatal("GC failed", n, err)
		}
		if !errors.Is(o.CtTcp.Lookup(key, &id), ebpf.ErrKeyNotExist) || !errors.Is(o.NatReverse.Lookup(r.Reply, &id), ebpf.ErrKeyNotExist) {
			t.Fatal("GC left stale indexes")
		}
	})
	t.Run("ipv6", func(t *testing.T) {
		c := endpoint("[2001:db8:1::20]:49200")
		v := endpoint("[2001:db8:1::100]:8000")
		s, b := checkFrame(t, send(testFrame(c, v, 0, 20)))
		if s != endpoint("[2001:db8:2::1]:49200") {
			t.Fatal(s)
		}
		if a, z := checkFrame(t, runFrame(t, o.XvsReply, "back", testFrame(b, s, 0, 20), 7)); a != v || z != c {
			t.Fatal(a, z)
		}
	})
	t.Run("fragments", func(t *testing.T) {
		f := testFrame(client, vip, 0, 80)
		var parts [][]byte
		if err := fragmentIPv4(f[14:], 68, func(ip []byte) error { parts = append(parts, append(bytes.Clone(f[:14]), ip...)); return nil }); err != nil {
			t.Fatal(err)
		}
		a, z := send(parts[0]), send(parts[1])
		if !bytes.Equal(a[18:20], z[18:20]) || !bytes.Equal(a[26:34], z[26:34]) || !bytes.Equal(z[34:], parts[1][34:]) || checksum(z[14:34]) != 0 {
			t.Fatal("bad fragment translation")
		}
	})
	t.Run("ipv6-fragments", func(t *testing.T) {
		f := testFrame(endpoint("[2001:db8:1::20]:49200"), endpoint("[2001:db8:1::100]:8000"), 0, 80)
		frag := func(start, end int, more bool) []byte {
			data := make([]byte, 62+end-start)
			copy(data, f[:54])
			data[20] = unix.IPPROTO_FRAGMENT
			data[54] = unix.IPPROTO_UDP
			network.PutUint16(data[18:], uint16(8+end-start))
			network.PutUint16(data[56:], uint16(start))
			if more {
				data[57] |= 1
			}
			network.PutUint32(data[58:], 0x12345678)
			copy(data[62:], f[54+start:54+end])
			return data
		}
		last := frag(48, 88, false)
		runFrame(t, o.XvsIngress, "front", last, ^uint32(0))
		a, z := send(frag(0, 48, true)), send(last)
		if !bytes.Equal(a[58:62], z[58:62]) || !bytes.Equal(a[22:54], z[22:54]) || !bytes.Equal(z[62:], last[62:]) {
			t.Fatal("bad IPv6 fragment ID, addresses or payload")
		}
		assembled := append(bytes.Clone(a[14:54]), a[62:]...)
		assembled = append(assembled, z[62:]...)
		if transportChecksum(assembled, 40, unix.IPPROTO_UDP) != 0 {
			t.Fatal("bad reassembled IPv6 checksum")
		}
	})
	t.Run("exceptions", func(t *testing.T) {
		dp.slow.close()
		dp.slow = nil
		reader, err := ringbuf.NewReader(o.SlowEvents)
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		receive := func(kind byte) []byte {
			reader.SetDeadline(time.Now().Add(time.Second))
			rec, err := reader.Read()
			if err != nil {
				t.Fatal(err)
			}
			var m slowInfo
			n, err := binary.Decode(rec.RawSample, binary.NativeEndian, &m)
			if err != nil || m.Kind != kind {
				t.Fatalf("event %+v %v", m, err)
			}
			return m.icmpPacket(rec.RawSample[n:])
		}
		ttl := bytes.Clone(first)
		ttl[22] = 1
		ipChecksum(ttl[14:])
		runFrame(t, o.XvsIngress, "front", ttl, 2)
		if pkt := receive(slowTTL); len(pkt) < 28 || pkt[20] != 11 || checksum(pkt[20:]) != 0 {
			t.Fatalf("bad TTL feedback %x", pkt)
		}
		large := testFrame(client, vip, 0, 1300)
		large[20] = 64
		ipChecksum(large[14:])
		runFrame(t, o.XvsIngress, "front", large, 2)
		if pkt := receive(slowMTU); len(pkt) < 28 || pkt[21] != 4 || network.Uint16(pkt[26:]) != 1280 {
			t.Fatalf("bad MTU feedback %x", pkt)
		}
		report := slowInfo{Kind: slowMTU, MTU: 1200, OuterL4: 20}.icmpPacket(translated[14:])
		runFrame(t, o.XvsReply, "back", append(bytes.Clone(first[:14]), report...), 2)
		pkt := receive(slowToClient)
		if len(pkt) < 56 || checksum(pkt[20:]) != 0 || !bytes.Equal(pkt[40:52], first[26:38]) {
			t.Fatalf("ICMP NAT %x", pkt)
		}
		toClient := runFrame(t, o.XvsReply, "back", response, 7)
		report = slowInfo{Kind: slowTTL, OuterL4: 20}.icmpPacket(toClient[14:])
		runFrame(t, o.XvsIngress, "front", append(bytes.Clone(first[:14]), report...), 2)
		pkt = receive(slowToBackend)
		if len(pkt) < 56 || checksum(pkt[20:]) != 0 || !bytes.Equal(pkt[40:52], response[26:38]) {
			t.Fatalf("reverse ICMP NAT %x", pkt)
		}
		orig6 := testFrame(endpoint("[2001:db8:1::20]:49200"), endpoint("[2001:db8:1::100]:8000"), 0, 80)
		trans6 := send(orig6)
		report = slowInfo{Kind: slowMTU, MTU: 1280, OuterL4: 40}.icmpPacket(trans6[14:])
		runFrame(t, o.XvsReply, "back", append(bytes.Clone(orig6[:14]), report...), 2)
		pkt = receive(slowToClient)
		if len(pkt) < 96 || icmpChecksum(pkt, pkt[40:]) != 0 || !bytes.Equal(pkt[56:92], orig6[22:58]) || transportChecksum(pkt[48:], 40, unix.IPPROTO_UDP) != 0 {
			t.Fatalf("IPv6 ICMP NAT %x", pkt)
		}
	})
}
