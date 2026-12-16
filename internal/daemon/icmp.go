package daemon

import (
	"encoding/binary"
	"fmt"
	"net/netip"

	"golang.org/x/sys/unix"
)

// Keep this header in sync with slow_info in bpf/slow.h. Addresses and
// transport ports are already in network byte order.
const (
	slowTTL = iota + 1
	slowMTU
	slowFragment
	slowToClient
	slowToBackend
)

type slowInfo struct {
	Target                  packetTuple
	MTU, Mark, ProxyStart   uint32
	OuterL4, InnerL4        uint16
	Kind, Proto, Proxy, Pad byte
}

var network = binary.BigEndian

func checksum(parts ...[]byte) uint16 {
	var n uint32
	for _, b := range parts {
		for len(b) >= 2 {
			n += uint32(network.Uint16(b))
			b = b[2:]
		}
		if len(b) > 0 {
			n += uint32(b[0]) << 8
		}
	}
	for n > 65535 {
		n = n>>16 + n&65535
	}
	return ^uint16(n)
}

func ipChecksum(ip []byte) {
	clear(ip[10:12])
	network.PutUint16(ip[10:], checksum(ip[:int(ip[0]&15)*4]))
}

func icmpChecksum(ip, body []byte) uint16 {
	if ip[0]>>4 == 4 {
		return checksum(body)
	}
	var pseudo [8]byte
	network.PutUint32(pseudo[:], uint32(len(body)))
	pseudo[7] = unix.IPPROTO_ICMPV6
	return checksum(ip[8:40], pseudo[:], body)
}

// RFC 1624. Quotes can contain as little as 8 transport bytes, so the
// original payload is not necessarily available for recomputation.
func adjust(sum []byte, old, replacement []byte) {
	s := uint32(^network.Uint16(sum))
	for len(old) >= 2 {
		s += uint32(^network.Uint16(old)) + uint32(network.Uint16(replacement))
		old = old[2:]
		replacement = replacement[2:]
	}
	for s > 65535 {
		s = s>>16 + s&65535
	}
	network.PutUint16(sum, ^uint16(s))
}

func (m slowInfo) restoreQuote(q []byte, v4 bool) bool {
	h, offset, size, version := int(m.InnerL4), 8, 16, byte(6)
	if v4 {
		offset, size, version = 12, 4, 4
	}
	if h < offset+size*2 || h+8 > len(q) || q[0]>>4 != version {
		return false
	}
	if v4 && int(q[0]&15)*4 != h {
		return false
	}
	transport := q[h:]
	var sum []byte
	if m.Proto == unix.IPPROTO_UDP {
		if network.Uint16(transport[6:]) != 0 {
			sum = transport[6:8]
		}
	} else if len(transport) >= 18 {
		sum = transport[16:18]
	}
	replace := func(dst, src []byte) {
		if sum != nil {
			adjust(sum, dst, src)
		}
		copy(dst, src)
	}
	replace(q[offset:offset+size], m.Target.SourceIP[:size])
	replace(q[offset+size:offset+2*size], m.Target.DestinationIP[:size])
	replace(transport[:2], m.Target.SourcePort[:])
	replace(transport[2:4], m.Target.DestinationPort[:])
	if m.Proxy != 0 && m.Kind == slowToClient {
		added := uint32(28)
		if !v4 {
			added = 52
		}
		if m.Proto == unix.IPPROTO_TCP {
			seq := network.Uint32(transport[4:])
			if int32(seq-m.ProxyStart) >= int32(added) {
				var b [4]byte
				network.PutUint32(b[:], seq-added)
				replace(transport[4:8], b[:])
			}
		} else {
			// A partial UDP quote may omit most or all of the inserted prefix.
			// Preserve the mandatory tuple and lengths, suppress any partial prefix.
			length := int(network.Uint16(transport[4:]))
			if length < 8+int(added) {
				return false
			}
			var newLength [2]byte
			network.PutUint16(newLength[:], uint16(length-int(added)))
			if sum != nil {
				// Both the UDP and pseudo-header lengths changed. Rebuild
				// the removed prefix even for an eight-byte ICMP quotation.
				adjust(sum, transport[4:6], newLength[:])
				var prefix, zeros [52]byte
				copy(prefix[:], "\r\n\r\n\x00\r\nQUIT\n")
				prefix[12], prefix[13], prefix[15] = 0x21, 0x22, byte(added-16)
				if v4 {
					prefix[13] = 0x12
				}
				copy(prefix[16:], q[offset:offset+2*size])
				copy(prefix[16+2*size:], transport[:4])
				adjust(sum, prefix[:added], zeros[:added])
			}
			replace(transport[4:6], newLength[:])
			if v4 {
				network.PutUint16(q[2:], uint16(h+length-int(added)))
			} else {
				network.PutUint16(q[4:], uint16(h-40+length-int(added)))
			}
		}
	}
	if m.Proto == unix.IPPROTO_UDP && sum != nil && network.Uint16(sum) == 0 {
		network.PutUint16(sum, 65535)
	}
	if v4 {
		ipChecksum(q)
	}
	return true
}

func (m slowInfo) icmpPacket(ip []byte) []byte {
	off := int(m.OuterL4)
	if len(ip) < 20 || off > len(ip) {
		return nil
	}
	v4 := ip[0]>>4 == 4
	header, addr, size, limit, ttl := 40, 8, 16, 1280, 7
	if v4 {
		header, addr, size, limit, ttl = 20, 12, 4, 576, 8
	}
	if off < header || (!v4 && ip[0]>>4 != 6) {
		return nil
	}
	src, dst := ip[addr+size:addr+2*size], ip[addr:addr+size]
	hop := byte(64)
	var body []byte
	switch m.Kind {
	case slowTTL, slowMTU:
		if len(ip) < off+8 {
			return nil
		}
		body = make([]byte, 8, limit-header)
		if v4 {
			body[0] = 11
		} else {
			body[0] = 3
		}
		if m.Kind == slowMTU {
			if m.MTU == 0 || m.MTU > 65535 {
				return nil
			}
			if v4 {
				body[0], body[1] = 3, 4
			} else {
				body[0] = 2
			}
			network.PutUint32(body[4:], m.MTU)
		}
		body = append(body, ip[:min(len(ip), limit-header-8)]...)
	case slowToClient, slowToBackend:
		if len(ip) < off+8 || ip[ttl] <= 1 || icmpChecksum(ip, ip[off:]) != 0 {
			return nil
		}
		hop = ip[ttl] - 1
		body = ip[off:]
		if !m.restoreQuote(body[8:], v4) {
			return nil
		}
		body = body[:min(len(body), limit-header)]
		if m.Proxy != 0 && m.Kind == slowToClient && m.Proto == unix.IPPROTO_UDP {
			if 16+int(m.InnerL4) > len(body) {
				return nil
			}
			body = body[:16+int(m.InnerL4)]
			if v4 && body[0] == 3 && body[1] == 4 && network.Uint16(body[6:]) > 28 {
				network.PutUint16(body[6:], network.Uint16(body[6:])-28)
			} else if !v4 && body[0] == 2 && network.Uint32(body[4:]) > 52 {
				network.PutUint32(body[4:], network.Uint32(body[4:])-52)
			}
		}
		src, dst = m.Target.DestinationIP[:size], m.Target.SourceIP[:size]
	default:
		return nil
	}
	for _, a := range [][]byte{src, dst} {
		ipaddr, ok := netip.AddrFromSlice(a)
		if !ok || ipaddr.IsUnspecified() || ipaddr.IsMulticast() || ipaddr.IsLoopback() || (v4 && network.Uint32(a) == 0xffffffff) {
			return nil
		}
	}
	out := make([]byte, header+len(body))
	out[ttl] = hop
	copy(out[addr:], src)
	copy(out[addr+size:], dst)
	if v4 {
		out[0], out[9] = 0x45, unix.IPPROTO_ICMP
		network.PutUint16(out[2:], uint16(len(out)))
		ipChecksum(out)
	} else {
		out[0], out[6] = 0x60, unix.IPPROTO_ICMPV6
		network.PutUint16(out[4:], uint16(len(body)))
	}
	clear(body[2:4])
	network.PutUint16(body[2:], icmpChecksum(out, body))
	copy(out[header:], body)
	return out
}

// The FIB rejected the translated, non-DF datagram. Send bounded,
// eight-byte aligned IPv4 fragments, retaining any existing offset and MF.
func fragmentIPv4(ip []byte, mtu int, send func([]byte) error) error {
	if len(ip) < 20 || ip[0] != 0x45 || int(network.Uint16(ip[2:])) != len(ip) || mtu < 68 || mtu >= len(ip) {
		return fmt.Errorf("unsupported IPv4 fragment length or options")
	}
	flags := network.Uint16(ip[6:])
	if flags&0x4000 != 0 || int(flags&8191)*8+len(ip) > 65535 || (flags&0x2000 != 0 && (len(ip)-20)%8 != 0) {
		return fmt.Errorf("invalid fragmentation flags")
	}
	// A local veth can deliver a partially checksummed datagram. Finish its
	// transport checksum before handing individual fragments to raw sockets.
	if flags&0x3fff == 0 && (ip[9] == unix.IPPROTO_TCP || ip[9] == unix.IPPROTO_UDP) {
		offset := 36
		if ip[9] == unix.IPPROTO_UDP {
			offset = 26
		}
		if len(ip) < offset+2 {
			return fmt.Errorf("missing transport checksum")
		}
		if offset != 26 || network.Uint16(ip[offset:]) != 0 {
			clear(ip[offset : offset+2])
			length := len(ip) - 20
			sum := checksum(ip[12:20], []byte{0, ip[9], byte(length >> 8), byte(length)}, ip[20:])
			if sum == 0 && offset == 26 {
				sum = 65535
			}
			network.PutUint16(ip[offset:], sum)
		}
	}
	chunk := (mtu - 20) &^ 7
	for start := 20; start < len(ip); start += chunk {
		end := min(start+chunk, len(ip))
		fragment := make([]byte, 20+end-start)
		copy(fragment, ip[:20])
		copy(fragment[20:], ip[start:end])
		network.PutUint16(fragment[2:], uint16(len(fragment)))
		f := flags + uint16((start-20)/8)
		if end < len(ip) {
			f |= 0x2000
		}
		network.PutUint16(fragment[6:], f)
		ipChecksum(fragment)
		if err := send(fragment); err != nil {
			return err
		}
	}
	return nil
}
