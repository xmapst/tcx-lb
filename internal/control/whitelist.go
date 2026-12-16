package control

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/cilium/ebpf"

	"github.com/xmapst/xvs/internal/types"
)

// Whitelist distinguishes an omitted policy (nil) from deny-all ([]).
type Whitelist []string

func (w Whitelist) normalize() error {
	for i, raw := range w {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			addr, err := netip.ParseAddr(raw)
			if err != nil || addr.Zone() != "" {
				return fmt.Errorf("whitelist[%d]: invalid IP or prefix %q", i, raw)
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		if prefix.Addr().Is4In6() {
			return fmt.Errorf("whitelist[%d]: use native IPv4 instead of mapped IPv6", i)
		}
		w[i] = prefix.Masked().String()
	}
	slices.Sort(w)
	return nil
}

// Equal compares normalized policies while distinguishing omitted and empty lists.
func (w Whitelist) Equal(other Whitelist) bool {
	return (w == nil) == (other == nil) && slices.Equal(w, other)
}

// scope returns zero to skip filtering. An empty list gets a nonzero scope
// without any matching prefixes, which denies all sources.
func (w Whitelist) scope(listenerIndex int) uint32 {
	if w == nil {
		return 0
	}
	return uint32(listenerIndex + 1)
}

// WhitelistEntries contains the source prefixes for one ingress.
type WhitelistEntries []types.WhitelistKey

// WhitelistEntries returns the distinct prefixes for each listener.
func (plan *InterfacePlan) WhitelistEntries() WhitelistEntries {
	var entries WhitelistEntries
	for index, listener := range plan.Config.Listeners {
		w := listener.Whitelist
		id := w.scope(index)
		for i, raw := range w {
			if i > 0 && raw == w[i-1] {
				continue
			}
			prefix := netip.MustParsePrefix(raw)
			family := uint32(types.FamilyIPv6)
			if prefix.Addr().Is4() {
				family = types.FamilyIPv4
			}
			key := types.WhitelistKey{PrefixLen: 32 + uint32(prefix.Bits()), Scope: id<<8 | family}
			key.IP.Set(prefix.Addr())
			entries = append(entries, key)
		}
	}
	return entries
}

// Populate installs the prefixes in the ingress LPM trie before attachment.
func (entries WhitelistEntries) Populate(m *ebpf.Map) error {
	for _, k := range entries {
		if err := m.Put(k, uint8(1)); err != nil {
			return fmt.Errorf("install whitelist: %w", err)
		}
	}
	return nil
}
