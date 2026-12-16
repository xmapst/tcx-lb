package control

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"github.com/xmapst/xvs/internal/types"
)

// Exercise the same endpoint normalization, stable IDs and table builder as
// PopulateMaps, without requiring a Linux BPF mount.
func buildSlots(t *testing.T, algorithm string, weights []uint16, reversed bool) []uint32 {
	t.Helper()
	l := Listener{IP: netip.MustParseAddr("198.51.100.100"), Port: 80, Protocol: "tcp", Algorithm: algorithm}
	for i, w := range weights {
		addr := netip.MustParseAddrPort(fmt.Sprintf("192.0.2.%d:8080", i+1))
		l.Backends = append(l.Backends, BackendAddress{Addr: addr, Weight: w})
	}
	if reversed {
		slices.Reverse(l.Backends)
	}
	cfg := InterfaceConfig{Iface: "eth0", Listeners: []Listener{l}}
	plan, err := cfg.compile()
	if err != nil {
		t.Fatal(err)
	}
	ids, _, _ := plan.backendEntries()
	s := BackendSelection{plan: plan, ids: ids}
	table := selectionTable{listener: &plan.Config.Listeners[0], protocol: types.ProtocolTCP}
	slots := s.slots(&table, table.listener.Targets())
	// Compare the actual endpoints even when their IDs change.
	indexes := map[uint32]uint32{}
	for i, addr := range plan.endpoints {
		indexes[ids[addr]] = uint32(i + 1)
	}
	for i, v := range slots {
		if indexes[v] == 0 {
			t.Fatalf("unknown backend ID %d", v)
		}
		slots[i] = indexes[v]
	}
	return slots
}

func TestMaglevDistributionAndMovement(t *testing.T) {
	var previous []uint32
	for n := 2; n <= 64; n++ {
		weights := make([]uint16, n)
		for i := range weights {
			weights[i] = 100
		}
		slots := buildSlots(t, algorithmMaglev, weights, false)
		counts := make([]int, n)
		moved := 0
		for i, id := range slots {
			counts[id-1]++
			if previous != nil && previous[i] != id {
				moved++
			}
		}
		if len(slots) != defaultMaglevTableSize || slices.Max(counts)-slices.Min(counts) > 1 || slices.Min(counts) == 0 {
			t.Fatalf("imbalanced table for %d members: %v", n, counts)
		}
		if previous != nil && (moved < counts[n-1] || moved > 2*counts[n-1]) {
			t.Fatalf("adding member %d moved %d of %d slots", n, moved, len(slots))
		}
		previous = slots
	}
}

func TestWeightedTables(t *testing.T) {
	for _, name := range []string{algorithmMaglev, algorithmSourceIP, algorithmWeightedRoundRobin} {
		t.Run(name, func(t *testing.T) {
			slots := buildSlots(t, name, []uint16{1, 2, 3}, false)
			if !slices.Equal(slots, buildSlots(t, name, []uint16{100, 200, 300}, true)) {
				t.Fatal("reordering and proportional scaling changed table")
			}
			var counts [3]int
			for _, id := range slots {
				counts[id-1]++
			}
			for i, n := range counts {
				expected := len(slots) * (i + 1) / 6
				if n < expected || n > expected+1 {
					t.Fatalf("wrong proportions: %v", counts)
				}
			}
			if name == algorithmWeightedRoundRobin && len(slots) != 6 {
				t.Fatal("wrong cycle length")
			}
		})
	}
	large := buildSlots(t, algorithmWeightedRoundRobin, []uint16{65535, 65534, 1}, false)
	if len(large) > maxRoundRobinSlots || !slices.Contains(large, 3) {
		t.Fatal("compressed cycle lost small backend or exceeds limit")
	}
}
