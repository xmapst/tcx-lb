package daemon

import (
	"encoding/binary"
	"fmt"
	"log/slog"

	"github.com/xmapst/xvs/internal/types"
)

// These byte offsets match struct load_member in bpf/load.h. The daemon
// writes only the adjustment so TCX can update the delta concurrently.
const (
	memberSize       = 24
	deltaOffset      = 8
	adjustmentOffset = 16
)

type loadSnapshot struct {
	dp       *dataplane
	before   []int64
	observed []int64
}

func (s *loadSnapshot) read(slot int) (delta, adjustment int64, err error) {
	var data [16]byte
	if _, err := s.dp.loadMemory.ReadAt(data[:], int64(slot)*memberSize+deltaOffset); err != nil {
		return 0, 0, fmt.Errorf("read load slot %d: %w", slot, err)
	}
	return int64(binary.NativeEndian.Uint64(data[:8])), int64(binary.NativeEndian.Uint64(data[8:])), nil
}

func (dp *dataplane) startLoadSnapshot() (*loadSnapshot, error) {
	s := &loadSnapshot{dp: dp, before: make([]int64, dp.loadCount), observed: make([]int64, dp.loadCount)}
	for i := range s.before {
		delta, adj, err := s.read(i)
		if err != nil {
			return nil, err
		}
		s.before[i] = delta + adj
	}
	return s, nil
}

func (s *loadSnapshot) add(r *connectionRecord) {
	if slot, ok := s.dp.selection.LoadSlot(r.loadKey()); ok {
		s.observed[slot]++
	}
}

// correction ignores changes within the range measured before and after
// the scan, since flows can open or close while the tables are read.
func (s *loadSnapshot) correction(slot int, after int64) int64 {
	before, observed := s.before[slot], s.observed[slot]
	// Startup GC may have retired pinned flows before their counts were
	// seeded. Negative totals can never represent active connections.
	if after < 0 {
		return observed - after
	}
	if lower := min(before, after); observed < lower {
		return observed - lower
	}
	if upper := max(before, after); observed > upper {
		return observed - upper
	}
	return 0
}

func (s *loadSnapshot) apply() error {
	for i := range s.observed {
		delta, adj, err := s.read(i)
		if err != nil {
			return err
		}
		diff := s.correction(i, delta+adj)
		if diff == 0 {
			continue
		}
		var data [8]byte
		binary.NativeEndian.PutUint64(data[:], uint64(adj+diff))
		if _, err := s.dp.loadMemory.WriteAt(data[:], int64(i)*memberSize+adjustmentOffset); err != nil {
			return fmt.Errorf("adjust load slot %d: %w", i, err)
		}
	}
	return nil
}

func (s *loadSnapshot) report() {
	for key, slot := range s.dp.selection.LoadSlots() {
		protocol := "tcp"
		if key.Listener.Proto == types.ProtocolUDP {
			protocol = "udp"
		}
		slog.Info("backend load", "iface", s.dp.config.Iface,
			"listener", key.Listener.IP.Endpoint(key.Listener.Family, key.Listener.Port), "protocol", protocol,
			"endpoint", key.Backend.IP.Endpoint(key.Listener.Family, key.Backend.Port), "active", s.observed[slot])
	}
}
