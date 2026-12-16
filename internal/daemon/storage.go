package daemon

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/xmapst/xvs/internal/control"
)

// sharedNames lists the maps that must be pinned and restored together.
// Reusing the tables with a fresh sequence counter would duplicate IDs.
var sharedNames = []string{bpfMapCtTcp, bpfMapCtUdp, bpfMapCtEntries, bpfMapNatReverse, bpfMapCtSequence}

func (m *bpfMaps) sharedMaps() map[string]*ebpf.Map {
	return map[string]*ebpf.Map{
		bpfMapCtTcp: m.CtTcp, bpfMapCtUdp: m.CtUdp, bpfMapCtEntries: m.CtEntries,
		bpfMapNatReverse: m.NatReverse, bpfMapCtSequence: m.CtSequence,
	}
}

func (dp *dataplane) configureTables(spec *ebpf.CollectionSpec, c control.ConntrackConfig) error {
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		return err
	}
	spec.Maps[bpfMapSlowScratch].MaxEntries = uint32(cpus)
	spec.Maps[bpfMapCtTcp].MaxEntries = c.TCPCapacity
	spec.Maps[bpfMapCtUdp].MaxEntries = c.UDPCapacity
	spec.Maps[bpfMapCtEntries].MaxEntries = c.TCPCapacity + c.UDPCapacity
	spec.Maps[bpfMapNatReverse].MaxEntries = c.TCPCapacity + c.UDPCapacity
	spec.Maps[bpfMapLoadIndex].MaxEntries = max(1, dp.loadCount)
	spec.Maps[bpfMapLoadMembers].MaxEntries = max(1, dp.loadCount)
	spec.Maps[bpfMapWhitelist].MaxEntries = max(1, uint32(dp.whitelistCount))
	for name, value := range map[string]uint32{
		bpfVarCtSynTimeout: c.SYNTimeout, bpfVarCtTcpTimeout: c.TCPTimeout,
		bpfVarCtUdpTimeout: c.UDPTimeout, bpfVarCtCloseTimeout: c.CloseTimeout,
		bpfVarLoadEnabled: dp.loadCount,
	} {
		if err := spec.Variables[name].Set(value); err != nil {
			return fmt.Errorf("set %s: %w", name, err)
		}
	}
	return nil
}

// pinDirectory holds the shared maps for a single daemon instance.
type pinDirectory string

func (dir pinDirectory) mapPath(name string) string {
	return filepath.Join(string(dir), name)
}

// prepare verifies the filesystem and returns true for a complete set of pins.
func (dir pinDirectory) prepare() (bool, error) {
	path := string(dir)
	parent := path
	var info unix.Statfs_t
	for {
		err := unix.Statfs(parent, &info)
		if errors.Is(err, os.ErrNotExist) && parent != "/" {
			parent = filepath.Dir(parent)
			continue
		}
		if err != nil {
			return false, err
		}
		break
	}
	if info.Type != unix.BPF_FS_MAGIC {
		return false, fmt.Errorf("pin_path %s must be on bpffs", path)
	}
	if err := os.MkdirAll(path, 0700); err != nil {
		return false, err
	}
	found := 0
	for _, name := range sharedNames {
		if _, err := os.Stat(dir.mapPath(name)); err == nil {
			found++
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}
	if found != 0 && found != len(sharedNames) {
		return false, fmt.Errorf("incomplete connection map set in %s (%d/%d), use an intact set or a new directory", path, found, len(sharedNames))
	}
	return found != 0, nil
}

// pinShared returns a rollback function that removes only the pins created
// by this attempt if a later attachment fails.
func (dir pinDirectory) pinShared(maps *bpfMaps) (func(), error) {
	var pinned []*ebpf.Map
	rollback := func() {
		for _, m := range pinned {
			if err := m.Unpin(); err != nil {
				slog.Error("failed to roll back connection map pin", "error", err)
			}
		}
	}
	shared := maps.sharedMaps()
	for _, name := range sharedNames {
		m := shared[name]
		if err := m.Pin(dir.mapPath(name)); err != nil {
			rollback()
			return nil, fmt.Errorf("pin %s: %w", name, err)
		}
		pinned = append(pinned, m)
	}
	return rollback, nil
}
