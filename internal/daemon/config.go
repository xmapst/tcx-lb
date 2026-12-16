package daemon

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"time"

	"github.com/xmapst/xvs/internal/control"
)

func (d *Daemon) reload(path string) error {
	var cfg control.Config
	plans, err := cfg.LoadFile(path)
	if err != nil {
		return err
	}
	if err := d.apply(plans, *cfg.Conntrack); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// apply stages changed ingress programs before retiring any active links.
// On failure it closes only the resources allocated for this configuration.
func (d *Daemon) apply(plans []control.InterfacePlan, ct control.ConntrackConfig) (err error) {
	if len(plans) != 0 && len(d.dataplanes) != 0 && !d.conntrack.SameStorage(ct) {
		return fmt.Errorf("changing tcp_capacity, udp_capacity or pin_path requires a restart, use a new pin_path for resized tables")
	}
	// Keepalived can move a VIP while the listener stays active on both nodes.
	// TCX matches the packet destination regardless of local address ownership.
	interfaces := make([]*net.Interface, 0, len(plans))
	for _, plan := range plans {
		iface, err := net.InterfaceByName(plan.Config.Iface)
		if err != nil {
			return fmt.Errorf("iface %q: %w", plan.Config.Iface, err)
		}
		interfaces = append(interfaces, iface)
	}

	d.waitMaintenance()
	pins := pinDirectory(ct.PinPath)
	pinning := len(d.dataplanes) == 0 && len(plans) > 0 && pins != ""
	restore := false
	if pinning {
		restore, err = pins.prepare()
		if err != nil {
			return err
		}
	}
	startedEvents := len(plans) != 0 && d.events == nil
	if startedEvents {
		if err := d.startConnectionEvents(); err != nil {
			return err
		}
	}

	next := make(map[int]*dataplane, len(plans))
	staged := make([]*dataplane, 0, len(plans))
	var shared *bpfMaps
	for _, active := range d.dataplanes {
		shared = &active.objects.bpfMaps
		break
	}
	var rollbackPins func()
	defer func() {
		if err != nil {
			if rollbackPins != nil {
				rollbackPins()
			}
			for _, candidate := range staged {
				err = errors.Join(err, candidate.close())
			}
			if startedEvents {
				d.closeEvents()
			}
		}
	}()

	for i, plan := range plans {
		iface := interfaces[i]
		replies, err := replyInterfaces(iface.Index, &plan.Config)
		if err != nil {
			return err
		}
		old := d.dataplanes[iface.Index]
		if old != nil && d.conntrack.SameTimeouts(ct) && old.config.SameForwarding(&plan.Config) && slices.Equal(old.replyIfaces, replies) {
			next[iface.Index] = old
			continue
		}

		candidate := &dataplane{ifaceIndex: iface.Index, replyIfaces: replies, config: plan.Config}
		if err := candidate.prepare(plan, old, shared, d.events.buffer, restore); err != nil {
			return fmt.Errorf("iface %q: %w", iface.Name, err)
		}
		if shared == nil {
			shared = &candidate.objects.bpfMaps
		}
		staged = append(staged, candidate)
		next[iface.Index] = candidate
	}
	if pinning && !restore {
		rollbackPins, err = pins.pinShared(shared)
		if err != nil {
			return err
		}
	}
	if restore {
		// Clear expired pinned mappings before the first request. The tables
		// may have been full when the previous process went away.
		if err := d.scanConnections(next, scanForGC); err != nil {
			return fmt.Errorf("restore connection tables: %w", err)
		}
	} else if len(d.dataplanes) != 0 {
		// Seed only fresh load maps. Existing dataplanes keep serving traffic.
		seed := make(map[int]*dataplane)
		for _, dp := range staged {
			if dp.loadCount != 0 {
				seed[dp.ifaceIndex] = dp
			}
		}
		if len(seed) > 0 {
			if err := d.scanConnections(seed, scanForReload); err != nil {
				return fmt.Errorf("restore backend loads: %w", err)
			}
		}
	}
	for _, candidate := range staged {
		if err := candidate.attachReplies(d.dataplanes); err != nil {
			return fmt.Errorf("iface %q: %w", candidate.config.Iface, err)
		}
	}
	for _, candidate := range staged {
		if err := candidate.attachIngress(d.dataplanes[candidate.ifaceIndex]); err != nil {
			return fmt.Errorf("iface %q: %w", candidate.config.Iface, err)
		}
	}
	old := d.dataplanes
	d.dataplanes = next
	if len(old) == 0 || ct.GCInterval != d.conntrack.GCInterval {
		d.nextGC = time.Now().Add(time.Duration(ct.GCInterval) * time.Second)
	}
	d.conntrack = ct
	if pinning {
		slog.Info("connection maps pinned", "path", ct.PinPath, "restored", restore)
	}
	for index, previous := range old {
		if next[index] == previous {
			continue
		}
		if err := previous.close(); err != nil {
			slog.Warn("failed to close previous dataplane",
				slog.String("interface_name", previous.config.Iface),
				slog.String("error", err.Error()),
			)
		}
	}
	if len(next) == 0 {
		d.lastGC = gcResult{}
		d.closeEvents()
	}
	slog.Info("applied configuration",
		slog.Int64("interface_count", int64(len(next))),
		slog.Int64("updated_interface_count", int64(len(staged))),
	)
	return nil
}

// Return paths can change while an existing mapping is still active.
func replyInterfaces(ingress int, cfg *control.InterfaceConfig) ([]int, error) {
	if len(cfg.Listeners) == 0 {
		return nil, nil
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("list reply interfaces: %w", err)
	}
	var other []int
	for _, iface := range interfaces {
		if iface.Index != ingress && iface.Flags&net.FlagLoopback == 0 {
			other = append(other, iface.Index)
		}
	}
	slices.Sort(other)
	return other, nil
}
