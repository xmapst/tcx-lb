package daemon

import (
	"errors"
	"fmt"
	"maps"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"github.com/xmapst/xvs/internal/control"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -mcpu=v3 -I../../bpf" bpf ../../bpf/xvs.c

type dataplane struct {
	objects        bpfObjects
	slow           *slowWorker
	ingress        link.Link
	replies        map[int]link.Link
	ifaceIndex     int
	replyIfaces    []int
	config         control.InterfaceConfig
	whitelistCount int
	loadMemory     *ebpf.Memory
	loadCount      uint32
	selection      *control.BackendSelection
	health         map[control.BackendKey]*healthState
	healthDirty    bool
	healthError    string
}

// prepare loads a new program and fills its maps before attaching any links.
func (dp *dataplane) prepare(plan control.InterfacePlan, old *dataplane, shared *bpfMaps, events *ebpf.Map, restore bool) error {
	opts := &ebpf.CollectionOptions{MapReplacements: map[string]*ebpf.Map{
		bpfMapConnectionEvents: events,
	}}
	if shared != nil {
		maps.Copy(opts.MapReplacements, shared.sharedMaps())
	} else if restore {
		for _, name := range sharedNames {
			m, err := ebpf.LoadPinnedMap(pinDirectory(plan.Conntrack.PinPath).mapPath(name), nil)
			if err != nil {
				return fmt.Errorf("restore %s: %w", name, err)
			}
			defer m.Close()
			opts.MapReplacements[name] = m
		}
	}
	if old != nil {
		opts.MapReplacements[bpfMapStats] = old.objects.Stats
		opts.MapReplacements[bpfMapTrafficStats] = old.objects.TrafficStats
	}
	spec, err := loadBpf()
	if err != nil {
		return fmt.Errorf("read bpf objects: %w", err)
	}
	prefixes := plan.WhitelistEntries()
	dp.whitelistCount = len(prefixes)
	dp.loadCount = plan.LoadCount
	if err := dp.configureTables(spec, plan.Conntrack); err != nil {
		return err
	}
	if err := spec.Variables[bpfVarIngressIfindex].Set(uint32(dp.ifaceIndex)); err != nil {
		return fmt.Errorf("set ingress interface index: %w", err)
	}
	if err := spec.Variables[bpfVarMaglevIpv4Seed].Set(plan.IPv4Seed); err != nil {
		return fmt.Errorf("set ipv4 maglev hash seed: %w", err)
	}
	if err := spec.Variables[bpfVarMaglevIpv6Seed].Set(plan.IPv6Seed); err != nil {
		return fmt.Errorf("set ipv6 maglev hash seed: %w", err)
	}
	if err := spec.LoadAndAssign(&dp.objects, opts); err != nil {
		// Keep the failing instruction and verifier statistics alongside the program name.
		if verifier, ok := errors.AsType[*ebpf.VerifierError](err); ok && len(verifier.Log) > 0 {
			tail := verifier.Log[max(0, len(verifier.Log)-20):]
			return fmt.Errorf("load bpf objects: %w\n%s", err, strings.Join(tail, "\n"))
		}
		return fmt.Errorf("load bpf objects: %w", err)
	}

	m := &dp.objects.bpfMaps
	if err := prefixes.Populate(m.Whitelist); err != nil {
		dp.slow.close()
		return errors.Join(err, dp.objects.Close())
	}
	dp.initHealth(old)
	dp.selection, err = plan.PopulateMaps(m.ListenerMap, m.BackendMap, m.BackendTables, spec.Maps[bpfMapBackendTables].InnerMap, dp.unavailable())
	if err != nil {
		dp.slow.close()
		return errors.Join(err, dp.objects.Close())
	}
	if dp.loadCount != 0 {
		if err := dp.selection.PopulateLoad(m.LoadIndex, m.LoadMembers); err != nil {
			dp.slow.close()
			return errors.Join(err, dp.objects.Close())
		}
		dp.loadMemory, err = m.LoadMembers.Memory()
		if err != nil {
			dp.slow.close()
			return errors.Join(err, dp.objects.Close())
		}
	}
	if err := dp.startSlowWorker(); err != nil {
		return errors.Join(err, dp.objects.Close())
	}
	return nil
}

func (dp *dataplane) attachReplies(active map[int]*dataplane) error {
	old := active[dp.ifaceIndex]
	dp.replies = make(map[int]link.Link, len(dp.replyIfaces))
	for _, index := range dp.replyIfaces {
		opts := link.TCXOptions{Interface: index, Program: dp.objects.XvsReply, Attach: ebpf.AttachTCXIngress}
		if old != nil && old.replies[index] != nil {
			opts.Anchor = link.BeforeLink(old.replies[index])
		} else if ingress := active[index]; ingress != nil {
			opts.Anchor = link.BeforeLink(ingress.ingress)
		}
		reply, err := link.AttachTCX(opts)
		if err != nil {
			return fmt.Errorf("attach tcx reply on interface index %d: %w", index, err)
		}
		dp.replies[index] = reply
	}
	return nil
}

func (dp *dataplane) attachIngress(old *dataplane) error {
	ingress := link.TCXOptions{Interface: dp.ifaceIndex, Program: dp.objects.XvsIngress, Attach: ebpf.AttachTCXIngress}
	if old != nil {
		// Keep the previous links attached until every new link is in place.
		ingress.Anchor = link.BeforeLink(old.ingress)
	}
	var err error
	dp.ingress, err = link.AttachTCX(ingress)
	if err != nil {
		return fmt.Errorf("attach tcx ingress: %w", err)
	}
	return nil
}

func (dp *dataplane) close() error {
	var err error
	if dp.ingress != nil {
		err = dp.ingress.Close()
	}
	for _, reply := range dp.replies {
		err = errors.Join(err, reply.Close())
	}
	dp.slow.close()
	return errors.Join(err, dp.objects.Close())
}
