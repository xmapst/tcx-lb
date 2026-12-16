package daemon

import (
	"fmt"
	"log/slog"

	"github.com/cilium/ebpf"

	"github.com/xmapst/xvs/internal/types"
)

// trafficCounters matches the BPF per-CPU traffic_counters layout.
type trafficCounters struct {
	RXPackets      uint64
	RXBytes        uint64
	TXPackets      uint64
	TXBytes        uint64
	DroppedPackets uint64
	WhitelistDrops uint64
}

func (c *trafficCounters) add(other trafficCounters) {
	c.RXPackets += other.RXPackets
	c.RXBytes += other.RXBytes
	c.TXPackets += other.TXPackets
	c.TXBytes += other.TXBytes
	c.DroppedPackets += other.DroppedPackets
	c.WhitelistDrops += other.WhitelistDrops
}

func (d *Daemon) logStats() {
	slog.Info("dataplane status", "interface_count", len(d.dataplanes))
	if !d.lastGC.completed.IsZero() {
		slog.Info("connection garbage collection", "completed", d.lastGC.completed,
			"scanned", d.lastGC.scanned, "reclaimed", d.lastGC.reclaimed)
	}
	for _, dp := range d.dataplanes {
		dp.logStats()
	}
}

func (dp *dataplane) logStats() {
	log := slog.With("iface", dp.config.Iface)
	usage{uint64(len(dp.config.Listeners)), dp.objects.ListenerMap.MaxEntries()}.logMap(log, bpfMapListenerMap)
	backends, tables := dp.selection.Sizes()
	usage{uint64(backends), dp.objects.BackendMap.MaxEntries()}.logMap(log, bpfMapBackendMap)
	usage{uint64(tables), dp.objects.BackendTables.MaxEntries()}.logMap(log, bpfMapBackendTables)
	usage{uint64(dp.whitelistCount), dp.objects.Whitelist.MaxEntries()}.logMap(log, bpfMapWhitelist)
	usage{uint64(dp.loadCount), dp.objects.LoadIndex.MaxEntries()}.logMap(log, bpfMapLoadIndex)
	dp.objects.logFailures(log)
	log.Info("packet exceptions", "sent", dp.slow.sent.Load(), "failed", dp.slow.failed.Load(), "rate_limited", dp.slow.limited.Load())
	var values []trafficCounters
	if err := dp.objects.TrafficStats.Lookup(uint32(0), &values); err != nil {
		log.Warn("failed to read traffic counters", "error", err)
	} else {
		var total trafficCounters
		for _, value := range values {
			total.add(value)
		}
		log.Info("traffic counters",
			"rx_packets", total.RXPackets, "rx_bytes", total.RXBytes,
			"tx_packets", total.TXPackets, "tx_bytes", total.TXBytes,
			"dropped_packets", total.DroppedPackets, "whitelist_drops", total.WhitelistDrops)
	}
	if dp.healthError != "" {
		log.Warn("backend table update pending", "error", dp.healthError)
	}
	for key, state := range dp.health {
		log.Info("backend health", "listener", key.Listener, "protocol", key.Protocol, "endpoint", key.Addr, "status", state.Status,
			"last_check", state.LastCheck, "successes", state.Successes,
			"failures", state.Failures, "error", state.Error)
	}
}

type usage struct {
	used     uint64
	capacity uint32
}

func (u usage) logMap(log *slog.Logger, name string) {
	log.Info("bpf map usage", "map", name, "used", u.used, "capacity", u.capacity, "usage_pct", u.percent())
}

func (u usage) percent() float64 {
	if u.capacity == 0 {
		return 0
	}
	return float64(u.used*10000/uint64(u.capacity)) / 100
}

// pool removes the allocated port so listeners using the same egress,
// backend and transport are counted against one source port range.
func (n natIndex) pool() natIndex {
	n.Tuple.DestinationPort = types.Port{}
	return n
}

func (m *bpfMaps) logSharedUsage(entries uint64) error {
	usage{entries, m.CtEntries.MaxEntries()}.logMap(slog.Default(), bpfMapCtEntries)
	for name, index := range map[string]*ebpf.Map{bpfMapCtTcp: m.CtTcp, bpfMapCtUdp: m.CtUdp} {
		count, err := walkTable[clientIndex, uint64](index, nil)
		if err != nil {
			return fmt.Errorf("scan %s: %w", name, err)
		}
		usage{count, index.MaxEntries()}.logMap(slog.Default(), name)
	}
	pools := make(map[natIndex]uint64)
	count, err := walkTable(m.NatReverse, func(keys []natIndex, _ []uint64) error {
		for _, key := range keys {
			pools[key.pool()]++
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("scan nat_reverse: %w", err)
	}
	usage{count, m.NatReverse.MaxEntries()}.logMap(slog.Default(), bpfMapNatReverse)
	const ports = 32768
	slog.Info("nat port pools", "pool_count", len(pools), "total_used", count, "ports_per_pool", ports)
	for pool, used := range pools {
		protocol := "tcp"
		if pool.Proto == types.ProtocolUDP {
			protocol = "udp"
		}
		slog.Info("nat port usage", "egress", pool.Tuple.DestinationIP.Endpoint(pool.Family, types.Port{}).Addr(),
			"backend", pool.Tuple.source(pool.Family), "protocol", protocol, "used", used,
			"capacity", ports, "usage_pct", usage{used, ports}.percent())
	}
	return nil
}

// logFailures aggregates the per-CPU failure counters defined in bpf/stats.h.
func (m *bpfMaps) logFailures(log *slog.Logger) {
	const (
		noBackend = 3
		ctFail    = 5
		routeFail = 7
		eventLost = 8
		portFail  = 9
		mtu       = 10
		ttl       = 11
		icmpNAT   = 12
		fragment  = 13
		fragFail  = 14
		slowLost  = 15
	)
	var values []uint64
	var totals [slowLost + 1]uint64
	for _, index := range []uint32{noBackend, ctFail, routeFail, eventLost, portFail, mtu, ttl, icmpNAT, fragment, fragFail, slowLost} {
		if err := m.Stats.Lookup(index, &values); err != nil {
			log.Warn("failed to read failure counters", "error", err)
			return
		}
		for _, v := range values {
			totals[index] += v
		}
	}
	log.Info("failure counters", "no_backend", totals[noBackend], "conntrack_failures", totals[ctFail],
		"route_failures", totals[routeFail], "events_lost", totals[eventLost], "nat_port_failures", totals[portFail],
		"mtu_exceeded", totals[mtu], "ttl_exceeded", totals[ttl], "icmp_nat", totals[icmpNAT],
		"fragments", totals[fragment], "fragment_failures", totals[fragFail], "slow_events_lost", totals[slowLost])
}
