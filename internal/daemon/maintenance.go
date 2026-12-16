package daemon

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/xmapst/xvs/internal/types"
)

// waitMaintenance waits for the single shared-table scan to finish before
// closing maps or starting a manual statistics request.
func (d *Daemon) waitMaintenance() {
	if d.maintenanceDone != nil {
		<-d.maintenanceDone
		d.maintenanceDone = nil
	}
}

type scanMode uint8

const (
	scanForGC scanMode = iota
	scanForStats
	scanForReload
)

type gcResult struct {
	completed          time.Time
	scanned, reclaimed uint64
}

func (d *Daemon) gcTick(now time.Time) {
	if len(d.dataplanes) == 0 || now.Before(d.nextGC) {
		return
	}
	if d.maintenanceDone != nil {
		select {
		case <-d.maintenanceDone:
			d.maintenanceDone = nil
		default:
			return
		}
	}
	d.nextGC = now.Add(time.Duration(d.conntrack.GCInterval) * time.Second)
	d.startScan(scanForGC)
}

func (d *Daemon) startScan(mode scanMode) {
	if len(d.dataplanes) == 0 {
		return
	}
	done := make(chan struct{})
	d.maintenanceDone = done
	go func() {
		defer close(done)
		if err := d.scanConnections(d.dataplanes, mode); err != nil {
			slog.Error("connection maintenance failed", "error", err)
		}
	}()
}

// clientIndex mirrors struct ct_key in bpf/conntrack.h. Addresses and ports
// remain in network byte order.
type clientIndex struct {
	Tuple         packetTuple
	Ifindex       uint32
	Reserved      [16]byte // keep the pinned auto-route key layout
	Family, Proxy uint8
	Pad           [2]byte
}

// natIndex mirrors struct nat_key in bpf/conntrack.h.
type natIndex struct {
	Tuple         packetTuple
	Proto, Family uint8
	Pad           [2]byte
}

// connectionRecord mirrors struct ct_entry, including its trailing padding.
type connectionRecord struct {
	State                       uint64
	Client                      clientIndex
	Reply                       natIndex
	ProxyStart, ProxyAcked, Pad uint32
}

const (
	stateBits   = 3
	closedFlags = 2 | 4
	gcBatchSize = 256
)

func (r *connectionRecord) expired(now uint64) bool { return r.State>>stateBits <= now }

func (r *connectionRecord) loadKey() types.LoadKey {
	return types.LoadKey{
		ProxyV2: uint32(r.Client.Proxy),
		Listener: types.ListenerKey{IP: r.Client.Tuple.DestinationIP, Port: r.Client.Tuple.DestinationPort,
			Family: r.Client.Family, Proto: r.Reply.Proto},
		Backend: types.Backend{IP: r.Reply.Tuple.SourceIP, Port: r.Reply.Tuple.SourcePort},
	}
}

// collectExpired passes IDs to the GC program in a synthetic Ethernet frame.
// The kernel rechecks ownership and expiry without transmitting the frame.
func (p *bpfPrograms) collectExpired(ids []uint64) (uint32, error) {
	var frame [14 + gcBatchSize*8]byte
	// A private EtherType prevents the kernel from treating one GC ID as a truncated IPv4 header.
	frame[12], frame[13] = 0x88, 0xb5
	for i, id := range ids {
		binary.NativeEndian.PutUint64(frame[14+i*8:], id)
	}
	return p.XvsGc.Run(&ebpf.RunOptions{Data: frame[:14+len(ids)*8]})
}

func (d *Daemon) scanConnections(planes map[int]*dataplane, mode scanMode) error {
	var shared *bpfObjects
	loads := make(map[int]*loadSnapshot)
	for index, dp := range planes {
		shared = &dp.objects
		if dp.loadCount != 0 {
			snapshot, err := dp.startLoadSnapshot()
			if err != nil {
				return err
			}
			loads[index] = snapshot
		}
	}
	if shared == nil {
		return nil
	}
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return err
	}
	now := uint64(ts.Sec)
	var expired [gcBatchSize]uint64
	var reclaimed uint64
	n := 0
	flush := func() error {
		if n == 0 {
			return nil
		}
		deleted, err := shared.collectExpired(expired[:n])
		if err != nil {
			return fmt.Errorf("run connection GC: %w", err)
		}
		reclaimed += uint64(deleted)
		n = 0
		return nil
	}
	used, err := walkTable(shared.CtEntries, func(ids []uint64, entries []connectionRecord) error {
		for i := range entries {
			r := &entries[i]
			if r.expired(now) {
				if mode == scanForGC {
					expired[n] = ids[i]
					n++
					if n == len(expired) {
						if err := flush(); err != nil {
							return err
						}
					}
				}
				continue
			}
			if r.State&closedFlags != closedFlags {
				if load := loads[int(r.Client.Ifindex)]; load != nil {
					load.add(r)
				}
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("scan ct_entries: %w", err)
	}
	if err := flush(); err != nil {
		return err
	}
	for _, load := range loads {
		if mode == scanForStats {
			load.report()
		} else if err := load.apply(); err != nil {
			return err
		}
	}
	switch mode {
	case scanForGC:
		d.lastGC = gcResult{completed: time.Now(), scanned: used, reclaimed: reclaimed}
	case scanForStats:
		return shared.logSharedUsage(used)
	}
	return nil
}

// walkTable processes the final partial batch even when BatchLookup returns
// ErrKeyNotExist. The callback must not retain the reused key and value slices.
func walkTable[K, V any](m *ebpf.Map, visit func([]K, []V) error) (uint64, error) {
	var cursor ebpf.MapBatchCursor
	keys, values := make([]K, 1024), make([]V, 1024)
	var total uint64
	for {
		n, err := m.BatchLookup(&cursor, keys, values, nil)
		end := errors.Is(err, ebpf.ErrKeyNotExist)
		if err != nil && !end {
			return 0, err
		}
		if n > 0 && visit != nil {
			if err := visit(keys[:n], values[:n]); err != nil {
				return 0, err
			}
		}
		total += uint64(n)
		if end {
			return total, nil
		}
		if n == 0 {
			return 0, fmt.Errorf("map scan made no progress")
		}
	}
}
