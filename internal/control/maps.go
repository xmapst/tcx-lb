package control

import (
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"iter"
	"maps"
	"net/netip"
	"slices"

	"github.com/cilium/ebpf"

	"github.com/xmapst/xvs/internal/types"
)

// PopulateMaps writes a validated plan into fresh maps before TCX attachment.
func (plan InterfacePlan) PopulateMaps(listenerMap, backendMap, tables *ebpf.Map, template *ebpf.MapSpec, down map[BackendKey]bool) (*BackendSelection, error) {
	selection := &BackendSelection{plan: plan, store: backendTables{outer: tables, template: template}}
	if len(plan.routes) == 0 {
		return selection, nil
	}
	ids, keys, entries := plan.backendEntries()
	if _, err := backendMap.BatchUpdate(keys, entries, nil); err != nil {
		return nil, fmt.Errorf("populate backend map: %w", err)
	}
	selection.ids = ids
	listeners, services := selection.listenerEntries()
	if err := selection.Update(down); err != nil {
		return nil, err
	}
	if _, err := listenerMap.BatchUpdate(listeners, services, nil); err != nil {
		return nil, fmt.Errorf("populate listener map: %w", err)
	}
	return selection, nil
}

func (plan InterfacePlan) backendEntries() (map[netip.AddrPort]uint32, []uint32, []types.Backend) {
	endpoints := plan.endpoints
	backendIDs := make(map[netip.AddrPort]uint32, len(endpoints))
	usedIDs := make(map[uint32]bool, len(endpoints))
	keys := make([]uint32, len(endpoints))
	entries := make([]types.Backend, len(endpoints))
	for i, endpoint := range endpoints {
		ip := endpoint.Addr()
		var entry types.Backend
		entry.Set(endpoint)
		hash := fnv.New32a()
		_, _ = hash.Write(entry.IP[:ip.BitLen()/8])
		_, _ = hash.Write(entry.Port[:])
		id := hash.Sum32()
		for id == 0 || usedIDs[id] {
			id++
		}
		keys[i], entries[i] = id, entry
		backendIDs[endpoint] = id
		usedIDs[id] = true
	}
	return backendIDs, keys, entries
}

// BackendSelection keeps table IDs fixed when probe results change.
type BackendSelection struct {
	plan      InterfacePlan
	ids       map[netip.AddrPort]uint32
	tables    []selectionTable
	store     backendTables
	loadIndex map[types.LoadKey]uint32
}

func (s *BackendSelection) loadKey(listener *Listener, member BackendAddress) types.LoadKey {
	key := types.LoadKey{Listener: listener.key()}
	key.Backend.Set(member.Addr)
	if listener.ProxyProtocol == "v2" {
		key.ProxyV2 = 1
	}
	return key
}

// LoadSlot returns the stable counter index for key, including unhealthy members.
func (s *BackendSelection) LoadSlot(key types.LoadKey) (uint32, bool) {
	slot, ok := s.loadIndex[key]
	return slot, ok
}

// LoadSlots iterates the read-only membership index for reporting.
func (s *BackendSelection) LoadSlots() iter.Seq2[types.LoadKey, uint32] {
	return maps.All(s.loadIndex)
}

// PopulateLoad installs all configured members, including temporarily down
// endpoints. Active connections still count when an endpoint recovers.
func (s *BackendSelection) PopulateLoad(index, members *ebpf.Map) error {
	if len(s.loadIndex) == 0 {
		return nil
	}
	keys := make([]types.LoadKey, len(s.loadIndex))
	slots := make([]uint32, len(keys))
	values := make([]types.LoadMember, len(keys))
	for i := range s.plan.Config.Listeners {
		listener := &s.plan.Config.Listeners[i]
		if !listener.tracksLoad() {
			continue
		}
		for _, member := range listener.Targets() {
			k := s.loadKey(listener, member)
			slot := s.loadIndex[k]
			keys[slot], slots[slot] = k, slot
			values[slot] = types.LoadMember{BackendID: s.ids[member.Addr], Weight: uint32(member.Weight)}
		}
	}
	if _, err := members.BatchUpdate(slots, values, nil); err != nil {
		return fmt.Errorf("populate load members: %w", err)
	}
	if _, err := index.BatchUpdate(keys, slots, nil); err != nil {
		return fmt.Errorf("populate load index: %w", err)
	}
	return nil
}

type selectionTable struct {
	listener *Listener
	protocol uint8
	active   []BackendAddress
}

// poolKey identifies a static table that listeners can share. Probes and
// load-based algorithms require independent membership per listener.
type poolKey struct {
	algorithm string
	protocol  uint8
	members   string
}

func (s *BackendSelection) listenerEntries() ([]types.ListenerKey, []types.ListenerService) {
	plan := s.plan
	keys := make([]types.ListenerKey, len(plan.routes))
	services := make([]types.ListenerService, len(plan.routes))
	static := make(map[poolKey]uint32)
	s.loadIndex = make(map[types.LoadKey]uint32, plan.LoadCount)
	for i := range plan.Config.Listeners {
		listener := &plan.Config.Listeners[i]
		key := listener.key()
		keys[i] = key
		service := &services[i]
		service.Whitelist = listener.Whitelist.scope(i)
		if listener.ProxyProtocol == "v2" {
			service.ProxyV2 = 1
		}
		service.Algorithm = algorithms[listener.Algorithm]
		if listener.tracksLoad() {
			for _, member := range listener.Targets() {
				k := s.loadKey(listener, member)
				s.loadIndex[k] = uint32(len(s.loadIndex))
			}
		} else if listener.Health == nil {
			pool := listener.Targets()
			if len(pool) == 1 {
				service.BackendID = s.ids[pool[0].Addr]
				continue
			}
			buf := make([]byte, 0, 6*len(pool))
			for _, member := range pool {
				buf = binary.LittleEndian.AppendUint32(buf, s.ids[member.Addr])
				buf = binary.LittleEndian.AppendUint16(buf, member.Weight)
			}
			k := poolKey{listener.Algorithm, key.Proto, string(buf)}
			if id, ok := static[k]; ok {
				service.TableID = id
				continue
			}
			static[k] = uint32(len(s.tables) + 1)
		}
		s.tables = append(s.tables, selectionTable{listener: listener, protocol: key.Proto})
		service.TableID = uint32(len(s.tables))
	}
	return keys, services
}

// Update atomically replaces each changed selection table. A listener with
// no healthy backends receives an empty table and rejects new mappings.
func (s *BackendSelection) Update(down map[BackendKey]bool) error {
	var firstErr error
	for i := range s.tables {
		t := &s.tables[i]
		if t.active != nil && t.listener.Health == nil {
			continue
		}
		active := t.listener.Targets()
		if len(down) != 0 && t.listener.Health != nil {
			active = slices.DeleteFunc(slices.Clone(active), func(member BackendAddress) bool {
				return down[t.listener.BackendKey(member.Addr)]
			})
		}
		if t.active != nil && slices.Equal(t.active, active) {
			continue
		}
		slots := s.slots(t, active)
		if err := s.store.install(uint32(i+1), slots); err != nil {
			// A failed replacement must not block updates to other pools.
			if firstErr == nil {
				firstErr = fmt.Errorf("install %s backend table %d for %s: %w", t.listener.Algorithm, i+1, t.listener.IP, err)
			}
			continue
		}
		t.active = active
	}
	return firstErr
}

func (s *BackendSelection) slots(t *selectionTable, active []BackendAddress) []uint32 {
	if t.listener.tracksLoad() {
		slots := make([]uint32, len(active))
		for i, member := range active {
			slots[i] = s.loadIndex[s.loadKey(t.listener, member)]
		}
		return slots
	}
	if len(active) > 1 {
		switch t.listener.Algorithm {
		case algorithmMaglev, algorithmSourceIP:
			return s.maglevTable(active, t.protocol)
		case algorithmWeightedRoundRobin:
			return s.weightedRoundRobin(active)
		}
	}
	ids := make([]uint32, len(active))
	for i, member := range active {
		ids[i] = s.ids[member.Addr]
	}
	slices.Sort(ids)
	return ids
}

type backendTables struct {
	outer    *ebpf.Map
	template *ebpf.MapSpec
}

func (tables backendTables) install(id uint32, slots []uint32) error {
	spec := tables.template.Copy()
	// Publish the slot count with the table so readers always see a matching pair.
	values := make([]uint32, len(slots)+1)
	values[0] = uint32(len(slots))
	copy(values[1:], slots)
	spec.MaxEntries = uint32(len(values))
	inner, err := ebpf.NewMap(spec)
	if err != nil {
		return fmt.Errorf("create backend table: %w", err)
	}
	defer inner.Close()
	keys := make([]uint32, len(values))
	for i := range keys {
		keys[i] = uint32(i)
	}
	if _, err := inner.BatchUpdate(keys, values, nil); err != nil {
		return fmt.Errorf("populate backend table: %w", err)
	}
	return tables.outer.Put(id, inner)
}

// Sizes reports installed endpoint and selection table counts.
func (s *BackendSelection) Sizes() (int, int) { return len(s.ids), len(s.tables) }
