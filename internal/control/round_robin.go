package control

import (
	"cmp"
	"slices"
)

const maxRoundRobinSlots = 65536

// weightedRoundRobin reduces weights by their greatest common divisor.
// If the cycle exceeds the slot limit, each member still gets at least one turn.
func (s *BackendSelection) weightedRoundRobin(pool []BackendAddress) []uint32 {
	var total, divisor uint64
	for _, member := range pool {
		weight := uint64(member.Weight)
		total += weight
		for weight != 0 {
			divisor, weight = weight, divisor%weight
		}
	}

	// Space each backend's turns evenly around the cycle and merge them
	// by their midpoints (2*index+1)/(2*count), breaking ties by stable ID.
	type turn struct {
		id, index, count uint32
	}
	turns := make([]turn, 0, min(total/divisor, maxRoundRobinSlots))
	for _, member := range pool {
		weight := uint64(member.Weight)
		count := weight / divisor
		if total/divisor > maxRoundRobinSlots {
			count = 1 + weight*uint64(maxRoundRobinSlots-len(pool))/total
		}
		for i := range uint32(count) {
			turns = append(turns, turn{s.ids[member.Addr], i, uint32(count)})
		}
	}
	slices.SortFunc(turns, func(a, b turn) int {
		return cmp.Or(cmp.Compare(uint64(2*a.index+1)*uint64(b.count), uint64(2*b.index+1)*uint64(a.count)), cmp.Compare(a.id, b.id))
	})
	slots := make([]uint32, len(turns))
	for i, turn := range turns {
		slots[i] = turn.id
	}
	return slots
}
