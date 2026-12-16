package control

import (
	"cmp"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"

	"github.com/spaolacci/murmur3"
)

const (
	defaultMaglevTableSize = 16381
	defaultMaglevHashSeed  = "JLfvgnHc2kaSUFaI"
)

var maglevTableSizes = []uint32{251, 509, 1021, 2039, 4093, 8191, 16381, 32749, 65521, 131071}

// MaglevConfig controls the lookup tables for an ingress interface.
type MaglevConfig struct {
	TableSize uint32 `yaml:"table_size"`
	HashSeed  string `yaml:"hash_seed"`
}

func (cfg *MaglevConfig) normalize() (murmurSeed, ipv4Seed, ipv6Seed uint32, err error) {
	if cfg.TableSize == 0 {
		cfg.TableSize = defaultMaglevTableSize
	}
	if !slices.Contains(maglevTableSizes, cfg.TableSize) {
		return 0, 0, 0, fmt.Errorf("maglev table_size must be one of %v", maglevTableSizes)
	}
	if cfg.HashSeed == "" {
		cfg.HashSeed = defaultMaglevHashSeed
	}
	seed, err := base64.StdEncoding.DecodeString(cfg.HashSeed)
	if err != nil || len(seed) != 12 {
		return 0, 0, 0, fmt.Errorf("maglev hash_seed must encode 12 bytes in base64")
	}
	return binary.BigEndian.Uint32(seed[:4]), binary.BigEndian.Uint32(seed[4:8]), binary.BigEndian.Uint32(seed[8:]), nil
}

type maglevBackend struct {
	id     uint32
	weight uint64
	next   uint64
	skip   uint64
	quota  uint64
}

// maglevKey holds one address, a network-order port and the IP protocol number.
type maglevKey [16 + 2 + 1]byte

func (key *maglevKey) hash(endpoint netip.AddrPort, protocol uint8, seed uint32) (uint64, uint64) {
	n := copy(key[:], endpoint.Addr().AsSlice())
	binary.BigEndian.PutUint16(key[n:], endpoint.Port())
	key[n+2] = protocol
	return murmur3.Sum128WithSeed(key[:n+3], seed)
}

// advance wraps at most once, since both next and skip are smaller than size.
func (b *maglevBackend) advance(size uint64) {
	b.next += b.skip
	if b.next >= size {
		b.next -= size
	}
}

// maglevTable builds the lookup table with one permutation cursor per backend.
func (s *BackendSelection) maglevTable(pool []BackendAddress, protocol uint8) []uint32 {
	backends := make([]maglevBackend, len(pool))
	size := uint64(s.plan.Config.Maglev.TableSize)
	count := uint64(len(pool))
	var key maglevKey
	var totalWeight uint64
	uniform := true
	for i, member := range pool {
		endpoint := member.Addr
		h1, h2 := key.hash(endpoint, protocol, s.plan.murmurSeed)
		backend := &backends[i]
		backend.id = s.ids[endpoint]
		backend.next = h1 % size
		backend.skip = h2%(size-1) + 1
		backend.weight = uint64(member.Weight)
		// Round the threshold up so scaling all weights preserves the same turns.
		backend.quota = (backend.weight + count - 1) / count
		totalWeight += backend.weight
		if backend.weight != backends[0].weight {
			uniform = false
		}
	}
	// Use stable IDs so reordering the configuration leaves the table unchanged.
	slices.SortFunc(backends, func(a, b maglevBackend) int {
		return cmp.Compare(a.id, b.id)
	})

	table := make([]uint32, size)
	for slot := range table {
		turn := slot % len(backends)
		if !uniform {
			for uint64(slot+1)*backends[turn].weight < backends[turn].quota {
				turn = (turn + 1) % len(backends)
			}
			backends[turn].quota += totalWeight
		}

		backend := &backends[turn]
		for table[backend.next] != 0 {
			backend.advance(size)
		}
		table[backend.next] = backend.id
		backend.advance(size)
	}
	return table
}
