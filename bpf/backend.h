// SPDX-License-Identifier: GPL-2.0
#ifndef TCX_LB_BACKEND_H
#define TCX_LB_BACKEND_H

#define MAX_BACKENDS  4096
#define MAX_LISTENERS 1024

enum {
    LB_RANDOM = 0,
    LB_MAGLEV,
    LB_ROUND_ROBIN, /* Weighted round robin uses a precomputed sequence of slots. */
    LB_SOURCE_IP,
    LB_LEAST_CONNECTIONS,
    LB_WEIGHTED_LEAST_CONNECTIONS,
    LB_POWER_OF_TWO_CHOICES,
    LB_SHORTEST_EXPECTED_DELAY,
};

const volatile __u32 maglev_ipv4_seed;
const volatile __u32 maglev_ipv6_seed;

/* Listeners always match an exact address and transport. */
struct listener_key {
    __be16 port;
    __u8   proto;
    __u8   family;
    struct ip_address addr;
};

struct listener_service {
    __u32 whitelist;
    __u32 backend_id;
    __u32 table_id;
    __u32 cursor;
    __u32 algorithm;
    __u32 proxy_v2;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_LISTENERS);
    __type(key, struct listener_key);
    __type(value, struct listener_service);
} listener_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH_OF_MAPS);
    __uint(max_entries, MAX_LISTENERS);
    __type(key, __u32);
    __array(values, struct {
        __uint(type, BPF_MAP_TYPE_ARRAY);
        __uint(max_entries, 1);
        __uint(map_flags, BPF_F_INNER_MAP);
        __type(key, __u32);
        __type(value, __u32);
    });
} backend_tables SEC(".maps");

struct backend_entry {
    struct ip_address ip;
    __be16 port;
    __u16  pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_BACKENDS);
    __type(key, __u32);
    __type(value, struct backend_entry);
} backend_map SEC(".maps");

#include "load.h"

static __always_inline struct listener_service *
lookup_listener(const struct ip_address *ip, __be16 port, __u8 proto, __u8 family)
{
    struct listener_key key = {
        .port       = port,
        .proto      = proto,
        .family     = family,
        .addr       = *ip,
    };
    return bpf_map_lookup_elem(&listener_map, &key);
}

static __always_inline __u32 rol32(__u32 value, unsigned int shift)
{
    return (value << shift) | (value >> (32 - shift));
}

static __always_inline void jhash_mix(__u32 *a, __u32 *b, __u32 *c)
{
    *a = (*a - *c) ^ rol32(*c, 4);
    *c += *b;
    *b = (*b - *a) ^ rol32(*a, 6);
    *a += *c;
    *c = (*c - *b) ^ rol32(*b, 8);
    *b += *a;
    *a = (*a - *c) ^ rol32(*c, 16);
    *c += *b;
    *b = (*b - *a) ^ rol32(*a, 19);
    *a += *c;
    *c = (*c - *b) ^ rol32(*b, 4);
    *b += *a;
}

/* Source affinity ignores both ports and protocol. The VIP is always excluded. */
static __always_inline __u32 maglev_hash(const struct packet *pkt, bool source_only)
{
    const struct flow_tuple *tuple = &pkt->wire.tuple;
    const __u32 ports = source_only ? 0 : ((__u32)tuple->dport << 16) | tuple->sport;
    const __u32 proto = source_only ? 0 : pkt->wire.proto;
    __u32 a, b, c;
    if (pkt->wire.family == AF_INET) {
        const __u32 initial = 0xdeadbeefU + 3 * sizeof(__u32) + maglev_ipv4_seed;
        a = initial + tuple->saddr.words[0];
        b = initial + ports;
        c = initial + proto;
    } else {
        a = tuple->saddr.words[0];
        b = tuple->saddr.words[1];
        c = tuple->saddr.words[2];
        jhash_mix(&a, &b, &c);
        a += tuple->saddr.words[3];
        b += ports;
        c += proto;
        jhash_mix(&a, &b, &c);
        a += maglev_ipv6_seed;
    }

    c = (c ^ b) - rol32(b, 14);
    a = (a ^ c) - rol32(c, 11);
    b = (b ^ a) - rol32(a, 25);
    c = (c ^ b) - rol32(b, 16);
    a = (a ^ c) - rol32(c, 4);
    b = (b ^ a) - rol32(a, 14);
    return (c ^ b) - rol32(b, 24);
}

/* Return an ID across the verification boundary. Map pointers stay local. */
__noinline __u32 select_backend_id(const struct packet *pkt, struct listener_service *service)
{
    if (!pkt || !service)
        return 0;

    void *table = bpf_map_lookup_elem(&backend_tables, &service->table_id);
    if (!table) {
        stat_inc(STAT_NO_TABLE);
        return 0;
    }

    /* Slot zero holds the slot count so health updates replace both atomically. */
    __u32 zero = 0;
    __u32 *size = bpf_map_lookup_elem(table, &zero);
    __u32 count = size ? *size : 0;
    if (!count)
        return 0;

    if (service->algorithm >= LB_LEAST_CONNECTIONS)
        return select_by_load(table, service, count);

    __u32 hash;
    if (service->algorithm == LB_ROUND_ROBIN)
        hash = __sync_fetch_and_add(&service->cursor, 1);
    else if (service->algorithm == LB_MAGLEV || service->algorithm == LB_SOURCE_IP)
        hash = maglev_hash(pkt, service->algorithm == LB_SOURCE_IP);
    else
        hash = bpf_get_prandom_u32();
    __u32 slot = 1 + hash % count;
    __u32 *id = bpf_map_lookup_elem(table, &slot);
    return id ? *id : 0;
}

static __always_inline const struct backend_entry *
select_backend(const struct packet *pkt, struct listener_service *service)
{
    __u32 id = service->backend_id;
    if (!id)
        id = select_backend_id(pkt, service);
    return id ? bpf_map_lookup_elem(&backend_map, &id) : NULL;
}

#endif
