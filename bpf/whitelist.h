// SPDX-License-Identifier: GPL-2.0
#ifndef TCX_LB_WHITELIST_H
#define TCX_LB_WHITELIST_H

/* The first 32 prefix bits select a listener and address family. */
struct whitelist_key {
    __u32 prefixlen;
    __u32 scope;
    struct ip_address ip;
};

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(max_entries, 1);
    __type(key, struct whitelist_key);
    __type(value, __u8);
} whitelist SEC(".maps");

static __always_inline bool source_allowed(const struct packet *pkt, __u32 scope)
{
    if (!scope)
        return true;
    struct whitelist_key key = {
        .prefixlen = pkt->wire.family == AF_INET ? 64 : 160,
        .scope = (scope << 8) | pkt->wire.family,
        .ip = pkt->wire.tuple.saddr,
    };
    return bpf_map_lookup_elem(&whitelist, &key) != NULL;
}

#endif
