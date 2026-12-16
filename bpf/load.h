// SPDX-License-Identifier: GPL-2.0
#ifndef TCX_LB_LOAD_H
#define TCX_LB_LOAD_H

/*
 * Each ingress indexes load by listener, backend and PROXY mode.
 * These fields also identify the counter for flows restored after a reload.
 */
struct load_key {
    struct listener_key listener;
    struct backend_entry backend;
    __u32 proxy_v2;
};

struct load_member {
    __u32 backend_id;
    __u32 weight;
    __s64 delta;
    __s64 adjustment;
};

const volatile __u32 load_enabled;

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1); /* Sized to the configured memberships at load. */
    __type(key, struct load_key);
    __type(value, __u32);
} load_index SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(map_flags, BPF_F_MMAPABLE);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct load_member);
} load_members SEC(".maps");

static __noinline void load_change(const struct ct_entry *entry, __s64 delta)
{
    if (!load_enabled || entry->client.ifindex != ingress_ifindex)
        return;
    struct load_key key = {
        .proxy_v2 = entry->client.proxy_v2,
        .listener = {
            .addr = entry->client.tuple.daddr,
            .port = entry->client.tuple.dport,
            .proto = entry->reply.proto,
            .family = entry->client.family,
        },
        .backend = {
            .ip = entry->reply.tuple.saddr,
            .port = entry->reply.tuple.sport,
        },
    };
    __u32 *slot = bpf_map_lookup_elem(&load_index, &key);
    if (!slot)
        return;
    struct load_member *member = bpf_map_lookup_elem(&load_members, slot);
    if (member)
        __sync_fetch_and_add(&member->delta, delta);
}

struct load_search {
    void *table;
    __u32 algorithm;
    __u32 count;
    __u32 start;
    __u32 best_id;
    __u32 best_load;
    __u32 best_weight;
};

static __always_inline void consider_member(struct load_search *search, __u32 pos)
{
    __u32 key = pos + 1;
    __u32 *slot = bpf_map_lookup_elem(search->table, &key);
    if (!slot)
        return;
    const struct load_member *member = bpf_map_lookup_elem(&load_members, slot);
    if (!member)
        return;

    __s64 active = member->delta + member->adjustment;
    __u32 load = active > 0 ? (__u32)active : 0;
    __u32 weight = 1;
    if (search->algorithm == LB_SHORTEST_EXPECTED_DELAY)
        load++;
    if (search->algorithm == LB_WEIGHTED_LEAST_CONNECTIONS ||
        search->algorithm == LB_SHORTEST_EXPECTED_DELAY)
        weight = member->weight;

    /* Compare ratios exactly. Keep the first equal score in traversal order. */
    if (!search->best_id || (__u64)load * search->best_weight < (__u64)search->best_load * weight) {
        search->best_id = member->backend_id;
        search->best_load = load;
        search->best_weight = weight;
    }
}

static long load_visit(__u32 i, void *ctx)
{
    struct load_search *search = ctx;
    __u32 pos = search->start + i;
    if (pos >= search->count)
        pos -= search->count;
    consider_member(search, pos);
    return 0;
}

static __noinline __u32 select_by_load(void *table, struct listener_service *service, __u32 count)
{
    if (!count || count > MAX_BACKENDS)
        return 0;
    struct load_search search = {
        .table = table,
        .algorithm = service->algorithm,
        .count = count,
    };
    if (search.algorithm == LB_POWER_OF_TWO_CHOICES) {
        __u32 first = bpf_get_prandom_u32() % count;
        consider_member(&search, first);
        if (count > 1) {
            __u32 second = bpf_get_prandom_u32() % (count - 1);
            consider_member(&search, second >= first ? second + 1 : second);
        }
    } else {
        search.start = __sync_fetch_and_add(&service->cursor, 1) % count;
        if (bpf_loop(count, load_visit, &search, 0) < 0)
            return 0;
    }
    return search.best_id;
}

#endif
