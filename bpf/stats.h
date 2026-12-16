// SPDX-License-Identifier: GPL-2.0
#ifndef TCX_LB_STATS_H
#define TCX_LB_STATS_H

enum {
    STAT_PASS = 0,
    STAT_NO_LISTENER,
    STAT_NO_TABLE,
    STAT_NO_BACKEND,
    STAT_CT_OK,
    STAT_CT_FAIL,
    STAT_REDIRECT,
    STAT_ROUTE_FAIL,
    STAT_EVENT_LOST,
    STAT_NAT_PORT_FAIL,
    STAT_MTU,
    STAT_TTL,
    STAT_ICMP_NAT,
    STAT_FRAGMENT,
    STAT_FRAGMENT_FAIL,
    STAT_SLOW_LOST,
    STAT_COUNT,
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, STAT_COUNT);
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

struct traffic_counters {
    __u64 rx_packets;
    __u64 rx_bytes;
    __u64 tx_packets;
    __u64 tx_bytes;
    __u64 dropped_packets;
    __u64 whitelist_drops;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct traffic_counters);
} traffic_stats SEC(".maps");

/* Ingress and garbage collection update the current CPU's counters. */
static __always_inline void stat_inc(__u32 idx)
{
    __u64 *v = bpf_map_lookup_elem(&stats, &idx);
    if (v)
        (*v)++;
}

static __always_inline int count_traffic(struct __sk_buff *skb, int action, __u32 received)
{
    __u32 zero = 0;
    struct traffic_counters *counters = bpf_map_lookup_elem(&traffic_stats, &zero);
    if (counters) {
        counters->rx_packets++;
        counters->rx_bytes += received;
        if (action == TC_ACT_REDIRECT) {
            counters->tx_packets++;
            counters->tx_bytes += skb->len;
        } else {
            counters->dropped_packets++;
        }
    }
    return action;
}

#endif
