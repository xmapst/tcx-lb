// SPDX-License-Identifier: GPL-2.0
#ifndef XVS_SLOW_H
#define XVS_SLOW_H

// Only exceptions leave TCX. The worker sends replies via IP sockets, so
// route selection, neighbour resolution and transmit queuing stay in Linux.
enum { SLOW_TTL = 1, SLOW_MTU, SLOW_FRAGMENT, SLOW_TO_CLIENT, SLOW_TO_BACKEND };

struct slow_info {
    struct flow_tuple target;
    __u32 mtu;
    __u32 mark;
    __u32 proxy_start;
    __u16 outer_l4;
    __u16 inner_l4;
    __u8 kind;
    __u8 proto;
    __u8 proxy;
    __u8 pad;
};
_Static_assert(sizeof(struct slow_info) == 56, "slow event layout");

struct slow_buffer {
    struct slow_info info;
    __u8 data[65536];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22);
} slow_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1); /* Sized by possible CPU count. */
    __type(key, __u32);
    __type(value, struct slow_buffer);
} slow_scratch SEC(".maps");

/* IPv4 raw sockets allocate their own ID for a zero identification field.
 * Use one nonzero ID across the complete set of output fragments. */
static __always_inline __u32 next_fragment_id(void)
{
    __u32 zero = 0;
    __u64 *sequence = bpf_map_lookup_elem(&ct_sequence, &zero);
    if (!sequence)
        return 0;
    __u32 id = __sync_add_and_fetch(sequence, 1);
    return (__u16)id ? id : __sync_add_and_fetch(sequence, 1);
}

__noinline int slow_packet(struct __sk_buff *skb, const struct packet *pkt,
                           const struct slow_info *info)
{
    if (!pkt || !info)
        return TC_ACT_SHOT;
    __u32 cpu = bpf_get_smp_processor_id(), n = pkt->len;
    struct slow_buffer *buf = bpf_map_lookup_elem(&slow_scratch, &cpu);
    if (!buf || !n || n > 65535)
        goto lost;
    buf->info = *info;
    buf->info.outer_l4 = pkt->l4_off - sizeof(struct ethhdr);
    buf->info.mark = skb->mark;
    if (bpf_skb_load_bytes(skb, sizeof(struct ethhdr), buf->data, n))
        goto lost;
    if (info->kind == SLOW_FRAGMENT && !pkt->fragmented) {
        __be16 id = bpf_htons((__u16)next_fragment_id());
        __builtin_memcpy(buf->data + offsetof(struct iphdr, id), &id, 2);
    }
    if (bpf_ringbuf_output(&slow_events, buf, sizeof(*info) + n, 0))
        goto lost;
    // IPv4 fragmentation continues in the worker. Other cases consume
    // the original datagram and generate an ICMP error in its place.
    if (info->kind == SLOW_FRAGMENT || info->kind == SLOW_TO_CLIENT || info->kind == SLOW_TO_BACKEND)
        return TC_ACT_SHOT;
    return count_traffic(skb, TC_ACT_SHOT, pkt->received);
lost:
    stat_inc(STAT_SLOW_LOST);
    return count_traffic(skb, TC_ACT_SHOT, pkt->received);
}

static __always_inline int too_large(struct __sk_buff *skb, const struct packet *pkt, __u32 mtu)
{
    stat_inc(STAT_MTU);
    if (pkt->tail)
        return count_traffic(skb, TC_ACT_SHOT, pkt->received);
    struct slow_info info = {.kind = SLOW_MTU, .mtu = mtu};
    return slow_packet(skb, pkt, &info);
}

__noinline int time_exceeded(struct __sk_buff *skb, const struct packet *pkt)
{
    if (!pkt)
        return TC_ACT_SHOT;
    stat_inc(STAT_TTL);
    if (pkt->tail)
        return count_traffic(skb, TC_ACT_SHOT, pkt->received);
    struct slow_info info = {.kind = SLOW_TTL};
    return slow_packet(skb, pkt, &info);
}

#endif
