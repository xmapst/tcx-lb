// SPDX-License-Identifier: GPL-2.0
#ifndef XVS_FRAGMENT_H
#define XVS_FRAGMENT_H

// The first fragment is the only one with ports. Associate later fragments
// with a live mapping, never with a cached backend address alone.
struct frag_key {
    struct ip_address src, dst;
    __u32 id, ifindex;
    __u8 proto, family;
    __u16 pad;
};

struct frag_value {
    __u64 owner, expires;
    __u32 translated;
    __u32 reply;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, struct frag_key);
    __type(value, struct frag_value);
} fragments SEC(".maps");

static __always_inline struct frag_key fragment_key(const struct packet *pkt, __u32 ifindex)
{
    return (struct frag_key){
        .src = pkt->wire.tuple.saddr, .dst = pkt->wire.tuple.daddr, .id = pkt->frag_id,
        .ifindex = ifindex, .proto = pkt->wire.proto, .family = pkt->wire.family,
    };
}

static __always_inline bool rewrite_fragment_id(struct __sk_buff *skb, const struct packet *pkt, __u32 id)
{
    if (pkt->wire.family == AF_INET) {
        __be16 short_id = bpf_htons((__u16)id);
        return !bpf_l3_csum_replace(skb, sizeof(struct ethhdr) + offsetof(struct iphdr, check),
                                   (__u16)pkt->frag_id, short_id, 2) &&
               !bpf_skb_store_bytes(skb, pkt->frag_off, &short_id, 2, 0);
    }
    return !bpf_skb_store_bytes(skb, pkt->frag_off, &id, 4, 0);
}

__noinline bool remember_fragment(struct __sk_buff *skb, const struct packet *pkt,
                                   const struct ct_entry *entry, bool reply)
{
    if (!pkt || !entry || (entry->client.proxy_v2 && (!reply || pkt->wire.proto == IPPROTO_TCP)))
        return false;
    __u64 id = ct_lookup_id(ct_index(entry->reply.proto), &entry->client);
    __u64 *reverse = bpf_map_lookup_elem(&nat_reverse, &entry->reply);
    if (!id || !reverse || ct_read(reverse) != id)
        return false;
    struct frag_key key = fragment_key(pkt, skb->ifindex);
    __u64 now = ct_time();
    struct frag_value *old = bpf_map_lookup_elem(&fragments, &key);
    if (old && old->expires > now) {
        if (old->owner != id || old->reply != reply)
            return false;
        return rewrite_fragment_id(skb, pkt, old->translated);
    }
    // Different clients can send identical IPv4 IDs to the same SNAT pool.
    struct frag_value val = {.owner = id, .expires = now + 15, .reply = reply,
                             .translated = next_fragment_id()};
    return !bpf_map_update_elem(&fragments, &key, &val, old ? BPF_EXIST : BPF_NOEXIST) &&
           rewrite_fragment_id(skb, pkt, val.translated);
}

__noinline int forward_tail(struct __sk_buff *skb, const struct packet *pkt)
{
    if (!pkt)
        return TC_ACT_SHOT;
    struct frag_key key = fragment_key(pkt, skb->ifindex);
    struct frag_value *found = bpf_map_lookup_elem(&fragments, &key);
    if (!found)
        return TCX_NEXT;
    struct frag_value val = *found;
    __u64 now = ct_time();
    if (val.expires <= now)
        return TCX_NEXT;
    const struct ct_entry *entry = bpf_map_lookup_elem(&ct_entries, &val.owner);
    if (!entry || entry->client.ifindex != ingress_ifindex ||
        ct_lookup_id(ct_index(pkt->wire.proto), &entry->client) != val.owner ||
        (ct_read(&entry->state) >> CT_FLAG_BITS) <= now)
        goto failed;
    __u64 *slot = bpf_map_lookup_elem(&nat_reverse, &entry->reply);
    if (!slot || ct_read(slot) != val.owner)
        goto failed;
    struct listener_service *svc = lookup_listener(&entry->client.tuple.daddr,
        entry->client.tuple.dport, pkt->wire.proto, pkt->wire.family);
    if (!svc || svc->proxy_v2 != entry->client.proxy_v2 || (!val.reply && !source_allowed(pkt, svc->whitelist)))
        goto failed;
    struct flow_tuple target = val.reply ? reverse_tuple(&entry->client.tuple) :
                                          reverse_tuple(&entry->reply.tuple);
    if (!rewrite_fragment_id(skb, pkt, val.translated))
        goto failed;
    return forward_packet(skb, pkt, &target);
failed:
    stat_inc(STAT_FRAGMENT_FAIL);
    return count_traffic(skb, TC_ACT_SHOT, pkt->received);
}
#endif
