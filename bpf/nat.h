// SPDX-License-Identifier: GPL-2.0
#ifndef TCX_LB_NAT_H
#define TCX_LB_NAT_H

static __always_inline bool ip_equal(const struct ip_address *a, const struct ip_address *b)
{
    return a->words[0] == b->words[0] && a->words[1] == b->words[1] &&
           a->words[2] == b->words[2] && a->words[3] == b->words[3];
}

static __always_inline bool ip_unspecified(const struct ip_address *address)
{
    return !(address->words[0] | address->words[1] | address->words[2] | address->words[3]);
}

static __always_inline bool rewrite_ipv4(struct __sk_buff *skb, const struct packet *pkt,
                                         const struct flow_tuple *target, __u32 l4_csum,
                                         __u64 flags)
{
    const __u32 ip_off = sizeof(struct ethhdr);
    const __u32 ip_csum = ip_off + offsetof(struct iphdr, check);
    const __be32 before[] = {pkt->wire.tuple.saddr.words[0], pkt->wire.tuple.daddr.words[0]};
    const __be32 addresses[] = {target->saddr.words[0], target->daddr.words[0]};
    const __u8 ttl = pkt->ttl - 1;
    /* Address changes contribute the same difference to both checksums. */
    __s64 diff = bpf_csum_diff((void *)before, sizeof(before), (void *)addresses, sizeof(addresses), 0);

    return diff >= 0 && !bpf_l3_csum_replace(skb, ip_csum, 0, diff, 0) &&
           !bpf_l3_csum_replace(skb, ip_csum, bpf_htons((pkt->ttl << 8) | pkt->wire.proto),
                                bpf_htons((ttl << 8) | pkt->wire.proto), sizeof(__be16)) &&
           (pkt->tail || !bpf_l4_csum_replace(skb, l4_csum, 0, diff, flags | BPF_F_PSEUDO_HDR)) &&
           !bpf_skb_store_bytes(skb, ip_off + offsetof(struct iphdr, ttl), &ttl, sizeof(ttl), 0) &&
           !bpf_skb_store_bytes(skb, ip_off + offsetof(struct iphdr, saddr), addresses, sizeof(addresses), 0);
}

static __always_inline bool rewrite_ipv6(struct __sk_buff *skb, const struct packet *pkt,
                                         const struct flow_tuple *target, __u32 l4_csum,
                                         __u64 flags)
{
    const __u32 ip_off = sizeof(struct ethhdr);
    const __u32 address_size = 2 * sizeof(struct ip_address);
    const __u8 hop_limit = pkt->ttl - 1;
    __s64 diff = bpf_csum_diff((void *)&pkt->wire.tuple, address_size, (void *)target, address_size, 0);

    return diff >= 0 &&
           (pkt->tail || !bpf_l4_csum_replace(skb, l4_csum, 0, diff, flags | BPF_F_PSEUDO_HDR | BPF_F_IPV6)) &&
           !bpf_skb_store_bytes(skb, ip_off + offsetof(struct ipv6hdr, hop_limit), &hop_limit, sizeof(hop_limit), 0) &&
           !bpf_skb_store_bytes(skb, ip_off + offsetof(struct ipv6hdr, saddr), target, address_size, 0);
}

static __always_inline int lookup_route(struct __sk_buff *skb, const struct packet *pkt,
                                        const struct flow_tuple *target,
                                        struct bpf_fib_lookup *route, __u32 flags)
{
    __u32 length = pkt->len;
    if (pkt->wire.proto == IPPROTO_TCP && skb->gso_size) {
        __u32 segment = pkt->l4_off - sizeof(struct ethhdr) + pkt->tcp.header_len + skb->gso_size;
        if (segment < length)
            length = segment;
    }
    /* Source discovery must also succeed for oversized datagrams. The
     * forwarding lookup checks the actual post-PROXY segment length. */
    *route = (struct bpf_fib_lookup){
        .family      = pkt->wire.family,
        .l4_protocol = pkt->wire.proto,
        .sport       = target->sport,
        .dport       = target->dport,
        .tot_len     = flags & BPF_FIB_LOOKUP_SRC ? 1 : (length <= 65535 ? length : 65535),
        .ifindex     = skb->ifindex,
        .mark        = skb->mark,
    };
    if (pkt->wire.family == AF_INET) {
        route->tos = pkt->tos;
        route->ipv4_src = target->saddr.words[0];
        route->ipv4_dst = target->daddr.words[0];
    } else {
        route->flowinfo = pkt->flowinfo;
        __builtin_memcpy(route->ipv6_src, &target->saddr, sizeof(route->ipv6_src));
        __builtin_memcpy(route->ipv6_dst, &target->daddr, sizeof(route->ipv6_dst));
    }
    return bpf_fib_lookup(skb, route, sizeof(*route), flags | BPF_FIB_LOOKUP_SKIP_NEIGH |
                          BPF_FIB_LOOKUP_MARK);
}

static __noinline bool resolve_egress(struct __sk_buff *skb, const struct packet *pkt,
                                    struct flow_tuple *reply)
{
    struct flow_tuple target = reverse_tuple(reply);
    target.sport = pkt->wire.tuple.sport;
    struct bpf_fib_lookup route;
    if (lookup_route(skb, pkt, &target, &route, BPF_FIB_LOOKUP_SRC) != BPF_FIB_LKUP_RET_SUCCESS)
        return false;

    if (pkt->wire.family == AF_INET)
        reply->daddr.words[0] = route.ipv4_src;
    else
        __builtin_memcpy(&reply->daddr, route.ipv6_src, sizeof(reply->daddr));
    return !ip_unspecified(&reply->daddr);
}

__noinline int forward_packet(struct __sk_buff *skb, const struct packet *pkt,
                              const struct flow_tuple *target)
{
    if (!pkt || !target)
        return TC_ACT_SHOT;
    if (pkt->ttl <= 1)
        return time_exceeded(skb, pkt);

    struct bpf_fib_lookup route;
    int result = lookup_route(skb, pkt, target, &route, 0);
    if (result == BPF_FIB_LKUP_RET_FRAG_NEEDED) {
        if (pkt->wire.family != AF_INET || pkt->df)
            return too_large(skb, pkt, route.mtu_result);
        stat_inc(STAT_MTU);
    } else if (result != BPF_FIB_LKUP_RET_SUCCESS) {
        stat_inc(STAT_ROUTE_FAIL);
        return count_traffic(skb, TC_ACT_SHOT, pkt->received);
    }

    const __u32 l4_csum = pkt->l4_off + (pkt->wire.proto == IPPROTO_TCP
                           ? offsetof(struct tcphdr, check) : offsetof(struct udphdr, check));
    const __u64 flags = pkt->wire.proto == IPPROTO_UDP ? BPF_F_MARK_MANGLED_0 : 0;
    bool rewritten = pkt->wire.family == AF_INET ? rewrite_ipv4(skb, pkt, target, l4_csum, flags)
                                           : rewrite_ipv6(skb, pkt, target, l4_csum, flags);

    /*
     * Update both ports in one 32-bit word. Keep the pseudo-header adjustment
     * separate so CHECKSUM_PARTIAL packets retain the correct offload seed.
     */
    __be32 old_ports, new_ports;
    __builtin_memcpy(&old_ports, &pkt->wire.tuple.sport, sizeof(old_ports));
    __builtin_memcpy(&new_ports, &target->sport, sizeof(new_ports));
    if (!rewritten)
        return count_traffic(skb, TC_ACT_SHOT, pkt->received);
    if (!pkt->tail &&
        (bpf_l4_csum_replace(skb, l4_csum, old_ports, new_ports, flags | sizeof(new_ports)) ||
         bpf_skb_store_bytes(skb, pkt->l4_off, &new_ports, sizeof(new_ports), 0))) {
        return count_traffic(skb, TC_ACT_SHOT, pkt->received);
    }

    if (pkt->fragmented)
        stat_inc(STAT_FRAGMENT);
    if (result == BPF_FIB_LKUP_RET_FRAG_NEEDED) {
        struct slow_info info = {.kind = SLOW_FRAGMENT, .mtu = route.mtu_result, .proto = pkt->wire.proto};
        return slow_packet(skb, pkt, &info);
    }
    struct bpf_redir_neigh next_hop = {.nh_family = route.family};
    if (route.family == AF_INET)
        next_hop.ipv4_nh = route.ipv4_dst;
    else
        __builtin_memcpy(next_hop.ipv6_nh, route.ipv6_dst, sizeof(next_hop.ipv6_nh));
    stat_inc(STAT_REDIRECT);
    int action = bpf_redirect_neigh(route.ifindex, &next_hop, sizeof(next_hop), 0);
    return count_traffic(skb, action, pkt->received);
}

#endif
