// SPDX-License-Identifier: GPL-2.0
#ifndef XVS_ICMP_H
#define XVS_ICMP_H

// An ICMP error quotes the packet as seen after NAT. Reverse its tuple to
// find the corresponding index. Never create or refresh flows from ICMP.
__noinline int icmp_error(struct __sk_buff *skb, const struct packet *outer, bool ingress)
{
    if (!outer || outer->ttl <= 1 || outer->l4_off > 4096)
        return TCX_NEXT;
    __u8 type;
    if (bpf_skb_load_bytes(skb, outer->l4_off, &type, 1))
        return TCX_NEXT;
    bool v4 = outer->wire.family == AF_INET;
    if (v4 ? (type != 3 && type != 11 && type != 12) : (type == 0 || type > 4))
        return TCX_NEXT;

    struct packet inner = {};
    void *data = (void *)(long)skb->data;
    void *end = (void *)(long)skb->data_end;
    __u32 base = (outer->l4_off & 8191) + 8;
    if (v4 ? !parse_ipv4(data, end, base, &inner) : !parse_ipv6(data, end, base, &inner))
        return TCX_NEXT;
    __u8 proto = inner.wire.proto;
    if ((proto != IPPROTO_UDP && proto != IPPROTO_TCP) || inner.tail ||
        !ip_equal(&outer->wire.tuple.daddr, &inner.wire.tuple.saddr) ||
        inner.l4_off + 8 > outer->len + sizeof(struct ethhdr) ||
        bpf_skb_load_bytes(skb, inner.l4_off, &inner.wire.tuple.sport, 4))
        return TCX_NEXT;

    struct slow_info report = {.inner_l4 = inner.l4_off - base, .proto = proto};
    struct nat_key reverse = {
        .tuple = reverse_tuple(&inner.wire.tuple), .proto = proto, .family = inner.wire.family,
    };
    __u64 id = ct_lookup_id(&nat_reverse, &reverse);
    if (id) {
        report.kind = SLOW_TO_CLIENT;
    } else {
        if (!ingress)
            return TCX_NEXT;
        struct listener_service *listener = lookup_listener(&reverse.tuple.daddr, reverse.tuple.dport,
                                                           proto, reverse.family);
        if (!listener)
            return TCX_NEXT;
        struct ct_key key = {.tuple = reverse.tuple, .family = reverse.family,
                             .proxy_v2 = listener->proxy_v2, .ifindex = ingress_ifindex};
        id = ct_lookup_id(ct_index(proto), &key);
        report.kind = SLOW_TO_BACKEND;
    }
    struct ct_entry *entry = bpf_map_lookup_elem(&ct_entries, &id);
    if (!entry || entry->client.ifindex != ingress_ifindex ||
        !ip_unspecified(&entry->client.reserved) ||
        (ct_read(&entry->state) >> CT_FLAG_BITS) <= ct_time() ||
        ct_lookup_id(ct_index(proto), &entry->client) != id)
        return TCX_NEXT;
    __u64 *slot = bpf_map_lookup_elem(&nat_reverse, &entry->reply);
    if (!slot || ct_read(slot) != id)
        return TCX_NEXT;
    struct listener_service *svc = lookup_listener(&entry->client.tuple.daddr,
        entry->client.tuple.dport, proto, reverse.family);
    if (!svc || svc->proxy_v2 != entry->client.proxy_v2)
        return TCX_NEXT;

    report.target = report.kind == SLOW_TO_CLIENT ? entry->client.tuple : entry->reply.tuple;
    report.proxy = entry->client.proxy_v2;
    report.proxy_start = entry->proxy_start;
    stat_inc(STAT_ICMP_NAT);
    return slow_packet(skb, outer, &report);
}
#endif
