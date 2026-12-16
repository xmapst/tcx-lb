// SPDX-License-Identifier: GPL-2.0
#ifndef TCX_LB_PACKET_H
#define TCX_LB_PACKET_H

#define IPV6_MAX_EXT_HEADERS 6

struct packet {
    struct nat_key wire;
    struct tcp_packet tcp;
    __u32 l4_off;
    __u32 len;
    __u32 received;
    __be32 flowinfo;
    __u8 tos;
    __u8 ttl;
    bool fragmented;
    bool tail;
    bool df;
    __u32 frag_id;
    __u32 frag_off; /* Location of the identification field. */
};

static __always_inline bool parse_ipv4(void *data, void *data_end, __u32 base, struct packet *pkt)
{
    struct iphdr *iph = data + base;
    if ((void *)(iph + 1) > data_end || iph->version != 4)
        return false;

    __u32 ihl_bytes = iph->ihl * 4;
    if (ihl_bytes < sizeof(*iph) || (void *)iph + ihl_bytes > data_end)
        return false;

    __u16 frag = bpf_ntohs(iph->frag_off);
    pkt->df = !!(frag & 0x4000);
    pkt->tail = !!(frag & 0x1fff);
    pkt->fragmented = !!(frag & 0x3fff);
    pkt->frag_id = iph->id;
    pkt->frag_off = base + offsetof(struct iphdr, id);
    pkt->l4_off = base + ihl_bytes;
    pkt->len = bpf_ntohs(iph->tot_len);
    pkt->wire.family = AF_INET;
    pkt->wire.proto = iph->protocol;
    pkt->tos = iph->tos;
    pkt->ttl = iph->ttl;
    pkt->wire.tuple.saddr.words[0] = iph->saddr;
    pkt->wire.tuple.daddr.words[0] = iph->daddr;
    return true;
}

static __always_inline bool parse_ipv6(void *data, void *data_end, __u32 base, struct packet *pkt)
{
    struct ipv6hdr *iph = data + base;
    if ((void *)(iph + 1) > data_end || iph->version != 6 || !iph->payload_len)
        return false;

    __u32 offset = base + sizeof(*iph);
    __u32 length = sizeof(*iph) + bpf_ntohs(iph->payload_len);
    __u8 proto = iph->nexthdr;
    for (int i = 0; i < IPV6_MAX_EXT_HEADERS; i++) {
        if (proto == IPPROTO_FRAGMENT) {
            const __u8 *fh = data + offset;
            if ((void *)(fh + 8) > data_end || pkt->frag_off)
                return false;
            __be16 frag;
            __builtin_memcpy(&frag, fh + 2, 2);
            pkt->tail = !!(bpf_ntohs(frag) & 0xfff8);
            pkt->fragmented = pkt->tail || (bpf_ntohs(frag) & 1);
            pkt->frag_off = offset + 4;
            __builtin_memcpy(&pkt->frag_id, fh + 4, 4);
            proto = fh[0];
            offset += 8;
            if (pkt->fragmented)
                break;
            continue;
        }
        if (proto != IPPROTO_HOPOPTS && proto != IPPROTO_DSTOPTS && proto != IPPROTO_ROUTING)
            break;

        const __u8 *header = data + offset;
        if ((void *)(header + 4) > data_end)
            return false;
        /* The transport pseudo-header changes when a routing header has more segments. */
        if (proto == IPPROTO_ROUTING && header[3])
            return false;
        offset += ((__u32)header[1] + 1) * 8;
        proto = header[0];
    }

    pkt->l4_off = offset;
    pkt->len = length;
    pkt->wire.family = AF_INET6;
    pkt->wire.proto = proto;
    pkt->ttl = iph->hop_limit;
    __builtin_memcpy(&pkt->flowinfo, iph, sizeof(pkt->flowinfo));
    pkt->flowinfo &= bpf_htonl(0x0fffffff);
    __builtin_memcpy(&pkt->wire.tuple.saddr, &iph->saddr, sizeof(pkt->wire.tuple.saddr));
    __builtin_memcpy(&pkt->wire.tuple.daddr, &iph->daddr, sizeof(pkt->wire.tuple.daddr));
    return true;
}

__noinline bool parse_packet(struct __sk_buff *skb, struct packet *pkt)
{
    if (!pkt)
        return false;

    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return false;

    if (eth->h_proto == bpf_htons(ETH_P_IP)) {
        if (!parse_ipv4(data, data_end, sizeof(*eth), pkt))
            return false;
    } else if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
        if (!parse_ipv6(data, data_end, sizeof(*eth), pkt))
            return false;
    } else {
        return false;
    }

    if (pkt->len > skb->len - sizeof(*eth) || pkt->l4_off > sizeof(*eth) + pkt->len)
        return false;
    pkt->received = skb->len;
    if (pkt->tail)
        return pkt->wire.proto == IPPROTO_TCP || pkt->wire.proto == IPPROTO_UDP;
    if ((pkt->wire.family == AF_INET && pkt->wire.proto == IPPROTO_ICMP) ||
        (pkt->wire.family == AF_INET6 && pkt->wire.proto == IPPROTO_ICMPV6))
        return !pkt->fragmented;

    __be16 *ports = data + pkt->l4_off;
    if (pkt->wire.proto == IPPROTO_TCP) {
        struct tcphdr *tcp = (void *)ports;
        if ((void *)(tcp + 1) > data_end)
            return false;
        __u32 header_len = tcp->doff * 4;
        if (header_len < sizeof(*tcp) || pkt->l4_off + header_len > sizeof(*eth) + pkt->len)
            return false;
        pkt->tcp = (struct tcp_packet){
            .seq = bpf_ntohl(tcp->seq),
            .ack = bpf_ntohl(tcp->ack_seq),
            .flags = ((__u8 *)tcp)[13],
            .header_len = header_len,
        };
    } else if (pkt->wire.proto == IPPROTO_UDP) {
        if ((void *)ports + sizeof(struct udphdr) > data_end ||
            pkt->l4_off + sizeof(struct udphdr) > sizeof(*eth) + pkt->len)
            return false;
    } else {
        return false;
    }
    pkt->wire.tuple.sport = ports[0];
    pkt->wire.tuple.dport = ports[1];
    return true;
}

#endif
