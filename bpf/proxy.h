// SPDX-License-Identifier: GPL-2.0
#ifndef TCX_LB_PROXY_H
#define TCX_LB_PROXY_H

#define PROXY_V2_IPV4_SIZE 28
#define PROXY_V2_IPV6_SIZE 52
#define PROXY_COPY_CHUNK 64
#define TCP_OPTION_BYTES 40
#define TCP_OPT_EOL 0
#define TCP_OPT_NOP 1
#define TCP_OPT_MSS 2
#define TCP_OPT_SACK 5
#define TCP_OPT_FASTOPEN 34

struct proxy_v2_header {
    __u8 signature[12];
    __u8 command;
    __u8 family_protocol;
    __be16 length;
    union {
        struct {
            __be32 source, destination;
            __be16 source_port, destination_port;
        } ipv4;
        struct flow_tuple ipv6;
    } endpoints;
};

_Static_assert(sizeof(struct proxy_v2_header) == PROXY_V2_IPV6_SIZE, "proxy v2 header layout");

static __always_inline __u32 proxy_size(__u8 family)
{
    return family == AF_INET ? PROXY_V2_IPV4_SIZE : PROXY_V2_IPV6_SIZE;
}

static __always_inline __u32 proxy_checksum_offset(const struct packet *pkt)
{
    return pkt->l4_off + (pkt->wire.proto == IPPROTO_TCP ?
           offsetof(struct tcphdr, check) : offsetof(struct udphdr, check));
}

static __always_inline __u64 proxy_checksum_flags(const struct packet *pkt)
{
    return pkt->wire.proto == IPPROTO_UDP ? BPF_F_MARK_MANGLED_0 : 0;
}

static __noinline bool proxy_set_length(struct __sk_buff *skb, struct packet *pkt, __u32 length)
{
    const __u32 ip = sizeof(struct ethhdr);
    const __u32 network_len = pkt->l4_off - ip;
    const __be16 old_transport = bpf_htons(pkt->len - network_len);
    const __be16 new_transport = bpf_htons(length - network_len);
    const __u32 csum = proxy_checksum_offset(pkt);
    const __u64 flags = proxy_checksum_flags(pkt);

    if (bpf_l4_csum_replace(skb, csum, old_transport, new_transport,
                            flags | BPF_F_PSEUDO_HDR | sizeof(__be16)))
        return false;
    if (pkt->wire.proto == IPPROTO_UDP &&
        (bpf_l4_csum_replace(skb, csum, old_transport, new_transport, flags | sizeof(__be16)) ||
         bpf_skb_store_bytes(skb, pkt->l4_off + offsetof(struct udphdr, len),
                             &new_transport, sizeof(new_transport), 0)))
        return false;

    if (pkt->wire.family == AF_INET) {
        const __be16 total = bpf_htons(length);
        if (bpf_l3_csum_replace(skb, ip + offsetof(struct iphdr, check),
                                bpf_htons(pkt->len), total, sizeof(total)) ||
            bpf_skb_store_bytes(skb, ip + offsetof(struct iphdr, tot_len), &total, sizeof(total), 0))
            return false;
    } else {
        const __be16 payload = bpf_htons(length - sizeof(struct ipv6hdr));
        if (bpf_skb_store_bytes(skb, ip + offsetof(struct ipv6hdr, payload_len), &payload, sizeof(payload), 0))
            return false;
    }
    pkt->len = length;
    return true;
}

struct proxy_payload_edit {
    struct __sk_buff *skb;
    __u32 offset;
    __u32 length;
    __u32 growth;
    __u32 checksum;
    bool failed;
};

static long proxy_edit_payload(__u32 index, void *context)
{
    struct proxy_payload_edit *edit = context;
    __u32 position = index * PROXY_COPY_CHUNK;
    if (position >= edit->length)
        return 1;
    __u32 length = edit->length - position;
    if (length > PROXY_COPY_CHUNK)
        length = PROXY_COPY_CHUNK;
    barrier_var(length);
    if (!length || length > PROXY_COPY_CHUNK)
        goto failed;

    /* Copy from the end on insertion. Checksum removed bytes in wire order. */
    if (edit->growth)
        position = edit->length - position - length;
    __u32 offset = edit->offset + position;
    __be32 bytes[PROXY_COPY_CHUNK / sizeof(__be32)] = {};
    if (bpf_skb_load_bytes(edit->skb, offset, bytes, length))
        goto failed;
    if (edit->growth) {
        if (bpf_skb_store_bytes(edit->skb, offset + edit->growth, bytes, length, 0))
            goto failed;
    } else {
        __s64 sum = bpf_csum_diff(bytes, sizeof(bytes), NULL, 0, edit->checksum);
        if (sum < 0)
            goto failed;
        edit->checksum = sum;
    }
    return 0;

failed:
    edit->failed = true;
    return 1;
}

static __noinline bool proxy_trim_tcp(struct __sk_buff *skb, struct packet *pkt)
{
    __u32 offset = pkt->l4_off + pkt->tcp.header_len;
    __u32 length = offset - sizeof(struct ethhdr);
    if (length == pkt->len)
        return true;

    struct proxy_payload_edit edit = {.skb = skb, .offset = offset, .length = pkt->len - length};
    __u32 iterations = (edit.length + PROXY_COPY_CHUNK - 1) / PROXY_COPY_CHUNK;
    if (bpf_loop(iterations, proxy_edit_payload, &edit, 0) < 0 || edit.failed ||
        bpf_skb_change_tail(skb, offset, 0) || !proxy_set_length(skb, pkt, length) ||
        bpf_l4_csum_replace(skb, proxy_checksum_offset(pkt), 0, edit.checksum, 0))
        return false;

    __u8 flags = pkt->tcp.flags & ~(TCP_FIN | TCP_PSH | TCP_URG);
    if (flags != pkt->tcp.flags) {
        /* The TCP flags byte is the low byte of the data offset word. */
        if (bpf_l4_csum_replace(skb, proxy_checksum_offset(pkt), bpf_htons(pkt->tcp.flags),
                                bpf_htons(flags), sizeof(__be16)) ||
            bpf_skb_store_bytes(skb, pkt->l4_off + 13, &flags, sizeof(flags), 0))
            return false;
        pkt->tcp.flags = flags;
    }
    return true;
}

static __noinline bool proxy_insert(struct __sk_buff *skb, struct packet *pkt,
                                    const struct flow_tuple *client, __u32 offset)
{
    struct proxy_v2_header header = {
        .signature = {'\r', '\n', '\r', '\n', 0, '\r', '\n', 'Q', 'U', 'I', 'T', '\n'},
        .command = 0x21,
        .family_protocol = pkt->wire.proto == IPPROTO_TCP ? 0x01 : 0x02,
    };
    __u32 added;
    if (pkt->wire.family == AF_INET) {
        added = PROXY_V2_IPV4_SIZE;
        header.family_protocol |= 0x10;
        header.length = bpf_htons(12);
        header.endpoints.ipv4.source = client->saddr.words[0];
        header.endpoints.ipv4.destination = client->daddr.words[0];
        header.endpoints.ipv4.source_port = client->sport;
        header.endpoints.ipv4.destination_port = client->dport;
    } else {
        added = PROXY_V2_IPV6_SIZE;
        header.family_protocol |= 0x20;
        header.length = bpf_htons(36);
        header.endpoints.ipv6 = *client;
    }

    __u32 length = pkt->len + added;
    if (length > 65535 || bpf_skb_change_tail(skb, sizeof(struct ethhdr) + length, 0))
        return false;

    struct proxy_payload_edit edit = {
        .skb = skb, .offset = offset,
        .length = sizeof(struct ethhdr) + pkt->len - offset, .growth = added,
    };
    __u32 iterations = (edit.length + PROXY_COPY_CHUNK - 1) / PROXY_COPY_CHUNK;
    if (iterations && (bpf_loop(iterations, proxy_edit_payload, &edit, 0) < 0 || edit.failed))
        return false;

    __s64 sum = bpf_csum_diff(NULL, 0, (__be32 *)&header, added, 0);
    return sum >= 0 && !bpf_skb_store_bytes(skb, offset, &header, added, 0) &&
           !bpf_l4_csum_replace(skb, proxy_checksum_offset(pkt), 0, sum, proxy_checksum_flags(pkt)) &&
           proxy_set_length(skb, pkt, length);
}

/* Before the backend has consumed the prefix, ACKs within it acknowledge no client data. */
static __always_inline __u32 proxy_client_seq(__u32 seq, __u32 start, __u32 added, bool acknowledged)
{
    if (acknowledged)
        return seq - added;
    __s32 relative = seq - start;
    if (relative <= 0)
        return seq;
    return (__u32)relative < added ? start : seq - added;
}

struct proxy_options {
    struct __sk_buff *skb;
    __u32 csum;
    __u32 offset;
    __u32 end;
    __u32 start;
    __u32 added;
    bool syn;
    bool reply;
    bool acknowledged;
    bool failed;
};

static __always_inline __u32 proxy_option_checksum(__u32 offset, __u32 sum)
{
    /* Option data can start on the low byte of a checksum word. */
    if (offset & 1)
        return ((sum & 0xff00ff00) >> 8) | ((sum & 0x00ff00ff) << 8);
    return sum;
}

static __always_inline bool proxy_nop_option(struct proxy_options *options, __u32 offset, __u32 length)
{
    barrier_var(length);
    if (length < 2 || length > TCP_OPTION_BYTES)
        return false;
    __be32 bytes[TCP_OPTION_BYTES / sizeof(__be32)];
    /* Equal padding on both sides cancels out in the checksum difference. */
    __builtin_memset(bytes, TCP_OPT_NOP, sizeof(bytes));
    if (bpf_skb_load_bytes(options->skb, offset, bytes, length))
        return false;
    const __u32 nop_sum = TCP_OPTION_BYTES / 2 * 0x0101;
    __s64 sum = bpf_csum_diff(bytes, sizeof(bytes), NULL, 0, nop_sum);
    __builtin_memset(bytes, TCP_OPT_NOP, sizeof(bytes));
    return sum >= 0 && !bpf_l4_csum_replace(options->skb, options->csum, 0, proxy_option_checksum(offset, sum), 0) &&
           !bpf_skb_store_bytes(options->skb, offset, bytes, length, 0);
}

static __always_inline bool proxy_reduce_mss(struct proxy_options *options, __u32 offset)
{
    __be16 before;
    if (bpf_skb_load_bytes(options->skb, offset, &before, sizeof(before)))
        return false;
    __u16 mss = bpf_ntohs(before);
    if (mss <= options->added)
        return true;
    __be16 after = bpf_htons(mss - options->added);
    return !bpf_l4_csum_replace(options->skb, options->csum,
                                (offset & 1) ? __builtin_bswap16(before) : before,
                                (offset & 1) ? __builtin_bswap16(after) : after, sizeof(after)) &&
           !bpf_skb_store_bytes(options->skb, offset, &after, sizeof(after), 0);
}

static __always_inline bool proxy_adjust_sack(struct proxy_options *options, __u32 offset, __u32 length)
{
    for (__u32 i = 2; i < length && i <= 26; i += 8) {
        __u32 at = offset + i;
        __be32 before[2], after[2];
        if (bpf_skb_load_bytes(options->skb, at, before, sizeof(before)))
            return false;
        after[0] = bpf_htonl(proxy_client_seq(bpf_ntohl(before[0]), options->start, options->added, options->acknowledged));
        after[1] = bpf_htonl(proxy_client_seq(bpf_ntohl(before[1]), options->start, options->added, options->acknowledged));
        if (after[0] == after[1])
            return proxy_nop_option(options, offset, length);
        if (after[0] == before[0] && after[1] == before[1])
            continue;

        __s64 sum = bpf_csum_diff(before, sizeof(before), after, sizeof(after), 0);
        if (sum < 0 || bpf_l4_csum_replace(options->skb, options->csum, 0, proxy_option_checksum(at, sum), 0) ||
            bpf_skb_store_bytes(options->skb, at, after, sizeof(after), 0))
            return false;
    }
    return true;
}

static long proxy_edit_options(__u32 index, void *context)
{
    struct proxy_options *options = context;
    __u32 offset = options->offset;
    if (offset >= options->end)
        return 1;
    __u8 kind;
    if (bpf_skb_load_bytes(options->skb, offset, &kind, sizeof(kind)))
        goto failed;
    if (kind == TCP_OPT_EOL)
        return 1;
    if (kind == TCP_OPT_NOP) {
        options->offset++;
        return 0;
    }

    __u8 length;
    if (offset + 1 >= options->end ||
        bpf_skb_load_bytes(options->skb, offset + 1, &length, sizeof(length)) ||
        length < 2 || length > TCP_OPTION_BYTES || offset + length > options->end)
        goto failed;
    options->offset += length;

    bool ok = true;
    if (options->syn && kind == TCP_OPT_FASTOPEN)
        ok = proxy_nop_option(options, offset, length);
    else if (options->syn && options->reply && kind == TCP_OPT_MSS && length == 4)
        ok = proxy_reduce_mss(options, offset + 2);
    else if (!options->syn && options->reply && kind == TCP_OPT_SACK && length >= 10 && ((length - 2) % 8 == 0))
        ok = proxy_adjust_sack(options, offset, length);
    if (ok)
        return 0;

failed:
    options->failed = true;
    return 1;
}

static __noinline bool proxy_tcp_options(struct __sk_buff *skb, const struct packet *pkt,
                                         const struct ct_entry *entry, bool reply, bool acknowledged)
{
    __u32 length = pkt->tcp.header_len - sizeof(struct tcphdr);
    if (!length)
        return true;
    __u32 offset = pkt->l4_off + sizeof(struct tcphdr);
    bool syn = !!(pkt->tcp.flags & TCP_SYN);

    /* The common timestamp-only ACK has no client sequence space in its options. */
    if (!syn && length == 12) {
        __be32 prefix;
        if (bpf_skb_load_bytes(skb, offset, &prefix, sizeof(prefix)))
            return false;
        if (prefix == bpf_htonl(0x0101080a))
            return true;
    }

    struct proxy_options options = {
        .skb = skb, .csum = proxy_checksum_offset(pkt), .offset = offset, .end = offset + length,
        .start = entry->proxy_start, .added = proxy_size(pkt->wire.family),
        .syn = syn, .reply = reply, .acknowledged = acknowledged,
    };
    return bpf_loop(TCP_OPTION_BYTES, proxy_edit_options, &options, 0) >= 0 && !options.failed;
}

static __always_inline bool proxy_set_seq(struct __sk_buff *skb, const struct packet *pkt,
                                          __u32 offset, __u32 from, __u32 to)
{
    const __be32 value = bpf_htonl(to);
    return from == to || (!bpf_l4_csum_replace(skb, proxy_checksum_offset(pkt), bpf_htonl(from),
                                                value, sizeof(value)) &&
                          !bpf_skb_store_bytes(skb, pkt->l4_off + offset, &value, sizeof(value), 0));
}

__noinline bool proxy_reply(struct __sk_buff *skb, const struct packet *pkt, struct ct_entry *entry)
{
    if (!pkt || !entry || pkt->fragmented)
        return false;
    if (pkt->tcp.flags & TCP_SYN)
        return proxy_tcp_options(skb, pkt, entry, true, false);
    if (!(pkt->tcp.flags & TCP_ACK))
        return true;

    __u32 added = proxy_size(pkt->wire.family);
    __u32 start = entry->proxy_start;
    bool acknowledged = *(volatile __u32 *)&entry->proxy_acked;
    if (!acknowledged && !(pkt->tcp.flags & TCP_RST) && (__s32)(pkt->tcp.ack - start) >= (__s32)added)
        __sync_fetch_and_or(&entry->proxy_acked, 1);
    __u32 ack = proxy_client_seq(pkt->tcp.ack, start, added, acknowledged);
    return proxy_set_seq(skb, pkt, offsetof(struct tcphdr, ack_seq), pkt->tcp.ack, ack) &&
           proxy_tcp_options(skb, pkt, entry, true, acknowledged);
}

__noinline bool proxy_request(struct __sk_buff *skb, struct packet *pkt,
                              const struct ct_entry *entry, const struct flow_tuple *target)
{
    if (!pkt || !entry || !target || pkt->fragmented)
        return false;
    if (pkt->wire.proto == IPPROTO_UDP) {
        __be16 length;
        if (skb->gso_size || bpf_skb_load_bytes(skb, pkt->l4_off + offsetof(struct udphdr, len), &length, sizeof(length)) ||
            bpf_ntohs(length) != sizeof(struct ethhdr) + pkt->len - pkt->l4_off)
            return false;
        return proxy_insert(skb, pkt, &entry->client.tuple, pkt->l4_off + sizeof(struct udphdr));
    }

    if (pkt->tcp.flags & TCP_SYN) {
        /* Strip SYN data so the PROXY header precedes all application bytes. */
        return pkt->tcp.seq + 1 == entry->proxy_start && proxy_trim_tcp(skb, pkt) &&
               proxy_tcp_options(skb, pkt, entry, false, false);
    }

    __u32 added = proxy_size(pkt->wire.family);
    bool acknowledged = *(const volatile __u32 *)&entry->proxy_acked;
    if (acknowledged || pkt->tcp.seq != entry->proxy_start)
        return proxy_set_seq(skb, pkt, offsetof(struct tcphdr, seq), pkt->tcp.seq, pkt->tcp.seq + added);
    if (!(pkt->tcp.flags & TCP_ACK) || pkt->tcp.flags & TCP_RST)
        return true;

    /* Attach the prefix to the final handshake ACK and retransmissions at this position. */
    struct bpf_fib_lookup route;
    __u32 original = pkt->len;
    pkt->len += added;
    int result = lookup_route(skb, pkt, target, &route, 0);
    pkt->len = original;
    if (skb->gso_size || result == BPF_FIB_LKUP_RET_FRAG_NEEDED || original + added > 65535 ||
        (pkt->tcp.flags & TCP_URG)) {
        /* Forward only the prefix if the original segment no longer fits. TCP retries its data. */
        if (!proxy_trim_tcp(skb, pkt))
            return false;
    } else if (result != BPF_FIB_LKUP_RET_SUCCESS) {
        return false;
    }
    return proxy_insert(skb, pkt, &entry->client.tuple, pkt->l4_off + pkt->tcp.header_len);
}

#endif
