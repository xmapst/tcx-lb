// SPDX-License-Identifier: GPL-2.0
#include <stdbool.h>
#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define AF_INET 2
#define AF_INET6 10

struct ip_address {
    __be32 words[4];
};

const volatile __u32 ingress_ifindex;

/*
 * Keep the main packet processing stages as global BPF subprograms. The
 * verifier checks each one once, independently of the caller's branches.
 * Their typed memory arguments can be nullable during verification.
 */
#include "stats.h"
#include "conntrack.h"
#include "packet.h"
#include "backend.h"
#include "whitelist.h"
#include "gc.h"
#include "slow.h"
#include "nat.h"
#include "fragment.h"
#include "icmp.h"
#include "proxy.h"

static __noinline struct ct_entry *track_reply(const struct packet *pkt, __u64 now)
{
    __u64 *slot = bpf_map_lookup_elem(&nat_reverse, &pkt->wire);
    if (!slot)
        return NULL;

    __u64 id = ct_read(slot);
    struct ct_entry *entry = bpf_map_lookup_elem(&ct_entries, &id);
    if (!entry || entry->client.ifindex != ingress_ifindex ||
        !ip_unspecified(&entry->client.reserved) ||
        ct_lookup_id(ct_index(pkt->wire.proto), &entry->client) != id)
        return NULL;

    struct listener_service *service = lookup_listener(&entry->client.tuple.daddr,
        entry->client.tuple.dport, pkt->wire.proto, pkt->wire.family);
    if (!service || service->proxy_v2 != entry->client.proxy_v2 ||
        !ct_touch(entry, id, now, pkt->tcp.flags, true))
        return NULL;

    return entry;
}

static __noinline int translate_reply(struct __sk_buff *skb, const struct packet *pkt, __u64 now)
{
    struct ct_entry *entry = track_reply(pkt, now);
    if (!entry)
        return TCX_NEXT;
    if (pkt->ttl <= 1)
        return time_exceeded(skb, pkt);
    if (pkt->fragmented && !remember_fragment(skb, pkt, entry, true)) {
        stat_inc(STAT_FRAGMENT_FAIL);
        return count_traffic(skb, TC_ACT_SHOT, pkt->received);
    }
    if (entry->client.proxy_v2 && pkt->wire.proto == IPPROTO_TCP && !proxy_reply(skb, pkt, entry))
        return count_traffic(skb, TC_ACT_SHOT, pkt->received);

    struct flow_tuple target = reverse_tuple(&entry->client.tuple);
    stat_inc(STAT_CT_OK);
    return forward_packet(skb, pkt, &target);
}

static __noinline struct ct_entry *track_request(struct __sk_buff *skb, const struct packet *pkt,
                                                 struct listener_service *service, __u64 now)
{
    void *index = ct_index(pkt->wire.proto);
    struct ct_key key = {
        .tuple = pkt->wire.tuple,
        .ifindex = ingress_ifindex,
        .family = pkt->wire.family,
        .proxy_v2 = service->proxy_v2,
    };
    __u64 id = ct_lookup_id(index, &key);
    struct ct_entry *entry = id ? bpf_map_lookup_elem(&ct_entries, &id) : NULL;
    const bool proxy_tcp = key.proxy_v2 && pkt->wire.proto == IPPROTO_TCP;
    const bool initial_syn = (pkt->tcp.flags & (TCP_SYN | TCP_ACK | TCP_RST)) == TCP_SYN;
    if ((proxy_tcp && initial_syn && entry && entry->proxy_start != pkt->tcp.seq + 1) ||
        !entry || !ct_touch(entry, id, now, pkt->tcp.flags, false)) {
        if (proxy_tcp && !initial_syn)
            goto ct_failed;
        const struct backend_entry *backend = select_backend(pkt, service);
        if (!backend) {
            stat_inc(STAT_NO_BACKEND);
            return NULL;
        }

        struct nat_key reply = {
            .tuple = {
                .saddr = backend->ip,
                .sport = backend->port,
            },
            .proto = pkt->wire.proto,
            .family = pkt->wire.family,
        };
        if (!resolve_egress(skb, pkt, &reply.tuple)) {
            stat_inc(STAT_ROUTE_FAIL);
            return NULL;
        }
        entry = ct_create(&key, &reply, id, now, &pkt->tcp);
        if (entry)
            return entry;

        /* A concurrent packet may already have installed a mapping. */
        id = ct_lookup_id(index, &key);
        entry = id ? bpf_map_lookup_elem(&ct_entries, &id) : NULL;
        if (!entry || !ct_touch(entry, id, now, pkt->tcp.flags, false))
            goto ct_failed;
    }

    if (claim_reply(&entry->reply, id, now))
        return entry;

ct_failed:
    stat_inc(STAT_CT_FAIL);
    return NULL;
}

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct packet);
} packet_scratch SEC(".maps");

static __always_inline struct packet *read_packet(struct __sk_buff *skb)
{
    __u32 zero = 0;
    struct packet *pkt = bpf_map_lookup_elem(&packet_scratch, &zero);
    if (!pkt)
        return NULL;
    *pkt = (struct packet){};
    return parse_packet(skb, pkt) ? pkt : NULL;
}

__noinline int check_udp_mtu(struct __sk_buff *skb, struct packet *pkt, const struct flow_tuple *target)
{
    if (!pkt || !target)
        return TC_ACT_SHOT;
    // Quote the original UDP datagram, before insertion of the PROXY header.
    if (pkt->wire.proto == IPPROTO_UDP &&
        (pkt->wire.family == AF_INET6 || pkt->df)) {
        struct bpf_fib_lookup route;
        __u32 added = proxy_size(pkt->wire.family);
        pkt->len += added;
        int result = lookup_route(skb, pkt, target, &route, 0);
        pkt->len -= added;
        if (result == BPF_FIB_LKUP_RET_FRAG_NEEDED && route.mtu_result > added)
            return too_large(skb, pkt, route.mtu_result - added);
    }
    return TCX_NEXT;
}

SEC("tcx/ingress")
int xvs_ingress(struct __sk_buff *skb)
{
    struct packet *pkt = read_packet(skb);
    if (!pkt) {
        stat_inc(STAT_PASS);
        return TCX_NEXT;
    }

    if (pkt->tail)
        return forward_tail(skb, pkt);
    if (pkt->wire.proto == IPPROTO_ICMP || pkt->wire.proto == IPPROTO_ICMPV6)
        return icmp_error(skb, pkt, true);
    __u64 now = ct_time();
    /* Every reverse tuple targets a port in the SNAT allocation range. */
    if (bpf_ntohs(pkt->wire.tuple.dport) >= NAT_PORT_MIN) {
        int reply_action = translate_reply(skb, pkt, now);
        if (reply_action != TCX_NEXT)
            return reply_action;
    }

    struct listener_service *service = lookup_listener(&pkt->wire.tuple.daddr, pkt->wire.tuple.dport, pkt->wire.proto, pkt->wire.family);
    if (!service) {
        stat_inc(STAT_NO_LISTENER);
        return TCX_NEXT;
    }

    if (!source_allowed(pkt, service->whitelist)) {
        __u32 zero = 0;
        struct traffic_counters *counters = bpf_map_lookup_elem(&traffic_stats, &zero);
        if (counters)
            counters->whitelist_drops++;
        return count_traffic(skb, TC_ACT_SHOT, pkt->received);
    }

    if (pkt->ttl <= 1)
        return time_exceeded(skb, pkt);
    if (pkt->fragmented && service->proxy_v2) {
        stat_inc(STAT_FRAGMENT_FAIL);
        return count_traffic(skb, TC_ACT_SHOT, pkt->received);
    }
    struct ct_entry *entry = track_request(skb, pkt, service, now);
    if (!entry)
        return count_traffic(skb, TC_ACT_SHOT, pkt->received);

    struct flow_tuple target = reverse_tuple(&entry->reply.tuple);
    if (pkt->fragmented && !remember_fragment(skb, pkt, entry, false)) {
        stat_inc(STAT_FRAGMENT_FAIL);
        return count_traffic(skb, TC_ACT_SHOT, pkt->received);
    }
    if (entry->client.proxy_v2 && check_udp_mtu(skb, pkt, &target) != TCX_NEXT)
        return TC_ACT_SHOT;
    if (entry->client.proxy_v2 && !proxy_request(skb, pkt, entry, &target))
        return count_traffic(skb, TC_ACT_SHOT, pkt->received);
    stat_inc(STAT_CT_OK);
    return forward_packet(skb, pkt, &target);
}

SEC("tcx/ingress")
int xvs_reply(struct __sk_buff *skb)
{
    struct packet *pkt = read_packet(skb);
    if (!pkt)
        return TCX_NEXT;
    if (pkt->tail)
        return forward_tail(skb, pkt);
    if (pkt->wire.proto == IPPROTO_ICMP || pkt->wire.proto == IPPROTO_ICMPV6)
        return icmp_error(skb, pkt, false);
    if (bpf_ntohs(pkt->wire.tuple.dport) < NAT_PORT_MIN)
        return TCX_NEXT;

    return translate_reply(skb, pkt, ct_time());
}

char _license[] SEC("license") = "GPL";
