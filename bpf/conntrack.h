// SPDX-License-Identifier: GPL-2.0
#ifndef TCX_LB_CONNTRACK_H
#define TCX_LB_CONNTRACK_H

#define CT_TCP_MAX 524288
#define CT_UDP_MAX 262144
#define NAT_MAX    (CT_TCP_MAX + CT_UDP_MAX)

const volatile __u32 ct_syn_timeout = 60;
const volatile __u32 ct_tcp_timeout = 8000;
const volatile __u32 ct_udp_timeout = 60;
const volatile __u32 ct_close_timeout = 10;

#define NAT_PORT_MIN 32768
#define NAT_PORT_RETRIES 32

#define TCP_FIN 0x01
#define TCP_SYN 0x02
#define TCP_RST 0x04
#define TCP_PSH 0x08
#define TCP_ACK 0x10
#define TCP_URG 0x20

struct tcp_packet {
    __u32 seq;
    __u32 ack;
    __u8 flags;
    __u8 header_len;
};

struct flow_tuple {
    struct ip_address saddr;
    struct ip_address daddr;
    __be16 sport;
    __be16 dport;
};

struct ct_key {
    struct flow_tuple tuple;
    __u32 ifindex;
    struct ip_address reserved; /* Keep pinned auto-route keys compatible. */
    __u8 family;
    __u8 proxy_v2;
    __u8 pad[2];
};

struct nat_key {
    struct flow_tuple tuple;
    __u8 proto;
    __u8 family;
    __u8 pad[2];
};

struct ct_entry {
    __u64 state;
    struct ct_key client;
    struct nat_key reply;
    __u32 proxy_start;
    __u32 proxy_acked;
};

static __noinline void load_change(const struct ct_entry *entry, __s64 delta);

/*
 * Full tables preserve active connections. The maintenance program
 * reclaims expired tuples in bounded batches.
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, CT_TCP_MAX);
    __type(key, struct ct_key);
    __type(value, __u64);
} ct_tcp SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, CT_UDP_MAX);
    __type(key, struct ct_key);
    __type(value, __u64);
} ct_udp SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, NAT_MAX);
    __type(key, __u64);
    __type(value, struct ct_entry);
} ct_entries SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, NAT_MAX);
    __type(key, struct nat_key);
    __type(value, __u64);
} nat_reverse SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} ct_sequence SEC(".maps");

/* Stage new entries in per-CPU memory to keep the TCX call stack bounded. */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct ct_entry);
} ct_staging SEC(".maps");

enum {
    CONNECTION_CREATED = 1,
    CONNECTION_ESTABLISHED,
    CONNECTION_CLOSED,
    CONNECTION_RESET,
    CONNECTION_EXPIRED,
};

struct connection_event {
    __u64 id;
    __u32 ifindex;
    struct flow_tuple client;
    struct flow_tuple reply;
    __u8 proto;
    __u8 family;
    __u8 kind;
    __u8 proxy_v2;
};

_Static_assert(sizeof(struct connection_event) == 88, "connection event layout");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} connection_events SEC(".maps");

static __always_inline void emit_connection_event(const struct ct_entry *entry, __u64 id, __u8 kind)
{
    struct connection_event *event =
        bpf_ringbuf_reserve(&connection_events, sizeof(*event), 0);
    if (!event) {
        stat_inc(STAT_EVENT_LOST);
        return;
    }
    event->id = id;
    event->ifindex = entry->client.ifindex;
    event->client = entry->client.tuple;
    event->reply = entry->reply.tuple;
    event->proto = entry->reply.proto;
    event->family = entry->reply.family;
    event->kind = kind;
    event->proxy_v2 = entry->client.proxy_v2;
    bpf_ringbuf_submit(event, 0);
}

/* Store the deadline and TCP flags in a single atomically updated word. */
enum {
    CT_ESTABLISHED = 1,
    CT_CLIENT_FIN = 2,
    CT_BACKEND_FIN = 4,
    CT_CLOSED = CT_CLIENT_FIN | CT_BACKEND_FIN,
    CT_FLAGS = CT_ESTABLISHED | CT_CLOSED,
    CT_FLAG_BITS = 3,
};

static __always_inline void *ct_index(__u8 proto)
{
    if (proto == IPPROTO_TCP)
        return &ct_tcp;
    return &ct_udp;
}

static __always_inline __u64 ct_read(const __u64 *value)
{
    return *(const volatile __u64 *)value;
}

static __always_inline __u64 ct_time(void)
{
    return bpf_ktime_get_ns() / 1000000000;
}

static __always_inline struct flow_tuple reverse_tuple(const struct flow_tuple *tuple)
{
    return (struct flow_tuple){
        .saddr = tuple->daddr,
        .daddr = tuple->saddr,
        .sport = tuple->dport,
        .dport = tuple->sport,
    };
}

static __always_inline __u64 ct_state(__u64 now, __u8 proto, __u8 tcp_flags,
                                        bool reply, __u64 prior_flags)
{
    __u64 flags = prior_flags;
    __u64 timeout = ct_udp_timeout;
    if (proto == IPPROTO_TCP) {
        if (!(tcp_flags & TCP_SYN))
            flags |= CT_ESTABLISHED;
        if (tcp_flags & TCP_RST)
            flags |= CT_CLOSED;
        if (tcp_flags & TCP_FIN)
            flags |= reply ? CT_BACKEND_FIN : CT_CLIENT_FIN;

        if ((flags & CT_CLOSED) == CT_CLOSED)
            timeout = ct_close_timeout;
        else
            timeout = flags & CT_ESTABLISHED ? ct_tcp_timeout : ct_syn_timeout;
    }
    return ((now + timeout) << CT_FLAG_BITS) | flags;
}

__noinline bool ct_touch(struct ct_entry *entry, __u64 id, __u64 now,
                         __u8 tcp_flags, bool reply)
{
    if (!entry)
        return false;

    const bool new_syn = !reply && (tcp_flags & (TCP_SYN | TCP_ACK)) == TCP_SYN;
    __u64 state = ct_read(&entry->state);

#pragma clang loop unroll(disable)
    for (int attempt = 0; attempt < 4; attempt++) {
        __u64 deadline = state >> CT_FLAG_BITS;
        __u64 flags = state & CT_FLAGS;
        __u64 next = 0;
        if (deadline > now) {
            if ((flags & CT_CLOSED) == CT_CLOSED)
                return !new_syn;
            next = ct_state(now, entry->reply.proto, tcp_flags, reply, flags);
        }
        if (next == state)
            return next != 0;
        __u64 previous = __sync_val_compare_and_swap(&entry->state, state, next);
        if (previous == state) {
            if ((!next || (next & CT_CLOSED) == CT_CLOSED) && (state & CT_CLOSED) != CT_CLOSED)
                load_change(entry, -1);
            if (!next)
                emit_connection_event(entry, id, CONNECTION_EXPIRED);
            else if ((next & CT_CLOSED) == CT_CLOSED)
                emit_connection_event(entry, id, tcp_flags & TCP_RST ? CONNECTION_RESET : CONNECTION_CLOSED);
            else if ((next & CT_ESTABLISHED) && !(state & CT_ESTABLISHED))
                emit_connection_event(entry, id, CONNECTION_ESTABLISHED);
            return next != 0;
        }
        state = previous;
    }

    return (state >> CT_FLAG_BITS) > now &&
           (!new_syn || (state & CT_CLOSED) != CT_CLOSED);
}

static __always_inline bool ct_can_reuse(__u64 id, __u64 now)
{
    struct ct_entry *entry = bpf_map_lookup_elem(&ct_entries, &id);
    if (!entry)
        return true;
    __u64 state = ct_read(&entry->state);
    if (!state)
        return true;
    if ((state >> CT_FLAG_BITS) > now || __sync_val_compare_and_swap(&entry->state, state, 0) != state)
        return false;
    if ((state & CT_CLOSED) != CT_CLOSED)
        load_change(entry, -1);
    emit_connection_event(entry, id, CONNECTION_EXPIRED);
    return true;
}

/*
 * Mark the slot as retiring only if it still belongs to this flow.
 * This prevents another flow from claiming the slot before deletion.
 */
#define CT_RETIRING (~0ULL)

static __always_inline void ct_release(void *map, const void *key, __u64 id)
{
    __u64 *slot = bpf_map_lookup_elem(map, key);
    if (slot && __sync_val_compare_and_swap(slot, id, CT_RETIRING) == id)
        bpf_map_delete_elem(map, key);
}

/* Reserve the translated tuple across ingress interfaces. */
__noinline bool claim_reply(const struct nat_key *reply, __u64 id, __u64 now)
{
    if (!reply)
        return false;

    __u64 *slot = bpf_map_lookup_elem(&nat_reverse, reply);
    if (!slot)
        return bpf_map_update_elem(&nat_reverse, reply, &id, BPF_NOEXIST) == 0;
    __u64 owner = ct_read(slot);
    if (owner == id)
        return true;
    return owner != CT_RETIRING && ct_can_reuse(owner, now) && __sync_val_compare_and_swap(slot, owner, id) == owner;
}

static __always_inline __u64 ct_lookup_id(void *index, const void *key)
{
    __u64 *slot = bpf_map_lookup_elem(index, key);
    return slot ? ct_read(slot) : 0;
}

static __always_inline bool ct_publish(void *index, const struct ct_key *key,
                                        __u64 previous, __u64 id)
{
    __u64 *slot = bpf_map_lookup_elem(index, key);
    if (!slot)
        return bpf_map_update_elem(index, key, &id, BPF_NOEXIST) == 0;
    return previous && previous != CT_RETIRING && __sync_val_compare_and_swap(slot, previous, id) == previous;
}

struct ct_port_search {
    struct nat_key *reply;
    __u64 id;
    __u64 now;
    __u32 start;
    bool claimed;
};

static long ct_try_port(__u32 attempt, void *context)
{
    struct ct_port_search *search = context;
    __u16 port = NAT_PORT_MIN + ((search->start + attempt) % NAT_PORT_MIN);
    search->reply->tuple.dport = bpf_htons(port);
    search->claimed = claim_reply(search->reply, search->id, search->now);
    return search->claimed;
}

/*
 * A new TCP initial sequence number can supersede an open PROXY mapping.
 * Retire the old mapping only after publishing its replacement.
 */
static __noinline void ct_supersede(__u64 id)
{
    struct ct_entry *old = bpf_map_lookup_elem(&ct_entries, &id);
    if (!old)
        return;
    __u64 state = __sync_lock_test_and_set(&old->state, 0);
    if (!state)
        return;
    if ((state & CT_CLOSED) != CT_CLOSED)
        load_change(old, -1);
    emit_connection_event(old, id, CONNECTION_EXPIRED);
}

static __always_inline struct ct_entry *ct_create(const struct ct_key *key, struct nat_key *reply,
                                                  __u64 previous, __u64 now, const struct tcp_packet *tcp)
{
    const __u32 zero = 0;
    __u64 *sequence = bpf_map_lookup_elem(&ct_sequence, &zero);
    if (!sequence)
        return NULL;

    __u64 id = __sync_add_and_fetch(sequence, 1);
    struct ct_entry *initial = bpf_map_lookup_elem(&ct_staging, &zero);
    if (!initial)
        return NULL;
    initial->state = ct_state(now, reply->proto, tcp->flags, false, 0);
    initial->client = *key;
    initial->reply = *reply;
    initial->proxy_start = key->proxy_v2 && reply->proto == IPPROTO_TCP ? tcp->seq + 1 : 0;
    initial->proxy_acked = 0;
    if (bpf_map_update_elem(&ct_entries, &id, initial, BPF_NOEXIST))
        return NULL;

    /* Try the original source port before starting a randomized search. */
    const bool preferred = bpf_ntohs(key->tuple.sport) >= NAT_PORT_MIN;
    reply->tuple.dport = key->tuple.sport;
    if (!preferred || !claim_reply(reply, id, now)) {
        struct ct_port_search search = {
            .reply = reply, .id = id, .now = now, .start = bpf_get_prandom_u32(),
        };
        if (bpf_loop(NAT_PORT_RETRIES - preferred, ct_try_port, &search, 0) < 0 || !search.claimed) {
            stat_inc(STAT_NAT_PORT_FAIL);
            goto failed;
        }
    }
    struct ct_entry *entry = bpf_map_lookup_elem(&ct_entries, &id);
    if (entry) {
        entry->reply = *reply;
        if (ct_publish(ct_index(reply->proto), key, previous, id)) {
            if (previous && key->proxy_v2 && reply->proto == IPPROTO_TCP)
                ct_supersede(previous);
            if ((initial->state & CT_CLOSED) != CT_CLOSED)
                load_change(entry, 1);
            emit_connection_event(entry, id, CONNECTION_CREATED);
            return entry;
        }
    }

    ct_release(&nat_reverse, reply, id);
failed:
    bpf_map_delete_elem(&ct_entries, &id);
    return NULL;
}

#endif
