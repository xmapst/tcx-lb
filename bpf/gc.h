// SPDX-License-Identifier: GPL-2.0
#ifndef TCX_LB_GC_H
#define TCX_LB_GC_H

#define GC_BATCH_SIZE 256

struct gc_batch {
    struct __sk_buff *skb;
    __u64 now;
    __u32 reclaimed;
};

static long gc_visit(__u32 i, void *ctx)
{
    struct gc_batch *batch = ctx;
    __u64 id;
    if (bpf_skb_load_bytes(batch->skb, sizeof(struct ethhdr) + i * sizeof(id), &id, sizeof(id)))
        return 1;
    struct ct_entry *entry = bpf_map_lookup_elem(&ct_entries, &id);
    if (!entry)
        return 0;
    __u64 state = ct_read(&entry->state);
    if ((state >> CT_FLAG_BITS) > batch->now)
        return 0;
    if (state) {
        if (__sync_val_compare_and_swap(&entry->state, state, 0) != state)
            return 0;
        if ((state & CT_CLOSED) != CT_CLOSED)
            load_change(entry, -1);
        emit_connection_event(entry, id, CONNECTION_EXPIRED);
    }
    ct_release(ct_index(entry->reply.proto), &entry->client, id);
    ct_release(&nat_reverse, &entry->reply, id);
    if (bpf_map_delete_elem(&ct_entries, &id) == 0)
        batch->reclaimed++;
    return 0;
}

/*
 * The daemon passes candidate IDs via BPF_PROG_TEST_RUN. Each visit
 * rechecks expiry and index ownership before reclaiming a connection.
 */
SEC("tc")
int xvs_gc(struct __sk_buff *skb)
{
    if (skb->len <= sizeof(struct ethhdr))
        return 0;
    __u32 count = (skb->len - sizeof(struct ethhdr)) / sizeof(__u64);
    struct gc_batch batch = {.skb = skb, .now = ct_time()};
    if (count <= GC_BATCH_SIZE)
        bpf_loop(count, gc_visit, &batch, 0);
    return batch.reclaimed;
}

#endif
