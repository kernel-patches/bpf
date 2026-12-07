// SPDX-License-Identifier: GPL-2.0
/*
 * The data path. Send a frame:
 *
 *   kernel (C)                  driver (BPF)                 card
 *
 *   bpf_nic_xmit()
 *     check, keep the skb
 *     ops->xmit() ------------> choose a buffer in the arena
 *     copy the skb <----------- bpf_nic_tx_copy()
 *                               write descriptors
 *     ops->tx_flush() --------> write the doorbell --------> read by DMA, send
 *                                                            write completion
 *   NAPI <-------------------------------------------------- MSI-X interrupt
 *     ops->poll() ------------> read the completion
 *     count frames <----------- bpf_nic_tx_done()
 *     free the skbs
 *
 * Receive a frame:
 *                                                            write by DMA
 *   NAPI <-------------------------------------------------- MSI-X interrupt
 *     ops->poll() ------------> read the completion
 *     lend or copy <----------- bpf_nic_rx()
 *                               post a buffer -------------> use it for DMA
 *     bpf_nic_receive(), GRO
 *
 * One ops->poll() does both. After NAPI is complete, ops->irq_enable() runs.
 *
 * A buggy driver or its device can write to the arena at any time. The stack
 * trusts skb_shared_info and the headers that it has pulled, so these are never
 * in the arena. Only the frags of a lent frame point there.
 */
#include <linux/if_vlan.h>
#include <net/tcp.h>

#include "nic.h"

#define BPF_NIC_BUSY_ROUNDS	1024
#define BPF_NIC_POLL_PAGES	1024
#define BPF_NIC_RX_HEAD		128

static u32 bpf_nic_max_frame(const struct net_device *dev)
{
	return ETH_HLEN + 2 * VLAN_HLEN + READ_ONCE(dev->mtu);
}

/* Returns the protocol if the IP header spans @l3 to @l4 and is sound, or 0 */
static u8 bpf_nic_l4_proto(const struct sk_buff *skb, int l3, int l4)
{
	const struct ipv6hdr *ip6 = (void *)skb->data + l3;
	const struct iphdr *ip = (void *)skb->data + l3;
	__be16 type = *(__be16 *)(skb->data + l3 - ETH_TLEN);

	if (type == htons(ETH_P_IP) && ip->version == 4 &&
	    l4 - l3 == ip->ihl * 4 && !ip_is_fragment(ip) &&
	    l3 + ntohs(ip->tot_len) == skb->len)
		return ip->protocol;
	if (type == htons(ETH_P_IPV6) && ip6->version == 6 &&
	    l4 - l3 == sizeof(*ip6) && l4 + ntohs(ip6->payload_len) == skb->len)
		return ip6->nexthdr;
	return 0;
}

/*
 * Fill in the offloads of @tx. Returns false if the device cannot do them.
 *
 * A device parses the headers itself, and may stop the queue if they do not
 * match the descriptor. A sender of bad headers must not cause a reset.
 */
static bool bpf_nic_tx_offload(const struct sk_buff *skb, struct bpf_nic_tx *tx)
{
	int l3 = ETH_HLEN, l4 = skb_checksum_start_offset(skb);
	u32 mss = skb_shinfo(skb)->gso_size, hdr_len = 0;
	const struct tcphdr *th = (void *)skb->data + l4;

	if (skb->ip_summed != CHECKSUM_PARTIAL || l4 < l3 ||
	    l4 + skb->csum_offset + sizeof(__sum16) > skb_headlen(skb))
		return false;
	if (eth_type_vlan(skb_eth_hdr(skb)->h_proto))
		l3 += VLAN_HLEN;
	if (l4 < l3 + sizeof(struct iphdr))
		return false;

	switch (bpf_nic_l4_proto(skb, l3, l4)) {
	case IPPROTO_UDP:
		if (skb->csum_offset != offsetof(struct udphdr, check) || mss)
			return false;
		break;
	case IPPROTO_TCP:
		if (skb->csum_offset != offsetof(struct tcphdr, check))
			return false;
		hdr_len = l4 + __tcp_hdrlen(th);
		if (hdr_len < l4 + sizeof(*th) || hdr_len + mss > skb->len)
			return false;
		break;
	default:
		return false;
	}

	if (mss) {
		if (mss < TCP_MIN_MSS ||
		    hdr_len - l3 + mss > READ_ONCE(skb->dev->mtu))
			return false;
		tx->hdr_len = hdr_len;
		tx->mss = mss;
	}
	tx->l3_offset = l3;
	tx->l4_offset = l4;
	tx->csum_offset = skb->csum_offset;
	return true;
}

netdev_features_t bpf_nic_features_check(struct sk_buff *skb,
					 struct net_device *dev,
					 netdev_features_t features)
{
	struct bpf_nic_tx tx;

	if (skb_is_gso(skb) && !bpf_nic_tx_offload(skb, &tx))
		features &= ~NETIF_F_GSO_MASK;
	return vlan_features_check(skb, features);
}

/* Returns false if the frame cannot be sent */
static bool bpf_nic_tx_prepare(struct sk_buff *skb, struct bpf_nic_tx *tx)
{
	if (skb_is_gso(skb))
		return bpf_nic_tx_offload(skb, tx);
	if (skb->len > bpf_nic_max_frame(skb->dev))
		return false;
	if (skb->ip_summed == CHECKSUM_PARTIAL && !bpf_nic_tx_offload(skb, tx))
		return !skb_checksum_help(skb);
	return true;
}

static bool bpf_nic_tx_full(const struct bpf_nic_queue *q)
{
	return q->tx_head - q->tx_tail >= BPF_NIC_TX_FRAMES ||
	       q->tx_bytes >= BPF_NIC_TX_BYTES;
}

netdev_tx_t bpf_nic_xmit(struct sk_buff *skb, struct net_device *dev)
{
	struct netdev_queue *txq = skb_get_tx_queue(dev, skb);
	struct bpf_nic *nic = netdev_priv(dev);
	struct bpf_nic_tx tx = {
		.queue = skb_get_queue_mapping(skb),
		.len = max(skb->len, ETH_ZLEN),
		.skb = skb,
	};
	struct bpf_nic_queue *q;
	bool flush = true;

	/*
	 * A full queue is stopped. Check again, because one more frame could
	 * overwrite an entry of tx_skbs[].
	 */
	q = &nic->queues[tx.queue];
	if (unlikely(READ_ONCE(nic->failed) || bpf_nic_tx_full(q) ||
		     !bpf_nic_tx_prepare(skb, &tx))) {
		dev_dstats_tx_dropped(dev);
		dev_kfree_skb_any(skb);
		goto out;
	}

	q->tx_skbs[q->tx_head++ % BPF_NIC_TX_FRAMES] = skb;
	q->tx_bytes += skb->len;
	if (bpf_nic_tx_full(q))
		netif_tx_stop_queue(txq);
	flush = __netdev_tx_sent_queue(txq, skb->len, netdev_xmit_more());

	skb_tx_timestamp(skb);
	bpf_nic_result(nic, "xmit", nic->ops->xmit(nic, &tx));
out:
	if (flush && !READ_ONCE(nic->failed))
		bpf_nic_result(nic, "tx_flush",
			       nic->ops->tx_flush(nic, tx.queue));
	return NETDEV_TX_OK;
}

static void bpf_nic_tx_complete(struct bpf_nic_queue *q, int budget)
{
	struct net_device *dev = q->nic->dev;
	struct netdev_queue *txq;
	u32 i, frames, bytes = 0;
	struct sk_buff *skb;

	/*
	 * A buggy driver can report a frame as sent while xmit() still copies
	 * it. The lock makes sure that its skb is not freed before that ends.
	 */
	txq = netdev_get_tx_queue(dev, q->index);
	__netif_tx_lock(txq, smp_processor_id());

	frames = min(q->tx_done, q->tx_head - q->tx_tail);
	for (i = 0; i < frames; i++) {
		skb = q->tx_skbs[q->tx_tail++ % BPF_NIC_TX_FRAMES];
		bytes += skb->len;
		dev_dstats_tx_add(dev, skb->len);
		napi_consume_skb(skb, budget);
	}
	q->tx_bytes -= bytes;
	netdev_tx_completed_queue(txq, frames, bytes);
	if (netif_tx_queue_stopped(txq) && !bpf_nic_tx_full(q))
		netif_tx_wake_queue(txq);

	__netif_tx_unlock(txq);
}

/* The queue and its NAPI are stopped */
void bpf_nic_tx_purge(struct bpf_nic_queue *q)
{
	while (q->tx_tail != q->tx_head)
		kfree_skb(q->tx_skbs[q->tx_tail++ % BPF_NIC_TX_FRAMES]);
	q->tx_bytes = 0;
	netdev_tx_reset_subqueue(q->nic->dev, q->index);
}

/*
 * Make the skb of a lent frame. The headers are copied. The payload stays in
 * the arena, and each frag holds a reference to its page:
 *
 *   skb      head             frags[0]          frags[1]
 *              ^                 |                 |
 *              | copy            v                 v
 *   arena  [ headers | payload ........... ][ payload ... ]
 *          |<------------ page ----------->||<-- next page -->|
 */
static struct sk_buff *bpf_nic_rx_frags(struct bpf_nic_queue *q,
					const struct bpf_nic_frame *f)
{
	struct sk_buff *skb = napi_get_frags(&q->napi);
	u32 i = 0, size, offset = offset_in_page(f->data);
	struct page *page = f->page;

	if (!skb) {
		put_page(page);
		return NULL;
	}

	memcpy(skb->data, page_address(page) + offset, BPF_NIC_RX_HEAD);

	/*
	 * Do not parse the headers of every frame. If GRO has merged the last
	 * frame, this is its skb again, with its hash. The same hash means the
	 * same flow, where the headers seldom change their length. If they get
	 * longer, the stack pulls the rest.
	 */
	if (!f->hash || skb_get_hash_raw(skb) != f->hash)
		q->rx_headlen = eth_get_headlen(skb->dev, skb->data,
						BPF_NIC_RX_HEAD);

	/* napi_reuse_skb() leaves these as they were */
	skb_clear_hash(skb);
	skb->csum_level = 0;

	/* With payload in the head GRO would chain skbs, not merge frags */
	__skb_put(skb, q->rx_headlen);

	/* The driver can write to the frags, so do not decrypt in them */
	skb_shinfo(skb)->flags |= SKBFL_SHARED_FRAG;

	/*
	 * The truesize of a frag is its size, not that of its page: a slow
	 * reader makes the driver copy frames, not allocate pages.
	 *
	 * TCP derives its window from truesize, and the window must have room
	 * for copies too. If GRO merges this skb, the truesize of its head is
	 * lost. So if GRO holds any skb, add the overhead of a copy.
	 */
	if (q->napi.gro.bitmask)
		skb->truesize += SKB_HEAD_ALIGN(NET_SKB_PAD + BPF_NIC_RX_HEAD);

	for (offset += skb->len; ; offset = 0) {
		size = min(f->len - skb->len, PAGE_SIZE - offset);
		skb_add_rx_frag(skb, i++, page, offset, size, size);
		if (skb->len == f->len)
			return skb;

		page = bpf_nic_dma_page(q->nic, f->data + skb->len);
		if (!page) {
			napi_free_frags(&q->napi);
			return NULL;
		}
		get_page(page);
	}
}

static void bpf_nic_receive(struct bpf_nic_queue *q,
			    const struct bpf_nic_frame *f)
{
	struct sk_buff *skb = f->page ? bpf_nic_rx_frags(q, f) : f->skb;
	struct net_device *dev = q->napi.dev;

	if (!skb) {
		dev_dstats_rx_dropped(dev);
		return;
	}

	skb_record_rx_queue(skb, q->index);
	if ((dev->features & NETIF_F_RXCSUM) && (f->flags & BPF_NIC_RX_CSUM_OK))
		skb->ip_summed = CHECKSUM_UNNECESSARY;
	if ((dev->features & NETIF_F_RXHASH) && f->hash)
		skb_set_hash(skb, f->hash, f->flags & BPF_NIC_RX_HASH_L4 ?
			     PKT_HASH_TYPE_L4 : PKT_HASH_TYPE_L3);

	dev_dstats_rx_add(dev, f->len);
	if (f->page) {
		napi_gro_frags(&q->napi);
	} else {
		skb->protocol = eth_type_trans(skb, dev);
		napi_gro_receive(&q->napi, skb);
	}
}

int bpf_nic_napi_poll(struct napi_struct *napi, int budget)
{
	struct bpf_nic_queue *q = container_of(napi, typeof(*q), napi);
	struct bpf_nic_poll poll = {
		.queue = q->index,
		.budget = min(budget, NAPI_POLL_WEIGHT),
		.q = q,
	};
	struct bpf_nic *nic = q->nic;
	int work;

	q->rx_count = 0;
	q->rx_pages = BPF_NIC_POLL_PAGES;
	q->tx_done = 0;
	if (likely(!READ_ONCE(nic->failed)))
		bpf_nic_result(nic, "poll", nic->ops->poll(nic, &poll));

	/* The stack runs after the driver has returned, not inside a kfunc */
	if (q->tx_done)
		bpf_nic_tx_complete(q, budget);
	for (work = 0; work < q->rx_count; work++)
		bpf_nic_receive(q, &q->rx_frames[work]);

	if (work == poll.budget) {
		/*
		 * A driver may never run out of work. But CPU hotplug and the
		 * stop of a NAPI thread wait until NAPI is complete. Complete
		 * it from time to time, and at once if this CPU goes offline.
		 */
		if (++q->busy_rounds < BPF_NIC_BUSY_ROUNDS &&
		    !cpu_dying(smp_processor_id()))
			return budget;
		work--;
	}
	q->busy_rounds = 0;

	if (napi_complete_done(napi, work) && !READ_ONCE(nic->failed))
		bpf_nic_result(nic, "irq_enable",
			       nic->ops->irq_enable(nic, q->index));
	return work;
}

/* Find the first page of a frame. The frame before it often has the same. */
static struct page *bpf_nic_rx_page(struct bpf_nic_queue *q,
				    const struct bpf_nic_frame *f)
{
	if (f != q->rx_frames && f[-1].page &&
	    PFN_DOWN((long)f[-1].data) == PFN_DOWN((long)f->data))
		return f[-1].page;
	return bpf_nic_dma_page(q->nic, f->data);
}

__bpf_kfunc_start_defs();

/**
 * bpf_nic_tx_copy - copy the frame into the arena
 * @tx: the argument of xmit()
 * @buf__arena: room for @tx->len bytes
 * @aux: implicit argument
 *
 * One xmit() can copy its frame once. A second call fails, because a copy that
 * faults is slow, and an endless loop of copies would hold the CPU too long.
 *
 * Return: 0 or a negative errno.
 */
__bpf_kfunc int bpf_nic_tx_copy(struct bpf_nic_tx *tx, void *buf__arena,
				struct bpf_prog_aux *aux)
{
	struct sk_buff *skb = tx->skb;

	if (!skb || bpf_nic_arena_offset(aux, buf__arena, tx->len) < 0)
		return -EFAULT;

	tx->skb = NULL;
	memset(buf__arena + skb->len, 0, tx->len - skb->len);
	return skb_copy_bits(skb, 0, buf__arena, skb->len);
}

/**
 * bpf_nic_tx_done - report that the device has sent frames
 * @poll: the argument of poll()
 * @frames: how many. They complete in the order of xmit().
 */
__bpf_kfunc void bpf_nic_tx_done(struct bpf_nic_poll *poll, u32 frames)
{
	poll->q->tx_done += frames;
}

/**
 * bpf_nic_rx - pass a frame to the stack
 * @poll: the argument of poll()
 * @data__arena: the frame
 * @len: its length without the FCS
 * @hash: the RSS hash, or 0
 * @flags: BPF_NIC_RX_*
 *
 * With BPF_NIC_RX_LEND the kernel can lend the frame to the stack. The driver
 * must not write to the buffer or post it until bpf_nic_rx_busy() returns false
 * for all of it. Without the flag the kernel copies the frame at once.
 */
__bpf_kfunc void bpf_nic_rx(struct bpf_nic_poll *poll, void *data__arena,
			    u32 len, u32 hash, u32 flags)
{
	struct bpf_nic_queue *q = poll->q;
	u32 offset = offset_in_page(data__arena);
	struct bpf_nic_frame *f;

	if (q->rx_count == poll->budget)
		return;
	f = &q->rx_frames[q->rx_count++];
	*f = (struct bpf_nic_frame){
		.data = data__arena, .len = len, .hash = hash, .flags = flags,
	};

	/*
	 * A frame of valid length can run past the end of the arena, but not
	 * past the guard area behind it. So there is no check of its end.
	 */
	if ((flags & BPF_NIC_RX_ERROR) || len < ETH_HLEN ||
	    len > bpf_nic_max_frame(q->napi.dev))
		return;

	/*
	 * bpf_nic_rx_frags() copies the head from the first page. Lend a frame
	 * only if that page has the whole head and a byte for the first frag.
	 */
	if ((flags & BPF_NIC_RX_LEND) &&
	    min(len, PAGE_SIZE - offset) > BPF_NIC_RX_HEAD)
		f->page = bpf_nic_rx_page(q, f);
	if (f->page) {
		get_page(f->page);	/* the buffer is busy from now on */
		net_prefetch(page_address(f->page) + offset);
		return;
	}

	f->skb = napi_alloc_skb(&q->napi, len);
	if (f->skb)
		skb_put_data(f->skb, data__arena, len);
}

/**
 * bpf_nic_rx_busy - ask whether the stack still has frames that were lent
 * @poll: the argument of poll()
 * @buf__arena: a buffer that the driver has not freed
 * @size: its size
 *
 * One poll() can ask about 1024 pages. After that the answer is always true, so
 * that an endless loop stays cheap.
 *
 * Return: false if no page of the buffer is in use, and it can be posted again.
 */
__bpf_kfunc bool bpf_nic_rx_busy(struct bpf_nic_poll *poll, void *buf__arena,
				 u32 size)
{
	void *mem = PTR_ALIGN_DOWN(buf__arena, PAGE_SIZE);
	struct bpf_nic_queue *q = poll->q;
	struct page *page;

	for (; mem < buf__arena + size; mem += PAGE_SIZE, q->rx_pages--) {
		page = bpf_nic_dma_page(q->nic, mem);
		/* The arena has one reference, and the mapping has one */
		if (!q->rx_pages || !page || page_ref_count(page) != 2)
			return true;
	}
	return false;
}

__bpf_kfunc_end_defs();
