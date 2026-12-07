// SPDX-License-Identifier: GPL-2.0
/*
 * The igb driver with bugs. It works until it sends a ping in a frame of
 * BUG_LEN + n bytes, which triggers bug n. All bugs except ONCE come back after
 * a restart of the driver. An update to the igb driver fixes them.
 */
#define driver igb_driver
#include "bpf_nic/progs/igb.bpf.c"
#undef driver

#define BUG_LEN	1200

/* bpf_nic.sh has the same numbers */
enum {
	NONE, NULL_PTR, OVERRUN, FREE_RING, SPIN, HUGE_BOUND, WAIT, THROW,
	LOST_TX, ONCE, JUNK_RX, JUNK_DONE, WILD_REG, WILD_DMA, NEVER_IDLE,
	JUNK_LEND, WAIT_BUSY, EARLY_POST, NR_BUGS
};

void bpf_throw(u64 cookie) __ksym;

static u32 bug;

/*
 * Returns a random number, as if it came from a bad descriptor. The kernel
 * ignores most bad numbers. So count each one in rx_missed_errors, where
 * bpf_nic.sh can see that the bug has run.
 */
static u32 junk(struct bpf_nic *nic)
{
	bpf_nic_rx_missed(nic, 1);
	return bpf_get_prandom_u32();
}

SEC("struct_ops")
int BPF_PROG(buggy_xmit, struct bpf_nic *nic, struct bpf_nic_tx *tx)
{
	if (bug == NONE && !tx->l4_offset && tx->len - BUG_LEN < NR_BUGS)
		bug = tx->len - BUG_LEN;

	if (bug == OVERRUN)	/* Into the hole after the pages of the ring */
		queues[tx->queue].tx_next =
			ALIGN(IGB_TX_RING, PAGE_SIZE / sizeof(struct igb_desc));
	return ____igb_xmit(ctx, nic, tx);	/* see BPF_PROG() */
}

SEC("struct_ops")
int BPF_PROG(buggy_poll, struct bpf_nic *nic, struct bpf_nic_poll *poll)
{
	struct igb_queue __arena *q = &queues[poll->queue];
	u8 __arena *buf = q->rx_bufs[0].mem;

	switch (bug) {
	case ONCE:
		bug = NR_BUGS;
		for (u32 i = 0; i < nr_queues; i++)
			queues[i].rx_ring = NULL;
		break;
	case NULL_PTR:
		q->rx_ring = NULL;
		break;
	case SPIN:
		while (READ_ONCE(bug) == SPIN)
			;
		break;
	case HUGE_BOUND:
		/* A loop of up to 2^32 trips is not cancelled. Make more. */
		for (u64 i = 0, count = junk(nic) | BIT(33); i < count; i++)
			bpf_nic_write32(nic, E1000_EIMS, 0);
		break;
	case THROW:
		bpf_throw(-EIO);
		break;
	case LOST_TX:
		igb_clean_rx(nic, poll);
		return 0;
	case JUNK_RX:
		bpf_nic_rx(poll, buf + junk(nic), junk(nic) % 4096, 0, 0);
		break;
	case JUNK_DONE:
		bpf_nic_tx_done(poll, junk(nic));
		break;
	case WILD_REG:
		/* Past the end of the BAR */
		bpf_nic_write32(nic, junk(nic) | BIT(20), ~0);
		break;
	case WILD_DMA:
		/* Without the IOMMU this is memory of the kernel on x86 */
		for (u32 i = 0; i < IGB_RX_RING; i++)
			q->rx_ring[i].lo = junk(nic) % BIT(26);
		break;
	case NEVER_IDLE:
		for (u32 i = 0; i < poll->budget; i++)
			bpf_nic_rx(poll, buf, 0, 0, BPF_NIC_RX_ERROR);
		break;
	case JUNK_LEND:
		/* Buffers, rings, and the holes between them */
		bpf_nic_rx(poll, buf + junk(nic) % BIT(24), junk(nic) % 4096, 0,
			   BPF_NIC_RX_LEND);
		break;
	case WAIT_BUSY:
		/*
		 * An endless loop: the stack gets the frame after poll() has
		 * returned, so the buffer is busy until then.
		 */
		bpf_nic_rx(poll, buf, BUG_LEN, 0, BPF_NIC_RX_LEND);
		while (bpf_nic_rx_busy(poll, buf, IGB_RX_BUF))
			;
		break;
	case EARLY_POST:
		/* A buffer that is its own spare is posted while it is lent */
		for (u32 i = 0; i < IGB_RX_RING; i++)
			q->rx_bufs[i].spare = q->rx_bufs[i].mem;
		junk(nic);
		break;
	}
	return ____igb_poll(ctx, nic, poll);
}

SEC("struct_ops.s")
int BPF_PROG(buggy_service, struct bpf_nic *nic)
{
	while (READ_ONCE(bug) == WAIT)
		bpf_nic_sleep(nic, 1000);

	if (bug == FREE_RING)
		for (u32 i = 0; i < nr_queues; i++)
			bpf_arena_free_pages(&arena, queues[i].rx_ring, 1);
	return ____igb_service(ctx, nic);
}

SEC(".struct_ops.link")
struct bpf_nic_ops driver = {
	.probe		= (void *)igb_probe,
	.remove		= (void *)igb_remove,
	.open		= (void *)igb_open,
	.close		= (void *)igb_close,
	.configure	= (void *)igb_configure,
	.service	= (void *)buggy_service,
	.xmit		= (void *)buggy_xmit,
	.tx_flush	= (void *)igb_tx_flush,
	.poll		= (void *)buggy_poll,
	.irq_enable	= (void *)igb_irq_enable,
};
