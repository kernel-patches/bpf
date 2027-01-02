// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

int frags_shrunk;

SEC("xdp.frags")
int xdp_shrink(struct xdp_md *ctx)
{
	void *data_end = (void *)(long)ctx->data_end;
	void *data = (void *)(long)ctx->data;
	bool had_frags;

	/* the linear part is all of the buff unless it has frags */
	had_frags = bpf_xdp_get_buff_len(ctx) > data_end - data;

	/*
	 * Shrinking by more than the last frag holds releases that frag as a
	 * whole, as the memory type of the rxq info says: MEM_TYPE_PAGE_POOL
	 * for an skb that generic XDP or veth copied into page_pool memory,
	 * MEM_TYPE_PAGE_SHARED for the frame that veth_tx bounces to PEER.
	 */
	if (bpf_xdp_adjust_tail(ctx, -3000))
		return XDP_PASS;

	if (had_frags)
		__sync_fetch_and_add(&frags_shrunk, 1);
	return XDP_PASS;
}

SEC("xdp.frags")
int xdp_tx(struct xdp_md *ctx)
{
	/*
	 * Bounce the frame back. On veth this turns the buff into an
	 * xdp_frame, which must not take over the page_pool mem type the
	 * buff ran with.
	 */
	return XDP_TX;
}

char _license[] SEC("license") = "GPL";
