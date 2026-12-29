// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define TEST_PROTO 0x88b5
#define MARK_PROTO 0x88b6

__u32 verdict[4];
__u64 hits[4];
__u32 order[4];
__u32 seq;
__u64 passed[2];
__u64 marks;
__u64 next_hits;
__u32 frags_len;
__u8 frags_last;
__u32 redirect_ifindex;
__u32 out_ifindex;

struct {
	__uint(type, BPF_MAP_TYPE_DEVMAP);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} empty_devmap SEC(".maps");

static __always_inline int is_test(struct xdp_md *ctx)
{
	void *data_end = (void *)(long)ctx->data_end;
	struct ethhdr *eth = (void *)(long)ctx->data;

	return (void *)(eth + 1) <= data_end &&
	       eth->h_proto == bpf_htons(TEST_PROTO);
}

static __always_inline int run(struct xdp_md *ctx, int idx)
{
	__u32 ret;

	if (!is_test(ctx))
		return XDP_PASS;
	ret = verdict[idx];
	order[idx] = ++seq;
	__sync_fetch_and_add(&hits[idx], 1);
	return ret;
}

SEC("xdp")
int xdp_a(struct xdp_md *ctx)
{
	return run(ctx, 0);
}

SEC("xdp")
int xdp_b(struct xdp_md *ctx)
{
	return run(ctx, 1);
}

SEC("xdp")
int xdp_c(struct xdp_md *ctx)
{
	return run(ctx, 2);
}

SEC("xdp")
int xdp_legacy(struct xdp_md *ctx)
{
	return run(ctx, 3);
}

SEC("xdp.frags")
int xdp_frags_a(struct xdp_md *ctx)
{
	return run(ctx, 0);
}

SEC("xdp.frags")
int xdp_frags_b(struct xdp_md *ctx)
{
	__u32 len = bpf_xdp_get_buff_len(ctx);
	__u8 last = 0;

	if (is_test(ctx) && len &&
	    !bpf_xdp_load_bytes(ctx, len - 1, &last, 1)) {
		frags_len = len;
		frags_last = last;
	}
	return run(ctx, 1);
}

SEC("xdp")
int xdp_redirect(struct xdp_md *ctx)
{
	return bpf_redirect(redirect_ifindex, 0);
}

SEC("xdp")
int xdp_redirect_next(struct xdp_md *ctx)
{
	if (is_test(ctx))
		__sync_fetch_and_add(&next_hits, 1);
	return bpf_redirect_map(&empty_devmap, 0, XDP_NEXT);
}

SEC("tcx/ingress")
int tc_count(struct __sk_buff *skb)
{
	if (skb->protocol == bpf_htons(TEST_PROTO))
		__sync_fetch_and_add(&passed[skb->ifindex == out_ifindex], 1);
	else if (skb->protocol == bpf_htons(MARK_PROTO))
		__sync_fetch_and_add(&marks, 1);
	return TCX_PASS;
}

char _license[] SEC("license") = "GPL";
