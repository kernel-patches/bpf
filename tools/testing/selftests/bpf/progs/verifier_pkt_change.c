// SPDX-License-Identifier: GPL-2.0
/* Everything that can move or resize a packet makes the lengths known so far useless */
#include <stdbool.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "bpf_misc.h"
#include "bpf_kfuncs.h"

extern int bpf_xdp_pull_data(struct xdp_md *x, __u32 len) __ksym;
extern int bpf_dynptr_memset(const struct bpf_dynptr *p, __u64 offset, __u64 size, __u8 val) __ksym;

#define PKT(field) ((void *)(long)ctx->field)
#define LEN(field) (PKT(field##_end) - PKT(field))

static __always_inline int last_byte(void *p, __u64 len)
{
	__u64 ret;

	asm volatile (
	"%[p] += %[len];"
	"%[ret] = *(u8 *)(%[p] - 1);"
	: [ret]"=r"(ret), [p]"+r"(p) : [len]"r"(len));
	return ret & 1;
}

/*
 * @name reads the length again after @change.
 * @name_bad uses the old length with the new pointers.
 */
#define CHANGE(sec, type, name, data, change)				\
SEC(sec) __success							\
int name(type *ctx)							\
{									\
	__u64 len = LEN(data);						\
									\
	if (len < 1 || len > 1500)					\
		return 0;						\
	change;								\
	len = LEN(data);						\
	barrier_var(len);						\
	if (len < 1 || len > 1500)					\
		return 0;						\
	return last_byte(PKT(data), len);				\
}									\
									\
SEC(sec) __failure __msg("invalid access to packet")			\
int name##_bad(type *ctx)						\
{									\
	__u64 len = LEN(data);						\
									\
	if (len < 1 || len > 1500)					\
		return 0;						\
	change;								\
	return last_byte(PKT(data), len);				\
}

/* The calls that leave the packet alone. The old length is the new one. */
#define NO_CHANGE(sec, type, name, data, call)				\
SEC(sec) __success							\
int name(type *ctx)							\
{									\
	__u64 len = LEN(data);						\
									\
	if (len < 1 || len > 1500)					\
		return 0;						\
	call;								\
	return last_byte(PKT(data), len);				\
}

#define CHANGE_SKB(name, change) CHANGE("tc", struct __sk_buff, name, data, change)
#define CHANGE_XDP(name, change) CHANGE("xdp", struct xdp_md, name, data, change)
#define CHANGE_MSG(name, change) CHANGE("sk_msg", struct sk_msg_md, name, data, change)

char buf[8];

NO_CHANGE("tc", struct __sk_buff, skb_same, data, bpf_skb_load_bytes(ctx, 0, buf, sizeof(buf)))
NO_CHANGE("xdp", struct xdp_md, xdp_same, data, bpf_xdp_load_bytes(ctx, 0, buf, sizeof(buf)))
NO_CHANGE("sk_msg", struct sk_msg_md, msg_same, data, bpf_msg_apply_bytes(ctx, 1))
NO_CHANGE("sockops", struct bpf_sock_ops, sockops_same, skb_data, bpf_sock_ops_cb_flags_set(ctx, 0))
NO_CHANGE("lwt_seg6local", struct __sk_buff, seg6_same, data, bpf_get_prandom_u32())

CHANGE_SKB(pull_data, bpf_skb_pull_data(ctx, 0))
CHANGE_SKB(store_bytes, bpf_skb_store_bytes(ctx, 0, buf, sizeof(buf), 0))
CHANGE_SKB(l3_csum_replace, bpf_l3_csum_replace(ctx, 0, 0, 0, 2))
CHANGE_SKB(l4_csum_replace, bpf_l4_csum_replace(ctx, 0, 0, 0, 2))
CHANGE_SKB(clone_redirect, bpf_clone_redirect(ctx, 1, 0))
CHANGE_SKB(adjust_room, bpf_skb_adjust_room(ctx, 8, 0, 0))
CHANGE_SKB(change_head, bpf_skb_change_head(ctx, 14, 0))
CHANGE_SKB(change_tail, bpf_skb_change_tail(ctx, 14, 0))
CHANGE_SKB(change_proto, bpf_skb_change_proto(ctx, 0, 0))
CHANGE_SKB(vlan_push, bpf_skb_vlan_push(ctx, 0, 0))
CHANGE_SKB(vlan_pop, bpf_skb_vlan_pop(ctx))

CHANGE_XDP(adjust_head, bpf_xdp_adjust_head(ctx, 8))
CHANGE_XDP(adjust_meta, bpf_xdp_adjust_meta(ctx, -8))
CHANGE_XDP(adjust_tail, bpf_xdp_adjust_tail(ctx, -8))
CHANGE_XDP(xdp_pull_data, bpf_xdp_pull_data(ctx, 8))
/* No matter what the helper returns */
CHANGE_XDP(adjust_tail_ok, if (bpf_xdp_adjust_tail(ctx, 8)) return 0)
CHANGE_XDP(adjust_tail_failed, if (!bpf_xdp_adjust_tail(ctx, 8)) return 0)

CHANGE_MSG(msg_pull_data, bpf_msg_pull_data(ctx, 0, 1, 0))
CHANGE_MSG(msg_push_data, bpf_msg_push_data(ctx, 0, 1, 0))
CHANGE_MSG(msg_pop_data, bpf_msg_pop_data(ctx, 0, 1, 0))

CHANGE("sockops", struct bpf_sock_ops, store_hdr_opt, skb_data,
       bpf_store_hdr_opt(ctx, buf, 4, 0))

CHANGE("lwt_in", struct __sk_buff, push_encap, data,
       bpf_lwt_push_encap(ctx, 0, buf, sizeof(buf)))
CHANGE("lwt_seg6local", struct __sk_buff, seg6_action, data,
       bpf_lwt_seg6_action(ctx, 0, buf, sizeof(buf)))
CHANGE("lwt_seg6local", struct __sk_buff, seg6_adjust_srh, data,
       bpf_lwt_seg6_adjust_srh(ctx, 0, 8))
CHANGE("lwt_seg6local", struct __sk_buff, seg6_store_bytes, data,
       bpf_lwt_seg6_store_bytes(ctx, 0, buf, sizeof(buf)))

/* A write through a dynptr of the skb can pull data */
#define WITH_DYNPTR(use) ({						\
	struct bpf_dynptr __ptr;					\
									\
	bpf_dynptr_from_skb(ctx, 0, &__ptr);				\
	use; })

NO_CHANGE("tc", struct __sk_buff, dynptr_read, data,
	  WITH_DYNPTR(bpf_dynptr_read(buf, sizeof(buf), &__ptr, 0, 0)))
CHANGE_SKB(dynptr_write, WITH_DYNPTR(bpf_dynptr_write(&__ptr, 0, buf, sizeof(buf), 0)))
CHANGE_SKB(dynptr_memset, WITH_DYNPTR(bpf_dynptr_memset(&__ptr, 0, 8, 0)))

/* A callee, a callee of the callee, a function that is verified on its own */
static __noinline int func_none(struct __sk_buff *ctx)
{
	return bpf_skb_load_bytes(ctx, 0, buf, sizeof(buf));
}

static __noinline int func_pull(struct __sk_buff *ctx)
{
	return bpf_skb_pull_data(ctx, 0);
}

static __noinline int func_calls_pull(struct __sk_buff *ctx)
{
	return func_pull(ctx) + 1;
}

__noinline int global_none(struct __sk_buff *ctx)
{
	return bpf_skb_load_bytes(ctx, 0, buf, sizeof(buf));
}

__noinline int global_pull(struct __sk_buff *ctx)
{
	return bpf_skb_pull_data(ctx, 0);
}

NO_CHANGE("tc", struct __sk_buff, call_none, data, func_none(ctx))
NO_CHANGE("tc", struct __sk_buff, call_global_none, data, global_none(ctx))
CHANGE_SKB(call_pull, func_pull(ctx))
CHANGE_SKB(call_calls_pull, func_calls_pull(ctx))
CHANGE_SKB(call_global_pull, global_pull(ctx))

/* The program behind a tail call can do anything */
struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} jmp_table SEC(".maps");

static __noinline int func_tail_call(struct __sk_buff *ctx)
{
	int ret = 0;

	bpf_tail_call(ctx, &jmp_table, 0);
	barrier_var(ret);
	return ret;
}

CHANGE_SKB(call_tail_call, func_tail_call(ctx))

/* A callback that runs 0 to 4 times */
struct cb_ctx {
	struct __sk_buff *skb;
};

static int cb_none(__u32 i, struct cb_ctx *c)
{
	return bpf_skb_load_bytes(c->skb, 0, buf, sizeof(buf)) == 1;
}

static int cb_pull(__u32 i, struct cb_ctx *c)
{
	return bpf_skb_pull_data(c->skb, 0) == 1;
}

NO_CHANGE("tc", struct __sk_buff, loop_none, data,
	  struct cb_ctx c = { ctx }; bpf_loop(4, cb_none, &c, 0))
CHANGE_SKB(loop_pull, struct cb_ctx c = { ctx }; bpf_loop(4, cb_pull, &c, 0))

/* The change is in one of the trips, the access in the next one */
SEC("tc") __failure __msg("invalid access to packet")
int change_in_loop_bad(struct __sk_buff *ctx)
{
	__u64 len = LEN(data);
	int i, ret = 0;

	if (len < 1 || len > 1500)
		return 0;
	bpf_for(i, 0, 100) {
		ret += last_byte(PKT(data), len);
		if (ret == 7)
			bpf_skb_pull_data(ctx, 0);
	}
	return ret;
}

SEC("tc") __success
int change_ends_loop(struct __sk_buff *ctx)
{
	__u64 len = LEN(data);
	int i, ret = 0;

	if (len < 1 || len > 1500)
		return 0;
	bpf_for(i, 0, 100) {
		ret += last_byte(PKT(data), len);
		if (ret == 7) {
			bpf_skb_pull_data(ctx, 0);
			break;
		}
	}
	return ret;
}

/* Only one of two paths changes the packet */
SEC("tc") __failure __msg("invalid access to packet")
int change_in_branch_bad(struct __sk_buff *ctx)
{
	__u64 len = LEN(data);

	if (len < 1 || len > 1500)
		return 0;
	if (ctx->mark)
		bpf_skb_pull_data(ctx, 0);
	return last_byte(PKT(data), len);
}

/* An old length is still a number. A new check makes it useful. */
SEC("tc") __success
int old_len_new_check(struct __sk_buff *ctx)
{
	__u64 len = LEN(data);

	if (len < 1 || len > 1500)
		return 0;
	bpf_skb_pull_data(ctx, 0);
	if (PKT(data) + len > PKT(data_end))
		return 0;
	return last_byte(PKT(data), len);
}

char _license[] SEC("license") = "GPL";
