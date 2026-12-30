// SPDX-License-Identifier: GPL-2.0

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "bpf_misc.h"
#include "bpf_kfuncs.h"
#include "bpf_experimental.h"
#include "crypto_common.h"

struct nf_conn *bpf_skb_ct_lookup(struct __sk_buff *skb_ctx,
				  struct bpf_sock_tuple *bpf_tuple,
				  u32 tuple__sz, struct bpf_ct_opts *opts,
				  u32 opts__sz) __ksym;
void bpf_ct_release(struct nf_conn *nfct) __ksym;
struct cgroup *bpf_cgroup_from_id(u64 cgid) __ksym __weak;
void bpf_cgroup_release(struct cgroup *cgrp) __ksym __weak;

char _license[] SEC("license") = "GPL";

SEC("tc")
__description("kfunc packet write requests writable skb")
__success
/* bpf_unclone_prologue() */
__xlated("r6 = *(u8 *)(r1 +{{[0-9]+}})")
__xlated("...")
__xlated("w6 &= {{(1|128)}}")
__xlated("...")
__xlated("if r6 == 0x0 goto")
__xlated("r6 = r1")
__xlated("r2 ^= r2")
__xlated("call")
__xlated("if r0 == 0x0 goto")
__xlated("w0 = 2")
__xlated("...")
__xlated("exit")
__xlated("r1 = r6")
int kfunc_packet_write(struct __sk_buff *skb)
{
	void *data_end = (void *)(long)skb->data_end;
	void *data = (void *)(long)skb->data;
	struct bpf_sock_tuple tuple = {};
	struct nf_conn *nfct;

	if (data + sizeof(struct bpf_ct_opts) > data_end)
		return 0;

	/* An invalid tuple size makes bpf_skb_ct_lookup() write opts->error. */
	nfct = bpf_skb_ct_lookup(skb, &tuple, 1, data, sizeof(struct bpf_ct_opts));
	if (nfct)
		bpf_ct_release(nfct);
	return 0;
}

char crypto_buf[16];
char crypto_iv[16];

SEC("tc")
__description("bpf_crypto_encrypt() to an skb requests writable skb")
__success
/* bpf_unclone_prologue() */
__xlated("r6 = *(u8 *)(r1 +{{[0-9]+}})")
__xlated("...")
__xlated("w6 &= {{(1|128)}}")
__xlated("...")
__xlated("if r6 == 0x0 goto")
__xlated("r6 = r1")
__xlated("r2 ^= r2")
__xlated("call")
__xlated("if r0 == 0x0 goto")
__xlated("w0 = 2")
__xlated("...")
__xlated("exit")
__xlated("r1 = r6")
int crypto_encrypt_to_skb(struct __sk_buff *skb)
{
	struct __crypto_ctx_value *v = crypto_ctx_value_lookup();
	void *data_end = (void *)(long)skb->data_end;
	__u8 *data = (void *)(long)skb->data;
	struct bpf_dynptr src, dst;
	struct bpf_crypto_ctx *ctx;

	if (!v)
		return 0;
	ctx = v->ctx;
	if (!ctx)
		return 0;
	if ((void *)(data + 1) > data_end)
		return 0;

	bpf_dynptr_from_mem(crypto_buf, sizeof(crypto_buf), 0, &src);
	bpf_dynptr_from_skb(skb, 0, &dst);
	bpf_crypto_encrypt(ctx, &src, &dst, NULL);
	/* The kfunc does not move the head: the packet pointer is still valid. */
	return *data;
}

SEC("tc")
__description("bpf_crypto_decrypt() to an skb requests writable skb")
__success
/* bpf_unclone_prologue() */
__xlated("r6 = *(u8 *)(r1 +{{[0-9]+}})")
__xlated("...")
__xlated("w6 &= {{(1|128)}}")
__xlated("...")
__xlated("if r6 == 0x0 goto")
__xlated("r6 = r1")
__xlated("r2 ^= r2")
__xlated("call")
__xlated("if r0 == 0x0 goto")
__xlated("w0 = 2")
__xlated("...")
__xlated("exit")
__xlated("r1 = r6")
int crypto_decrypt_to_skb(struct __sk_buff *skb)
{
	struct __crypto_ctx_value *v = crypto_ctx_value_lookup();
	struct bpf_dynptr src, dst, iv;
	struct bpf_crypto_ctx *ctx;

	if (!v)
		return 0;
	ctx = v->ctx;
	if (!ctx)
		return 0;

	bpf_dynptr_from_mem(crypto_buf, sizeof(crypto_buf), 0, &src);
	bpf_dynptr_from_skb(skb, 0, &dst);
	/* The IV comes after the destination and is not in the skb. */
	bpf_dynptr_from_mem(crypto_iv, sizeof(crypto_iv), 0, &iv);
	bpf_crypto_decrypt(ctx, &src, &dst, &iv);
	return 0;
}

char crypto_dst[16];

SEC("tc")
__description("bpf_crypto_encrypt() with the IV in an skb requests writable skb")
__success
/* bpf_unclone_prologue() */
__xlated("r6 = *(u8 *)(r1 +{{[0-9]+}})")
__xlated("...")
__xlated("w6 &= {{(1|128)}}")
__xlated("...")
__xlated("if r6 == 0x0 goto")
__xlated("r6 = r1")
__xlated("r2 ^= r2")
__xlated("call")
__xlated("if r0 == 0x0 goto")
__xlated("w0 = 2")
__xlated("...")
__xlated("exit")
__xlated("r1 = r6")
int crypto_iv_in_skb(struct __sk_buff *skb)
{
	struct __crypto_ctx_value *v = crypto_ctx_value_lookup();
	struct bpf_dynptr src, dst, iv;
	struct bpf_crypto_ctx *ctx;

	if (!v)
		return 0;
	ctx = v->ctx;
	if (!ctx)
		return 0;

	bpf_dynptr_from_mem(crypto_buf, sizeof(crypto_buf), 0, &src);
	bpf_dynptr_from_mem(crypto_dst, sizeof(crypto_dst), 0, &dst);
	bpf_dynptr_from_skb(skb, 0, &iv);
	bpf_crypto_encrypt(ctx, &src, &dst, &iv);
	return 0;
}

SEC("tc")
__description("bpf_cgroup_read_xattr() to an skb requests writable skb")
__success
/* bpf_unclone_prologue() */
__xlated("r6 = *(u8 *)(r1 +{{[0-9]+}})")
__xlated("...")
__xlated("w6 &= {{(1|128)}}")
__xlated("...")
__xlated("if r6 == 0x0 goto")
__xlated("r6 = r1")
__xlated("r2 ^= r2")
__xlated("call")
__xlated("if r0 == 0x0 goto")
__xlated("w0 = 2")
__xlated("...")
__xlated("exit")
__xlated("r1 = r6")
int cgroup_read_xattr_to_skb(struct __sk_buff *skb)
{
	struct bpf_dynptr value;
	struct cgroup *cgrp;

	cgrp = bpf_cgroup_from_id(1);
	if (!cgrp)
		return 0;

	bpf_dynptr_from_skb(skb, 0, &value);
	bpf_cgroup_read_xattr(cgrp, "user.bpf_test", &value);
	bpf_cgroup_release(cgrp);
	return 0;
}
