// SPDX-License-Identifier: GPL-2.0

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

/*
 * Each file has a switch in a program and one in a subprogram in .text. With
 * clang >= 22 and -mcpu=v4 each becomes a jump table. When the two files are
 * linked, the code of the second one comes after the code of the first one,
 * so its jump tables have to be adjusted too.
 */

#ifdef __BPF_FEATURE_GOTOX
__u64 skip SEC(".data") = 0;
#else
__u64 skip = 1;
#endif

__u64 ret1;
__u64 ret2;

struct jt_ctx {
	__u64 x;
	__u64 y;
};

static __noinline __u64 jt_sub1(__u64 x, __u64 y)
{
	__u64 r;

	switch (x) {
	case 0:
		r = y * 5;
		break;
	case 1:
		r = y ^ 19;
		break;
	case 2:
		r = y + 64;
		break;
	case 3:
		r = y << 5;
		break;
	case 4:
		r = y * 9;
		break;
	case 5:
		r = y ^ 87;
		break;
	case 6:
		r = y + 188;
		break;
	case 7:
		r = y << 4;
		break;
	case 8:
		r = y * 13;
		break;
	case 9:
		r = y ^ 155;
		break;
	case 10:
		r = y + 312;
		break;
	case 11:
		r = y << 3;
		break;
	case 12:
		r = y * 17;
		break;
	case 13:
		r = y ^ 223;
		break;
	case 14:
		r = y + 436;
		break;
	case 15:
		r = y << 2;
		break;
	default:
		r = 2;
		break;
	}
	return r;
}

SEC("syscall")
int jt_prog1(struct jt_ctx *ctx)
{
	switch (ctx->x) {
	case 0:
		ret1 = ctx->y * 4;
		break;
	case 1:
		ret1 = ctx->y ^ 18;
		break;
	case 2:
		ret1 = ctx->y + 63;
		break;
	case 3:
		ret1 = ctx->y << 4;
		break;
	case 4:
		ret1 = ctx->y * 8;
		break;
	case 5:
		ret1 = ctx->y ^ 86;
		break;
	case 6:
		ret1 = ctx->y + 187;
		break;
	case 7:
		ret1 = ctx->y << 3;
		break;
	case 8:
		ret1 = ctx->y * 12;
		break;
	case 9:
		ret1 = ctx->y ^ 154;
		break;
	case 10:
		ret1 = ctx->y + 311;
		break;
	case 11:
		ret1 = ctx->y << 2;
		break;
	case 12:
		ret1 = ctx->y * 16;
		break;
	case 13:
		ret1 = ctx->y ^ 222;
		break;
	case 14:
		ret1 = ctx->y + 435;
		break;
	case 15:
		ret1 = ctx->y << 1;
		break;
	default:
		ret1 = 1;
		break;
	}
	return 0;
}

SEC("syscall")
int jt_sub_prog1(struct jt_ctx *ctx)
{
	ret2 = jt_sub1(ctx->x, ctx->y);
	return 0;
}

char _license[] SEC("license") = "GPL";
