// SPDX-License-Identifier: GPL-2.0

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

__u64 ret3;
__u64 ret4;

struct jt_ctx {
	__u64 x;
	__u64 y;
};

static __noinline __u64 jt_sub2(__u64 x, __u64 y)
{
	__u64 r;

	switch (x) {
	case 0:
		r = y * 7;
		break;
	case 1:
		r = y ^ 21;
		break;
	case 2:
		r = y + 66;
		break;
	case 3:
		r = y << 7;
		break;
	case 4:
		r = y * 11;
		break;
	case 5:
		r = y ^ 89;
		break;
	case 6:
		r = y + 190;
		break;
	case 7:
		r = y << 6;
		break;
	case 8:
		r = y * 15;
		break;
	case 9:
		r = y ^ 157;
		break;
	case 10:
		r = y + 314;
		break;
	case 11:
		r = y << 5;
		break;
	case 12:
		r = y * 19;
		break;
	case 13:
		r = y ^ 225;
		break;
	case 14:
		r = y + 438;
		break;
	case 15:
		r = y << 4;
		break;
	default:
		r = 4;
		break;
	}
	return r;
}

SEC("syscall")
int jt_prog2(struct jt_ctx *ctx)
{
	switch (ctx->x) {
	case 0:
		ret3 = ctx->y * 6;
		break;
	case 1:
		ret3 = ctx->y ^ 20;
		break;
	case 2:
		ret3 = ctx->y + 65;
		break;
	case 3:
		ret3 = ctx->y << 6;
		break;
	case 4:
		ret3 = ctx->y * 10;
		break;
	case 5:
		ret3 = ctx->y ^ 88;
		break;
	case 6:
		ret3 = ctx->y + 189;
		break;
	case 7:
		ret3 = ctx->y << 5;
		break;
	case 8:
		ret3 = ctx->y * 14;
		break;
	case 9:
		ret3 = ctx->y ^ 156;
		break;
	case 10:
		ret3 = ctx->y + 313;
		break;
	case 11:
		ret3 = ctx->y << 4;
		break;
	case 12:
		ret3 = ctx->y * 18;
		break;
	case 13:
		ret3 = ctx->y ^ 224;
		break;
	case 14:
		ret3 = ctx->y + 437;
		break;
	case 15:
		ret3 = ctx->y << 3;
		break;
	default:
		ret3 = 3;
		break;
	}
	return 0;
}

SEC("syscall")
int jt_sub_prog2(struct jt_ctx *ctx)
{
	ret4 = jt_sub2(ctx->x, ctx->y);
	return 0;
}
