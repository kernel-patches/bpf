// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "bpf_misc.h"

SEC("uprobe")
__description("bpf_get_user_fpregs: dst__sz past the end of the stack is rejected")
__failure __msg("R2 and R3 memory, len pair leads to invalid memory access")
int user_fpregs_overflow(void *ctx)
{
	__u64 v = 0;

	/* 16 bytes into an 8-byte stack variable */
	bpf_get_user_fpregs(ctx, &v, 16, 0);
	return 0;
}

SEC("uprobe")
__description("bpf_get_user_fpregs: a non-context pointer is rejected")
__failure __msg("R1 type=fp expected=ctx")
int user_fpregs_fake_ctx(void *ctx)
{
	__u64 regs[32] = {};
	__u64 v = 0;

	bpf_get_user_fpregs((void *)regs, &v, sizeof(v), 0);
	return 0;
}

SEC("tc")
__description("bpf_get_user_fpregs: not available to non-kprobe program types")
__failure __msg("calling kernel function bpf_get_user_fpregs is not allowed")
int user_fpregs_wrong_prog_type(void *ctx)
{
	__u64 v = 0;

	bpf_get_user_fpregs(ctx, &v, sizeof(v), 0);
	return 0;
}

char _license[] SEC("license") = "GPL";
