// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "bpf_misc.h"

SEC("uprobe.s")
__description("bpf_get_user_fpregs: dst__sz past the end of the stack is rejected")
__failure __msg("R1 and R2 memory, len pair leads to invalid memory access")
int user_fpregs_overflow(void *ctx)
{
	__u64 v = 0;

	/* 16 bytes into an 8-byte stack variable */
	bpf_get_user_fpregs(&v, 16);
	return 0;
}

SEC("kprobe")
__description("bpf_get_user_fpregs: not available to kprobes")
__failure __msg("program must be sleepable to call sleepable kfunc bpf_get_user_fpregs")
int user_fpregs_kprobe(void *ctx)
{
	__u64 v;

	bpf_get_user_fpregs(&v, sizeof(v));
	return 0;
}

SEC("uprobe.s")
__description("bpf_get_user_fpregs: not available with interrupts disabled")
__failure __msg("kernel func bpf_get_user_fpregs is sleepable within IRQ-disabled region")
int user_fpregs_irqs_off(void *ctx)
{
	unsigned long flags;
	__u64 v;

	bpf_local_irq_save(&flags);
	bpf_get_user_fpregs(&v, sizeof(v));
	bpf_local_irq_restore(&flags);
	return 0;
}

SEC("tc")
__description("bpf_get_user_fpregs: not available to non-kprobe program types")
__failure __msg("calling kernel function bpf_get_user_fpregs is not allowed")
int user_fpregs_wrong_prog_type(void *ctx)
{
	__u64 v = 0;

	bpf_get_user_fpregs(&v, sizeof(v));
	return 0;
}

char _license[] SEC("license") = "GPL";
