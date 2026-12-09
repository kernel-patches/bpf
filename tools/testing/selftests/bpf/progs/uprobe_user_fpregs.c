// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "bpf_misc.h"

char _license[] SEC("license") = "GPL";

/*
 * Where NT_PRFPREG keeps the 16-byte register of the nth FP argument, for the
 * architectures the uprobe subtest runs on.
 */
#if defined(__TARGET_ARCH_x86)
#define FP_ARG_OFFSET(n) (offsetof(struct fxregs_state, xmm_space) + 16 * (n))
#define FPREGS_SIZE	sizeof(struct fxregs_state)
#elif defined(__TARGET_ARCH_arm64)
#define FP_ARG_OFFSET(n) (offsetof(struct user_fpsimd_state, vregs) + 16 * (n))
#define FPREGS_SIZE	sizeof(struct user_fpsimd_state)
#else
#define FP_ARG_OFFSET(n) 0
#define FPREGS_SIZE	0
#endif

int tid;

__u64 args[16];		/* the 16-byte registers of the first 8 FP arguments */
int args_rc;
int past_end_rc;
int wrap_rc;

SEC("uprobe//proc/self/exe:user_fpregs_trigger_fp8")
int BPF_UPROBE(handle_entry)
{
	__u64 buf[2];

	args_rc = bpf_get_user_fpregs(ctx, args, sizeof(args), FP_ARG_OFFSET(0));
	past_end_rc = bpf_get_user_fpregs(ctx, buf, sizeof(buf), FPREGS_SIZE - 8);
	wrap_rc = bpf_get_user_fpregs(ctx, buf, sizeof(buf), 0xfffffff8);
	return 0;
}

__u64 ret_val;
int ret_rc;

SEC("uretprobe//proc/self/exe:user_fpregs_trigger_fp8")
int BPF_URETPROBE(handle_return)
{
	ret_rc = bpf_get_user_fpregs(ctx, &ret_val, sizeof(ret_val), FP_ARG_OFFSET(0));
	return 0;
}

int irq_rc;

SEC("uprobe//proc/self/exe:user_fpregs_trigger_fp8")
int BPF_UPROBE(handle_irqs_off)
{
	unsigned long flags;
	__u64 v;

	bpf_local_irq_save(&flags);
	irq_rc = bpf_get_user_fpregs(ctx, &v, sizeof(v), 0);
	bpf_local_irq_restore(&flags);
	return 0;
}

int kprobe_rc;
__u64 kprobe_val;

SEC("kprobe/" SYS_PREFIX "sys_getpgid")
int kernel_probe(struct pt_regs *ctx)
{
	if ((__u32)bpf_get_current_pid_tgid() != tid)
		return 0;
	kprobe_val = 42;
	kprobe_rc = bpf_get_user_fpregs(ctx, &kprobe_val, sizeof(kprobe_val), 0);
	return 0;
}

int kmulti_rc;
__u64 kmulti_val;

SEC("kprobe.multi/" SYS_PREFIX "sys_getpgid")
int kernel_multi_probe(struct pt_regs *ctx)
{
	if ((__u32)bpf_get_current_pid_tgid() != tid)
		return 0;
	kmulti_val = 42;
	kmulti_rc = bpf_get_user_fpregs(ctx, &kmulti_val, sizeof(kmulti_val), 0);
	return 0;
}
