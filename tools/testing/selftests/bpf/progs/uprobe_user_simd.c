// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <errno.h>

char _license[] SEC("license") = "GPL";

/* Allow this object to load on kernels without the kfunc. */
extern int bpf_get_user_simd_reg(void *dst, __u32 dst__sz, __u32 regno) __weak __ksym;

static __always_inline int get_simd_reg(void *dst, __u32 len, __u32 regno)
{
	if (!bpf_ksym_exists(bpf_get_user_simd_reg))
		return -EOPNOTSUPP;
	return bpf_get_user_simd_reg(dst, len, regno);
}

__u64 ret0 = 0;
int ret_rc = 0;

SEC("uretprobe")
int BPF_URETPROBE(handle_ret)
{
	ret_rc = get_simd_reg(&ret0, sizeof(ret0), 0);
	return 0;
}

__u64 args8[8] = {};
int bad_size_rc;
int bad_regno_rc;
__u64 xmm15[2] = {};
int xmm15_rc = 0;

SEC("uprobe")
int BPF_UPROBE(handle_entry8)
{
	__u64 buf;
	int i;

	for (i = 0; i < 8; i++)
		get_simd_reg(&args8[i], sizeof(args8[i]), i);
	bad_size_rc = get_simd_reg(&buf, 4, 0);
	bad_regno_rc = get_simd_reg(&buf, sizeof(buf), 16);
	return 0;
}

SEC("uprobe")
int BPF_UPROBE(handle_xmm15)
{
	xmm15_rc = get_simd_reg(xmm15, sizeof(xmm15), 15);
	return 0;
}
