// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "bpf_misc.h"

extern int bpf_get_user_simd_reg(void *dst, __u32 dst__sz, __u32 regno) __ksym;

int tid;
int rc;
__u64 value;

SEC("kprobe/" SYS_PREFIX "sys_getpgid")
int kernel_probe(void *ctx)
{
	if ((__u32)bpf_get_current_pid_tgid() != tid)
		return 0;
	value = 42;
	rc = bpf_get_user_simd_reg(&value, sizeof(value), 0);
	return 0;
}

char _license[] SEC("license") = "GPL";
