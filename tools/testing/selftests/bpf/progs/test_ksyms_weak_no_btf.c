// SPDX-License-Identifier: GPL-2.0

#include "vmlinux.h"

#include <bpf/bpf_helpers.h>

int out__typed_var = -1;
int out__kfunc = -1;
__u64 out__typeless;

extern const struct rq runqueues __ksym __weak;
/* a typeless ksym makes libbpf read /proc/kallsyms, which has runqueues */
extern const void bpf_prog_active __ksym;
void bpf_rcu_read_lock(void) __ksym __weak;
void bpf_rcu_read_unlock(void) __ksym __weak;

SEC("raw_tp")
int handler(const void *ctx)
{
	out__typed_var = bpf_ksym_exists(&runqueues);
	out__typeless = (__u64)&bpf_prog_active;

	out__kfunc = 0;
	if (bpf_ksym_exists(bpf_rcu_read_lock)) {
		bpf_rcu_read_lock();
		bpf_rcu_read_unlock();
		out__kfunc = 1;
	}

	return 0;
}

char _license[] SEC("license") = "GPL";
