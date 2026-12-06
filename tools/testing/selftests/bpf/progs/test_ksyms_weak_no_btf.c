// SPDX-License-Identifier: GPL-2.0
/*
 * Test weak typed ksyms on a kernel that libbpf finds no BTF for.
 *
 * The CO-RE relocation is resolved against btf_custom_path, so the weak
 * typed ksyms are the only users of kernel BTF. The typeless ksym makes
 * libbpf read /proc/kallsyms, which lists runqueues too.
 */

#include "vmlinux.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

int out__typed_var = -1;
__u64 out__typeless = -1;
int out__kfunc = -1;
int out__core_tgid = -1;
int out__tgid = -1;

extern const struct rq runqueues __ksym __weak; /* typed */
extern const void bpf_prog_active __ksym __weak; /* typeless */
void bpf_rcu_read_lock(void) __ksym __weak;
void bpf_rcu_read_unlock(void) __ksym __weak;

SEC("raw_tp")
int handler(const void *ctx)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();

	out__typed_var = bpf_ksym_exists(&runqueues) ? 1 : 0;
	out__typeless = (__u64)&bpf_prog_active;

	if (bpf_ksym_exists(bpf_rcu_read_lock) &&
	    bpf_ksym_exists(bpf_rcu_read_unlock)) {
		/* dead code when the kfuncs are left unresolved */
		bpf_rcu_read_lock();
		bpf_rcu_read_unlock();
		out__kfunc = 1;
	} else {
		out__kfunc = 0;
	}

	out__core_tgid = BPF_CORE_READ(task, tgid);
	out__tgid = bpf_get_current_pid_tgid() >> 32;

	return 0;
}

char _license[] SEC("license") = "GPL";
