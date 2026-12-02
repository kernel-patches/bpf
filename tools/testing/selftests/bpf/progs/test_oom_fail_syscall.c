// SPDX-License-Identifier: GPL-2.0-only
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "bpf_misc.h"

char _license[] SEC("license") = "GPL";

SEC("syscall")
__failure __msg("calling kernel function bpf_oom_kill_process is not allowed")
int syscall_call_oom_kill_process(void *ctx)
{
	struct task_struct *task = bpf_get_current_task_btf();

	return bpf_oom_kill_process(NULL, task, "disallowed");
}
