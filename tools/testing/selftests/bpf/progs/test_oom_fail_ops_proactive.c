// SPDX-License-Identifier: GPL-2.0-only
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "bpf_misc.h"

char _license[] SEC("license") = "GPL";

SEC("struct_ops.s/handle_out_of_memory")
__failure __msg("calling kernel function bpf_oom_proactive_kill is not allowed")
int BPF_PROG(ops_call_proactive_kill, struct oom_control *oc,
	     struct cgroup *cgrp)
{
	struct task_struct *task = bpf_get_current_task_btf();

	return bpf_oom_proactive_kill(oc->memcg, task, "disallowed", 0);
}

SEC(".struct_ops.link")
struct bpf_oom_ops fail_proactive_ops = {
	.name = "fail_ops_proactive",
	.handle_out_of_memory = (void *)ops_call_proactive_kill,
};
