// SPDX-License-Identifier: GPL-2.0-only
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "bpf_misc.h"

char _license[] SEC("license") = "GPL";

SEC("struct_ops.s/handle_out_of_memory")
__failure __msg("calling kernel function bpf_out_of_memory is not allowed")
int BPF_PROG(ops_call_out_of_memory, struct oom_control *oc,
	     struct cgroup *cgrp)
{
	return bpf_out_of_memory(oc->memcg, 0, 0);
}

SEC(".struct_ops.link")
struct bpf_oom_ops fail_oom_ops = {
	.name = "fail_ops_oom",
	.handle_out_of_memory = (void *)ops_call_out_of_memory,
};
