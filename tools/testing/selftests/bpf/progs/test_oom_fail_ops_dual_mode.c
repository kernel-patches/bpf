// SPDX-License-Identifier: GPL-2.0-only
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "bpf_misc.h"

char _license[] SEC("license") = "GPL";

SEC("struct_ops.s/handle_out_of_memory")
__failure __msg("calling kernel function bpf_dynptr_from_file is not allowed")
int BPF_PROG(ops_call_dynptr_from_file, struct oom_control *oc,
	     struct cgroup *cgrp)
{
	struct bpf_dynptr ptr;

	return bpf_dynptr_from_file(NULL, 0, &ptr);
}

SEC(".struct_ops.link")
struct bpf_oom_ops fail_oom_ops_dual_mode = {
	.name = "fail_ops_dual_mode",
	.handle_out_of_memory = (void *)ops_call_dynptr_from_file,
};
