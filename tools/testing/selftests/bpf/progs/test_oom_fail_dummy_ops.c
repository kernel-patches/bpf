// SPDX-License-Identifier: GPL-2.0-only
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "bpf_misc.h"

char _license[] SEC("license") = "GPL";

SEC("struct_ops.s/test_sleepable")
__failure __msg("calling kernel function bpf_oom_kill_process is not allowed")
int BPF_PROG(dummy_ops_call_oom_kill_process, struct bpf_dummy_ops_state *cb)
{
	return bpf_oom_kill_process(NULL, NULL, "disallowed");
}

SEC(".struct_ops")
struct bpf_dummy_ops fail_dummy_ops = {
	.test_sleepable = (void *)dummy_ops_call_oom_kill_process,
};
