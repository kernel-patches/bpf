// SPDX-License-Identifier: GPL-2.0-only
#include "vmlinux.h"
#include <errno.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "test_oom_raise_max.h"

char _license[] SEC("license") = "GPL";

__u64 new_max_bytes;

SEC("struct_ops.s/handle_out_of_memory")
int BPF_PROG(test_raise_max_oom, struct oom_control *oc, struct cgroup *cgrp)
{
	struct mem_cgroup *memcg = oc->memcg;

	if (!memcg)
		return 0;

	if (bpf_mem_cgroup_raise_max(memcg, new_max_bytes))
		return 0;

	return 1;
}

SEC("syscall")
int test_raise_max_syscall(struct raise_max_args *args)
{
	struct mem_cgroup *memcg;
	int ret;

	if (args->cgroup_id) {
		struct cgroup *cgrp = bpf_cgroup_from_id(args->cgroup_id);

		if (!cgrp)
			return -ENOENT;
		memcg = bpf_get_mem_cgroup(&cgrp->self);
		bpf_cgroup_release(cgrp);
	} else {
		memcg = bpf_get_root_mem_cgroup();
	}

	if (!memcg)
		return -ENODEV;

	ret = bpf_mem_cgroup_raise_max(memcg, args->max_bytes);
	bpf_put_mem_cgroup(memcg);
	return ret;
}

SEC(".struct_ops.link")
struct bpf_oom_ops test_bpf_oom_raise = {
	.name = "bpf_oom_raise_max",
	.handle_out_of_memory = (void *)test_raise_max_oom,
};
