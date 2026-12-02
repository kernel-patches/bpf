// SPDX-License-Identifier: GPL-2.0-only
#include "vmlinux.h"
#include <errno.h>
#include <bpf/bpf_helpers.h>
#include "test_oom_proactive_kill.h"

char _license[] SEC("license") = "GPL";

SEC("syscall")
int proactive_kill_prog(struct proactive_kill_args *args)
{
	struct mem_cgroup *memcg = NULL;
	struct task_struct *task;
	u64 flags = args->flags;
	struct cgroup *cgrp;
	int ret;

	if (args->wait_on_oom_lock)
		flags |= BPF_OOM_FLAGS_WAIT_ON_OOM_LOCK;

	task = bpf_task_from_pid(args->pid);
	if (!task)
		return -ESRCH;

	if (args->cgroup_id) {
		cgrp = bpf_cgroup_from_id(args->cgroup_id);
		if (!cgrp) {
			bpf_task_release(task);
			return -ENOENT;
		}
		memcg = bpf_get_mem_cgroup(&cgrp->self);
		bpf_cgroup_release(cgrp);
		if (!memcg) {
			bpf_task_release(task);
			return -ENODEV;
		}
	}

	ret = bpf_oom_proactive_kill(memcg, task, "bpf proactive oom test",
				     flags);

	if (memcg)
		bpf_put_mem_cgroup(memcg);
	bpf_task_release(task);
	return ret;
}
