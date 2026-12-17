// SPDX-License-Identifier: GPL-2.0-only
#include "vmlinux.h"
#include <errno.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "test_oom_proactive_kill.h"

char _license[] SEC("license") = "GPL";

/*
 * Maps target memcg cgroup ID (0 for global OOM) -> target vpid.
 * When empty (or no entry matches the OOM domain), the handler returns 0
 * and has no effect on OOM handling.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, u64);
	__type(value, s32);
} target_pids SEC(".maps");

int last_kill_ret;
int handler_calls;
int handler_skipped;
int handler_misses;

SEC("syscall")
int proactive_kill_prog(struct proactive_kill_args *args)
{
	struct mem_cgroup *memcg = NULL;
	u64 flags = args->flags;
	u64 key = args->cgroup_id;
	struct cgroup *cgrp;
	s32 pid = args->pid;
	int ret;

	if (args->wait_on_oom_lock)
		flags |= BPF_OOM_FLAGS_WAIT_ON_OOM_LOCK;

	if (args->cgroup_id) {
		cgrp = bpf_cgroup_from_id(args->cgroup_id);
		if (!cgrp)
			return -ENOENT;
		memcg = bpf_get_mem_cgroup(&cgrp->self);
		bpf_cgroup_release(cgrp);
		if (!memcg)
			return -ENODEV;
	}

	last_kill_ret = -ENOENT;
	if (pid) {
		ret = bpf_map_update_elem(&target_pids, &key, &pid, BPF_ANY);
		if (ret) {
			if (memcg)
				bpf_put_mem_cgroup(memcg);
			return ret;
		}
	}

	/* Trigger an OOM in the cgroup so that the handler below is invoked. */
	ret = bpf_out_of_memory(memcg, 0, flags);

	if (pid)
		bpf_map_delete_elem(&target_pids, &key);
	if (memcg)
		bpf_put_mem_cgroup(memcg);

	if (ret < 0)
		return ret;
	return pid ? last_kill_ret : ret;
}

/*
 * Serialized by oom_lock (held across all handle_out_of_memory() invocations),
 * so updates to the global counters and last_kill_ret cannot race with another
 * handler run.
 */
SEC("struct_ops.s/handle_out_of_memory")
int BPF_PROG(proactive_kill_oom_handler, struct oom_control *oc,
	     struct cgroup *cgrp)
{
	struct mem_cgroup *memcg = oc->memcg;
	struct task_struct *task;
	u64 key = 0;
	s32 *pid_p, pid;

	handler_calls++;

	if (!oc->bpf_declared) {
		handler_skipped++;
		return 0;
	}

	if (memcg)
		key = BPF_CORE_READ(memcg, css.cgroup, kn, id);

	pid_p = bpf_map_lookup_elem(&target_pids, &key);
	if (!pid_p) {
		handler_misses++;
		return 0;
	}

	pid = *pid_p;
	bpf_map_delete_elem(&target_pids, &key);

	task = (pid == 1) ? bpf_task_from_pid(1) : bpf_task_from_vpid(pid);
	if (!task) {
		last_kill_ret = -ESRCH;
		return 1;
	}

	last_kill_ret = bpf_oom_kill_process(oc, task,
					     "bpf proactive oom test");
	bpf_task_release(task);
	return 1;
}

SEC(".struct_ops.link")
struct bpf_oom_ops proactive_kill_oom_ops = {
	.name = "proactive_kill_handler",
	.handle_out_of_memory = (void *)proactive_kill_oom_handler,
};
