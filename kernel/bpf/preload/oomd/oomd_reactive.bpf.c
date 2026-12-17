// SPDX-License-Identifier: GPL-2.0-only
/*
 * BPF OOMd reactive policy.
 *
 * Implements a systemd-oomd-style reactive OOM selector:
 * - candidates are leaf cgroups, or cgroups marked with memory.oom.group,
 *   selected via greedy top-down DFS with backtracking;
 * - honors root-owned cgroup xattrs inherited from ancestors:
 *   user.oomd_omit=1 (ignored) and user.oomd_avoid=1 (deprioritized);
 * - non-avoided cgroups are selected ahead of avoided ones, breaking ties by
 *   memory.current;
 * - terminates all eligible tasks in the chosen cgroup (and descendants for
 *   memory.oom.group) via bpf_oom_kill_process().
 */
#include "oomd_cgroup_selection.bpf.h"
#include "oomd_reactive.h"

char _license[] SEC("license") = "GPL";

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct oomd_decision);
} oomd_decisions SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, __u64);
} visited_cgroups SEC(".maps");

/* Scratch state; handle_out_of_memory() runs serialized under oom_lock. */
static struct oomd_select_state select_state;

SEC("struct_ops.s/handle_out_of_memory")
int BPF_PROG(oomd_reactive_oom, struct oom_control *oc,
	     struct cgroup *attached_cgrp)
{
	struct mem_cgroup *base_memcg = oc->memcg;
	enum oom_constraint constraint = BPF_CORE_READ(oc, constraint);
	struct oomd_select_opts opts = {
		.visited_map = &visited_cgroups,
		.skip_base = !oc->memcg,
	};
	struct oomd_select_stats sel_stats = {};
	struct oomd_decision local = {};
	struct mem_cgroup *chosen;
	__u32 zero = 0;
	int ret = 0;

	/* Only handle global (CONSTRAINT_NONE) and memcg (CONSTRAINT_MEMCG) OOMs. */
	if (constraint != bpf_core_enum_value(enum oom_constraint, CONSTRAINT_NONE) &&
	    constraint != bpf_core_enum_value(enum oom_constraint, CONSTRAINT_MEMCG))
		return 0;

	if (base_memcg)
		base_memcg = bpf_get_mem_cgroup(&base_memcg->css);
	else
		base_memcg = bpf_get_root_mem_cgroup();

	if (!base_memcg)
		return 0;

	/* Back off without overwriting decision while a prior target exits */
	bpf_rcu_read_lock();
	if (oomd_mem_cgroup_has_oom_target(base_memcg)) {
		bpf_rcu_read_unlock();
		ret = 1;
		goto out_put_base;
	}
	bpf_rcu_read_unlock();

	chosen = oomd_select_victim_memcg(base_memcg, &select_state, &opts,
					  &local.target_cgid, &sel_stats);
	local.scanned_candidates = sel_stats.scanned_candidates;
	local.skipped_omit = sel_stats.skipped_omit;
	local.skipped_ineligible = sel_stats.skipped_ineligible;

	if (chosen) {
		ret = oomd_terminate_memcg(oc, chosen, select_state.walk_ids,
					   "bpf oomd reactive policy",
					   &local.terminated_pid,
					   &local.terminate_ret, NULL);
		bpf_put_mem_cgroup(chosen);
	}
	bpf_map_update_elem(&oomd_decisions, &zero, &local, BPF_ANY);

out_put_base:
	bpf_put_mem_cgroup(base_memcg);
	return ret;
}

SEC(".struct_ops.link")
struct bpf_oom_ops oomd_react_ops = {
	.name = "bpf_oomd_reactive",
	.handle_out_of_memory = (void *)oomd_reactive_oom,
};
