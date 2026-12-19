// SPDX-License-Identifier: GPL-2.0-only
/*
 * BPF OOMd reactive policy.
 *
 * Implements a systemd-oomd-style reactive OOM selector:
 * - candidates are leaf cgroups, or cgroups marked with memory.oom.group,
 *   selected via greedy top-down DFS with backtracking;
 * - honors root-owned cgroup xattrs inherited from ancestors on the
 *   oom_score_adj scale [-1000, 1000]: user.oomd_omit=1 (-1000, ignored),
 *   user.oomd_avoid=1 (-500, deprioritized), and user.oomd_priority=<int>
 *   (out-of-range values ignored); when multiple xattrs are set, the lowest
 *   (most protective) value wins;
 * - higher priority cgroups are selected first, breaking ties by
 *   memory.stat pgscan delta (sampled asynchronously every second) and then
 *   memory.current;
 * - terminates all eligible tasks in the chosen cgroup (and descendants for
 *   memory.oom.group) via bpf_oom_kill_process().
 */
#include "oomd_cgroup_selection.bpf.h"
#include "oomd_reactive.h"

char _license[] SEC("license") = "GPL";

/*
 * Minimum effective cgroup priority eligible for termination on
 * BPF-declared proactive OOMs (default 0, clamped to >= -999).
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __s32);
} proactive_min_priority SEC(".maps");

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

struct {
	__uint(type, BPF_MAP_TYPE_CGRP_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct oomd_pgscan_entry);
} oomd_pgscan_state SEC(".maps");

struct pgscan_timer_elem {
	struct bpf_timer timer;
	struct bpf_wq wq;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct pgscan_timer_elem);
} pgscan_timer SEC(".maps");

/* Scratch state; handle_out_of_memory() runs serialized under oom_lock. */
static struct oomd_select_state select_state;
static __u32 sampler_running;
__u64 pgscan_samples;

static int pgscan_wq_cb(void *map, int *key, void *value)
{
	struct pgscan_timer_elem *elem = value;
	struct mem_cgroup *root_memcg;

	if (!sampler_running)
		return 0;

	root_memcg = bpf_get_root_mem_cgroup();
	if (root_memcg) {
		oomd_pgscan_sample_tree(&oomd_pgscan_state, root_memcg,
					OOMD_PGSCAN_MAX_AGE_NS);
		bpf_put_mem_cgroup(root_memcg);
		__sync_fetch_and_add(&pgscan_samples, 1);
	}

	if (sampler_running)
		bpf_timer_start(&elem->timer, OOMD_PGSCAN_INTERVAL_NS, 0);
	return 0;
}

static int pgscan_timer_cb(void *map, int *key, struct pgscan_timer_elem *elem)
{
	if (!sampler_running)
		return 0;

	if (bpf_wq_start(&elem->wq, 0) && sampler_running)
		bpf_timer_start(&elem->timer, OOMD_PGSCAN_INTERVAL_NS, 0);
	return 0;
}

/* Start asynchronous 1-second pgscan sampling with an immediate baseline. */
SEC("syscall")
int start(void *ctx)
{
	struct pgscan_timer_elem *elem;
	__u32 key = 0;
	int err;

	elem = bpf_map_lookup_elem(&pgscan_timer, &key);
	if (!elem)
		return -EINVAL;

	err = bpf_timer_init(&elem->timer, &pgscan_timer, CLOCK_MONOTONIC);
	if (err && err != -EBUSY)
		return err;
	err = bpf_timer_set_callback(&elem->timer, pgscan_timer_cb);
	if (err)
		return err;

	err = bpf_wq_init(&elem->wq, &pgscan_timer, 0);
	if (err && err != -EBUSY)
		return err;
	err = bpf_wq_set_callback(&elem->wq, pgscan_wq_cb, 0);
	if (err)
		return err;

	sampler_running = 1;
	return bpf_timer_start(&elem->timer, 0, 0);
}

/* Stop asynchronous pgscan sampling. */
SEC("syscall")
int stop(void *ctx)
{
	struct pgscan_timer_elem *elem;
	__u32 key = 0;

	sampler_running = 0;
	elem = bpf_map_lookup_elem(&pgscan_timer, &key);
	if (!elem)
		return 0;
	bpf_timer_cancel(&elem->timer);
	return 0;
}

static __always_inline int configured_proactive_min_priority(void)
{
	__u32 key = 0;
	__s32 *val = bpf_map_lookup_elem(&proactive_min_priority, &key);
	int prio = val ? *val : OOMD_PRIORITY_DEFAULT;

	if (prio <= OOMD_PRIORITY_OMIT)
		prio = OOMD_PRIORITY_OMIT + 1;
	return prio;
}

SEC("struct_ops.s/handle_out_of_memory")
int BPF_PROG(oomd_reactive_oom, struct oom_control *oc,
	     struct cgroup *attached_cgrp)
{
	struct mem_cgroup *base_memcg = oc->memcg;
	enum oom_constraint constraint = BPF_CORE_READ(oc, constraint);
	bool is_proactive = BPF_CORE_READ(oc, bpf_declared);
	struct oomd_select_opts opts = {
		.visited_map = &visited_cgroups,
		.pgscan_map = &oomd_pgscan_state,
		.pgscan_max_age_ns = OOMD_PGSCAN_MAX_AGE_NS,
		.min_priority = is_proactive ?
				configured_proactive_min_priority() :
				OOMD_PRIORITY_OMIT + 1,
		.skip_base = !oc->memcg,
	};
	struct oomd_select_stats sel_stats = {};
	struct oomd_decision local = {};
	struct cgroup *base_cgrp;
	struct mem_cgroup *chosen;
	bool base_populated;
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
	base_cgrp = BPF_CORE_READ(base_memcg, css.cgroup);
	base_populated = base_cgrp && oomd_cgroup_populated(base_cgrp);
	if (base_populated && oomd_mem_cgroup_has_oom_target(base_memcg)) {
		bpf_rcu_read_unlock();
		ret = 1;
		goto out_put_base;
	}
	bpf_rcu_read_unlock();

	if (!base_populated)
		goto out_record;

	bpf_mem_cgroup_flush_stats(base_memcg);
	opts.now_ns = bpf_ktime_get_ns();
	chosen = oomd_select_victim_memcg(base_memcg, &select_state, &opts,
					  &local.target_cgid, &sel_stats);
	local.scanned_candidates = sel_stats.scanned_candidates;
	local.skipped_omit = sel_stats.skipped_omit;
	local.skipped_min_priority = sel_stats.skipped_min_priority;
	local.skipped_ineligible = sel_stats.skipped_ineligible;

	if (chosen) {
		ret = oomd_terminate_memcg(oc, chosen, select_state.walk_ids,
					   "bpf oomd reactive policy",
					   &local.terminated_pid,
					   &local.terminate_ret, NULL);
		bpf_put_mem_cgroup(chosen);
	}
	if (!ret && is_proactive) {
		/*
		 * Never fall through to select_bad_process() on a populated
		 * proactive OOM: kernel fallback ignores oomd xattrs and
		 * proactive_min_priority.
		 */
		ret = 1;
	}

out_record:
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
