// SPDX-License-Identifier: GPL-2.0-only
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "test_oomd.h"

char _license[] SEC("license") = "GPL";

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 128);
	__type(key, __u64);
	__type(value, struct oomd_policy);
} oomd_policies SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct oomd_decision);
} oomd_decisions SEC(".maps");

static __u64 cgroup_id(struct cgroup *cgrp)
{
	return BPF_CORE_READ(cgrp, kn, id);
}

/* Caller must hold bpf_rcu_read_lock() */
static bool mem_cgroup_has_oom_victim(struct mem_cgroup *root_memcg)
{
	struct cgroup_subsys_state *pos;
	struct task_struct *task;
	bool found = false;

	bpf_for_each(css, pos, &root_memcg->css,
		     BPF_CGROUP_ITER_DESCENDANTS_PRE) {
		struct mem_cgroup *m = bpf_get_mem_cgroup(pos);

		if (!m)
			continue;
		bpf_for_each(css_task, task, &m->css, CSS_TASK_ITER_PROCS) {
			if (BPF_CORE_READ(task, signal, oom_mm)) {
				found = true;
				break;
			}
		}
		bpf_put_mem_cgroup(m);
		if (found)
			return true;
	}

	return false;
}

/* Caller must hold bpf_rcu_read_lock() */
static bool mem_cgroup_killable(struct mem_cgroup *memcg)
{
	struct cgroup_subsys_state *pos;
	struct task_struct *task;
	bool killable = true;

	bpf_for_each(css, pos, &memcg->css, BPF_CGROUP_ITER_DESCENDANTS_PRE) {
		struct mem_cgroup *m = bpf_get_mem_cgroup(pos);

		if (!m)
			continue;
		bpf_for_each(css_task, task, &m->css, CSS_TASK_ITER_PROCS) {
			if (task->signal->oom_score_adj == OOM_SCORE_ADJ_MIN) {
				killable = false;
				break;
			}
		}
		bpf_put_mem_cgroup(m);
		if (!killable)
			return false;
	}

	return true;
}

static __u64 memcg_pgscan(struct mem_cgroup *memcg)
{
	int kswapd = bpf_core_enum_value(enum node_stat_item, PGSCAN_KSWAPD);
	int direct = bpf_core_enum_value(enum node_stat_item, PGSCAN_DIRECT);
	int khugepaged = bpf_core_enum_value(enum node_stat_item,
					     PGSCAN_KHUGEPAGED);
	int proactive = bpf_core_enum_value(enum node_stat_item,
					    PGSCAN_PROACTIVE);

	return bpf_mem_cgroup_page_state(memcg, kswapd) +
	       bpf_mem_cgroup_page_state(memcg, direct) +
	       bpf_mem_cgroup_page_state(memcg, khugepaged) +
	       bpf_mem_cgroup_page_state(memcg, proactive);
}

static __u64 oomd_pgscan_delta(struct oomd_policy *policy, __u64 pgscan)
{
	__u64 last_pgscan = 0;

	if (policy) {
		last_pgscan = policy->last_pgscan;
		policy->last_pgscan = pgscan;
	}

	if (last_pgscan > pgscan)
		return 0;

	return pgscan - last_pgscan;
}

static bool oomd_better_candidate(__u8 pref, __u64 delta, __u64 usage,
				  __u8 best_pref, __u64 best_delta,
				  __u64 best_usage, bool have_best)
{
	if (!have_best)
		return true;

	/* Prefer normal candidates over "avoid" candidates */
	if (pref != best_pref)
		return pref < best_pref;

	/* Primary score: pgscan delta; tie breaker: memory.current */
	if (delta != best_delta)
		return delta > best_delta;

	return usage > best_usage;
}

static int oomd_kill_task(struct oom_control *oc, struct task_struct *task,
			  struct oomd_decision *decision)
{
	struct task_struct *t;
	int ret;

	t = bpf_task_acquire(task);
	if (!t)
		return 0;

	if (BPF_CORE_READ(t, signal, oom_mm)) {
		if (decision)
			decision->killed_pid = t->pid;
		bpf_task_release(t);
		return 1;
	}

	ret = bpf_oom_kill_process(oc, t, "bpf systemd-oomd policy");
	if (decision) {
		decision->kill_ret = ret;
		if (!ret)
			decision->killed_pid = t->pid;
	}

	bpf_task_release(t);
	return ret ? 0 : 1;
}

static int oomd_kill_memcg(struct oom_control *oc, struct mem_cgroup *chosen,
			   struct oomd_decision *decision)
{
	struct cgroup_subsys_state *pos;
	struct task_struct *task, *victim = NULL;

	/*
	 * Walk descendants as well as chosen itself so non-leaf
	 * memory.oom.group candidates (which hold no direct tasks in cgroup v2)
	 * still yield a task for bpf_oom_kill_process() to group-kill.
	 */
	bpf_rcu_read_lock();
	bpf_for_each(css, pos, &chosen->css, BPF_CGROUP_ITER_DESCENDANTS_PRE) {
		struct mem_cgroup *m = bpf_get_mem_cgroup(pos);

		if (!m)
			continue;
		bpf_for_each(css_task, task, &m->css, CSS_TASK_ITER_PROCS) {
			victim = bpf_task_acquire(task);
			if (victim)
				break;
		}
		bpf_put_mem_cgroup(m);
		if (victim)
			break;
	}
	bpf_rcu_read_unlock();

	if (!victim)
		return 0;

	{
		int ret = oomd_kill_task(oc, victim, decision);

		bpf_task_release(victim);
		return ret;
	}
}

/*
 * A systemd-oomd-style OOM policy:
 *
 * - candidates are leaf cgroups, or cgroups marked with memory.oom.group;
 * - user-space-only systemd inputs such as ManagedOOMPreference/xattrs are
 *   supplied through oomd_policies, keyed by cgroup id;
 * - "omit" cgroups are ignored and "avoid" cgroups are ranked last;
 * - the primary score is memory.stat pgscan delta, with memory.current as the
 *   tie breaker;
 * - when memory.oom.group is set, bpf_oom_kill_process() delegates recursive
 *   group behavior to the kernel OOM handler for the selected task;
 * - at hard OOM we still allow the memory.current tie breaker to select a
 *   cgroup when all pgscan deltas are zero, so the kernel can make progress.
 */
SEC("struct_ops.s/handle_out_of_memory")
int BPF_PROG(test_oomd_out_of_memory, struct oom_control *oc,
	     struct cgroup *attached_cgrp)
{
	struct mem_cgroup *root_memcg = oc->memcg;
	struct mem_cgroup *memcg, *chosen = NULL;
	struct cgroup_subsys_state *css_pos, *css;
	struct oomd_decision *decision;
	__u8 preference, best_preference = OOMD_PREFERENCE_NONE;
	__u64 usage, pgscan, delta, swap_usage, cgid;
	__u64 best_usage = 0, best_delta = 0;
	struct oomd_policy *policy;
	bool have_best = false;
	__u32 zero = 0;
	int swap_item;
	int ret = 0;

	if (root_memcg)
		root_memcg = bpf_get_mem_cgroup(&root_memcg->css);
	else
		root_memcg = bpf_get_root_mem_cgroup();

	if (!root_memcg)
		return 0;

	css = &root_memcg->css;
	if (css && css->cgroup == attached_cgrp)
		goto out_put_root;

	/* Back off without overwriting decision while a prior victim exits */
	bpf_rcu_read_lock();
	if (mem_cgroup_has_oom_victim(root_memcg)) {
		bpf_rcu_read_unlock();
		ret = 1;
		goto out_put_root;
	}
	bpf_rcu_read_unlock();

	decision = bpf_map_lookup_elem(&oomd_decisions, &zero);
	if (decision) {
		__builtin_memset(decision, 0, sizeof(*decision));
		decision->root_cgid = cgroup_id(css->cgroup);
	}

	bpf_mem_cgroup_flush_stats(root_memcg);
	swap_item = bpf_core_enum_value(enum memcg_stat_item, MEMCG_SWAP);

	bpf_rcu_read_lock();
	bpf_for_each(css, css_pos, &root_memcg->css,
		     BPF_CGROUP_ITER_DESCENDANTS_POST) {
		struct cgroup *cgrp = css_pos->cgroup;
		bool is_leaf, is_oom_group;

		is_leaf = !(cgrp->nr_descendants + cgrp->nr_dying_descendants);

		memcg = bpf_get_mem_cgroup(css_pos);
		if (!memcg)
			continue;

		is_oom_group = BPF_CORE_READ(memcg, oom_group);
		if (!is_leaf && !is_oom_group) {
			bpf_put_mem_cgroup(memcg);
			continue;
		}

		cgid = cgroup_id(cgrp);
		policy = bpf_map_lookup_elem(&oomd_policies, &cgid);
		preference = policy ? policy->preference : OOMD_PREFERENCE_NONE;

		if (preference == OOMD_PREFERENCE_OMIT) {
			if (decision)
				decision->skipped_omit++;
			bpf_put_mem_cgroup(memcg);
			continue;
		}

		if (!mem_cgroup_killable(memcg)) {
			if (decision)
				decision->skipped_unkillable++;
			bpf_put_mem_cgroup(memcg);
			continue;
		}

		usage = bpf_mem_cgroup_usage(memcg);
		pgscan = memcg_pgscan(memcg);
		delta = oomd_pgscan_delta(policy, pgscan);
		swap_usage = bpf_mem_cgroup_page_state(memcg, swap_item);

		if (decision)
			decision->scanned_candidates++;

		if (pgscan == 0 && usage == 0) {
			bpf_put_mem_cgroup(memcg);
			continue;
		}

		if (oomd_better_candidate(preference, delta, usage,
					  best_preference, best_delta,
					  best_usage, have_best)) {
			best_preference = preference;
			best_delta = delta;
			best_usage = usage;
			have_best = true;

			if (chosen)
				bpf_put_mem_cgroup(chosen);
			chosen = bpf_get_mem_cgroup(&memcg->css);

			if (decision) {
				decision->victim_cgid = cgid;
				decision->victim_usage = usage;
				decision->victim_pgscan = pgscan;
				decision->victim_pgscan_delta = delta;
				decision->victim_swap_usage = swap_usage;
			}
		}

		bpf_put_mem_cgroup(memcg);
	}
	bpf_rcu_read_unlock();

	if (chosen) {
		ret = oomd_kill_memcg(oc, chosen, decision);
		bpf_put_mem_cgroup(chosen);
	}

out_put_root:
	bpf_put_mem_cgroup(root_memcg);
	return ret;
}

SEC(".struct_ops.link")
struct bpf_oom_ops test_bpf_oomd = {
	.name = "bpf_systemd_oomd_policy",
	.handle_out_of_memory = (void *)test_oomd_out_of_memory,
};
