/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * BPF OOMd cgroup candidate selection and whole-cgroup termination.
 *
 * Candidate selection follows a systemd-oomd-style model mapped to a scalar
 * priority on the oom_score_adj scale [-1000, 1000] (higher is chosen first):
 *  - Special xattrs user.oomd_omit (-1000), user.oomd_avoid (-500), and
 *    user.oomd_priority=<int> can be set on cgroups owned by root (if multiple
 *    are set on a cgroup, the lowest / most protective priority wins).
 *  - Unmarked cgroups inherit their parent's priority (default 0 at root).
 *  - Cgroups with priority <= -1000 and their children are exempt.
 *  - Ties within a priority tier are broken by pgscan delta, then memory usage.
 *  - The search traverses the cgroup hierarchy, greedily descending into the
 *    best non-leaf candidate at each level; a leaf or non-root
 *    memory.oom.group cgroup is terminated.
 */
#ifndef __BPF_PRELOAD_OOMD_CGROUP_SELECTION_BPF_H
#define __BPF_PRELOAD_OOMD_CGROUP_SELECTION_BPF_H

#include "oomd_common.bpf.h"
#include "oomd_cgroup_priority.bpf.h"
#include "oomd_pgscan.bpf.h"

/* Kernel-internal constants not exposed in UAPI headers. */
#define PF_KTHREAD		0x00200000
#define CSS_TASK_ITER_PROCS	(1U << 0)
#define CSS_TASK_ITER_WITH_DEAD	(1U << 2)
#define MMF_OOM_SKIP		21

/* Must be powers of two; indices are masked with (N - 1). */
#define OOMD_MAX_DFS_DEPTH	32
#define OOMD_MAX_DFS_STEPS	512
#define OOMD_MAX_WALK_CGROUPS	64

typedef struct {
	unsigned long __mm_flags[1];
} __attribute__((preserve_access_index)) mm_flags_t;

struct mm_struct {
	mm_flags_t flags;
} __attribute__((preserve_access_index));

struct signal_struct {
	short oom_score_adj;
	struct mm_struct *oom_mm;
} __attribute__((preserve_access_index));

struct task_struct {
	unsigned int flags;
	int pid;
	int tgid;
	struct mm_struct *mm;
	struct task_struct *real_parent;
	void *vfork_done;
	struct signal_struct *signal;
} __attribute__((preserve_access_index));

enum oom_constraint {
	CONSTRAINT_NONE,
	CONSTRAINT_CPUSET,
	CONSTRAINT_MEMORY_POLICY,
	CONSTRAINT_MEMCG,
};

struct oom_control {
	struct mem_cgroup *memcg;
	enum oom_constraint constraint;
	bool bpf_declared;
} __attribute__((preserve_access_index));

struct bpf_oom_ops {
	int (*handle_out_of_memory)(struct oom_control *oc,
				    struct cgroup *cgrp);
	char name[64];
} __attribute__((preserve_access_index));

struct bpf_iter_css_task {
	__u64 __opaque[1];
} __attribute__((aligned(8)));

int bpf_iter_css_task_new(struct bpf_iter_css_task *it,
			  struct cgroup_subsys_state *css,
			  unsigned int flags) __ksym;
struct task_struct *bpf_iter_css_task_next(struct bpf_iter_css_task *it) __ksym;
void bpf_iter_css_task_destroy(struct bpf_iter_css_task *it) __ksym;
struct task_struct *bpf_task_acquire(struct task_struct *p) __ksym;
void bpf_task_release(struct task_struct *p) __ksym;
int bpf_oom_kill_process(struct oom_control *oc, struct task_struct *task,
			 const char *message__str) __ksym;

static __always_inline bool oomd_cgroup_populated(struct cgroup *cgrp)
{
	return BPF_CORE_READ(cgrp, self.nr_populated_csets) +
	       BPF_CORE_READ(cgrp, self.nr_populated_children);
}

static __always_inline bool oomd_mm_is_active(struct mm_struct *mm)
{
	unsigned long flags = 0;

	if (!mm)
		return false;

	if (BPF_CORE_READ_INTO(&flags, mm, flags.__mm_flags[0]) < 0)
		return false;
	return !(flags & (1UL << MMF_OOM_SKIP));
}

static __always_inline bool oomd_task_eligible(struct task_struct *task)
{
	struct mm_struct *mm;

	if (!task)
		return false;

	/* Skip kernel threads. */
	if (BPF_CORE_READ(task, flags) & PF_KTHREAD)
		return false;

	/* Skip init (PID 1). */
	if (BPF_CORE_READ(task, tgid) == 1)
		return false;

	/* Skip tasks without a live address space or already reaped (MMF_OOM_SKIP). */
	mm = BPF_CORE_READ(task, mm);
	if (!oomd_mm_is_active(mm))
		return false;

	/* Skip tasks currently in vfork(), which bpf_oom_kill_process() rejects. */
	if (BPF_CORE_READ(task, vfork_done) &&
	    BPF_CORE_READ(task, real_parent, mm) == mm)
		return false;

	/* Skip tasks explicitly protected from OOM selection. */
	if (BPF_CORE_READ(task, signal, oom_score_adj) <= OOM_SCORE_ADJ_MIN)
		return false;

	return true;
}

static __always_inline bool
oomd_memcg_has_local_eligible_task(struct mem_cgroup *m)
{
	struct task_struct *task;

	bpf_for_each(css_task, task, &m->css, 0) {
		if (oomd_task_eligible(task))
			return true;
	}
	return false;
}

/* Return true if memcg (or any descendant) contains at least one eligible task. */
static __always_inline bool oomd_mem_cgroup_has_eligible_task(struct mem_cgroup *memcg)
{
	struct cgroup_subsys_state *pos;
	bool has_eligible = false;

	bpf_for_each(css, pos, &memcg->css, BPF_CGROUP_ITER_DESCENDANTS_PRE) {
		struct mem_cgroup *m;

		if (!(BPF_CORE_READ(pos, flags) & CSS_ONLINE) ||
		    !BPF_CORE_READ(pos, nr_populated_csets))
			continue;
		m = bpf_get_mem_cgroup(pos);
		if (!m)
			continue;
		has_eligible = oomd_memcg_has_local_eligible_task(m);
		bpf_put_mem_cgroup(m);
		if (has_eligible)
			break;
	}

	return has_eligible;
}

/* Return true if any task in memcg (or its descendants) is already exiting via OOM. */
static __always_inline bool oomd_mem_cgroup_has_oom_target(struct mem_cgroup *memcg)
{
	struct cgroup_subsys_state *pos;
	struct task_struct *task;
	bool has_target = false;

	bpf_for_each(css, pos, &memcg->css, BPF_CGROUP_ITER_DESCENDANTS_PRE) {
		struct mem_cgroup *m;

		if (!(BPF_CORE_READ(pos, flags) & CSS_ONLINE) ||
		    !BPF_CORE_READ(pos, nr_populated_csets))
			continue;
		m = bpf_get_mem_cgroup(pos);
		if (!m)
			continue;
		bpf_for_each(css_task, task, &m->css,
			     CSS_TASK_ITER_PROCS | CSS_TASK_ITER_WITH_DEAD) {
			if (oomd_mm_is_active(BPF_CORE_READ(task, signal, oom_mm))) {
				has_target = true;
				break;
			}
		}
		bpf_put_mem_cgroup(m);
		if (has_target)
			break;
	}

	return has_target;
}

/* Scratch state for oomd_select_victim_memcg(); caller supplies map-backed storage. */
struct oomd_select_state {
	__u64 gen;
	__u64 stack_cgids[OOMD_MAX_DFS_DEPTH];
	int stack_prios[OOMD_MAX_DFS_DEPTH];
	__u64 walk_ids[OOMD_MAX_WALK_CGROUPS];
	char xattr_buf[OOMD_XATTR_BUF_SZ];
};

struct oomd_select_stats {
	__u64 scanned_candidates;
	__u64 skipped_omit;
	__u64 skipped_min_priority;
	__u64 skipped_ineligible;
};

static __always_inline bool oomd_better_candidate(int prio, __u64 delta,
						  __u64 usage, int best_prio,
						  __u64 best_delta,
						  __u64 best_usage,
						  bool have_best)
{
	if (!have_best)
		return true;
	if (prio != best_prio)
		return prio > best_prio;
	if (delta != best_delta)
		return delta > best_delta;
	return usage > best_usage;
}

struct oomd_select_opts {
	void *visited_map;
	void *pgscan_map;
	__u64 now_ns;
	__u64 pgscan_max_age_ns;
	int min_priority;
	bool skip_base;
	bool tiebreak_cgid;
};

struct oomd_best_child {
	__u64 cgid;
	__u64 delta;
	__u64 usage;
	int prio;
	bool has_child;
	bool found;
};

/* Scan online children of @cur and pick the highest-ranked unvisited one. */
static __always_inline void
oomd_select_best_child(struct mem_cgroup *cur, int cur_prio, __u64 gen,
		       struct oomd_select_state *st,
		       const struct oomd_select_opts *opts,
		       struct oomd_select_stats *stats,
		       struct oomd_best_child *best)
{
	struct cgroup_subsys_state *pos;

	best->cgid = 0;
	best->delta = 0;
	best->usage = 0;
	best->prio = OOMD_PRIORITY_OMIT;
	best->has_child = false;
	best->found = false;

	bpf_rcu_read_lock();
	bpf_for_each(css, pos, &cur->css, BPF_CGROUP_ITER_CHILDREN) {
		struct mem_cgroup *child;
		struct cgroup *ccgrp;
		__u64 ccgid, usage, delta = 0, *seen;
		int cprio = cur_prio;

		if (!(BPF_CORE_READ(pos, flags) & CSS_ONLINE))
			continue;
		child = bpf_get_mem_cgroup(pos);
		if (!child)
			continue;
		best->has_child = true;

		ccgrp = pos->cgroup;
		ccgid = oomd_cgroup_id(ccgrp);
		if (!ccgid) {
			bpf_put_mem_cgroup(child);
			continue;
		}

		seen = bpf_map_lookup_elem(opts->visited_map, &ccgid);
		if (seen && *seen == gen) {
			bpf_put_mem_cgroup(child);
			continue;
		}

		if (!ccgrp || !oomd_cgroup_populated(ccgrp)) {
			bpf_put_mem_cgroup(child);
			continue;
		}

		oomd_cgroup_priority(ccgrp, st->xattr_buf,
				     sizeof(st->xattr_buf), &cprio);
		if (cprio <= OOMD_PRIORITY_OMIT) {
			if (stats)
				stats->skipped_omit++;
			bpf_put_mem_cgroup(child);
			continue;
		}

		usage = bpf_mem_cgroup_usage(child);
		if (!usage) {
			bpf_put_mem_cgroup(child);
			continue;
		}
		if (opts->pgscan_map)
			delta = oomd_pgscan_read(opts->pgscan_map, ccgrp,
						 oomd_memcg_pgscan(child),
						 opts->now_ns,
						 opts->pgscan_max_age_ns);

		if (oomd_better_candidate(cprio, delta, usage,
					  best->prio, best->delta,
					  best->usage, best->found) ||
		    (opts->tiebreak_cgid && best->found &&
		     cprio == best->prio && delta == best->delta &&
		     usage == best->usage && ccgid > best->cgid)) {
			best->prio = cprio;
			best->delta = delta;
			best->usage = usage;
			best->cgid = ccgid;
			best->found = true;
		}

		bpf_put_mem_cgroup(child);
	}
	bpf_rcu_read_unlock();
}

/*
 * Select a target cgroup under @base_memcg via greedy DFS with
 * backtracking (using a generation-tagged LRU hash map in @opts->visited_map).
 * Stops immediately if @base_memcg or any root-owned ancestor is marked "omit".
 * Treats leaf cgroups and non-root memory.oom.group cgroups as selectable units
 * and backtracks when a unit has no eligible tasks.
 *
 * Caller must NOT hold bpf_rcu_read_lock(). Returns an acquired mem_cgroup
 * reference (caller releases with bpf_put_mem_cgroup()) or NULL.
 */
static __always_inline struct mem_cgroup *
oomd_select_victim_memcg(struct mem_cgroup *base_memcg,
			 struct oomd_select_state *st,
			 const struct oomd_select_opts *opts,
			 __u64 *out_cgid, struct oomd_select_stats *stats)
{
	struct cgroup *base_cgrp;
	struct mem_cgroup *chosen = NULL;
	__u64 gen, base_cgid = 0;
	int base_prio = OOMD_PRIORITY_DEFAULT;
	__u32 depth = 0;
	int step;

	bpf_rcu_read_lock();
	base_cgrp = BPF_CORE_READ(base_memcg, css.cgroup);
	if (!base_cgrp || !oomd_cgroup_populated(base_cgrp)) {
		bpf_rcu_read_unlock();
		return NULL;
	}
	if (!oomd_resolve_base_priority(&base_memcg->css, st->xattr_buf,
					sizeof(st->xattr_buf), &base_prio)) {
		bpf_rcu_read_unlock();
		if (stats)
			stats->skipped_omit++;
		return NULL;
	}
	base_cgid = oomd_cgroup_id(base_cgrp);
	bpf_rcu_read_unlock();

	if (!base_cgid)
		return NULL;

	gen = ++st->gen;
	if (!gen)
		gen = ++st->gen;

	st->stack_cgids[0] = base_cgid;
	st->stack_prios[0] = base_prio;

	bpf_for(step, 0, OOMD_MAX_DFS_STEPS) {
		__u32 d = depth & (OOMD_MAX_DFS_DEPTH - 1);
		__u64 cur_cgid = st->stack_cgids[d];
		int cur_prio = st->stack_prios[d];
		struct oomd_best_child best = {};
		struct mem_cgroup *cur;
		bool is_oom_group, is_depth_cap;

		if (depth == 0) {
			bpf_rcu_read_lock();
			cur = bpf_get_mem_cgroup(&base_memcg->css);
			bpf_rcu_read_unlock();
		} else {
			cur = oomd_memcg_from_id(cur_cgid);
		}
		if (!cur) {
			if (depth == 0)
				break;
			bpf_map_update_elem(opts->visited_map, &cur_cgid, &gen,
					    BPF_ANY);
			depth--;
			continue;
		}

		is_oom_group = !(depth == 0 && opts->skip_base) &&
			       BPF_CORE_READ(cur, oom_group);
		is_depth_cap = depth + 1 >= OOMD_MAX_DFS_DEPTH;

		/* If oom.group is not set and the depth cap not reached, traverse down a level. */
		if (!is_oom_group && !is_depth_cap)
			oomd_select_best_child(cur, cur_prio, gen, st, opts,
					       stats, &best);

		/* Descend into the highest-ranked unvisited child. */
		if (best.found) {
			bpf_put_mem_cgroup(cur);
			if (depth + 1 < OOMD_MAX_DFS_DEPTH) {
				depth++;
				st->stack_cgids[depth & (OOMD_MAX_DFS_DEPTH - 1)] = best.cgid;
				st->stack_prios[depth & (OOMD_MAX_DFS_DEPTH - 1)] = best.prio;
			} else {
				bpf_map_update_elem(opts->visited_map,
						    &best.cgid, &gen, BPF_ANY);
			}
			continue;
		}

		/* Terminal candidate (oom.group or leaf within depth cap): select if eligible. */
		if (is_oom_group ||
		    (!is_depth_cap && !best.has_child &&
		     !(depth == 0 && opts->skip_base))) {
			if (cur_prio < opts->min_priority) {
				if (stats)
					stats->skipped_min_priority++;
			} else {
				bool has_elig;

				bpf_rcu_read_lock();
				has_elig = oomd_mem_cgroup_has_eligible_task(cur);
				bpf_rcu_read_unlock();

				if (has_elig) {
					if (stats)
						stats->scanned_candidates++;
					if (out_cgid)
						*out_cgid = cur_cgid;
					chosen = cur;
					break;
				}
				if (stats)
					stats->skipped_ineligible++;
			}
		}

		/* No eligible candidate here; mark visited and backtrack up a level. */
		bpf_map_update_elem(opts->visited_map, &cur_cgid, &gen,
				    BPF_ANY);
		bpf_put_mem_cgroup(cur);
		if (depth == 0)
			break;
		depth--;
	}

	return chosen;
}

static __always_inline __u32
oomd_collect_populated_cgroups(struct mem_cgroup *root, __u64 *walk_ids)
{
	struct cgroup_subsys_state *pos;
	__u32 nr = 0;

	bpf_rcu_read_lock();
	bpf_for_each(css, pos, &root->css, BPF_CGROUP_ITER_DESCENDANTS_PRE) {
		struct cgroup *cgrp = pos->cgroup;
		struct mem_cgroup *m;
		bool has_elig;
		__u64 cgid;

		if (nr >= OOMD_MAX_WALK_CGROUPS)
			break;
		if (!cgrp || !(BPF_CORE_READ(pos, flags) & CSS_ONLINE) ||
		    !BPF_CORE_READ(pos, nr_populated_csets))
			continue;
		m = bpf_get_mem_cgroup(pos);
		if (!m)
			continue;
		has_elig = oomd_memcg_has_local_eligible_task(m);
		bpf_put_mem_cgroup(m);
		if (!has_elig)
			continue;
		cgid = oomd_cgroup_id(cgrp);
		if (cgid)
			walk_ids[nr++] = cgid;
	}
	bpf_rcu_read_unlock();

	return nr;
}

/*
 * Terminate all eligible tasks in @chosen (and any populated descendants, e.g.
 * for a non-leaf memory.oom.group unit) via bpf_oom_kill_process(). Skips tasks
 * already carrying an active oom_mm so a memory.oom.group pass does not trigger
 * duplicate reports, without returning early in case the first task exits via
 * task_will_free_mem().
 *
 * Caller must be in sleepable context without bpf_rcu_read_lock(). Returns 1
 * if at least one task was terminated or already exiting via OOM, else 0.
 */
static __always_inline int
oomd_terminate_memcg(struct oom_control *oc, struct mem_cgroup *chosen,
		     __u64 *walk_ids, const char *msg, __u64 *out_pid,
		     __s32 *out_ret, __u32 *out_terminated)
{
	__u32 nr, terminated = 0;
	int i, handled = 0;

	nr = oomd_collect_populated_cgroups(chosen, walk_ids);

	bpf_for(i, 0, nr) {
		struct mem_cgroup *m;
		struct task_struct *task;
		__u64 cgid = walk_ids[i & (OOMD_MAX_WALK_CGROUPS - 1)];

		m = oomd_memcg_from_id(cgid);
		if (!m)
			continue;

		bpf_for_each(css_task, task, &m->css, 0) {
			struct task_struct *t;
			int err;

			if (!oomd_task_eligible(task))
				continue;
			if (oomd_mm_is_active(BPF_CORE_READ(task, signal, oom_mm))) {
				if (!terminated && out_pid && !*out_pid)
					*out_pid = BPF_CORE_READ(task, pid);
				handled = 1;
				continue;
			}

			t = bpf_task_acquire(task);
			if (!t)
				continue;
			err = bpf_oom_kill_process(oc, t, msg);
			if (out_ret && !terminated)
				*out_ret = err;
			if (!err) {
				if (out_pid && !*out_pid)
					*out_pid = BPF_CORE_READ(t, pid);
				terminated++;
				handled = 1;
			}
			bpf_task_release(t);
		}
		bpf_put_mem_cgroup(m);
	}

	if (out_terminated)
		*out_terminated = terminated;
	return handled;
}

#endif /* __BPF_PRELOAD_OOMD_CGROUP_SELECTION_BPF_H */
