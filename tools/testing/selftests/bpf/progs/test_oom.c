// SPDX-License-Identifier: GPL-2.0-only
/*
 * Example BPF OOM policy for selftests (not intended for production use).
 *
 * Exercises bpf_oom_ops attachment, hierarchical delegation (returning 0 on
 * the subtree root and handling on root), and bpf_oom_kill_process() by
 * terminating all tasks in the largest eligible leaf cgroup (similar to
 * memory.oom.group semantics).
 */
#include "vmlinux.h"
#include <linux/oom.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char _license[] SEC("license") = "GPL";

#ifndef MMF_OOM_SKIP
#define MMF_OOM_SKIP 21
#endif

int delegated_calls;
int handled_calls;

static bool mem_cgroup_has_oom_victim(struct mem_cgroup *memcg)
{
	struct task_struct *task;

	bpf_for_each(css_task, task, &memcg->css,
		     CSS_TASK_ITER_PROCS | CSS_TASK_ITER_WITH_DEAD) {
		struct mm_struct *oom_mm = BPF_CORE_READ(task, signal, oom_mm);
		unsigned long flags = 0;

		if (!oom_mm)
			continue;
		if (BPF_CORE_READ_INTO(&flags, oom_mm, flags.__mm_flags[0]) < 0)
			continue;
		if (!(flags & (1UL << MMF_OOM_SKIP)))
			return true;
	}

	return false;
}

static bool mem_cgroup_killable(struct mem_cgroup *memcg)
{
	struct task_struct *task;
	bool has_task = false;

	bpf_for_each(css_task, task, &memcg->css, CSS_TASK_ITER_PROCS) {
		has_task = true;
		if (task->signal->oom_score_adj == OOM_SCORE_ADJ_MIN)
			return false;
	}

	return has_task;
}

/*
 * Find the largest leaf cgroup (ignoring page cache) without exempt tasks
 * and terminate all belonging tasks.
 */
SEC("struct_ops.s/handle_out_of_memory")
int BPF_PROG(test_out_of_memory, struct oom_control *oc, struct cgroup *cgrp)
{
	struct task_struct *task;
	struct mem_cgroup *root_memcg = oc->memcg;
	struct mem_cgroup *memcg, *chosen = NULL;
	struct cgroup_subsys_state *css_pos, *css;
	unsigned long usage, max_usage = 0;
	unsigned long pagecache = 0;
	int ret = 0;

	if (root_memcg)
		root_memcg = bpf_get_mem_cgroup(&root_memcg->css);
	else
		root_memcg = bpf_get_root_mem_cgroup();

	if (!root_memcg)
		return 0;

	css = &root_memcg->css;
	if (css && css->cgroup == cgrp) {
		delegated_calls++;
		goto exit;
	}

	bpf_rcu_read_lock();
	bpf_for_each(css, css_pos, &root_memcg->css, BPF_CGROUP_ITER_DESCENDANTS_POST) {
		if (css_pos->nr_descendants)
			continue;

		memcg = bpf_get_mem_cgroup(css_pos);
		if (!memcg)
			continue;

		/*
		 * If any task in the subtree is already exiting due to OOM,
		 * back off and let it release memory.
		 */
		if (mem_cgroup_has_oom_victim(memcg)) {
			bpf_put_mem_cgroup(memcg);
			ret = 1;
			break;
		}

		usage = bpf_mem_cgroup_usage(memcg);
		pagecache = bpf_mem_cgroup_page_state(memcg, NR_FILE_PAGES);

		if (usage > pagecache)
			usage -= pagecache;
		else
			usage = 0;

		if (usage > max_usage && mem_cgroup_killable(memcg)) {
			max_usage = usage;
			if (chosen)
				bpf_put_mem_cgroup(chosen);
			chosen = bpf_get_mem_cgroup(&memcg->css);
		}

		bpf_put_mem_cgroup(memcg);
	}
	bpf_rcu_read_unlock();

	if (ret || !chosen)
		goto put_chosen;

	bpf_for_each(css_task, task, &chosen->css, CSS_TASK_ITER_PROCS) {
		struct task_struct *t = bpf_task_acquire(task);

		if (t) {
			if (!bpf_oom_kill_process(oc, t, "bpf oom test")) {
				ret = 1;
				handled_calls++;
			}
			bpf_task_release(t);
		}
	}

put_chosen:
	if (chosen)
		bpf_put_mem_cgroup(chosen);
exit:
	bpf_put_mem_cgroup(root_memcg);

	return ret;
}

SEC(".struct_ops.link")
struct bpf_oom_ops test_bpf_oom = {
	.name = "bpf_test_policy",
	.handle_out_of_memory = (void *)test_out_of_memory,
};
