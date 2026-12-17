/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Periodic memory.stat pgscan delta tracking for BPF OOMd candidate ranking.
 */
#ifndef __BPF_PRELOAD_OOMD_PGSCAN_BPF_H
#define __BPF_PRELOAD_OOMD_PGSCAN_BPF_H

#include "oomd_common.bpf.h"

#define OOMD_PGSCAN_INTERVAL_NS	OOMD_NSEC_PER_SEC
#define OOMD_PGSCAN_MAX_AGE_NS	(2ULL * OOMD_NSEC_PER_SEC)

struct oomd_pgscan_entry {
	struct bpf_spin_lock lock;
	__u64 last_total;
	__u64 last_delta;
	__u64 sample_ns;
};

enum node_stat_item {
	PGSCAN_KSWAPD,
	PGSCAN_DIRECT,
	PGSCAN_KHUGEPAGED,
	PGSCAN_PROACTIVE,
};

unsigned long bpf_mem_cgroup_page_state(struct mem_cgroup *memcg, int idx) __ksym;
void bpf_mem_cgroup_flush_stats(struct mem_cgroup *memcg) __ksym;

static __always_inline __u64 oomd_memcg_pgscan(struct mem_cgroup *memcg)
{
	__u64 total = 0;

	total += bpf_mem_cgroup_page_state(memcg,
					   bpf_core_enum_value(enum node_stat_item,
							       PGSCAN_KSWAPD));
	total += bpf_mem_cgroup_page_state(memcg,
					   bpf_core_enum_value(enum node_stat_item,
							       PGSCAN_DIRECT));
	if (bpf_core_enum_value_exists(enum node_stat_item, PGSCAN_KHUGEPAGED))
		total += bpf_mem_cgroup_page_state(memcg,
						   bpf_core_enum_value(enum node_stat_item,
								       PGSCAN_KHUGEPAGED));
	if (bpf_core_enum_value_exists(enum node_stat_item, PGSCAN_PROACTIVE))
		total += bpf_mem_cgroup_page_state(memcg,
						   bpf_core_enum_value(enum node_stat_item,
								       PGSCAN_PROACTIVE));

	return total;
}

/*
 * Record a periodic pgscan snapshot for @cgrp in per-cgroup local storage.
 * The first observation, or one following an idle gap longer than @max_age_ns,
 * sets a fresh baseline with last_delta == 0 so stale scans are not considered.
 */
static __always_inline void oomd_pgscan_sample(void *state_map,
					       struct cgroup *cgrp,
					       __u64 pgscan, __u64 now_ns,
					       __u64 max_age_ns)
{
	struct oomd_pgscan_entry *cur;

	if (!cgrp)
		return;
	cur = bpf_cgrp_storage_get(state_map, cgrp, NULL,
				   BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!cur)
		return;

	bpf_spin_lock(&cur->lock);
	if (cur->sample_ns && now_ns >= cur->sample_ns &&
	    now_ns - cur->sample_ns <= max_age_ns &&
	    pgscan >= cur->last_total)
		cur->last_delta = pgscan - cur->last_total;
	else
		cur->last_delta = 0;
	cur->last_total = pgscan;
	cur->sample_ns = now_ns;
	bpf_spin_unlock(&cur->lock);
}

/* Flush stats once and snapshot pgscan across @base_memcg's subtree. */
static __always_inline void
oomd_pgscan_sample_tree(void *state_map, struct mem_cgroup *base_memcg,
			__u64 max_age_ns)
{
	struct cgroup_subsys_state *pos;
	__u64 now_ns;

	bpf_mem_cgroup_flush_stats(base_memcg);
	now_ns = bpf_ktime_get_ns();

	bpf_rcu_read_lock();
	bpf_for_each(css, pos, &base_memcg->css, BPF_CGROUP_ITER_DESCENDANTS_PRE) {
		struct mem_cgroup *memcg;
		struct cgroup *cgrp;

		if (!(BPF_CORE_READ(pos, flags) & CSS_ONLINE))
			continue;
		if (!(BPF_CORE_READ(pos, nr_populated_csets) +
		      BPF_CORE_READ(pos, nr_populated_children)))
			continue;
		cgrp = pos->cgroup;
		if (!cgrp)
			continue;
		memcg = bpf_get_mem_cgroup(pos);
		if (!memcg)
			continue;
		oomd_pgscan_sample(state_map, cgrp, oomd_memcg_pgscan(memcg),
				   now_ns, max_age_ns);
		bpf_put_mem_cgroup(memcg);
	}
	bpf_rcu_read_unlock();
}

/*
 * Return recent pgscan activity (last periodic delta plus any scans since that
 * sample), decaying to 0 once the stored sample is older than @max_age_ns.
 */
static __always_inline __u64 oomd_pgscan_read(void *state_map,
					      struct cgroup *cgrp,
					      __u64 pgscan, __u64 now_ns,
					      __u64 max_age_ns)
{
	struct oomd_pgscan_entry *e;
	__u64 last_total, last_delta, sample_ns, delta;

	if (!cgrp)
		return 0;
	e = bpf_cgrp_storage_get(state_map, cgrp, NULL, 0);
	if (!e)
		return 0;

	bpf_spin_lock(&e->lock);
	sample_ns = e->sample_ns;
	last_total = e->last_total;
	last_delta = e->last_delta;
	bpf_spin_unlock(&e->lock);

	if (!sample_ns ||
	    (now_ns > sample_ns && now_ns - sample_ns > max_age_ns))
		return 0;

	delta = last_delta;
	if (pgscan > last_total)
		delta += pgscan - last_total;
	return delta;
}

#endif /* __BPF_PRELOAD_OOMD_PGSCAN_BPF_H */
