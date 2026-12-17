/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __BPF_PRELOAD_OOMD_THRESHOLD_H
#define __BPF_PRELOAD_OOMD_THRESHOLD_H

#include <linux/bpf.h>
#include <linux/types.h>

#define OOM_THRESHOLD_POLL_INTERVAL_MS 1000

/*
 * Atomic trigger configuration. Userspace updates with BPF_F_LOCK so
 * free_mem_target and base_cgid change together and a cgroup-scoped target
 * cannot race into a global OOM.
 */
struct oomd_threshold_config {
	struct bpf_spin_lock lock;
	__u32 __pad;
	__u64 free_mem_target;
	__u64 base_cgid;
};

/* Counters exported for tests and observability. */
enum oom_threshold_stat {
	OOM_THRESHOLD_STAT_TIMER_TICKS,
	OOM_THRESHOLD_STAT_RECLAIM_RUNS,
	OOM_THRESHOLD_STAT_OOM_DECLARED,
	OOM_THRESHOLD_STAT_BELOW_THRESHOLD_EVENTS,
	OOM_THRESHOLD_STAT_COUNT,
};

#endif /* __BPF_PRELOAD_OOMD_THRESHOLD_H */
