/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __BPF_PRELOAD_OOMD_PSI_H
#define __BPF_PRELOAD_OOMD_PSI_H

#define OOMD_PSI_DEFAULT_COOLDOWN_MS	5000

/* Counters exported for tests and observability. */
enum oomd_psi_stat {
	OOMD_PSI_STAT_PRESSURE_EVENTS,
	OOMD_PSI_STAT_RECLAIM_RUNS,
	OOMD_PSI_STAT_OOM_DECLARED,
	OOMD_PSI_STAT_LAST_PRESSURED_CGROUP,
	OOMD_PSI_STAT_COUNT,
};

#endif /* __BPF_PRELOAD_OOMD_PSI_H */
