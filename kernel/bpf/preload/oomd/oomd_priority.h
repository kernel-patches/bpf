/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __BPF_PRELOAD_OOMD_PRIORITY_H
#define __BPF_PRELOAD_OOMD_PRIORITY_H

#include <linux/types.h>

#ifndef OOM_SCORE_ADJ_MIN
#define OOM_SCORE_ADJ_MIN	(-1000)
#endif
#ifndef OOM_SCORE_ADJ_MAX
#define OOM_SCORE_ADJ_MAX	1000
#endif

/*
 * Cgroup OOM priority scale matching oom_score_adj [-1000, 1000]
 * (higher values are terminated first; <= OOMD_PRIORITY_OMIT are omitted).
 */
#define OOMD_PRIORITY_OMIT	OOM_SCORE_ADJ_MIN
#define OOMD_PRIORITY_AVOID	(-500)
#define OOMD_PRIORITY_DEFAULT	0
#define OOMD_PRIORITY_MAX	OOM_SCORE_ADJ_MAX

#endif /* __BPF_PRELOAD_OOMD_PRIORITY_H */
