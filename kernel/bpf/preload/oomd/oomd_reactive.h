/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __BPF_PRELOAD_OOMD_REACTIVE_H
#define __BPF_PRELOAD_OOMD_REACTIVE_H

#include "oomd_priority.h"

struct oomd_decision {
	__u64 target_cgid;
	__u64 terminated_pid;
	__u64 scanned_candidates;
	__u64 skipped_omit;
	__u64 skipped_min_priority;
	__u64 skipped_ineligible;
	__s32 terminate_ret;
	__u32 _pad;
};

#endif /* __BPF_PRELOAD_OOMD_REACTIVE_H */
