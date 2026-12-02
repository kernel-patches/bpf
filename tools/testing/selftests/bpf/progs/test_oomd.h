/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __TEST_OOMD_H
#define __TEST_OOMD_H

#define OOM_SCORE_ADJ_MIN	(-1000)

enum oomd_preference {
	OOMD_PREFERENCE_NONE,
	OOMD_PREFERENCE_AVOID,
	OOMD_PREFERENCE_OMIT,
};

struct oomd_policy {
	__u8 preference;
	__u8 _pad[7];
	__u64 last_pgscan;
};

struct oomd_decision {
	__u64 root_cgid;
	__u64 victim_cgid;
	__u64 victim_usage;
	__u64 victim_pgscan;
	__u64 victim_pgscan_delta;
	__u64 victim_swap_usage;
	__u64 killed_pid;
	__u64 scanned_candidates;
	__u64 skipped_omit;
	__u64 skipped_unkillable;
	__s32 kill_ret;
};

#endif /* __TEST_OOMD_H */
