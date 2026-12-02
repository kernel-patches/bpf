/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __TEST_OOM_RAISE_MAX_H
#define __TEST_OOM_RAISE_MAX_H

struct raise_max_args {
	__u64 cgroup_id;
	__u64 max_bytes;
};

#endif /* __TEST_OOM_RAISE_MAX_H */
