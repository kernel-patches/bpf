/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __TEST_OOM_PROACTIVE_KILL_H
#define __TEST_OOM_PROACTIVE_KILL_H

struct proactive_kill_args {
	__u64 cgroup_id;
	__u64 flags;
	__s32 pid;
	__u32 wait_on_oom_lock;
};

#endif /* __TEST_OOM_PROACTIVE_KILL_H */
