/* SPDX-License-Identifier: GPL-2.0-or-later */

#ifndef __BPF_OOM_H
#define __BPF_OOM_H

#include <linux/types.h>

struct cgroup;
struct oom_control;

#define BPF_OOM_NAME_MAX_LEN 64

/**
 * struct bpf_oom_ops - BPF operations for customizing OOM handling
 */
struct bpf_oom_ops {
	/**
	 * @handle_out_of_memory: Out of memory BPF handler, invoked before the
	 * in-kernel OOM selector.
	 *
	 * Receives @oc describing the OOM scope/constraint and @cgrp where this
	 * policy instance is attached. Return a positive value (> 0) if the
	 * OOM event was handled (either by freeing/expanding memory or
	 * backing off for an already-exiting task), or <= 0 to defer to the
	 * next handler in the hierarchy and ultimately the in-kernel OOM
	 * handler.
	 */
	int (*handle_out_of_memory)(struct oom_control *oc,
				    struct cgroup *cgrp);

	/**
	 * @name: BPF OOM policy name logged in OOM reports.
	 */
	char name[BPF_OOM_NAME_MAX_LEN];
};

#if defined(CONFIG_CGROUP_BPF) && defined(CONFIG_MEMCG)
bool bpf_handle_oom(struct oom_control *oc);
#else
static inline bool bpf_handle_oom(struct oom_control *oc)
{
	return false;
}
#endif

#endif /* __BPF_OOM_H */
