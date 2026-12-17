/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Root-owned cgroup xattr policy resolution for BPF OOMd.
 *
 * Reads systemd-oomd-style cgroup xattrs (user.oomd_omit, user.oomd_avoid)
 * only on root-owned cgroups so unprivileged users cannot exempt delegated
 * subtrees.
 */
#ifndef __BPF_PRELOAD_OOMD_CGROUP_PRIORITY_BPF_H
#define __BPF_PRELOAD_OOMD_CGROUP_PRIORITY_BPF_H

#include "oomd_common.bpf.h"

#define OOMD_XATTR_BUF_SZ	16
#define OOMD_S_IWGRP		00020
#define OOMD_S_IWOTH		00002
#define OOMD_S_ISVTX		01000

int bpf_cgroup_read_xattr(struct cgroup *cgroup, const char *name__str,
			  struct bpf_dynptr *value_p) __ksym;

/*
 * Only honor user.oomd_omit / user.oomd_avoid on root-owned cgroups that are
 * not writable by non-root users via group/world permissions, so unprivileged
 * users cannot exempt their own delegated subtrees.
 * A NULL kernfs_iattrs means default ownership (UID 0, GID 0).
 */
static __always_inline bool oomd_cgroup_is_root_owned(struct cgroup *cgrp)
{
	struct kernfs_node *kn = NULL;
	struct kernfs_iattrs *iattr = NULL;
	__u32 uid = 0, gid = 0;
	__u16 mode = 0;

	if (!cgrp)
		return false;
	if (BPF_CORE_READ_INTO(&kn, cgrp, kn) < 0 || !kn)
		return false;
	if (BPF_CORE_READ_INTO(&mode, kn, mode) < 0)
		return false;
	if (BPF_CORE_READ_INTO(&iattr, kn, iattr) < 0)
		return false;
	if (iattr) {
		if (BPF_CORE_READ_INTO(&uid, iattr, ia_uid.val) < 0)
			return false;
		if (BPF_CORE_READ_INTO(&gid, iattr, ia_gid.val) < 0)
			return false;
	}
	if (uid != 0)
		return false;
	if (!(mode & OOMD_S_ISVTX)) {
		if (mode & OOMD_S_IWOTH)
			return false;
		if ((mode & OOMD_S_IWGRP) && gid != 0)
			return false;
	}
	return true;
}

static __always_inline bool oomd_cgroup_xattr_is_true(struct cgroup *cgrp,
						      const char *name,
						      char *buf, __u32 buf_sz)
{
	struct bpf_dynptr dptr;
	int ret;

	bpf_dynptr_from_mem(buf, buf_sz, 0, &dptr);
	ret = bpf_cgroup_read_xattr(cgrp, name, &dptr);
	if (ret <= 0)
		return false;

	/* Accept "1" with or without trailing NUL. */
	return buf[0] == '1' && (ret == 1 || (ret == 2 && buf[1] == '\0'));
}

enum oomd_xattr_policy {
	OOMD_POLICY_OMIT = -2,
	OOMD_POLICY_AVOID = -1,
	OOMD_POLICY_NONE = 0,
};

/*
 * Read the local root-owned xattr policy on @cgrp. Returns true and stores
 * the policy in @out if an xattr is set, or false if unset (caller inherits
 * parent policy). Caller must hold bpf_rcu_read_lock().
 */
static __always_inline bool
oomd_cgroup_xattr_policy(struct cgroup *cgrp, char *buf, __u32 buf_sz,
			 int *out)
{
	if (!cgrp || !oomd_cgroup_is_root_owned(cgrp))
		return false;
	if (oomd_cgroup_xattr_is_true(cgrp, "user.oomd_omit", buf, buf_sz)) {
		*out = OOMD_POLICY_OMIT;
		return true;
	}
	if (oomd_cgroup_xattr_is_true(cgrp, "user.oomd_avoid", buf, buf_sz)) {
		*out = OOMD_POLICY_AVOID;
		return true;
	}
	return false;
}

/*
 * Resolve the effective base policy for @css from @css and its root-owned
 * ancestors. Returns false if @css or any root-owned ancestor is omitted;
 * otherwise stores the nearest root-owned policy (default OOMD_POLICY_NONE)
 * in @out_prio. Caller must hold bpf_rcu_read_lock().
 */
static __always_inline bool
oomd_resolve_base_policy(struct cgroup_subsys_state *css,
			 char *buf, __u32 buf_sz, int *out_prio)
{
	struct cgroup_subsys_state *pos;
	bool found = false, omit = false;
	int prio = OOMD_POLICY_NONE;

	bpf_for_each(css, pos, css, BPF_CGROUP_ITER_ANCESTORS_UP) {
		int val = 0;

		if (!oomd_cgroup_xattr_policy(pos->cgroup, buf, buf_sz, &val))
			continue;
		if (val <= OOMD_POLICY_OMIT) {
			omit = true;
			break;
		}
		if (!found) {
			prio = val;
			found = true;
		}
	}
	if (omit)
		return false;
	if (out_prio)
		*out_prio = prio;
	return true;
}

#endif /* __BPF_PRELOAD_OOMD_CGROUP_PRIORITY_BPF_H */
