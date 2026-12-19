/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Root-owned cgroup xattr priority resolution for BPF OOMd.
 *
 * Maps root-owned cgroup xattrs onto the oom_score_adj scale [-1000, 1000]
 * (higher values are selected first):
 *   - user.oomd_omit="1" -> OOMD_PRIORITY_OMIT (-1000)
 *   - user.oomd_avoid="1" -> OOMD_PRIORITY_AVOID (-500)
 *   - user.oomd_priority="<int>" -> parsed value (out-of-range ignored)
 * When multiple xattrs are set, the lowest (most protective) value wins.
 * Non-root-owned cgroups have their xattrs ignored so unprivileged users
 * cannot exempt delegated subtrees.
 */
#ifndef __BPF_PRELOAD_OOMD_CGROUP_PRIORITY_BPF_H
#define __BPF_PRELOAD_OOMD_CGROUP_PRIORITY_BPF_H

#include "oomd_common.bpf.h"
#include "oomd_priority.h"

#define OOMD_XATTR_BUF_SZ	16
#define OOMD_S_IWGRP		00020
#define OOMD_S_IWOTH		00002
#define OOMD_S_ISVTX		01000

int bpf_cgroup_read_xattr(struct cgroup *cgroup, const char *name__str,
			  struct bpf_dynptr *value_p) __ksym;

/*
 * Only honor user.oomd_* xattrs on root-owned cgroups that are not writable
 * by non-root users via group/world permissions, so unprivileged users cannot
 * exempt their own delegated subtrees.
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

static __always_inline int oomd_parse_priority(const char *buf, int len,
					       int *out)
{
	__s64 val = 0;
	bool neg = false, have_digit = false;
	int i;

	if (len <= 0 || len > OOMD_XATTR_BUF_SZ)
		return -EINVAL;

	for (i = 0; i < OOMD_XATTR_BUF_SZ; i++) {
		char c;

		if (i >= len)
			break;
		c = buf[i];
		if (c == '\0') {
			if (i + 1 != len)
				return -EINVAL;
			break;
		}
		if (c == '\n') {
			if (i + 1 != len &&
			    !(i + 2 == len && i + 1 < OOMD_XATTR_BUF_SZ &&
			      buf[i + 1] == '\0'))
				return -EINVAL;
			break;
		}
		if (i == 0 && c == '-') {
			neg = true;
			continue;
		}
		if (i == 0 && c == '+')
			continue;
		if (c < '0' || c > '9')
			return -EINVAL;
		have_digit = true;
		if (val < 10000)
			val = val * 10 + (c - '0');
	}
	if (!have_digit)
		return -EINVAL;

	if (neg)
		val = -val;
	if (val < OOMD_PRIORITY_OMIT || val > OOMD_PRIORITY_MAX)
		return -EINVAL;
	*out = (int)val;
	return 0;
}

static __always_inline int oomd_cgroup_read_priority(struct cgroup *cgrp,
						     char *buf, __u32 buf_sz,
						     int *out)
{
	struct bpf_dynptr dptr;
	int ret;

	bpf_dynptr_from_mem(buf, buf_sz, 0, &dptr);
	ret = bpf_cgroup_read_xattr(cgrp, "user.oomd_priority", &dptr);
	if (ret <= 0)
		return ret < 0 ? ret : -EINVAL;

	return oomd_parse_priority(buf, ret, out);
}

/*
 * Read the local root-owned priority on @cgrp in [-1000, 1000]:
 *   - user.oomd_omit="1" -> OOMD_PRIORITY_OMIT (-1000)
 *   - user.oomd_avoid="1" -> OOMD_PRIORITY_AVOID (-500)
 *   - user.oomd_priority="<int>" -> parsed value (out-of-range ignored)
 * When multiple xattrs are set, the lowest (most protective) value wins.
 *
 * Returns true and stores the priority in @out when set, or false if unset
 * (caller inherits parent priority). Caller must hold bpf_rcu_read_lock().
 */
static __always_inline bool
oomd_cgroup_priority(struct cgroup *cgrp, char *buf, __u32 buf_sz, int *out)
{
	bool set = false;
	int prio = OOMD_PRIORITY_MAX;
	int val = 0;

	if (!cgrp || !oomd_cgroup_is_root_owned(cgrp))
		return false;
	if (oomd_cgroup_xattr_is_true(cgrp, "user.oomd_omit", buf, buf_sz)) {
		*out = OOMD_PRIORITY_OMIT;
		return true;
	}
	if (oomd_cgroup_xattr_is_true(cgrp, "user.oomd_avoid", buf, buf_sz)) {
		prio = OOMD_PRIORITY_AVOID;
		set = true;
	}
	if (!oomd_cgroup_read_priority(cgrp, buf, buf_sz, &val)) {
		if (!set || val < prio)
			prio = val;
		set = true;
	}
	if (set)
		*out = prio;
	return set;
}

/*
 * Resolve the effective base priority for @css from @css and its root-owned
 * ancestors. Returns false if @css or any root-owned ancestor is omitted
 * (priority <= OOMD_PRIORITY_OMIT); otherwise stores the nearest root-owned
 * priority (default OOMD_PRIORITY_DEFAULT) in @out_prio. Caller must hold
 * bpf_rcu_read_lock().
 */
static __always_inline bool
oomd_resolve_base_priority(struct cgroup_subsys_state *css,
			   char *buf, __u32 buf_sz, int *out_prio)
{
	struct cgroup_subsys_state *pos;
	bool found = false, omit = false;
	int prio = OOMD_PRIORITY_DEFAULT;

	bpf_for_each(css, pos, css, BPF_CGROUP_ITER_ANCESTORS_UP) {
		int val = 0;

		if (!oomd_cgroup_priority(pos->cgroup, buf, buf_sz, &val))
			continue;
		if (val <= OOMD_PRIORITY_OMIT) {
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
