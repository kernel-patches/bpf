/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _BPF_PRELOAD_OOMD_PRELOAD_H
#define _BPF_PRELOAD_OOMD_PRELOAD_H

#include <linux/bpf.h>
#include <linux/capability.h>
#include <linux/fdtable.h>
#include <linux/filter.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/rcupdate_trace.h>
#include <linux/sysfs.h>

struct oomd_preload_state {
	struct mutex lock;
	void (*teardown)(void);
	bool enabled;
	bool initialized;
};

#define DEFINE_OOMD_PRELOAD_STATE(name, teardown_fn)	\
	static struct oomd_preload_state name = {	\
		.lock = __MUTEX_INITIALIZER(name.lock),	\
		.teardown = (teardown_fn),		\
		.enabled = true,			\
	}

static inline int oomd_preload_param_set_enabled(const char *val,
						 const struct kernel_param *kp)
{
	struct oomd_preload_state *st = kp->arg;
	bool new_val;
	int err;

	if (!val) {
		new_val = true;
	} else {
		err = kstrtobool(val, &new_val);
		if (err)
			return err;
	}

	mutex_lock(&st->lock);
	if (!st->initialized) {
		st->enabled = new_val;
		mutex_unlock(&st->lock);
		return 0;
	}
	if (!capable(CAP_SYS_ADMIN)) {
		mutex_unlock(&st->lock);
		return -EPERM;
	}
	if (new_val == st->enabled) {
		mutex_unlock(&st->lock);
		return 0;
	}
	if (new_val) {
		mutex_unlock(&st->lock);
		return -EOPNOTSUPP;
	}

	st->teardown();
	st->enabled = false;
	mutex_unlock(&st->lock);
	return 0;
}

static inline int oomd_preload_param_get_enabled(char *buffer,
						 const struct kernel_param *kp)
{
	struct oomd_preload_state *st = kp->arg;
	bool val;

	mutex_lock(&st->lock);
	val = st->enabled;
	mutex_unlock(&st->lock);
	return sysfs_emit(buffer, "%c\n", val ? 'Y' : 'N');
}

static const struct kernel_param_ops oomd_preload_enabled_ops = {
	.flags = KERNEL_PARAM_OPS_FL_NOARG,
	.set = oomd_preload_param_set_enabled,
	.get = oomd_preload_param_get_enabled,
};

static inline int oomd_preload_run_syscall_prog(struct bpf_prog *prog)
{
	int ret;

	migrate_disable();
	rcu_read_lock_trace();
	ret = bpf_prog_run(prog, NULL);
	rcu_read_unlock_trace();
	migrate_enable();
	return ret;
}

static inline void oomd_preload_close_and_clear_fd(int *fdp)
{
	if (*fdp >= 0) {
		close_fd(*fdp);
		*fdp = 0;
	}
}

static inline int oomd_preload_take_map_ref(int fd, struct bpf_map **dst)
{
	struct bpf_map *map = bpf_map_get(fd);

	if (IS_ERR(map))
		return PTR_ERR(map);
	*dst = map;
	return 0;
}

static inline void oomd_preload_put_map(struct bpf_map **mapp)
{
	if (*mapp) {
		bpf_map_put(*mapp);
		*mapp = NULL;
	}
}

static inline void oomd_preload_put_map_uref(struct bpf_map **mapp)
{
	if (*mapp) {
		bpf_map_put_with_uref(*mapp);
		*mapp = NULL;
	}
}

static inline void oomd_preload_detach_and_put_link(struct bpf_link **linkp)
{
	struct bpf_link *link = *linkp;

	if (!link)
		return;
	*linkp = NULL;
	if (link->ops->detach)
		link->ops->detach(link);
	bpf_link_put(link);
}

#endif /* _BPF_PRELOAD_OOMD_PRELOAD_H */
