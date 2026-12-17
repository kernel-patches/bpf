/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _BPF_PRELOAD_OOMD_PRELOAD_H
#define _BPF_PRELOAD_OOMD_PRELOAD_H

#include <linux/bpf.h>
#include <linux/fdtable.h>
#include <linux/filter.h>
#include <linux/rcupdate_trace.h>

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
