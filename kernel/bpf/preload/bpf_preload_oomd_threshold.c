// SPDX-License-Identifier: GPL-2.0-only
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt
#include <linux/bpf.h>
#include <linux/init.h>
#include <linux/memcontrol.h>
#include <linux/module.h>
#include "bpf_preload.h"
#include "oomd_preload.h"
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#include "oomd/oomd_threshold.lskel-little-endian.h"
#else
#include "oomd/oomd_threshold.lskel-big-endian.h"
#endif

static bool enabled = true;
module_param(enabled, bool, 0444);
MODULE_PARM_DESC(enabled, "Start built-in BPF OOMd free memory threshold trigger at boot (default: 1)");

static struct bpf_map *config_map;
static struct bpf_map *stats_map;
static struct bpf_map *reclaim_timer_map;

static int threshold_preload_maps(struct bpf_preload_map_info *maps)
{
	strscpy(maps[0].map_name, "oomd_threshold_config",
		sizeof(maps[0].map_name));
	maps[0].map = config_map;
	strscpy(maps[1].map_name, "oomd_threshold_stats",
		sizeof(maps[1].map_name));
	maps[1].map = stats_map;
	return 0;
}

static struct bpf_preload_map_ops threshold_preload_ops = {
	.preload = threshold_preload_maps,
	.owner = THIS_MODULE,
	.num_maps = 2,
};

static void free_maps(void)
{
	oomd_preload_put_map(&config_map);
	oomd_preload_put_map(&stats_map);
	oomd_preload_put_map_uref(&reclaim_timer_map);
}

static int __init bpf_preload_oomd_threshold_init(void)
{
	struct oomd_threshold_bpf *skel;
	struct bpf_prog *start_prog = NULL;
	int err;

	if (!enabled || mem_cgroup_disabled()) {
		enabled = false;
		return 0;
	}

	skel = oomd_threshold_bpf__open();
	if (!skel) {
		err = -ENOMEM;
		goto out;
	}
	err = oomd_threshold_bpf__load(skel);
	if (err)
		goto out;

	err = oomd_preload_take_map_ref(skel->maps.config.map_fd, &config_map);
	if (err)
		goto out_close;
	err = oomd_preload_take_map_ref(skel->maps.stats.map_fd, &stats_map);
	if (err)
		goto out_close;

	/*
	 * Keep usercnt >= 1 on reclaim_timer so bpf_timer and bpf_wq stay
	 * active after the skeleton fds are closed.
	 */
	reclaim_timer_map = bpf_map_get_with_uref(skel->maps.reclaim_timer.map_fd);
	if (IS_ERR(reclaim_timer_map)) {
		err = PTR_ERR(reclaim_timer_map);
		reclaim_timer_map = NULL;
		goto out_close;
	}

	start_prog = bpf_prog_get_type(skel->progs.start.prog_fd,
				       BPF_PROG_TYPE_SYSCALL);
	if (IS_ERR(start_prog)) {
		err = PTR_ERR(start_prog);
		start_prog = NULL;
		goto out_close;
	}
	err = oomd_preload_run_syscall_prog(start_prog);
	bpf_prog_put(start_prog);
	if (err)
		goto out_close;

	bpf_preload_maps_register(&threshold_preload_ops);

out_close:
	/*
	 * Close all temporary fds explicitly because fd 0 may be allocated
	 * early during init and skel_closenz() skips 0 (see bpf_preload_kern.c).
	 */
	oomd_preload_close_and_clear_fd(&skel->progs.start.prog_fd);
	oomd_preload_close_and_clear_fd(&skel->progs.stop.prog_fd);
	oomd_preload_close_and_clear_fd(&skel->maps.reclaim_timer.map_fd);
	oomd_preload_close_and_clear_fd(&skel->maps.config.map_fd);
	oomd_preload_close_and_clear_fd(&skel->maps.stats.map_fd);
	oomd_preload_close_and_clear_fd(&skel->maps.bss.map_fd);
out:
	oomd_threshold_bpf__destroy(skel);
	if (err) {
		free_maps();
		pr_warn("failed to start threshold OOM trigger: %d\n", err);
	}
	return err;
}
late_initcall_sync(bpf_preload_oomd_threshold_init);
