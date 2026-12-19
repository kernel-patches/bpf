// SPDX-License-Identifier: GPL-2.0-only
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt
#include <linux/bpf.h>
#include <linux/init.h>
#include <linux/memcontrol.h>
#include <linux/module.h>
#include "bpf_preload.h"
#include "oomd_preload.h"
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#include "oomd/oomd_psi.lskel-little-endian.h"
#else
#include "oomd/oomd_psi.lskel-big-endian.h"
#endif

static struct bpf_link *tp_link;
static struct bpf_map *threshold_map;
static struct bpf_map *monitored_cgid_map;
static struct bpf_map *cooldown_map;
static struct bpf_map *stats_map;
static struct bpf_map *wq_map;
static bool maps_registered;

static int psi_preload_maps(struct bpf_preload_map_info *maps)
{
	strscpy(maps[0].map_name, "oomd_psi_threshold_pct", sizeof(maps[0].map_name));
	maps[0].map = threshold_map;
	strscpy(maps[1].map_name, "oomd_psi_monitored_cgid", sizeof(maps[1].map_name));
	maps[1].map = monitored_cgid_map;
	strscpy(maps[2].map_name, "oomd_psi_cooldown_ms", sizeof(maps[2].map_name));
	maps[2].map = cooldown_map;
	strscpy(maps[3].map_name, "oomd_psi_stats", sizeof(maps[3].map_name));
	maps[3].map = stats_map;
	return 0;
}

static struct bpf_preload_map_ops psi_preload_ops = {
	.preload = psi_preload_maps,
	.owner = THIS_MODULE,
	.num_maps = 4,
};

static void psi_teardown(void)
{
	if (maps_registered) {
		bpf_preload_maps_unregister(&psi_preload_ops);
		maps_registered = false;
	}
	oomd_preload_detach_and_put_link(&tp_link);
	oomd_preload_put_map_uref(&wq_map);
	oomd_preload_put_map(&threshold_map);
	oomd_preload_put_map(&monitored_cgid_map);
	oomd_preload_put_map(&cooldown_map);
	oomd_preload_put_map(&stats_map);
}

DEFINE_OOMD_PRELOAD_STATE(psi_state, psi_teardown);
module_param_cb(enabled, &oomd_preload_enabled_ops, &psi_state, 0644);
MODULE_PARM_DESC(enabled, "Attach built-in BPF OOMd proactive PSI trigger at boot (default: 1; write 0 to disable and detach)");

static int __init bpf_preload_oomd_psi_init(void)
{
	struct oomd_psi_bpf *skel = NULL;
	int tp_fd = -1;
	int err = 0;

	mutex_lock(&psi_state.lock);
	if (!psi_state.enabled || mem_cgroup_disabled()) {
		psi_state.enabled = false;
		psi_state.initialized = true;
		mutex_unlock(&psi_state.lock);
		return 0;
	}

	skel = oomd_psi_bpf__open();
	if (!skel) {
		err = -ENOMEM;
		goto out;
	}
	err = oomd_psi_bpf__load(skel);
	if (err)
		goto out;

	err = oomd_preload_take_map_ref(skel->maps.pressure_threshold_pct.map_fd,
					&threshold_map);
	if (err)
		goto out_close;
	err = oomd_preload_take_map_ref(skel->maps.monitored_cgid.map_fd,
					&monitored_cgid_map);
	if (err)
		goto out_close;
	err = oomd_preload_take_map_ref(skel->maps.cooldown_ms.map_fd,
					&cooldown_map);
	if (err)
		goto out_close;
	err = oomd_preload_take_map_ref(skel->maps.stats.map_fd, &stats_map);
	if (err)
		goto out_close;

	/*
	 * Keep usercnt >= 1 on wq_map so bpf_wq callbacks can be initialized
	 * and scheduled until runtime disable.
	 */
	wq_map = bpf_map_get_with_uref(skel->maps.wq_map.map_fd);
	if (IS_ERR(wq_map)) {
		err = PTR_ERR(wq_map);
		wq_map = NULL;
		goto out_close;
	}

	tp_fd = skel_raw_tracepoint_open(NULL, skel->progs.oomd_psi_avgs.prog_fd);
	if (tp_fd < 0) {
		err = tp_fd;
		goto out_close;
	}
	tp_link = bpf_link_get_from_fd(tp_fd);
	close_fd(tp_fd);
	if (IS_ERR(tp_link)) {
		err = PTR_ERR(tp_link);
		tp_link = NULL;
		goto out_close;
	}

	bpf_preload_maps_register(&psi_preload_ops);
	maps_registered = true;

out_close:
	/*
	 * Close all temporary fds explicitly because fd 0 may be allocated
	 * early during init and skel_closenz() skips 0 (see bpf_preload_kern.c).
	 */
	oomd_preload_close_and_clear_fd(&skel->progs.oomd_psi_avgs.prog_fd);
	oomd_preload_close_and_clear_fd(&skel->maps.pressure_threshold_pct.map_fd);
	oomd_preload_close_and_clear_fd(&skel->maps.monitored_cgid.map_fd);
	oomd_preload_close_and_clear_fd(&skel->maps.cooldown_ms.map_fd);
	oomd_preload_close_and_clear_fd(&skel->maps.stats.map_fd);
	oomd_preload_close_and_clear_fd(&skel->maps.cooldown_state.map_fd);
	oomd_preload_close_and_clear_fd(&skel->maps.wq_map.map_fd);
out:
	oomd_psi_bpf__destroy(skel);
	if (err) {
		psi_teardown();
		pr_warn("failed to attach PSI OOM trigger: %d\n", err);
	}
	psi_state.initialized = true;
	mutex_unlock(&psi_state.lock);
	return err;
}
late_initcall_sync(bpf_preload_oomd_psi_init);
