// SPDX-License-Identifier: GPL-2.0-only
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt
#include <linux/bpf.h>
#include <linux/init.h>
#include <linux/memcontrol.h>
#include <linux/module.h>
#include "bpf_preload.h"
#include "oomd_preload.h"
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#include "oomd/oomd_reactive.lskel-little-endian.h"
#else
#include "oomd/oomd_reactive.lskel-big-endian.h"
#endif

static struct bpf_link *policy_link;
static struct bpf_prog *stop_prog;
static struct bpf_map *proactive_min_priority_map;
static struct bpf_map *decisions_map;
static struct bpf_map *pgscan_timer_map;
static bool maps_registered;

static int reactive_preload_maps(struct bpf_preload_map_info *maps)
{
	strscpy(maps[0].map_name, "oomd_proactive_min_priority",
		sizeof(maps[0].map_name));
	maps[0].map = proactive_min_priority_map;
	strscpy(maps[1].map_name, "oomd_reactive_decisions",
		sizeof(maps[1].map_name));
	maps[1].map = decisions_map;
	return 0;
}

static struct bpf_preload_map_ops reactive_preload_ops = {
	.preload = reactive_preload_maps,
	.owner = THIS_MODULE,
	.num_maps = 2,
};

static void reactive_teardown(void)
{
	if (maps_registered) {
		bpf_preload_maps_unregister(&reactive_preload_ops);
		maps_registered = false;
	}
	oomd_preload_detach_and_put_link(&policy_link);
	if (stop_prog) {
		oomd_preload_run_syscall_prog(stop_prog);
		bpf_prog_put(stop_prog);
		stop_prog = NULL;
	}
	oomd_preload_put_map(&proactive_min_priority_map);
	oomd_preload_put_map(&decisions_map);
	oomd_preload_put_map_uref(&pgscan_timer_map);
}

DEFINE_OOMD_PRELOAD_STATE(reactive_state, reactive_teardown);
module_param_cb(enabled, &oomd_preload_enabled_ops, &reactive_state, 0644);
MODULE_PARM_DESC(enabled, "Attach built-in BPF OOMd reactive policy at boot (default: 1; write 0 to disable and detach)");

static int __init bpf_preload_oomd_reactive_init(void)
{
	struct oomd_reactive_bpf *skel = NULL;
	struct bpf_prog *start_prog;
	int err = 0;

	mutex_lock(&reactive_state.lock);
	if (!reactive_state.enabled || mem_cgroup_disabled()) {
		reactive_state.enabled = false;
		reactive_state.initialized = true;
		mutex_unlock(&reactive_state.lock);
		return 0;
	}

	skel = oomd_reactive_bpf__open();
	if (!skel) {
		err = -ENOMEM;
		goto out;
	}
	err = oomd_reactive_bpf__load(skel);
	if (err)
		goto out;

	err = oomd_preload_take_map_ref(skel->maps.proactive_min_priority.map_fd,
					&proactive_min_priority_map);
	if (err)
		goto out_close;

	err = oomd_preload_take_map_ref(skel->maps.oomd_decisions.map_fd,
					&decisions_map);
	if (err)
		goto out_close;

	/*
	 * Keep usercnt >= 1 on pgscan_timer so the periodic pgscan sampler's
	 * bpf_timer and bpf_wq stay active until runtime disable.
	 */
	pgscan_timer_map = bpf_map_get_with_uref(skel->maps.pgscan_timer.map_fd);
	if (IS_ERR(pgscan_timer_map)) {
		err = PTR_ERR(pgscan_timer_map);
		pgscan_timer_map = NULL;
		goto out_close;
	}

	/* bpftool generates it with target_fd == 0 (root of cgroup ns) */
	err = oomd_reactive_bpf__attach(skel);
	if (err)
		goto out_close;

	/*
	 * This reference keeps the policy attached until runtime disable. The
	 * link has an ID so userspace can also inspect it via bpftool link or
	 * replace it via BPF_LINK_UPDATE.
	 */
	policy_link = bpf_link_get_from_fd(skel->links.oomd_react_ops_fd);
	oomd_preload_close_and_clear_fd(&skel->links.oomd_react_ops_fd);
	if (IS_ERR(policy_link)) {
		err = PTR_ERR(policy_link);
		policy_link = NULL;
		goto out_close;
	}

	stop_prog = bpf_prog_get_type(skel->progs.stop.prog_fd,
				      BPF_PROG_TYPE_SYSCALL);
	if (IS_ERR(stop_prog)) {
		err = PTR_ERR(stop_prog);
		stop_prog = NULL;
		goto out_close;
	}

	start_prog = bpf_prog_get_type(skel->progs.start.prog_fd,
				       BPF_PROG_TYPE_SYSCALL);
	if (IS_ERR(start_prog)) {
		err = PTR_ERR(start_prog);
		goto out_close;
	}
	err = oomd_preload_run_syscall_prog(start_prog);
	bpf_prog_put(start_prog);
	if (err)
		goto out_close;

	bpf_preload_maps_register(&reactive_preload_ops);
	maps_registered = true;

out_close:
	/*
	 * Close all temporary fds explicitly because fd 0 may be allocated
	 * early during init and skel_closenz() skips 0 (see bpf_preload_kern.c).
	 */
	oomd_preload_close_and_clear_fd(&skel->progs.start.prog_fd);
	oomd_preload_close_and_clear_fd(&skel->progs.stop.prog_fd);
	oomd_preload_close_and_clear_fd(&skel->progs.oomd_reactive_oom.prog_fd);
	oomd_preload_close_and_clear_fd(&skel->maps.pgscan_timer.map_fd);
	oomd_preload_close_and_clear_fd(&skel->maps.proactive_min_priority.map_fd);
	oomd_preload_close_and_clear_fd(&skel->maps.oomd_decisions.map_fd);
	oomd_preload_close_and_clear_fd(&skel->maps.visited_cgroups.map_fd);
	oomd_preload_close_and_clear_fd(&skel->maps.oomd_pgscan_state.map_fd);
	oomd_preload_close_and_clear_fd(&skel->maps.rodata_str1_1.map_fd);
	oomd_preload_close_and_clear_fd(&skel->maps.bss.map_fd);
	oomd_preload_close_and_clear_fd(&skel->maps.oomd_react_ops.map_fd);
out:
	oomd_reactive_bpf__destroy(skel);
	if (err) {
		reactive_teardown();
		pr_warn("failed to attach the reactive OOM policy: %d\n", err);
	}
	reactive_state.initialized = true;
	mutex_unlock(&reactive_state.lock);
	return err;
}
late_initcall_sync(bpf_preload_oomd_reactive_init);
