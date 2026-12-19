// SPDX-License-Identifier: GPL-2.0-only
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <test_progs.h>
#include <bpf/bpf.h>

#include "cgroup_helpers.h"
#include "memory_holder.h"
#include "../../../../kernel/bpf/preload/oomd/oomd_psi.h"
#include "../../../../kernel/bpf/preload/oomd/oomd_reactive.h"
#include "test_oomd_psi.skel.h"
#include "test_oomd_reactive.skel.h"

#define MB			(1024UL * 1024UL)
#define TEST_PSI_SLICE		"/oomd_psi_test"

static int set_u64_map(int fd, __u64 val)
{
	__u32 key = 0;

	return bpf_map_update_elem(fd, &key, &val, BPF_ANY);
}

static __u64 read_stat_fd(int stats_fd, __u32 idx)
{
	__u64 val = 0;

	bpf_map_lookup_elem(stats_fd, &idx, &val);
	return val;
}

static bool wait_stat_above(int stats_fd, __u32 idx, __u64 baseline)
{
	int i;

	for (i = 0; i < 300; i++) {
		if (read_stat_fd(stats_fd, idx) > baseline)
			return true;
		usleep(20000);
	}
	return false;
}

static int read_decision(int decisions_fd, struct oomd_decision *out)
{
	__u32 key = 0;

	memset(out, 0, sizeof(*out));
	return bpf_map_lookup_elem(decisions_fd, &key, out);
}

static int wait_pid_sigkill(struct memory_holder *h)
{
	int status = 0, i;

	if (h->pid <= 0)
		return -EINVAL;

	for (i = 0; i < 400; i++) {
		pid_t w = waitpid(h->pid, &status, WNOHANG);

		if (w == h->pid) {
			h->pid = -1;
			return (WIFSIGNALED(status) &&
				WTERMSIG(status) == SIGKILL) ? 0 : -1;
		}
		if (w < 0)
			return -errno;
		usleep(25000);
	}
	return -ETIMEDOUT;
}

static void assert_survived(struct memory_holder *h, const char *label)
{
	int status = 0;
	pid_t w;

	if (!ASSERT_GT(h->pid, 0, label))
		return;
	w = waitpid(h->pid, &status, WNOHANG);
	if (w == h->pid)
		h->pid = -1;
	ASSERT_EQ(w, 0, label);
}

static void run_user_oomd_psi_slice_test(void)
{
	/*
	 * Create a slice with memory.high = 48 MB (no memory.max, so no
	 * reactive OOM can fire). Place vip_omit (20 MB, user.oomd_omit=1)
	 * and batch_avoid (20 MB, user.oomd_avoid=1) inside it, then start
	 * pressure_victim (unmarked, priority 0) allocating 500 MB in 1 MB
	 * chunks. Crossing memory.high drives slice full avg10 PSI above 5%,
	 * triggering oomd_psi to declare a proactive OOM handled by
	 * oomd_reactive, terminating pressure_victim while sparing vip_omit
	 * and batch_avoid.
	 */
	LIBBPF_OPTS(bpf_cgroup_opts, copts, .flags = BPF_F_BEFORE);
	const char *vip_path = TEST_PSI_SLICE "/vip_omit";
	const char *avoid_path = TEST_PSI_SLICE "/batch_avoid";
	const char *victim_path = TEST_PSI_SLICE "/pressure_victim";
	struct test_oomd_psi *skel = NULL;
	struct test_oomd_reactive *react_skel = NULL;
	struct bpf_link *tp_link = NULL, *ops_link = NULL;
	struct memory_holder vip, avoid, victim;
	struct oomd_decision dec;
	int root_cg_fd = -1, slice_fd = -1;
	int vip_fd = -1, avoid_fd = -1, victim_fd = -1;
	unsigned long long slice_id, victim_id;
	__u64 base_oom;
	int stats_fd, thresh_fd;
	char buf[64];

	memory_holder_init(&vip);
	memory_holder_init(&avoid);
	memory_holder_init(&victim);

	if (access("/proc/pressure/memory", R_OK) != 0) {
		printf("%s:SKIP: /proc/pressure/memory is not available\n",
		       __func__);
		test__skip();
		return;
	}

	if (!ASSERT_OK(setup_cgroup_environment(), "setup_cgroup_env"))
		goto cleanup;

	root_cg_fd = get_root_cgroup();
	slice_fd = create_and_get_cgroup(TEST_PSI_SLICE);
	if (!ASSERT_GE(root_cg_fd, 0, "root_cg_fd") ||
	    !ASSERT_GE(slice_fd, 0, "create_slice"))
		goto cleanup;

	if (read_cgroup_file(TEST_PSI_SLICE, "memory.pressure",
			     buf, sizeof(buf))) {
		printf("%s:SKIP: cgroup memory.pressure is not available\n",
		       __func__);
		test__skip();
		goto cleanup;
	}

	snprintf(buf, sizeof(buf), "%lu", 48 * MB);
	if (!ASSERT_OK(write_cgroup_file(TEST_PSI_SLICE, "cgroup.subtree_control",
					 "+memory"), "enable_memory") ||
	    !ASSERT_OK(write_cgroup_file(TEST_PSI_SLICE, "memory.high", buf),
		       "set_slice_high"))
		goto cleanup;
	write_cgroup_file(TEST_PSI_SLICE, "memory.swap.max", "0");
	slice_id = get_cgroup_id(TEST_PSI_SLICE);
	if (!ASSERT_GT(slice_id, 0, "slice_id"))
		goto cleanup;

	vip_fd = create_and_get_cgroup(vip_path);
	avoid_fd = create_and_get_cgroup(avoid_path);
	victim_fd = create_and_get_cgroup(victim_path);
	if (!ASSERT_GE(vip_fd, 0, "create_vip") ||
	    !ASSERT_GE(avoid_fd, 0, "create_avoid") ||
	    !ASSERT_GE(victim_fd, 0, "create_victim"))
		goto cleanup;
	victim_id = get_cgroup_id(victim_path);
	if (!ASSERT_GT(victim_id, 0, "victim_id"))
		goto cleanup;

	if (!ASSERT_OK(fsetxattr(vip_fd, "user.oomd_omit", "1", 1, 0),
		       "omit_vip") ||
	    !ASSERT_OK(fsetxattr(avoid_fd, "user.oomd_avoid", "1", 1, 0),
		       "avoid_batch"))
		goto cleanup;

	if (!ASSERT_OK(memory_holder_spawn(&vip, 20 * MB, 0, 0, false),
		       "spawn_vip") ||
	    !ASSERT_OK(memory_holder_spawn(&avoid, 20 * MB, 0, 0, false),
		       "spawn_avoid") ||
	    !ASSERT_OK(memory_holder_spawn(&victim, 500 * MB, MB, 0, false),
		       "spawn_victim"))
		goto cleanup;

	snprintf(buf, sizeof(buf), "%d", vip.pid);
	if (!ASSERT_OK(write_cgroup_file(vip_path, "cgroup.procs", buf),
		       "place_vip") ||
	    !ASSERT_OK(memory_holder_start(&vip), "start_vip") ||
	    !ASSERT_OK(memory_holder_wait_ready(&vip), "wait_vip"))
		goto cleanup;

	snprintf(buf, sizeof(buf), "%d", avoid.pid);
	if (!ASSERT_OK(write_cgroup_file(avoid_path, "cgroup.procs", buf),
		       "place_avoid") ||
	    !ASSERT_OK(memory_holder_start(&avoid), "start_avoid") ||
	    !ASSERT_OK(memory_holder_wait_ready(&avoid), "wait_avoid"))
		goto cleanup;

	snprintf(buf, sizeof(buf), "%d", victim.pid);
	if (!ASSERT_OK(write_cgroup_file(victim_path, "cgroup.procs", buf),
		       "place_victim"))
		goto cleanup;

	react_skel = test_oomd_reactive__open_and_load();
	if (!ASSERT_OK_PTR(react_skel, "react_open_and_load"))
		goto cleanup;

	ops_link = bpf_map__attach_cgroup_opts(react_skel->maps.oomd_react_ops,
					       root_cg_fd, &copts);
	if (!ASSERT_OK_PTR(ops_link, "attach_react_ops"))
		goto cleanup;

	skel = test_oomd_psi__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		goto cleanup;

	stats_fd = bpf_map__fd(skel->maps.stats);
	thresh_fd = bpf_map__fd(skel->maps.pressure_threshold_pct);
	base_oom = read_stat_fd(stats_fd, OOMD_PSI_STAT_OOM_DECLARED);

	if (!ASSERT_OK(set_u64_map(bpf_map__fd(skel->maps.monitored_cgid),
				   slice_id), "set_monitored_cgid") ||
	    !ASSERT_OK(set_u64_map(bpf_map__fd(skel->maps.cooldown_ms), 500),
		       "set_cooldown_ms") ||
	    !ASSERT_OK(set_u64_map(thresh_fd, 5), "set_threshold_pct"))
		goto cleanup;

	tp_link = bpf_program__attach(skel->progs.oomd_psi_avgs);
	if (!ASSERT_OK_PTR(tp_link, "attach_psi_tp"))
		goto cleanup;

	if (!ASSERT_OK(memory_holder_start(&victim), "start_victim"))
		goto cleanup;

	if (!ASSERT_OK(wait_pid_sigkill(&victim), "victim_terminated"))
		goto cleanup;

	/* Disarm before checking stats/decisions so a second tick cannot overwrite them. */
	set_u64_map(thresh_fd, 0);
	ASSERT_TRUE(wait_stat_above(stats_fd, OOMD_PSI_STAT_OOM_DECLARED,
				    base_oom),
		    "psi_oom_declared");
	assert_survived(&vip, "vip_survived");
	assert_survived(&avoid, "avoid_survived");
	ASSERT_EQ(read_stat_fd(stats_fd,
			       OOMD_PSI_STAT_LAST_PRESSURED_CGROUP),
		  slice_id, "last_pressured_slice");
	if (ASSERT_OK(read_decision(bpf_map__fd(react_skel->maps.oomd_decisions),
				    &dec), "read_decision"))
		ASSERT_EQ(dec.target_cgid, victim_id, "last_reclaimed_victim");

cleanup:
	if (skel && bpf_map__fd(skel->maps.pressure_threshold_pct) >= 0)
		set_u64_map(bpf_map__fd(skel->maps.pressure_threshold_pct), 0);
	bpf_link__destroy(tp_link);
	test_oomd_psi__destroy(skel);
	bpf_link__destroy(ops_link);
	test_oomd_reactive__destroy(react_skel);
	memory_holder_cleanup(&victim);
	memory_holder_cleanup(&avoid);
	memory_holder_cleanup(&vip);
	if (victim_fd >= 0)
		close(victim_fd);
	if (avoid_fd >= 0)
		close(avoid_fd);
	if (vip_fd >= 0)
		close(vip_fd);
	if (slice_fd >= 0)
		close(slice_fd);
	if (root_cg_fd >= 0)
		close(root_cg_fd);
	cleanup_cgroup_environment();
}

static bool param_enabled(const char *path)
{
	char c = 0;
	int fd = open(path, O_RDONLY);

	if (fd < 0)
		return false;
	if (read(fd, &c, 1) != 1)
		c = 0;
	close(fd);
	return c == 'Y';
}

static void run_builtin_oomd_psi_test(void)
{
	const char *vip_path = TEST_PSI_SLICE "/builtin_vip";
	const char *victim_path = TEST_PSI_SLICE "/builtin_victim";
	struct memory_holder vip, victim;
	struct oomd_decision dec;
	int slice_fd = -1, vip_fd = -1, victim_fd = -1;
	int thresh_fd = -1, mon_fd = -1, cool_fd = -1, stats_fd = -1, dec_fd = -1;
	char bpffs_dir[] = "/tmp/oomd_psi_bpffs_XXXXXX";
	char path_buf[PATH_MAX], buf[64];
	bool created_bpffs = false, mounted_bpffs = false;
	unsigned long long slice_id, victim_id;
	__u32 key = 0;
	__u64 base_oom, def_thresh = 1;

	memory_holder_init(&vip);
	memory_holder_init(&victim);

	if (access("/proc/pressure/memory", R_OK) != 0) {
		printf("%s:SKIP: /proc/pressure/memory is not available\n",
		       __func__);
		test__skip();
		return;
	}
	if (!param_enabled("/sys/module/bpf_preload_oomd_psi/parameters/enabled")) {
		printf("%s:SKIP: bpf_preload_oomd_psi is not enabled\n",
		       __func__);
		test__skip();
		return;
	}
	if (!param_enabled("/sys/module/bpf_preload_oomd_reactive/parameters/enabled")) {
		printf("%s:SKIP: bpf_preload_oomd_reactive is not enabled\n",
		       __func__);
		test__skip();
		return;
	}

	if (!ASSERT_OK(setup_cgroup_environment(), "setup_cgroup_env"))
		goto cleanup;

	slice_fd = create_and_get_cgroup(TEST_PSI_SLICE);
	if (!ASSERT_GE(slice_fd, 0, "create_slice"))
		goto cleanup;
	if (read_cgroup_file(TEST_PSI_SLICE, "memory.pressure",
			     buf, sizeof(buf))) {
		printf("%s:SKIP: cgroup memory.pressure is not available\n",
		       __func__);
		test__skip();
		goto cleanup;
	}
	snprintf(buf, sizeof(buf), "%lu", 48 * MB);
	if (!ASSERT_OK(write_cgroup_file(TEST_PSI_SLICE, "cgroup.subtree_control",
					 "+memory"), "enable_memory") ||
	    !ASSERT_OK(write_cgroup_file(TEST_PSI_SLICE, "memory.high", buf),
		       "set_slice_high"))
		goto cleanup;
	write_cgroup_file(TEST_PSI_SLICE, "memory.swap.max", "0");
	slice_id = get_cgroup_id(TEST_PSI_SLICE);
	if (!ASSERT_GT(slice_id, 0, "slice_id"))
		goto cleanup;

	vip_fd = create_and_get_cgroup(vip_path);
	victim_fd = create_and_get_cgroup(victim_path);
	if (!ASSERT_GE(vip_fd, 0, "create_vip") ||
	    !ASSERT_GE(victim_fd, 0, "create_victim") ||
	    !ASSERT_OK(fsetxattr(vip_fd, "user.oomd_omit", "1", 1, 0),
		       "omit_vip"))
		goto cleanup;
	victim_id = get_cgroup_id(victim_path);
	if (!ASSERT_GT(victim_id, 0, "victim_id"))
		goto cleanup;

	if (!ASSERT_OK_PTR(mkdtemp(bpffs_dir), "mkdtemp_bpffs"))
		goto cleanup;
	created_bpffs = true;
	if (!ASSERT_OK(mount("bpf", bpffs_dir, "bpf", 0, NULL), "mount_bpffs"))
		goto cleanup;
	mounted_bpffs = true;

	snprintf(path_buf, sizeof(path_buf), "%s/oomd_psi_threshold_pct", bpffs_dir);
	thresh_fd = bpf_obj_get(path_buf);
	snprintf(path_buf, sizeof(path_buf), "%s/oomd_psi_monitored_cgid", bpffs_dir);
	mon_fd = bpf_obj_get(path_buf);
	snprintf(path_buf, sizeof(path_buf), "%s/oomd_psi_cooldown_ms", bpffs_dir);
	cool_fd = bpf_obj_get(path_buf);
	snprintf(path_buf, sizeof(path_buf), "%s/oomd_psi_stats", bpffs_dir);
	stats_fd = bpf_obj_get(path_buf);
	snprintf(path_buf, sizeof(path_buf), "%s/oomd_reactive_decisions", bpffs_dir);
	dec_fd = bpf_obj_get(path_buf);
	if (!ASSERT_GE(thresh_fd, 0, "open_thresh") ||
	    !ASSERT_GE(mon_fd, 0, "open_monitored") ||
	    !ASSERT_GE(cool_fd, 0, "open_cooldown") ||
	    !ASSERT_GE(stats_fd, 0, "open_stats") ||
	    !ASSERT_GE(dec_fd, 0, "open_decisions"))
		goto cleanup;

	/* Default threshold must be 0 (safe no-op until configured). */
	if (!ASSERT_OK(bpf_map_lookup_elem(thresh_fd, &key, &def_thresh),
		       "read_default_thresh") ||
	    !ASSERT_EQ(def_thresh, 0, "default_thresh_zero"))
		goto cleanup;

	if (!ASSERT_OK(memory_holder_spawn(&vip, 20 * MB, 0, 0, false),
		       "spawn_vip") ||
	    !ASSERT_OK(memory_holder_spawn(&victim, 500 * MB, MB, 0, false),
		       "spawn_victim"))
		goto cleanup;

	snprintf(buf, sizeof(buf), "%d", vip.pid);
	if (!ASSERT_OK(write_cgroup_file(vip_path, "cgroup.procs", buf),
		       "place_vip") ||
	    !ASSERT_OK(memory_holder_start(&vip), "start_vip") ||
	    !ASSERT_OK(memory_holder_wait_ready(&vip), "wait_vip"))
		goto cleanup;

	snprintf(buf, sizeof(buf), "%d", victim.pid);
	if (!ASSERT_OK(write_cgroup_file(victim_path, "cgroup.procs", buf),
		       "place_victim"))
		goto cleanup;

	base_oom = read_stat_fd(stats_fd, OOMD_PSI_STAT_OOM_DECLARED);
	if (!ASSERT_OK(set_u64_map(mon_fd, slice_id), "set_pinned_mon") ||
	    !ASSERT_OK(set_u64_map(cool_fd, 500), "set_pinned_cool") ||
	    !ASSERT_OK(set_u64_map(thresh_fd, 5), "set_pinned_thresh"))
		goto cleanup;

	if (!ASSERT_OK(memory_holder_start(&victim), "start_victim"))
		goto cleanup;
	if (!ASSERT_OK(wait_pid_sigkill(&victim), "builtin_victim_killed"))
		goto cleanup;

	set_u64_map(thresh_fd, 0);
	ASSERT_TRUE(wait_stat_above(stats_fd, OOMD_PSI_STAT_OOM_DECLARED,
				    base_oom),
		    "builtin_psi_stat_incremented");
	assert_survived(&vip, "builtin_vip_survived");
	if (ASSERT_OK(read_decision(dec_fd, &dec), "read_builtin_psi_decision"))
		ASSERT_EQ(dec.target_cgid, victim_id, "builtin_psi_victim");

cleanup:
	if (thresh_fd >= 0) {
		set_u64_map(thresh_fd, 0);
		close(thresh_fd);
	}
	if (mon_fd >= 0) {
		set_u64_map(mon_fd, 0);
		close(mon_fd);
	}
	if (cool_fd >= 0) {
		set_u64_map(cool_fd, 0);
		close(cool_fd);
	}
	if (stats_fd >= 0)
		close(stats_fd);
	if (dec_fd >= 0)
		close(dec_fd);
	if (mounted_bpffs)
		ASSERT_OK(umount(bpffs_dir), "umount_bpffs");
	if (created_bpffs)
		rmdir(bpffs_dir);
	memory_holder_cleanup(&victim);
	memory_holder_cleanup(&vip);
	if (victim_fd >= 0)
		close(victim_fd);
	if (vip_fd >= 0)
		close(vip_fd);
	if (slice_fd >= 0)
		close(slice_fd);
	cleanup_cgroup_environment();
}

/*
 * Serialized because this test attaches to the global psi_avgs_work_tp
 * tracepoint and drives real memory pressure under memory.high.
 */
void serial_test_oomd_psi(void)
{
	if (test__start_subtest("user_oomd_psi_slice_selection"))
		run_user_oomd_psi_slice_test();
	if (test__start_subtest("builtin_oomd_psi"))
		run_builtin_oomd_psi_test();
}
