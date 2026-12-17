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
#include "../../../../kernel/bpf/preload/oomd/oomd_reactive.h"
#include "../../../../kernel/bpf/preload/oomd/oomd_threshold.h"
#include "test_oomd_reactive.skel.h"
#include "test_oomd_threshold.skel.h"

#define MB			(1024UL * 1024UL)
#define TEST_BASE_LIMIT		(256UL * MB)
#define TEST_BASE_CG		"/oom_threshold_base"

struct threshold_ctx {
	struct test_oomd_threshold *skel;
	struct test_oomd_reactive *react_skel;
	struct bpf_link *react_link;
	int root_cg_fd;
	int test_base_fd;
	unsigned long long test_base_id;
};

struct holder {
	struct memory_holder worker;
	char path[128];
	int fd;
	unsigned long long id;
};

static int set_cgroup_omit(int fd)
{
	return fsetxattr(fd, "user.oomd_omit", "1", 1, 0);
}

static int set_cgroup_avoid(int fd)
{
	return fsetxattr(fd, "user.oomd_avoid", "1", 1, 0);
}

static int set_cgroup_priority(int fd, int prio)
{
	char buf[16];
	int len = snprintf(buf, sizeof(buf), "%d", prio);

	return fsetxattr(fd, "user.oomd_priority", buf, len, 0);
}

static int set_proactive_min_priority(int fd, __s32 prio)
{
	__u32 key = 0;

	return bpf_map_update_elem(fd, &key, &prio, BPF_ANY);
}

static int read_decision(int decisions_fd, struct oomd_decision *out)
{
	__u32 key = 0;

	memset(out, 0, sizeof(*out));
	return bpf_map_lookup_elem(decisions_fd, &key, out);
}

static unsigned long long read_cg_usage(const char *rel_path)
{
	char buf[64] = {};

	if (read_cgroup_file(rel_path, "memory.current", buf, sizeof(buf)))
		return 0;
	return strtoull(buf, NULL, 10);
}

static unsigned long long read_cg_stat(const char *rel_path, const char *name)
{
	char stat_buf[8192] = {};
	char needle[64];
	char *p;

	if (read_cgroup_file(rel_path, "memory.stat", stat_buf,
			     sizeof(stat_buf) - 1))
		return 0;

	snprintf(needle, sizeof(needle), "\n%s ", name);
	p = strstr(stat_buf, needle);
	if (p)
		return strtoull(p + strlen(needle), NULL, 10);

	snprintf(needle, sizeof(needle), "%s ", name);
	if (!strncmp(stat_buf, needle, strlen(needle)))
		return strtoull(stat_buf + strlen(needle), NULL, 10);
	return 0;
}

static unsigned long long read_cg_clean_file(const char *rel_path)
{
	unsigned long long file_lru = read_cg_stat(rel_path, "inactive_file") +
				      read_cg_stat(rel_path, "active_file");
	unsigned long long dirty_wb = read_cg_stat(rel_path, "file_dirty") +
				      read_cg_stat(rel_path, "file_writeback");

	return file_lru > dirty_wb ? file_lru - dirty_wb : 0;
}

static unsigned long long base_free_bytes(void)
{
	unsigned long long usage = read_cg_usage(TEST_BASE_CG);

	return usage < TEST_BASE_LIMIT ? TEST_BASE_LIMIT - usage : 0;
}

static unsigned long long read_stat_fd(int stats_fd, __u32 idx)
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

static int set_threshold_config(int cfg_fd, unsigned long long target_bytes,
				unsigned long long base_cgid)
{
	__u32 key = 0;
	struct oomd_threshold_config cfg = {
		.free_mem_target = target_bytes,
		.base_cgid = base_cgid,
	};

	return bpf_map_update_elem(cfg_fd, &key, &cfg, BPF_F_LOCK);
}

static int run_syscall_prog(struct bpf_program *prog)
{
	LIBBPF_OPTS(bpf_test_run_opts, topts);
	int err;

	err = bpf_prog_test_run_opts(bpf_program__fd(prog), &topts);
	if (err)
		return err;
	return topts.retval;
}

static void holder_init(struct holder *h)
{
	memset(h, 0, sizeof(*h));
	memory_holder_init(&h->worker);
	h->fd = -1;
}

static void holder_cleanup(struct holder *h)
{
	memory_holder_cleanup(&h->worker);
	if (h->fd >= 0) {
		close(h->fd);
		h->fd = -1;
	}
}

static int spawn_holder(struct holder *h, const char *name, size_t bytes,
			int oom_score_adj)
{
	char pbuf[32];

	holder_init(h);
	snprintf(h->path, sizeof(h->path), "%s/%s", TEST_BASE_CG, name);
	h->fd = create_and_get_cgroup(h->path);
	if (!ASSERT_GE(h->fd, 0, "create_holder_cg"))
		return -1;
	h->id = get_cgroup_id(h->path);
	if (!ASSERT_GT(h->id, 0, "holder_cg_id"))
		return -1;
	if (!ASSERT_OK(memory_holder_spawn(&h->worker, bytes, 0,
					   oom_score_adj, false),
		       "spawn_holder"))
		return -1;
	snprintf(pbuf, sizeof(pbuf), "%d", h->worker.pid);
	if (!ASSERT_OK(write_cgroup_file(h->path, "cgroup.procs", pbuf),
		       "place_holder") ||
	    !ASSERT_OK(memory_holder_start(&h->worker), "start_holder") ||
	    !ASSERT_OK(memory_holder_wait_ready(&h->worker), "wait_holder"))
		return -1;
	return 0;
}

static int create_deficit(int cfg_fd, unsigned long long base_id,
			  unsigned long long deficit)
{
	unsigned long long free_now = base_free_bytes();

	if (!ASSERT_GT(free_now, 0, "base_free_positive"))
		return -1;
	if (!ASSERT_OK(set_threshold_config(cfg_fd, free_now + deficit, base_id),
		       "set_target"))
		return -1;
	return 0;
}

static int wait_terminated(struct holder *h)
{
	int status = 0, i;

	if (h->worker.pid <= 0)
		return -EINVAL;

	for (i = 0; i < 300; i++) {
		pid_t w = waitpid(h->worker.pid, &status, WNOHANG);

		if (w == h->worker.pid) {
			h->worker.pid = -1;
			return (WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL) ? 0 : -1;
		}
		usleep(20000);
	}
	return -ETIMEDOUT;
}

static void assert_survived(struct holder *h, const char *label)
{
	int status = 0;
	pid_t w;

	if (!ASSERT_GT(h->worker.pid, 0, label))
		return;
	w = waitpid(h->worker.pid, &status, WNOHANG);
	if (w == h->worker.pid)
		h->worker.pid = -1;
	ASSERT_EQ(w, 0, label);
}

static void ctx_cleanup(struct threshold_ctx *ctx)
{
	if (ctx->skel)
		run_syscall_prog(ctx->skel->progs.stop);
	if (ctx->react_skel)
		run_syscall_prog(ctx->react_skel->progs.stop);
	test_oomd_threshold__destroy(ctx->skel);
	bpf_link__destroy(ctx->react_link);
	test_oomd_reactive__destroy(ctx->react_skel);
	if (ctx->test_base_fd >= 0)
		close(ctx->test_base_fd);
	if (ctx->root_cg_fd >= 0)
		close(ctx->root_cg_fd);
	cleanup_cgroup_environment();
}

static int ctx_setup(struct threshold_ctx *ctx, bool start_pgscan)
{
	LIBBPF_OPTS(bpf_cgroup_opts, copts, .flags = BPF_F_BEFORE);
	char limit_buf[32];

	memset(ctx, 0, sizeof(*ctx));
	ctx->root_cg_fd = -1;
	ctx->test_base_fd = -1;

	if (!ASSERT_OK(setup_cgroup_environment(), "setup_cgroup_env"))
		return -1;

	ctx->root_cg_fd = get_root_cgroup();
	ctx->test_base_fd = create_and_get_cgroup(TEST_BASE_CG);
	if (!ASSERT_GE(ctx->root_cg_fd, 0, "root_cg_fd") ||
	    !ASSERT_GE(ctx->test_base_fd, 0, "test_base_fd"))
		goto err;

	snprintf(limit_buf, sizeof(limit_buf), "%lu", TEST_BASE_LIMIT);
	if (!ASSERT_OK(write_cgroup_file(TEST_BASE_CG, "memory.max", limit_buf),
		       "set_base_max") ||
	    !ASSERT_OK(write_cgroup_file(TEST_BASE_CG, "cgroup.subtree_control",
					 "+memory"), "enable_memory"))
		goto err;
	write_cgroup_file(TEST_BASE_CG, "memory.swap.max", "0");

	ctx->test_base_id = get_cgroup_id(TEST_BASE_CG);
	if (!ASSERT_GT(ctx->test_base_id, 0, "test_base_id"))
		goto err;

	ctx->react_skel = test_oomd_reactive__open_and_load();
	if (!ASSERT_OK_PTR(ctx->react_skel, "react_open_and_load"))
		goto err;

	ctx->react_link = bpf_map__attach_cgroup_opts(
		ctx->react_skel->maps.oomd_react_ops, ctx->root_cg_fd, &copts);
	if (!ASSERT_OK_PTR(ctx->react_link, "attach_react_ops"))
		goto err;

	if (start_pgscan &&
	    !ASSERT_OK(run_syscall_prog(ctx->react_skel->progs.start),
		       "start_pgscan"))
		goto err;

	ctx->skel = test_oomd_threshold__open_and_load();
	if (!ASSERT_OK_PTR(ctx->skel, "open_and_load"))
		goto err;

	if (!ASSERT_OK(set_threshold_config(bpf_map__fd(ctx->skel->maps.config),
					    0, ctx->test_base_id),
		       "set_base_cgid"))
		goto err;

	if (!ASSERT_OK(run_syscall_prog(ctx->skel->progs.start),
		       "start_timer"))
		goto err;

	return 0;
err:
	ctx_cleanup(ctx);
	return -1;
}

static void test_no_reclaim_above_target(void)
{
	struct threshold_ctx ctx;
	struct holder h;
	__u64 base_ticks;
	int stats_fd, cfg_fd;

	if (ctx_setup(&ctx, false))
		return;
	holder_init(&h);
	stats_fd = bpf_map__fd(ctx.skel->maps.stats);
	cfg_fd = bpf_map__fd(ctx.skel->maps.config);

	if (spawn_holder(&h, "batch_a", 32 * MB, 0))
		goto out;
	if (!ASSERT_OK(set_threshold_config(cfg_fd, 16 * MB, ctx.test_base_id),
		       "low_target"))
		goto out;
	base_ticks = read_stat_fd(stats_fd, OOM_THRESHOLD_STAT_TIMER_TICKS);
	ASSERT_TRUE(wait_stat_above(stats_fd, OOM_THRESHOLD_STAT_TIMER_TICKS,
				    base_ticks + 1),
		    "timer_ticked");

	ASSERT_EQ(read_stat_fd(stats_fd, OOM_THRESHOLD_STAT_BELOW_THRESHOLD_EVENTS),
		  0, "no_below_events");
	ASSERT_EQ(read_stat_fd(stats_fd, OOM_THRESHOLD_STAT_RECLAIM_RUNS),
		  0, "no_reclaim_runs");
	assert_survived(&h, "holder_survived");
out:
	holder_cleanup(&h);
	ctx_cleanup(&ctx);
}

static void test_default_min_priority_protects_avoid_and_omit(void)
{
	struct threshold_ctx ctx;
	struct holder avoided, omitted;
	struct oomd_decision dec;
	__u64 base_oom;
	int stats_fd, cfg_fd, dec_fd;

	if (ctx_setup(&ctx, false))
		return;
	holder_init(&avoided);
	holder_init(&omitted);
	stats_fd = bpf_map__fd(ctx.skel->maps.stats);
	cfg_fd = bpf_map__fd(ctx.skel->maps.config);
	dec_fd = bpf_map__fd(ctx.react_skel->maps.oomd_decisions);

	if (spawn_holder(&avoided, "avoid_cg", 24 * MB, 0) ||
	    spawn_holder(&omitted, "omit_cg", 24 * MB, 0))
		goto out;
	if (!ASSERT_OK(set_cgroup_avoid(avoided.fd), "set_avoid") ||
	    !ASSERT_OK(set_cgroup_omit(omitted.fd), "set_omit"))
		goto out;

	base_oom = read_stat_fd(stats_fd, OOM_THRESHOLD_STAT_OOM_DECLARED);
	if (create_deficit(cfg_fd, ctx.test_base_id, 8 * MB))
		goto out;

	ASSERT_TRUE(wait_stat_above(stats_fd, OOM_THRESHOLD_STAT_OOM_DECLARED,
				    base_oom),
		    "reclaim_ran");
	assert_survived(&avoided, "avoid_spared_by_default_min_prio");
	assert_survived(&omitted, "omit_spared");
	if (ASSERT_OK(read_decision(dec_fd, &dec), "read_decision")) {
		ASSERT_EQ(dec.target_cgid, 0, "no_target_chosen");
		ASSERT_GE(dec.skipped_omit, 1, "skipped_omit");
		ASSERT_GE(dec.skipped_min_priority, 1, "skipped_min_priority");
	}
out:
	holder_cleanup(&omitted);
	holder_cleanup(&avoided);
	ctx_cleanup(&ctx);
}

static void test_priority_xattr_selection(void)
{
	struct threshold_ctx ctx;
	struct holder prio_hi, unmarked, nonroot, inherited_child;
	struct oomd_decision dec;
	int slice_fd = -1, stats_fd, cfg_fd, dec_fd, min_prio_fd;
	char slice_path[128];

	if (ctx_setup(&ctx, false))
		return;
	holder_init(&prio_hi);
	holder_init(&unmarked);
	holder_init(&nonroot);
	holder_init(&inherited_child);
	stats_fd = bpf_map__fd(ctx.skel->maps.stats);
	cfg_fd = bpf_map__fd(ctx.skel->maps.config);
	dec_fd = bpf_map__fd(ctx.react_skel->maps.oomd_decisions);
	min_prio_fd = bpf_map__fd(ctx.react_skel->maps.proactive_min_priority);

	/*
	 * Create a parent slice marked avoid (-500) with an unmarked child
	 * (inherits -500), a non-root cgroup attempting to set omit (ignored),
	 * an unmarked cgroup (0, 32 MB), and a prioritized cgroup (+200, 12 MB).
	 */
	snprintf(slice_path, sizeof(slice_path), "%s/avoid.slice", TEST_BASE_CG);
	slice_fd = create_and_get_cgroup(slice_path);
	if (!ASSERT_GE(slice_fd, 0, "create_avoid_slice") ||
	    !ASSERT_OK(write_cgroup_file(slice_path, "cgroup.subtree_control",
					 "+memory"), "slice_memory") ||
	    !ASSERT_OK(set_cgroup_avoid(slice_fd), "set_slice_avoid"))
		goto out;

	if (spawn_holder(&inherited_child, "avoid.slice/svc", 32 * MB, 0) ||
	    spawn_holder(&unmarked, "unmarked_big", 32 * MB, 0) ||
	    spawn_holder(&nonroot, "nonroot_omit", 20 * MB, 0) ||
	    spawn_holder(&prio_hi, "prio_small", 12 * MB, 0))
		goto out;

	if (!ASSERT_OK(set_cgroup_priority(prio_hi.fd, 200), "set_prio_200") ||
	    !ASSERT_OK(set_cgroup_omit(nonroot.fd), "set_nonroot_omit") ||
	    !ASSERT_OK(fchown(nonroot.fd, 65534, 65534), "chown_nonroot"))
		goto out;

	/* First reclaim picks prio_small (+200) over larger unmarked_big (0). */
	{
		__u64 base_oom = read_stat_fd(stats_fd,
					      OOM_THRESHOLD_STAT_OOM_DECLARED);

		if (create_deficit(cfg_fd, ctx.test_base_id, 4 * MB))
			goto out;
		if (!ASSERT_OK(wait_terminated(&prio_hi), "prio_small_killed"))
			goto out;
		ASSERT_TRUE(wait_stat_above(stats_fd,
					    OOM_THRESHOLD_STAT_OOM_DECLARED,
					    base_oom),
			    "prio_small_oom_declared");
	}
	if (ASSERT_OK(read_decision(dec_fd, &dec), "read_decision_prio"))
		ASSERT_EQ(dec.target_cgid, prio_hi.id, "target_was_prio_small");
	assert_survived(&unmarked, "unmarked_survived_round1");
	assert_survived(&nonroot, "nonroot_survived_round1");
	assert_survived(&inherited_child, "inherited_avoid_survived");

	/* Raise proactive_min_priority to +100: remaining 0/-500 cgroups spared. */
	if (!ASSERT_OK(set_threshold_config(cfg_fd, 0, ctx.test_base_id),
		       "pause_target") ||
	    !ASSERT_OK(set_proactive_min_priority(min_prio_fd, 100), "raise_min_prio"))
		goto out;
	{
		__u64 base_oom = read_stat_fd(stats_fd,
					      OOM_THRESHOLD_STAT_OOM_DECLARED);

		if (create_deficit(cfg_fd, ctx.test_base_id, 4 * MB))
			goto out;
		ASSERT_TRUE(wait_stat_above(stats_fd,
					    OOM_THRESHOLD_STAT_OOM_DECLARED,
					    base_oom),
			    "runs_with_high_min");
		assert_survived(&unmarked, "unmarked_spared_under_min_100");
		assert_survived(&nonroot, "nonroot_spared_under_min_100");
		assert_survived(&inherited_child, "inherited_spared_under_min_100");
	}
out:
	if (slice_fd >= 0)
		close(slice_fd);
	holder_cleanup(&inherited_child);
	holder_cleanup(&nonroot);
	holder_cleanup(&unmarked);
	holder_cleanup(&prio_hi);
	ctx_cleanup(&ctx);
}

static void test_pgscan_delta_ranking(void)
{
	struct threshold_ctx ctx;
	struct holder idle_big, thrash_small;
	struct oomd_decision dec;
	__u64 base_oom;
	int stats_fd, cfg_fd, dec_fd, err, i;

	if (ctx_setup(&ctx, false))
		return;
	holder_init(&idle_big);
	holder_init(&thrash_small);
	stats_fd = bpf_map__fd(ctx.skel->maps.stats);
	cfg_fd = bpf_map__fd(ctx.skel->maps.config);
	dec_fd = bpf_map__fd(ctx.react_skel->maps.oomd_decisions);

	if (spawn_holder(&idle_big, "idle_big", 40 * MB, 0) ||
	    spawn_holder(&thrash_small, "thrash_small", 12 * MB, 0))
		goto out;

	/* Start pgscan sampler after holders exist so sample 1 baselines them. */
	if (!ASSERT_OK(run_syscall_prog(ctx.react_skel->progs.start),
		       "start_pgscan"))
		goto out;
	for (i = 0; i < 100 &&
	     __atomic_load_n(&ctx.react_skel->bss->pgscan_samples,
			     __ATOMIC_ACQUIRE) < 1; i++)
		usleep(20000);
	if (!ASSERT_GE(__atomic_load_n(&ctx.react_skel->bss->pgscan_samples,
				       __ATOMIC_ACQUIRE), 1, "baseline_sample"))
		goto out;
	if (!ASSERT_OK(run_syscall_prog(ctx.react_skel->progs.stop),
		       "pause_pgscan"))
		goto out;

	err = memory_holder_trigger_pgscan(thrash_small.path);
	if (err == -EOPNOTSUPP) {
		printf("%s:SKIP: clean file-cache reclaim unsupported\n",
		       __func__);
		test__skip();
		goto out;
	}
	if (!ASSERT_OK(err, "trigger_pgscan"))
		goto out;

	if (!ASSERT_OK(run_syscall_prog(ctx.react_skel->progs.start),
		       "resume_pgscan"))
		goto out;
	for (i = 0; i < 100 &&
	     __atomic_load_n(&ctx.react_skel->bss->pgscan_samples,
			     __ATOMIC_ACQUIRE) < 2; i++)
		usleep(20000);
	if (!ASSERT_GE(__atomic_load_n(&ctx.react_skel->bss->pgscan_samples,
				       __ATOMIC_ACQUIRE), 2,
		       "post_trigger_sample"))
		goto out;
	/* Freeze the recorded delta so a quiet next tick cannot clear it before the 1s poll. */
	if (!ASSERT_OK(run_syscall_prog(ctx.react_skel->progs.stop),
		       "stop_pgscan"))
		goto out;

	base_oom = read_stat_fd(stats_fd, OOM_THRESHOLD_STAT_OOM_DECLARED);
	if (create_deficit(cfg_fd, ctx.test_base_id, 4 * MB))
		goto out;
	if (!ASSERT_OK(wait_terminated(&thrash_small), "thrash_small_killed"))
		goto out;
	ASSERT_TRUE(wait_stat_above(stats_fd, OOM_THRESHOLD_STAT_OOM_DECLARED,
				    base_oom),
		    "pgscan_oom_declared");
	assert_survived(&idle_big, "idle_big_survived");
	if (ASSERT_OK(read_decision(dec_fd, &dec), "read_decision_pgscan"))
		ASSERT_EQ(dec.target_cgid, thrash_small.id, "target_was_thrash");
out:
	holder_cleanup(&thrash_small);
	holder_cleanup(&idle_big);
	ctx_cleanup(&ctx);
}

static void test_oom_group_and_reactive_allocation_oom(void)
{
	struct threshold_ctx ctx;
	struct holder leaf_a, leaf_b, exempt_task;
	struct memory_holder reactive_alloc;
	int grp_fd = -1, alloc_fd = -1, cfg_fd, status = 0;
	char grp_path[128], alloc_path[128], pbuf[32];

	memory_holder_init(&reactive_alloc);
	if (ctx_setup(&ctx, false))
		return;
	holder_init(&leaf_a);
	holder_init(&leaf_b);
	holder_init(&exempt_task);
	cfg_fd = bpf_map__fd(ctx.skel->maps.config);

	/*
	 * Create a memory.oom.group=1 parent with two child cgroups and verify
	 * proactive threshold OOM terminates both children while sparing an
	 * OOM_SCORE_ADJ_MIN task in a sibling cgroup.
	 */
	snprintf(grp_path, sizeof(grp_path), "%s/group.slice", TEST_BASE_CG);
	grp_fd = create_and_get_cgroup(grp_path);
	if (!ASSERT_GE(grp_fd, 0, "create_group_slice") ||
	    !ASSERT_OK(write_cgroup_file(grp_path, "cgroup.subtree_control",
					 "+memory"), "group_memory") ||
	    !ASSERT_OK(write_cgroup_file(grp_path, "memory.oom.group", "1"),
		       "set_oom_group"))
		goto out;

	if (spawn_holder(&leaf_a, "group.slice/a", 20 * MB, 0) ||
	    spawn_holder(&leaf_b, "group.slice/b", 20 * MB, 0) ||
	    spawn_holder(&exempt_task, "exempt_cg", 12 * MB, -1000))
		goto out;

	if (create_deficit(cfg_fd, ctx.test_base_id, 4 * MB))
		goto out;
	ASSERT_OK(wait_terminated(&leaf_a), "group_leaf_a_killed");
	ASSERT_OK(wait_terminated(&leaf_b), "group_leaf_b_killed");
	assert_survived(&exempt_task, "exempt_survived");

	/*
	 * Pause threshold and verify a reactive allocation OOM inside a
	 * user.oomd_avoid=1 (-500) cgroup is still handled by oomd_reactive
	 * even though proactive_min_priority defaults to 0.
	 */
	if (!ASSERT_OK(set_threshold_config(cfg_fd, 0, ctx.test_base_id),
		       "pause_target"))
		goto out;

	snprintf(alloc_path, sizeof(alloc_path), "%s/avoid_alloc", TEST_BASE_CG);
	alloc_fd = create_and_get_cgroup(alloc_path);
	if (!ASSERT_GE(alloc_fd, 0, "create_alloc_cg") ||
	    !ASSERT_OK(set_cgroup_avoid(alloc_fd), "set_alloc_avoid"))
		goto out;
	snprintf(pbuf, sizeof(pbuf), "%lu", 16 * MB);
	if (!ASSERT_OK(write_cgroup_file(alloc_path, "memory.max", pbuf),
		       "set_alloc_max"))
		goto out;
	write_cgroup_file(alloc_path, "memory.swap.max", "0");

	if (!ASSERT_OK(memory_holder_spawn(&reactive_alloc, 64 * MB, MB, 0, false),
		       "spawn_reactive_alloc"))
		goto out;
	snprintf(pbuf, sizeof(pbuf), "%d", reactive_alloc.pid);
	if (!ASSERT_OK(write_cgroup_file(alloc_path, "cgroup.procs", pbuf),
		       "place_reactive_alloc") ||
	    !ASSERT_OK(memory_holder_start(&reactive_alloc), "start_reactive_alloc"))
		goto out;

	if (ASSERT_EQ(waitpid(reactive_alloc.pid, &status, 0),
		      reactive_alloc.pid, "wait_reactive_alloc")) {
		reactive_alloc.pid = -1;
		ASSERT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
			    "reactive_alloc_killed");
	}
out:
	memory_holder_cleanup(&reactive_alloc);
	if (alloc_fd >= 0)
		close(alloc_fd);
	if (grp_fd >= 0)
		close(grp_fd);
	holder_cleanup(&exempt_task);
	holder_cleanup(&leaf_b);
	holder_cleanup(&leaf_a);
	ctx_cleanup(&ctx);
}

static void test_clean_file_cache_credited(void)
{
	struct threshold_ctx ctx;
	struct holder anon_h;
	char cache_path[128], pbuf[32], c;
	int cache_fd = -1, stats_fd, cfg_fd;
	int start_pipe[2] = { -1, -1 };
	int ready_pipe[2] = { -1, -1 };
	pid_t parent_pid = getpid();
	pid_t cache_pid = -1;
	unsigned long long raw_free, clean_file, target;
	__u64 base_ticks;

	if (ctx_setup(&ctx, false))
		return;
	holder_init(&anon_h);
	stats_fd = bpf_map__fd(ctx.skel->maps.stats);
	cfg_fd = bpf_map__fd(ctx.skel->maps.config);

	if (spawn_holder(&anon_h, "anon_cg", 32 * MB, 0))
		goto out;

	snprintf(cache_path, sizeof(cache_path), "%s/cache_cg", TEST_BASE_CG);
	cache_fd = create_and_get_cgroup(cache_path);
	if (!ASSERT_GE(cache_fd, 0, "create_cache_cg"))
		goto out;

	if (!ASSERT_OK(pipe(start_pipe), "start_pipe") ||
	    !ASSERT_OK(pipe(ready_pipe), "ready_pipe"))
		goto out;

	cache_pid = fork();
	if (!ASSERT_GE(cache_pid, 0, "fork_cache_holder"))
		goto out;
	if (cache_pid == 0) {
		struct stat st;
		size_t page_sz = (size_t)getpagesize();
		size_t len, off;
		void *map = MAP_FAILED;
		int fd;

		if (prctl(PR_SET_PDEATHSIG, SIGKILL) < 0 ||
		    getppid() != parent_pid)
			_exit(1);
		close(start_pipe[1]);
		close(ready_pipe[0]);
		if (read(start_pipe[0], &c, 1) != 1)
			_exit(1);

		fd = open("/proc/self/exe", O_RDONLY);
		if (fd >= 0 && !fstat(fd, &st) && st.st_size > 0) {
			len = (size_t)st.st_size;
			if (len > 16UL * MB)
				len = 16UL * MB;
			len &= ~(page_sz - 1);
			if (len > 0) {
				posix_fadvise(fd, 0, len, POSIX_FADV_DONTNEED);
				map = mmap(NULL, len, PROT_READ, MAP_PRIVATE,
					   fd, 0);
				if (map != MAP_FAILED) {
					volatile unsigned char *p = map;
					unsigned char sum = 0;

					for (off = 0; off < len; off += page_sz)
						sum += p[off];
					asm volatile("" : : "r"(sum) : "memory");
				}
			}
		}
		if (write(ready_pipe[1], "r", 1) != 1)
			_exit(1);
		for (;;)
			sleep(1000);
	}

	close(start_pipe[0]);
	start_pipe[0] = -1;
	close(ready_pipe[1]);
	ready_pipe[1] = -1;

	snprintf(pbuf, sizeof(pbuf), "%d", cache_pid);
	if (!ASSERT_OK(write_cgroup_file(cache_path, "cgroup.procs", pbuf),
		       "place_cache_holder") ||
	    !ASSERT_EQ(write(start_pipe[1], "g", 1), 1, "release_cache_holder") ||
	    !ASSERT_EQ(read(ready_pipe[0], &c, 1), 1, "wait_cache_holder"))
		goto out;

	clean_file = read_cg_clean_file(TEST_BASE_CG);
	if (clean_file < 4 * MB) {
		printf("%s:SKIP: clean file cache unavailable (%llu bytes)\n",
		       __func__, clean_file);
		test__skip();
		goto out;
	}

	/*
	 * Place target strictly between raw (limit - usage) and clean-file
	 * credited headroom so raw accounting would trigger an OOM while
	 * clean file cache accounting stays above target.
	 */
	raw_free = base_free_bytes();
	target = raw_free + clean_file / 2;
	if (!ASSERT_OK(set_threshold_config(cfg_fd, target, ctx.test_base_id),
		       "set_clean_cache_target"))
		goto out;

	base_ticks = read_stat_fd(stats_fd, OOM_THRESHOLD_STAT_TIMER_TICKS);
	ASSERT_TRUE(wait_stat_above(stats_fd, OOM_THRESHOLD_STAT_TIMER_TICKS,
				    base_ticks + 1),
		    "clean_cache_ticks");
	ASSERT_EQ(read_stat_fd(stats_fd, OOM_THRESHOLD_STAT_BELOW_THRESHOLD_EVENTS),
		  0, "clean_cache_no_below_events");
	ASSERT_EQ(read_stat_fd(stats_fd, OOM_THRESHOLD_STAT_RECLAIM_RUNS),
		  0, "clean_cache_no_reclaim_runs");
	assert_survived(&anon_h, "anon_survived_with_clean_cache");
out:
	if (cache_pid > 0) {
		kill(cache_pid, SIGKILL);
		waitpid(cache_pid, NULL, 0);
	}
	if (start_pipe[0] >= 0)
		close(start_pipe[0]);
	if (start_pipe[1] >= 0)
		close(start_pipe[1]);
	if (ready_pipe[0] >= 0)
		close(ready_pipe[0]);
	if (ready_pipe[1] >= 0)
		close(ready_pipe[1]);
	if (cache_fd >= 0)
		close(cache_fd);
	{
		int fd = open("/proc/self/exe", O_RDONLY);

		if (fd >= 0) {
			posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
			close(fd);
		}
	}
	holder_cleanup(&anon_h);
	ctx_cleanup(&ctx);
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

static void test_builtin_oomd_threshold(void)
{
	char bpffs_dir[] = "/tmp/oomd_thresh_bpffs_XXXXXX";
	char path_buf[PATH_MAX], limit_buf[32];
	bool created_bpffs = false, mounted_bpffs = false;
	int cfg_fd = -1, stats_fd = -1;
	int min_prio_fd = -1, dec_fd = -1, test_base_fd = -1;
	unsigned long long test_base_id;
	struct holder avoid_h, victim_h;
	struct oomd_threshold_config def_cfg = {
		.free_mem_target = 1,
		.base_cgid = 1,
	};
	struct oomd_decision dec;
	__u32 key = 0;
	__u64 base_oom;

	holder_init(&avoid_h);
	holder_init(&victim_h);

	if (!param_enabled("/sys/module/bpf_preload_oomd_threshold/parameters/enabled") ||
	    !param_enabled("/sys/module/bpf_preload_oomd_reactive/parameters/enabled")) {
		printf("%s:SKIP: built-in threshold/reactive OOMd not enabled\n",
		       __func__);
		test__skip();
		return;
	}

	if (!ASSERT_OK(setup_cgroup_environment(), "setup_cgroup_env"))
		goto out;

	test_base_fd = create_and_get_cgroup(TEST_BASE_CG);
	if (!ASSERT_GE(test_base_fd, 0, "create_base"))
		goto out;
	snprintf(limit_buf, sizeof(limit_buf), "%lu", TEST_BASE_LIMIT);
	if (!ASSERT_OK(write_cgroup_file(TEST_BASE_CG, "memory.max", limit_buf),
		       "set_base_max") ||
	    !ASSERT_OK(write_cgroup_file(TEST_BASE_CG, "cgroup.subtree_control",
					 "+memory"), "enable_memory"))
		goto out;
	write_cgroup_file(TEST_BASE_CG, "memory.swap.max", "0");
	test_base_id = get_cgroup_id(TEST_BASE_CG);
	if (!ASSERT_GT(test_base_id, 0, "test_base_id"))
		goto out;

	if (!ASSERT_OK_PTR(mkdtemp(bpffs_dir), "mkdtemp_bpffs"))
		goto out;
	created_bpffs = true;
	if (!ASSERT_OK(mount("bpf", bpffs_dir, "bpf", 0, NULL), "mount_bpffs"))
		goto out;
	mounted_bpffs = true;

	snprintf(path_buf, sizeof(path_buf), "%s/oomd_threshold_config", bpffs_dir);
	cfg_fd = bpf_obj_get(path_buf);
	snprintf(path_buf, sizeof(path_buf), "%s/oomd_threshold_stats", bpffs_dir);
	stats_fd = bpf_obj_get(path_buf);
	snprintf(path_buf, sizeof(path_buf), "%s/oomd_proactive_min_priority", bpffs_dir);
	min_prio_fd = bpf_obj_get(path_buf);
	snprintf(path_buf, sizeof(path_buf), "%s/oomd_reactive_decisions", bpffs_dir);
	dec_fd = bpf_obj_get(path_buf);
	if (!ASSERT_GE(cfg_fd, 0, "open_config") ||
	    !ASSERT_GE(stats_fd, 0, "open_stats") ||
	    !ASSERT_GE(min_prio_fd, 0, "open_proactive_min_prio") ||
	    !ASSERT_GE(dec_fd, 0, "open_decisions"))
		goto out;

	if (!ASSERT_OK(bpf_map_lookup_elem_flags(cfg_fd, &key, &def_cfg,
						 BPF_F_LOCK),
		       "read_default_config") ||
	    !ASSERT_EQ(def_cfg.free_mem_target, 0, "default_target_zero") ||
	    !ASSERT_EQ(def_cfg.base_cgid, 0, "default_base_zero"))
		goto out;

	if (spawn_holder(&avoid_h, "builtin_avoid", 24 * MB, 0) ||
	    spawn_holder(&victim_h, "builtin_victim", 24 * MB, 0))
		goto out;
	if (!ASSERT_OK(set_cgroup_avoid(avoid_h.fd), "avoid_builtin"))
		goto out;

	base_oom = read_stat_fd(stats_fd, OOM_THRESHOLD_STAT_OOM_DECLARED);
	if (!ASSERT_OK(set_proactive_min_priority(min_prio_fd, 0), "set_pinned_min_prio") ||
	    create_deficit(cfg_fd, test_base_id, 8 * MB))
		goto out;

	ASSERT_OK(wait_terminated(&victim_h), "builtin_victim_killed");
	ASSERT_TRUE(wait_stat_above(stats_fd, OOM_THRESHOLD_STAT_OOM_DECLARED,
				    base_oom),
		    "builtin_oom_declared");
	assert_survived(&avoid_h, "builtin_avoid_survived");
	if (ASSERT_OK(read_decision(dec_fd, &dec), "read_builtin_decision"))
		ASSERT_EQ(dec.target_cgid, victim_h.id, "builtin_target_cgid");
out:
	if (cfg_fd >= 0) {
		set_threshold_config(cfg_fd, 0, 0);
		close(cfg_fd);
	}
	if (min_prio_fd >= 0) {
		set_proactive_min_priority(min_prio_fd, 0);
		close(min_prio_fd);
	}
	if (stats_fd >= 0)
		close(stats_fd);
	if (dec_fd >= 0)
		close(dec_fd);
	if (mounted_bpffs)
		ASSERT_OK(umount(bpffs_dir), "umount_bpffs");
	if (created_bpffs)
		rmdir(bpffs_dir);
	holder_cleanup(&victim_h);
	holder_cleanup(&avoid_h);
	if (test_base_fd >= 0)
		close(test_base_fd);
	cleanup_cgroup_environment();
}

void serial_test_oomd_threshold(void)
{
	if (test__start_subtest("no_reclaim_above_target"))
		test_no_reclaim_above_target();
	if (test__start_subtest("default_min_priority_protects_avoid_and_omit"))
		test_default_min_priority_protects_avoid_and_omit();
	if (test__start_subtest("priority_xattr_selection"))
		test_priority_xattr_selection();
	if (test__start_subtest("pgscan_delta_ranking"))
		test_pgscan_delta_ranking();
	if (test__start_subtest("oom_group_and_reactive_allocation_oom"))
		test_oom_group_and_reactive_allocation_oom();
	if (test__start_subtest("clean_file_cache_credited"))
		test_clean_file_cache_credited();
	if (test__start_subtest("builtin_oomd_threshold"))
		test_builtin_oomd_threshold();
}
