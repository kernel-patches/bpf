// SPDX-License-Identifier: GPL-2.0-only
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <test_progs.h>
#include <bpf/bpf.h>
#include <bpf/btf.h>

#include "cgroup_helpers.h"
#include "memory_holder.h"

#define MB (1024UL * 1024UL)
#include "../../../../kernel/bpf/preload/oomd/oomd_reactive.h"
#include "test_oomd_reactive.skel.h"

enum xattr_kind {
	XATTR_NONE,
	XATTR_OMIT,
	XATTR_AVOID,
	XATTR_PRIORITY,
};

struct oomd_cgroup_desc {
	const char *path;
	int fd;
	unsigned long long id;
	struct memory_holder worker;
	size_t target;
	size_t max;
	int oom_score_adj;
	enum xattr_kind xattr;
	int priority;
	uid_t owner_uid;
	gid_t owner_gid;
	mode_t mode;
	bool trigger;
	bool expect_terminated;
};

static int set_cgroup_oomd_xattr(int fd, enum xattr_kind kind, int prio)
{
	char buf[16];

	if (kind == XATTR_OMIT)
		return fsetxattr(fd, "user.oomd_omit", "1", 1, 0);
	if (kind == XATTR_AVOID)
		return fsetxattr(fd, "user.oomd_avoid", "1", 1, 0);
	if (kind == XATTR_PRIORITY) {
		int len = snprintf(buf, sizeof(buf), "%d", prio);

		return fsetxattr(fd, "user.oomd_priority", buf, len, 0);
	}
	return 0;
}

static void reset_cgroups(struct oomd_cgroup_desc *descs, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++) {
		descs[i].fd = -1;
		descs[i].id = 0;
		memory_holder_init(&descs[i].worker);
	}
}

static void cleanup_workers(struct oomd_cgroup_desc *descs, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++) {
		memory_holder_cleanup(&descs[i].worker);
		if (descs[i].fd >= 0) {
			close(descs[i].fd);
			descs[i].fd = -1;
		}
	}
}

static int setup_hierarchy(struct oomd_cgroup_desc *descs, size_t n)
{
	size_t i;
	int err;

	reset_cgroups(descs, n);

	err = setup_cgroup_environment();
	if (!ASSERT_OK(err, "setup_cgroup_environment"))
		return -1;

	for (i = 0; i < n; i++) {
		char buf[64];

		descs[i].fd = create_and_get_cgroup(descs[i].path);
		if (!ASSERT_GE(descs[i].fd, 0, "create_and_get_cgroup"))
			return -1;

		descs[i].id = get_cgroup_id(descs[i].path);
		if (!ASSERT_GT(descs[i].id, 0, "get_cgroup_id"))
			return -1;

		if (descs[i].target == 0) {
			err = write_cgroup_file(descs[i].path,
						"cgroup.subtree_control",
						"+memory");
			if (!ASSERT_OK(err, "enable memory controller"))
				return -1;
		}

		if (descs[i].max) {
			snprintf(buf, sizeof(buf), "%zu", descs[i].max);
			err = write_cgroup_file(descs[i].path, "memory.max",
						buf);
			if (!ASSERT_OK(err, "set memory.max"))
				return -1;
			write_cgroup_file(descs[i].path, "memory.swap.max",
					  "0");
		}

		if (descs[i].xattr != XATTR_NONE) {
			err = set_cgroup_oomd_xattr(descs[i].fd,
						    descs[i].xattr,
						    descs[i].priority);
			if (!ASSERT_OK(err, "set oomd xattr"))
				return -1;
		}

		if (descs[i].owner_uid || descs[i].owner_gid) {
			gid_t gid = descs[i].owner_gid ?: descs[i].owner_uid;

			err = fchown(descs[i].fd, descs[i].owner_uid, gid);
			if (!ASSERT_OK(err, "fchown cgroup"))
				return -1;
		}

		if (descs[i].mode) {
			err = fchmod(descs[i].fd, descs[i].mode);
			if (!ASSERT_OK(err, "fchmod cgroup"))
				return -1;
		}

		if (descs[i].target) {
			err = memory_holder_spawn(&descs[i].worker,
						  descs[i].target, 0,
						  descs[i].oom_score_adj,
						  false);
			if (!ASSERT_OK(err, "spawn task"))
				return -1;

			snprintf(buf, sizeof(buf), "%d", descs[i].worker.pid);
			err = write_cgroup_file(descs[i].path, "cgroup.procs",
						buf);
			if (!ASSERT_OK(err, "put child into cgroup"))
				return -1;
		}
	}

	/* Pre-allocate all baseline workers under memory.max */
	for (i = 0; i < n; i++) {
		if (!descs[i].target || descs[i].trigger)
			continue;

		if (!ASSERT_OK(memory_holder_start(&descs[i].worker),
			       "start baseline task"))
			return -1;
		if (!ASSERT_OK(memory_holder_wait_ready(&descs[i].worker),
			       "wait baseline task"))
			return -1;
	}

	return 0;
}

static int wait_pid_terminated(pid_t pid, int *status)
{
	int i;

	for (i = 0; i < 200; i++) {
		pid_t w = waitpid(pid, status, WNOHANG);

		if (w == pid)
			return 0;
		if (w < 0)
			return -errno;
		usleep(20000);
	}

	return -ETIMEDOUT;
}

static int run_and_verify_oom(struct test_oomd_reactive *skel,
			      struct oomd_cgroup_desc *descs, size_t n,
			      __u64 min_skipped_omit,
			      __u64 min_skipped_ineligible)
{
	int map_fd = bpf_map__fd(skel->maps.oomd_decisions);
	struct oomd_decision decision = {};
	struct oomd_cgroup_desc *trigger = NULL, *target = NULL;
	__u32 key = 0;
	pid_t target_pid;
	int status = 0;
	size_t i;
	int err;

	for (i = 0; i < n; i++) {
		if (descs[i].trigger)
			trigger = &descs[i];
		if (descs[i].expect_terminated)
			target = &descs[i];
	}
	if (!ASSERT_OK_PTR(trigger, "find trigger cgroup") ||
	    !ASSERT_OK_PTR(target, "find target cgroup"))
		return -1;

	target_pid = target->worker.pid;

	if (!ASSERT_OK(memory_holder_start(&trigger->worker),
		       "start trigger task"))
		return -1;

	if (!ASSERT_OK(wait_pid_terminated(target_pid, &status),
		       "wait target terminated"))
		return -1;
	target->worker.pid = -1;

	if (!ASSERT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
			 "expected process was terminated"))
		return -1;

	/*
	 * When trigger != target, wait for the trigger worker to finish its
	 * allocation after OOM recovery so oomd_reactive_oom() has finished
	 * updating oomd_decisions and no second OOM is still in flight.
	 */
	if (trigger != target &&
	    !ASSERT_OK(memory_holder_wait_ready(&trigger->worker),
		       "wait trigger task finished"))
		return -1;

	for (i = 0; i < n; i++) {
		if (descs[i].worker.pid > 0) {
			pid_t w = waitpid(descs[i].worker.pid, &status,
					  WNOHANG);

			if (w == descs[i].worker.pid)
				descs[i].worker.pid = -1;
			if (!ASSERT_EQ(w, 0, "non-target task survived"))
				return -1;
		}
	}

	err = bpf_map_lookup_elem(map_fd, &key, &decision);
	if (!ASSERT_OK(err, "lookup oomd decision"))
		return -1;

	if (!ASSERT_EQ(decision.target_cgid, target->id, "selected cgroup"))
		return -1;
	if (!ASSERT_EQ(decision.terminated_pid, target_pid, "selected task"))
		return -1;
	if (!ASSERT_GE(decision.scanned_candidates, 1, "scanned candidates"))
		return -1;
	if (!ASSERT_GE(decision.skipped_omit, min_skipped_omit,
		       "skipped omitted cgroup"))
		return -1;
	if (!ASSERT_GE(decision.skipped_ineligible, min_skipped_ineligible,
		       "skipped exempt cgroup"))
		return -1;
	if (!ASSERT_OK(decision.terminate_ret, "bpf oom terminate"))
		return -1;

	return 0;
}

static void run_user_oomd_xattrs_test(void)
{
	/*
	 * Baseline workers total 200 MB (critical 120 + batch-a 35 + batch-c 15
	 * + exempt 30) under the 225 MB memory.max. Once idle, batch-b
	 * allocates 35 MB and crosses 225 MB at ~25 MB. system.slice (120 MB)
	 * is larger than workload.slice (~105 MB), so DFS visits system.slice
	 * first, skips critical (user.oomd_omit=1), backtracks into
	 * workload.slice, skips exempt (OOM_SCORE_ADJ_MIN) and deprioritized
	 * batch-a (user.oomd_avoid=1), and picks batch-b (~25 MB) over batch-c.
	 */
	struct oomd_cgroup_desc descs[] = {
		{ .path = "/oomd_test", .max = 225 * MB },
		{ .path = "/oomd_test/system.slice" },
		{ .path = "/oomd_test/system.slice/critical.service",
		  .target = 120 * MB, .xattr = XATTR_OMIT },
		{ .path = "/oomd_test/workload.slice" },
		{ .path = "/oomd_test/workload.slice/batch-a.service",
		  .target = 35 * MB, .xattr = XATTR_AVOID },
		{ .path = "/oomd_test/workload.slice/batch-b.service",
		  .target = 35 * MB, .trigger = true,
		  .expect_terminated = true },
		{ .path = "/oomd_test/workload.slice/batch-c.service",
		  .target = 15 * MB },
		{ .path = "/oomd_test/workload.slice/exempt.service",
		  .target = 30 * MB, .oom_score_adj = OOM_SCORE_ADJ_MIN },
	};
	LIBBPF_OPTS(bpf_cgroup_opts, opts);
	LIBBPF_OPTS(bpf_cgroup_opts, root_opts, .flags = BPF_F_BEFORE);
	struct bpf_link *cgroup_link = NULL, *root_link = NULL;
	struct test_oomd_reactive *skel = NULL;
	int root_cg_fd = -1;

	if (setup_hierarchy(descs, ARRAY_SIZE(descs)))
		goto cleanup;

	skel = test_oomd_reactive__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		goto cleanup;

	cgroup_link = bpf_map__attach_cgroup_opts(skel->maps.oomd_react_ops,
						  descs[0].fd, &opts);
	if (!ASSERT_OK_PTR(cgroup_link, "attach_oomd_cgroup"))
		goto cleanup;

	root_cg_fd = get_root_cgroup();
	if (!ASSERT_GE(root_cg_fd, 0, "get_root_cgroup"))
		goto cleanup;

	root_link = bpf_map__attach_cgroup_opts(skel->maps.oomd_react_ops,
						root_cg_fd, &root_opts);
	if (!ASSERT_OK_PTR(root_link, "attach_oomd_root"))
		goto cleanup;

	ASSERT_OK(run_and_verify_oom(skel, descs, ARRAY_SIZE(descs), 1, 1),
		  "run_and_verify_oom");

cleanup:
	bpf_link__destroy(root_link);
	bpf_link__destroy(cgroup_link);
	if (root_cg_fd >= 0)
		close(root_cg_fd);
	cleanup_workers(descs, ARRAY_SIZE(descs));
	cleanup_cgroup_environment();
	test_oomd_reactive__destroy(skel);
}

static void run_user_oomd_xattr_inheritance_and_root_only_test(void)
{
	/*
	 * protected.slice sets user.oomd_omit=1 (inherited by important.service
	 * at 40 MB). grpwrite.service (root:65534, 0775, 35 MB) and
	 * unpriv.service (UID 65534, 25 MB) also set user.oomd_omit=1, but
	 * both are writable by non-root users so their xattrs must be ignored:
	 * grpwrite.service must be chosen and skipped_omit must stay 1.
	 */
	struct oomd_cgroup_desc descs[] = {
		{ .path = "/oomd_test", .max = 125 * MB },
		{ .path = "/oomd_test/protected.slice",
		  .xattr = XATTR_OMIT },
		{ .path = "/oomd_test/protected.slice/important.service",
		  .target = 40 * MB },
		{ .path = "/oomd_test/workload.slice" },
		{ .path = "/oomd_test/workload.slice/grpwrite.service",
		  .target = 35 * MB, .xattr = XATTR_OMIT,
		  .owner_gid = 65534, .mode = 0775,
		  .expect_terminated = true },
		{ .path = "/oomd_test/workload.slice/unpriv.service",
		  .target = 25 * MB, .xattr = XATTR_OMIT,
		  .owner_uid = 65534 },
		{ .path = "/oomd_test/workload.slice/batch.service",
		  .target = 35 * MB, .trigger = true },
	};
	LIBBPF_OPTS(bpf_cgroup_opts, root_opts, .flags = BPF_F_BEFORE);
	struct bpf_link *root_link = NULL;
	struct test_oomd_reactive *skel = NULL;
	struct oomd_decision decision = {};
	int root_cg_fd = -1;
	__u32 key = 0;

	if (setup_hierarchy(descs, ARRAY_SIZE(descs)))
		goto cleanup;

	skel = test_oomd_reactive__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		goto cleanup;

	root_cg_fd = get_root_cgroup();
	if (!ASSERT_GE(root_cg_fd, 0, "get_root_cgroup"))
		goto cleanup;

	root_link = bpf_map__attach_cgroup_opts(skel->maps.oomd_react_ops,
						root_cg_fd, &root_opts);
	if (!ASSERT_OK_PTR(root_link, "attach_oomd_root"))
		goto cleanup;

	if (!ASSERT_OK(run_and_verify_oom(skel, descs, ARRAY_SIZE(descs), 1, 0),
		       "run_and_verify_oom"))
		goto cleanup;

	if (ASSERT_OK(bpf_map_lookup_elem(bpf_map__fd(skel->maps.oomd_decisions),
					  &key, &decision), "lookup decision"))
		ASSERT_EQ(decision.skipped_omit, 1,
			  "unpriv and group-writable omit xattrs ignored");

cleanup:
	bpf_link__destroy(root_link);
	if (root_cg_fd >= 0)
		close(root_cg_fd);
	cleanup_workers(descs, ARRAY_SIZE(descs));
	cleanup_cgroup_environment();
	test_oomd_reactive__destroy(skel);
}

static void run_user_oomd_kill_whole_cgroup_test(void)
{
	/*
	 * Verify whole-cgroup termination even with memory.oom.group=0:
	 * chosen.service holds two eligible tasks (30 MB and 15 MB) plus one
	 * exempt task (20 MB, OOM_SCORE_ADJ_MIN). When trigger.service pushes
	 * /oomd_test over 110 MB, chosen.service (~65 MB) is picked, both
	 * eligible tasks receive SIGKILL, and the exempt task and trigger
	 * survive.
	 */
	struct oomd_cgroup_desc descs[] = {
		{ .path = "/oomd_test", .max = 110 * MB },
		{ .path = "/oomd_test/workload.slice" },
		{ .path = "/oomd_test/workload.slice/chosen.service",
		  .target = 30 * MB, .oom_score_adj = 0 },
		{ .path = "/oomd_test/workload.slice/trigger.service",
		  .target = 55 * MB, .trigger = true },
	};
	LIBBPF_OPTS(bpf_cgroup_opts, root_opts, .flags = BPF_F_BEFORE);
	struct bpf_link *root_link = NULL;
	struct test_oomd_reactive *skel = NULL;
	struct memory_holder peer, exempt;
	struct oomd_decision decision = {};
	int root_cg_fd = -1, status = 0;
	char pbuf[32];
	__u32 key = 0;
	pid_t first_pid, peer_pid;

	memory_holder_init(&peer);
	memory_holder_init(&exempt);

	if (setup_hierarchy(descs, ARRAY_SIZE(descs)))
		goto cleanup;
	first_pid = descs[2].worker.pid;

	if (!ASSERT_OK(memory_holder_spawn(&peer, 15 * MB, 0, 0, false),
		       "spawn peer"))
		goto cleanup;
	snprintf(pbuf, sizeof(pbuf), "%d", peer.pid);
	if (!ASSERT_OK(write_cgroup_file(descs[2].path, "cgroup.procs", pbuf),
		       "place peer") ||
	    !ASSERT_OK(memory_holder_start(&peer), "start peer") ||
	    !ASSERT_OK(memory_holder_wait_ready(&peer), "wait peer"))
		goto cleanup;
	peer_pid = peer.pid;

	if (!ASSERT_OK(memory_holder_spawn(&exempt, 20 * MB, 0,
					   OOM_SCORE_ADJ_MIN, false),
		       "spawn exempt"))
		goto cleanup;
	snprintf(pbuf, sizeof(pbuf), "%d", exempt.pid);
	if (!ASSERT_OK(write_cgroup_file(descs[2].path, "cgroup.procs", pbuf),
		       "place exempt") ||
	    !ASSERT_OK(memory_holder_start(&exempt), "start exempt") ||
	    !ASSERT_OK(memory_holder_wait_ready(&exempt), "wait exempt"))
		goto cleanup;

	skel = test_oomd_reactive__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		goto cleanup;

	root_cg_fd = get_root_cgroup();
	if (!ASSERT_GE(root_cg_fd, 0, "get_root_cgroup"))
		goto cleanup;

	root_link = bpf_map__attach_cgroup_opts(skel->maps.oomd_react_ops,
						root_cg_fd, &root_opts);
	if (!ASSERT_OK_PTR(root_link, "attach_oomd_root"))
		goto cleanup;

	if (!ASSERT_OK(memory_holder_start(&descs[3].worker), "start trigger"))
		goto cleanup;
	if (!ASSERT_OK(wait_pid_terminated(first_pid, &status),
		       "wait first terminated"))
		goto cleanup;
	descs[2].worker.pid = -1;
	ASSERT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
		    "first SIGKILL");

	if (!ASSERT_OK(wait_pid_terminated(peer_pid, &status),
		       "wait peer terminated"))
		goto cleanup;
	peer.pid = -1;
	ASSERT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
		    "peer SIGKILL");

	ASSERT_OK(memory_holder_wait_ready(&descs[3].worker),
		  "wait trigger finished");
	{
		pid_t w;

		w = waitpid(exempt.pid, &status, WNOHANG);
		if (w == exempt.pid)
			exempt.pid = -1;
		ASSERT_EQ(w, 0, "exempt survived");

		w = waitpid(descs[3].worker.pid, &status, WNOHANG);
		if (w == descs[3].worker.pid)
			descs[3].worker.pid = -1;
		ASSERT_EQ(w, 0, "trigger survived");
	}

	if (ASSERT_OK(bpf_map_lookup_elem(bpf_map__fd(skel->maps.oomd_decisions),
					  &key, &decision), "lookup decision")) {
		ASSERT_EQ(decision.target_cgid, descs[2].id, "chosen cgroup");
		ASSERT_OK(decision.terminate_ret, "terminate_ret");
		ASSERT_TRUE(decision.terminated_pid == first_pid ||
			    decision.terminated_pid == peer_pid,
			    "recorded terminated pid");
	}

cleanup:
	bpf_link__destroy(root_link);
	if (root_cg_fd >= 0)
		close(root_cg_fd);
	memory_holder_cleanup(&exempt);
	memory_holder_cleanup(&peer);
	cleanup_workers(descs, ARRAY_SIZE(descs));
	cleanup_cgroup_environment();
	test_oomd_reactive__destroy(skel);
}

static void run_user_oomd_scalar_priority_test(void)
{
	/*
	 * Verify scalar user.oomd_priority on [-1000, 1000]:
	 *  - omitted.service (40 MB, priority=-1000) is omitted;
	 *  - out_of_range.service (35 MB, priority=2000) is rejected (-EINVAL)
	 *    and treated as unset (0), not clamped to 1000;
	 *  - avoid_and_prio.service (35 MB, avoid=1 + priority=500) resolves
	 *    to min(-500, 500) = -500 (most protective xattr wins);
	 *  - prioritized.service (15 MB, priority=500) is chosen ahead of all.
	 */
	struct oomd_cgroup_desc descs[] = {
		{ .path = "/oomd_test", .max = 145 * MB },
		{ .path = "/oomd_test/workload.slice" },
		{ .path = "/oomd_test/workload.slice/omitted.service",
		  .target = 40 * MB, .xattr = XATTR_PRIORITY,
		  .priority = OOMD_PRIORITY_OMIT },
		{ .path = "/oomd_test/workload.slice/out_of_range.service",
		  .target = 35 * MB, .xattr = XATTR_PRIORITY, .priority = 2000 },
		{ .path = "/oomd_test/workload.slice/avoid_and_prio.service",
		  .target = 35 * MB, .xattr = XATTR_PRIORITY, .priority = 500 },
		{ .path = "/oomd_test/workload.slice/prioritized.service",
		  .target = 15 * MB, .xattr = XATTR_PRIORITY, .priority = 500,
		  .expect_terminated = true },
		{ .path = "/oomd_test/workload.slice/trigger.service",
		  .target = 25 * MB, .trigger = true },
	};
	LIBBPF_OPTS(bpf_cgroup_opts, root_opts, .flags = BPF_F_BEFORE);
	struct bpf_link *root_link = NULL;
	struct test_oomd_reactive *skel = NULL;
	int root_cg_fd = -1;

	if (setup_hierarchy(descs, ARRAY_SIZE(descs)))
		goto cleanup;

	if (!ASSERT_OK(fsetxattr(descs[4].fd, "user.oomd_avoid", "1", 1, 0),
		       "set avoid on avoid_and_prio"))
		goto cleanup;

	skel = test_oomd_reactive__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		goto cleanup;

	root_cg_fd = get_root_cgroup();
	if (!ASSERT_GE(root_cg_fd, 0, "get_root_cgroup"))
		goto cleanup;

	root_link = bpf_map__attach_cgroup_opts(skel->maps.oomd_react_ops,
						root_cg_fd, &root_opts);
	if (!ASSERT_OK_PTR(root_link, "attach_oomd_root"))
		goto cleanup;

	ASSERT_OK(run_and_verify_oom(skel, descs, ARRAY_SIZE(descs), 1, 0),
		  "run_and_verify_oom");

cleanup:
	bpf_link__destroy(root_link);
	if (root_cg_fd >= 0)
		close(root_cg_fd);
	cleanup_workers(descs, ARRAY_SIZE(descs));
	cleanup_cgroup_environment();
	test_oomd_reactive__destroy(skel);
}

static int run_syscall_prog(struct bpf_program *prog)
{
	LIBBPF_OPTS(bpf_test_run_opts, topts);
	int err = bpf_prog_test_run_opts(bpf_program__fd(prog), &topts);

	return err ? err : topts.retval;
}

static bool wait_pgscan_samples(struct test_oomd_reactive *skel, __u64 target)
{
	int i;

	for (i = 0; i < 300; i++) {
		if (__atomic_load_n(&skel->bss->pgscan_samples,
				    __ATOMIC_ACQUIRE) >= target)
			return true;
		usleep(20000);
	}
	return false;
}

static void run_user_oomd_pgscan_delta_test(bool wait_stale)
{
	/*
	 * large-idle.service holds 45 MB with zero reclaim activity.
	 * reclaiming.service holds 15 MB of anon memory, then incurs page
	 * scanning via memory.reclaim after the 1-second async sampler records
	 * a baseline. When triggered immediately after the next sample,
	 * reclaiming.service wins; after two quiet samples (wait_stale=true),
	 * the delta expires and large-idle.service wins instead.
	 */
	struct oomd_cgroup_desc descs[] = {
		{ .path = "/oomd_test", .max = 95 * MB },
		{ .path = "/oomd_test/workload.slice" },
		{ .path = "/oomd_test/workload.slice/large-idle.service",
		  .target = 45 * MB, .expect_terminated = wait_stale },
		{ .path = "/oomd_test/workload.slice/reclaiming.service",
		  .target = 15 * MB, .expect_terminated = !wait_stale },
		{ .path = "/oomd_test/workload.slice/trigger.service",
		  .target = 40 * MB, .trigger = true },
	};
	LIBBPF_OPTS(bpf_cgroup_opts, root_opts, .flags = BPF_F_BEFORE);
	struct bpf_link *root_link = NULL;
	struct test_oomd_reactive *skel = NULL;
	int root_cg_fd = -1, err;
	bool started = false;

	if (setup_hierarchy(descs, ARRAY_SIZE(descs)))
		goto cleanup;

	skel = test_oomd_reactive__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		goto cleanup;

	root_cg_fd = get_root_cgroup();
	if (!ASSERT_GE(root_cg_fd, 0, "get_root_cgroup"))
		goto cleanup;

	root_link = bpf_map__attach_cgroup_opts(skel->maps.oomd_react_ops,
						root_cg_fd, &root_opts);
	if (!ASSERT_OK_PTR(root_link, "attach_oomd_root"))
		goto cleanup;

	if (!ASSERT_OK(run_syscall_prog(skel->progs.start), "start_sampler"))
		goto cleanup;
	started = true;
	if (!ASSERT_TRUE(wait_pgscan_samples(skel, 1), "baseline_sample"))
		goto cleanup;

	/*
	 * Pause the sampler while triggering reclaim so sample 2 cannot race
	 * with memory_holder_trigger_pgscan() and get skipped or zeroed.
	 */
	if (!ASSERT_OK(run_syscall_prog(skel->progs.stop), "pause_sampler"))
		goto cleanup;
	started = false;

	err = memory_holder_trigger_pgscan(descs[3].path);
	if (err == -EOPNOTSUPP) {
		printf("%s:SKIP: clean file-cache reclaim unsupported\n",
		       __func__);
		test__skip();
		goto cleanup;
	}
	if (!ASSERT_OK(err, "trigger_pgscan_on_reclaiming"))
		goto cleanup;

	if (!ASSERT_OK(run_syscall_prog(skel->progs.start), "resume_sampler"))
		goto cleanup;
	started = true;
	if (!ASSERT_TRUE(wait_pgscan_samples(skel, wait_stale ? 3 : 2),
			 "post_trigger_sample"))
		goto cleanup;

	if (!ASSERT_OK(run_syscall_prog(skel->progs.stop), "freeze_sampler"))
		goto cleanup;
	started = false;

	ASSERT_OK(run_and_verify_oom(skel, descs, ARRAY_SIZE(descs), 0, 0),
		  "run_and_verify_oom");

cleanup:
	if (started)
		run_syscall_prog(skel->progs.stop);
	bpf_link__destroy(root_link);
	if (root_cg_fd >= 0)
		close(root_cg_fd);
	cleanup_workers(descs, ARRAY_SIZE(descs));
	cleanup_cgroup_environment();
	test_oomd_reactive__destroy(skel);
}

static int find_builtin_oomd_reactive_link(int *out_link_fd, int *out_map_fd)
{
	__u32 id = 0;

	while (bpf_link_get_next_id(id, &id) == 0) {
		struct bpf_link_info link_info = {};
		struct bpf_map_info map_info = {};
		__u32 link_len = sizeof(link_info);
		__u32 map_len = sizeof(map_info);
		int link_fd, map_fd;

		link_fd = bpf_link_get_fd_by_id(id);
		if (link_fd < 0)
			continue;

		if (bpf_link_get_info_by_fd(link_fd, &link_info, &link_len) ||
		    link_info.type != BPF_LINK_TYPE_STRUCT_OPS ||
		    !link_info.struct_ops.map_id) {
			close(link_fd);
			continue;
		}

		map_fd = bpf_map_get_fd_by_id(link_info.struct_ops.map_id);
		if (map_fd < 0) {
			close(link_fd);
			continue;
		}

		if (!bpf_map_get_info_by_fd(map_fd, &map_info, &map_len) &&
		    !strcmp(map_info.name, "oomd_react_ops")) {
			*out_link_fd = link_fd;
			*out_map_fd = map_fd;
			return 0;
		}

		close(map_fd);
		close(link_fd);
	}

	return -ENOENT;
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
	return c == 'Y' || c == '1';
}

static void run_builtin_oomd_reactive_test(void)
{
	/*
	 * Verify the boot-attached CONFIG_BPF_PRELOAD_OOMD_REACTIVE policy
	 * works out of the box using only cgroup xattrs (no user BPF load,
	 * attach, or map configuration), is visible via BPF link iteration,
	 * and supports BPF_LINK_UPDATE as well as target_fd=0 attach +
	 * BPF_LINK_DETACH.
	 */
	struct oomd_cgroup_desc descs[] = {
		{ .path = "/oomd_test", .max = 225 * MB },
		{ .path = "/oomd_test/system.slice" },
		{ .path = "/oomd_test/system.slice/critical.service",
		  .target = 120 * MB, .xattr = XATTR_OMIT },
		{ .path = "/oomd_test/workload.slice" },
		{ .path = "/oomd_test/workload.slice/batch-a.service",
		  .target = 35 * MB, .xattr = XATTR_AVOID },
		{ .path = "/oomd_test/workload.slice/batch-b.service",
		  .target = 35 * MB, .trigger = true,
		  .expect_terminated = true },
		{ .path = "/oomd_test/workload.slice/batch-c.service",
		  .target = 15 * MB },
		{ .path = "/oomd_test/workload.slice/exempt.service",
		  .target = 30 * MB, .oom_score_adj = OOM_SCORE_ADJ_MIN },
	};
	struct test_oomd_reactive *skel = NULL;
	struct bpf_link *extra_link = NULL;
	int boot_link_fd = -1, boot_map_fd = -1;
	int status = 0;
	size_t i;

	if (!param_enabled("/sys/module/bpf_preload_oomd_reactive/parameters/enabled")) {
		printf("%s:SKIP: CONFIG_BPF_PRELOAD_OOMD_REACTIVE not enabled\n",
		       __func__);
		test__skip();
		return;
	}

	if (!ASSERT_OK(find_builtin_oomd_reactive_link(&boot_link_fd,
						       &boot_map_fd),
		       "find_builtin_oomd_reactive_link"))
		return;

	if (setup_hierarchy(descs, ARRAY_SIZE(descs)))
		goto cleanup;

	if (!ASSERT_OK(memory_holder_start(&descs[5].worker),
		       "start trigger task"))
		goto cleanup;

	if (!ASSERT_OK(wait_pid_terminated(descs[5].worker.pid, &status),
		       "wait builtin oomd target"))
		goto cleanup;
	descs[5].worker.pid = -1;

	if (!ASSERT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
			 "builtin oomd terminated expected target"))
		goto cleanup;

	for (i = 0; i < ARRAY_SIZE(descs); i++) {
		if (descs[i].worker.pid > 0) {
			pid_t w = waitpid(descs[i].worker.pid, &status,
					  WNOHANG);

			if (w == descs[i].worker.pid)
				descs[i].worker.pid = -1;
			ASSERT_EQ(w, 0, "non-target task survived");
		}
	}

	skel = test_oomd_reactive__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load_replacement"))
		goto cleanup;

	extra_link = bpf_map__attach_struct_ops(skel->maps.oomd_react_ops);
	if (!ASSERT_OK_PTR(extra_link, "attach_struct_ops_target_fd_0"))
		goto cleanup;
	ASSERT_OK(bpf_link_detach(bpf_link__fd(extra_link)),
		  "detach_extra_link");

	ASSERT_OK(bpf_link_update(boot_link_fd,
				  bpf_map__fd(skel->maps.oomd_react_ops), NULL),
		  "update_boot_link");
	ASSERT_OK(bpf_link_update(boot_link_fd, boot_map_fd, NULL),
		  "restore_boot_link");

cleanup:
	bpf_link__destroy(extra_link);
	if (boot_map_fd >= 0)
		close(boot_map_fd);
	if (boot_link_fd >= 0)
		close(boot_link_fd);
	test_oomd_reactive__destroy(skel);
	cleanup_workers(descs, ARRAY_SIZE(descs));
	cleanup_cgroup_environment();
}

void serial_test_oomd_reactive(void)
{
	if (test__start_subtest("user_oomd_xattrs"))
		run_user_oomd_xattrs_test();
	if (test__start_subtest("user_oomd_xattr_inheritance_and_root_only"))
		run_user_oomd_xattr_inheritance_and_root_only_test();
	if (test__start_subtest("user_oomd_scalar_priority"))
		run_user_oomd_scalar_priority_test();
	if (test__start_subtest("user_oomd_kill_whole_cgroup"))
		run_user_oomd_kill_whole_cgroup_test();
	if (test__start_subtest("user_oomd_pgscan_delta"))
		run_user_oomd_pgscan_delta_test(false);
	if (test__start_subtest("user_oomd_pgscan_stale"))
		run_user_oomd_pgscan_delta_test(true);
	if (test__start_subtest("builtin_oomd_reactive"))
		run_builtin_oomd_reactive_test();
}
