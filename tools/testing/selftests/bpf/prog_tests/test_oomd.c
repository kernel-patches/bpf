// SPDX-License-Identifier: GPL-2.0-only
#include <sys/wait.h>
#include <test_progs.h>
#include <bpf/bpf.h>
#include <bpf/btf.h>

#include "cgroup_helpers.h"
#include "memory_holder.h"

#define MB (1024UL * 1024UL)
#include "progs/test_oomd.h"
#include "test_oomd.skel.h"

struct oomd_cgroup_desc {
	const char *path;
	int fd;
	unsigned long long id;
	struct memory_holder worker;
	size_t target;
	size_t max;
	int oom_score_adj;
	enum oomd_preference preference;
	bool expect_terminated;
};

/*
 * Baseline workers total 110 MB (critical 30 + batch-a 35 + batch-c 15 +
 * exempt 30), under the 135 MB memory.max. Once they are idle, batch-b
 * allocates 35 MB and crosses 135 MB at ~25 MB, triggering a single
 * deterministic OOM where critical (OMIT), batch-a (AVOID), and exempt
 * (OOM_SCORE_ADJ_MIN) are all larger than batch-b, and batch-b (~25 MB) is
 * larger than batch-c (15 MB).
 */
static struct oomd_cgroup_desc cgroups[] = {
	{ .path = "/oomd_test", .max = 135 * MB },
	{ .path = "/oomd_test/system.slice" },
	{ .path = "/oomd_test/system.slice/critical.service",
	  .target = 30 * MB, .preference = OOMD_PREFERENCE_OMIT },
	{ .path = "/oomd_test/workload.slice" },
	{ .path = "/oomd_test/workload.slice/batch-a.service",
	  .target = 35 * MB, .preference = OOMD_PREFERENCE_AVOID },
	{ .path = "/oomd_test/workload.slice/batch-b.service",
	  .target = 35 * MB, .expect_terminated = true },
	{ .path = "/oomd_test/workload.slice/batch-c.service",
	  .target = 15 * MB },
	{ .path = "/oomd_test/workload.slice/exempt.service",
	  .target = 30 * MB, .oom_score_adj = OOM_SCORE_ADJ_MIN },
};

static void reset_cgroups(void)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(cgroups); i++) {
		cgroups[i].fd = -1;
		cgroups[i].id = 0;
		memory_holder_init(&cgroups[i].worker);
	}
}

static void cleanup_cgroups(void)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(cgroups); i++) {
		memory_holder_cleanup(&cgroups[i].worker);
		if (cgroups[i].fd >= 0) {
			close(cgroups[i].fd);
			cgroups[i].fd = -1;
		}
	}
}

static int setup_environment(void)
{
	int i, err;

	reset_cgroups();

	err = setup_cgroup_environment();
	if (!ASSERT_OK(err, "setup_cgroup_environment"))
		return -1;

	for (i = 0; i < ARRAY_SIZE(cgroups); i++) {
		char buf[64];

		cgroups[i].fd = create_and_get_cgroup(cgroups[i].path);
		if (!ASSERT_GE(cgroups[i].fd, 0, "create_and_get_cgroup"))
			return -1;

		cgroups[i].id = get_cgroup_id(cgroups[i].path);
		if (!ASSERT_GT(cgroups[i].id, 0, "get_cgroup_id"))
			return -1;

		if (cgroups[i].target == 0) {
			err = write_cgroup_file(cgroups[i].path,
						"cgroup.subtree_control",
						"+memory");
			if (!ASSERT_OK(err, "enable memory controller"))
				return -1;
		}

		if (cgroups[i].max) {
			snprintf(buf, sizeof(buf), "%zu", cgroups[i].max);
			err = write_cgroup_file(cgroups[i].path, "memory.max",
						buf);
			if (!ASSERT_OK(err, "set memory.max"))
				return -1;
			write_cgroup_file(cgroups[i].path, "memory.swap.max",
					  "0");
		}

		if (cgroups[i].target) {
			err = memory_holder_spawn(&cgroups[i].worker,
					       cgroups[i].target, 0,
					       cgroups[i].oom_score_adj,
					       cgroups[i].expect_terminated);
			if (!ASSERT_OK(err, "spawn task"))
				return -1;

			snprintf(buf, sizeof(buf), "%d", cgroups[i].worker.pid);
			err = write_cgroup_file(cgroups[i].path, "cgroup.procs",
						buf);
			if (!ASSERT_OK(err, "put child into cgroup"))
				return -1;
		}
	}

	/* Pre-allocate all baseline workers under memory.max */
	for (i = 0; i < ARRAY_SIZE(cgroups); i++) {
		if (!cgroups[i].target || cgroups[i].expect_terminated)
			continue;

		if (!ASSERT_OK(memory_holder_start(&cgroups[i].worker),
			       "start baseline task"))
			return -1;
		if (!ASSERT_OK(memory_holder_wait_ready(&cgroups[i].worker),
			       "wait baseline task"))
			return -1;
	}

	return 0;
}

static int configure_policies(struct test_oomd *skel)
{
	int map_fd = bpf_map__fd(skel->maps.oomd_policies);
	int i, err;

	for (i = 0; i < ARRAY_SIZE(cgroups); i++) {
		struct oomd_policy policy = {
			.preference = cgroups[i].preference,
		};
		__u64 cgid = cgroups[i].id;

		err = bpf_map_update_elem(map_fd, &cgid, &policy, BPF_ANY);
		if (!ASSERT_OK(err, "configure oomd policy"))
			return -1;
	}

	return 0;
}

static int run_and_wait_for_oom(struct test_oomd *skel)
{
	int map_fd = bpf_map__fd(skel->maps.oomd_decisions);
	struct oomd_decision decision = {};
	struct oomd_cgroup_desc *target = NULL;
	__u32 key = 0;
	pid_t target_pid;
	int status = 0;
	int i, err;

	for (i = 0; i < ARRAY_SIZE(cgroups); i++) {
		if (cgroups[i].expect_terminated) {
			target = &cgroups[i];
			break;
		}
	}
	if (!ASSERT_OK_PTR(target, "find target cgroup"))
		return -1;

	target_pid = target->worker.pid;

	/* Release the trigger worker to cross memory.max */
	if (!ASSERT_OK(memory_holder_start(&target->worker),
		       "start trigger task"))
		return -1;

	if (!ASSERT_EQ(waitpid(target_pid, &status, 0), target_pid,
		       "waitpid trigger"))
		return -1;
	target->worker.pid = -1;

	if (!ASSERT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
			 "expected process was terminated"))
		return -1;

	for (i = 0; i < ARRAY_SIZE(cgroups); i++) {
		if (cgroups[i].worker.pid > 0) {
			if (!ASSERT_EQ(waitpid(cgroups[i].worker.pid, &status,
					       WNOHANG),
				       0, "non-target task survived"))
				return -1;
		}
	}

	err = bpf_map_lookup_elem(map_fd, &key, &decision);
	if (!ASSERT_OK(err, "lookup oomd decision"))
		return -1;

	if (!ASSERT_EQ(decision.victim_cgid, target->id, "selected cgroup"))
		return -1;
	if (!ASSERT_EQ(decision.killed_pid, target_pid, "selected task"))
		return -1;
	if (!ASSERT_GE(decision.scanned_candidates, 3, "scanned candidates"))
		return -1;
	if (!ASSERT_GE(decision.skipped_omit, 1, "skipped omitted cgroup"))
		return -1;
	if (!ASSERT_GE(decision.skipped_unkillable, 1, "skipped exempt cgroup"))
		return -1;
	if (!ASSERT_OK(decision.kill_ret, "bpf oom kill"))
		return -1;

	return 0;
}

/*
 * Serialized because this test attaches a BPF OOM policy to the root cgroup
 * and triggers real memcg OOMs, which would collide with other OOM tests
 * running in parallel under test_progs -j.
 */
void serial_test_oomd(void)
{
	LIBBPF_OPTS(bpf_cgroup_opts, opts);
	struct bpf_link *cgroup_link = NULL, *root_link = NULL;
	struct test_oomd *skel = NULL;
	int root_cg_fd = -1;

	if (setup_environment())
		goto cleanup;

	skel = test_oomd__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		goto cleanup;

	if (configure_policies(skel))
		goto cleanup;

	cgroup_link = bpf_map__attach_cgroup_opts(skel->maps.test_bpf_oomd,
						  cgroups[0].fd, &opts);
	if (!ASSERT_OK_PTR(cgroup_link, "attach_oomd_cgroup"))
		goto cleanup;

	root_cg_fd = get_root_cgroup();
	if (!ASSERT_GE(root_cg_fd, 0, "get_root_cgroup"))
		goto cleanup;

	root_link = bpf_map__attach_cgroup_opts(skel->maps.test_bpf_oomd,
						root_cg_fd, &opts);
	if (!ASSERT_OK_PTR(root_link, "attach_oomd_root"))
		goto cleanup;

	ASSERT_OK(run_and_wait_for_oom(skel), "run_and_wait_for_oom");

cleanup:
	bpf_link__destroy(root_link);
	bpf_link__destroy(cgroup_link);
	if (root_cg_fd >= 0)
		close(root_cg_fd);
	cleanup_cgroups();
	cleanup_cgroup_environment();
	test_oomd__destroy(skel);
}
