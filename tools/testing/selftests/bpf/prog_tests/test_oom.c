// SPDX-License-Identifier: GPL-2.0-only
#include <linux/oom.h>
#include <sys/wait.h>
#include <test_progs.h>
#include <bpf/bpf.h>
#include <bpf/btf.h>

#include "cgroup_helpers.h"
#include "memory_holder.h"

#define MB (1024UL * 1024UL)
#include "test_oom.skel.h"

struct cgroup_desc {
	const char *path;
	int fd;
	struct memory_holder worker;
	size_t target;
	size_t max;
	int oom_score_adj;
	bool expect_terminated;
};

/*
 * Baseline workers (cg1 10 MB + cg2 35 MB + cg5 10 MB = 55 MB) allocate first
 * and wait under the 80 MB limit. Then cg4 (35 MB) allocates and crosses 80 MB
 * at ~25 MB, triggering a single deterministic OOM where cg2 (35 MB) is exempt
 * via OOM_SCORE_ADJ_MIN and cg4 (~25 MB) is the largest eligible leaf.
 */
static struct cgroup_desc cgroups[] = {
	{ .path = "/oom_test", .max = 80 * MB },
	{ .path = "/oom_test/cg1", .target = 10 * MB,
	  .oom_score_adj = OOM_SCORE_ADJ_MAX },
	{ .path = "/oom_test/cg2", .target = 35 * MB,
	  .oom_score_adj = OOM_SCORE_ADJ_MIN },
	{ .path = "/oom_test/cg3" },
	{ .path = "/oom_test/cg3/cg4", .target = 35 * MB,
	  .expect_terminated = true },
	{ .path = "/oom_test/cg3/cg5", .target = 10 * MB },
};

static void reset_cgroups(void)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(cgroups); i++) {
		cgroups[i].fd = -1;
		memory_holder_init(&cgroups[i].worker);
	}
}

static void cleanup_workers(void)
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
			if (!ASSERT_OK(err, "spawn worker"))
				return -1;

			snprintf(buf, sizeof(buf), "%d", cgroups[i].worker.pid);
			err = write_cgroup_file(cgroups[i].path, "cgroup.procs",
						buf);
			if (!ASSERT_OK(err, "put child into cgroup"))
				return -1;
		}
	}

	/* Pre-allocate all non-trigger baseline workers under memory.max */
	for (i = 0; i < ARRAY_SIZE(cgroups); i++) {
		if (!cgroups[i].target || cgroups[i].expect_terminated)
			continue;

		if (!ASSERT_OK(memory_holder_start(&cgroups[i].worker),
			       "start baseline worker"))
			return -1;
		if (!ASSERT_OK(memory_holder_wait_ready(&cgroups[i].worker),
			       "wait baseline worker"))
			return -1;
	}

	return 0;
}

/*
 * Serialized because this test attaches a BPF OOM policy to the root cgroup
 * and triggers real memcg OOMs, which would collide with other OOM tests
 * running in parallel under test_progs -j.
 */
void serial_test_oom(void)
{
	LIBBPF_OPTS(bpf_cgroup_opts, opts);
	LIBBPF_OPTS(bpf_cgroup_opts, root_opts, .flags = BPF_F_BEFORE);
	struct bpf_link *cgroup_link = NULL, *root_link = NULL;
	struct test_oom *skel = NULL;
	int root_cg_fd = -1, status = 0, i;
	char buf[4096] = {};

	if (setup_environment())
		goto cleanup;

	skel = test_oom__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		goto cleanup;

	/*
	 * Attach to both /oom_test (which returns 0) and root (which handles
	 * the OOM) to exercise hierarchical delegation. Use BPF_F_BEFORE on
	 * root so the test runs ahead of any boot-attached root policy.
	 */
	cgroup_link = bpf_map__attach_cgroup_opts(skel->maps.test_bpf_oom,
						  cgroups[0].fd, &opts);
	if (!ASSERT_OK_PTR(cgroup_link, "attach_oom_cgroup"))
		goto cleanup;

	root_cg_fd = get_root_cgroup();
	if (!ASSERT_GE(root_cg_fd, 0, "get_root_cgroup"))
		goto cleanup;

	root_link = bpf_map__attach_cgroup_opts(skel->maps.test_bpf_oom,
						root_cg_fd, &root_opts);
	if (!ASSERT_OK_PTR(root_link, "attach_oom_root"))
		goto cleanup;

	/* Release the trigger worker (cg4) to cross memory.max */
	for (i = 0; i < ARRAY_SIZE(cgroups); i++) {
		if (!cgroups[i].expect_terminated)
			continue;

		if (!ASSERT_OK(memory_holder_start(&cgroups[i].worker),
			       "start trigger worker"))
			goto cleanup;

		if (!ASSERT_EQ(waitpid(cgroups[i].worker.pid, &status, 0),
			       cgroups[i].worker.pid, "waitpid trigger"))
			goto cleanup;
		cgroups[i].worker.pid = -1;

		if (!ASSERT_TRUE(WIFSIGNALED(status) &&
				 WTERMSIG(status) == SIGKILL,
				 "expected process was terminated"))
			goto cleanup;

		if (!ASSERT_OK(read_cgroup_file(cgroups[i].path,
						"memory.events",
						buf, sizeof(buf)),
			       "read memory.events"))
			goto cleanup;

		if (!ASSERT_TRUE(strstr(buf, "oom_kill 1") != NULL,
				 "oom_kill count check"))
			goto cleanup;
	}

	/* Verify hierarchical delegation: /oom_test delegated to root */
	ASSERT_GE(skel->bss->delegated_calls, 1, "delegated_calls");
	ASSERT_GE(skel->bss->handled_calls, 1, "handled_calls");

	/* Verify all other baseline workers survived */
	for (i = 0; i < ARRAY_SIZE(cgroups); i++) {
		if (cgroups[i].worker.pid > 0) {
			pid_t w = waitpid(cgroups[i].worker.pid, &status,
					  WNOHANG);

			if (w == cgroups[i].worker.pid)
				cgroups[i].worker.pid = -1;
			ASSERT_EQ(w, 0, "non-target worker survived");
		}
	}

cleanup:
	bpf_link__destroy(root_link);
	bpf_link__destroy(cgroup_link);
	if (root_cg_fd >= 0)
		close(root_cg_fd);
	cleanup_workers();
	cleanup_cgroup_environment();
	test_oom__destroy(skel);
}
