// SPDX-License-Identifier: GPL-2.0-only
#include <sys/wait.h>
#include <test_progs.h>
#include <bpf/bpf.h>
#include <bpf/btf.h>

#include "cgroup_helpers.h"
#include "memory_holder.h"

#define MB (1024UL * 1024UL)
#include "test_psi.skel.h"

/*
 * Serialized because this test attaches to the global psi_avgs_work_tp
 * tracepoint and drives real memory pressure / OOM under memory.high, which
 * can interfere with other OOM tests running concurrently under test_progs -j.
 */
void serial_test_psi(void)
{
	const char *parent_cg = "/psi_test";
	const char *target_cg = "/psi_test/cg";
	struct test_psi *skel = NULL;
	struct memory_holder worker;
	int parent_fd = -1, target_fd = -1;
	int status = 0, err;
	unsigned long long cg_id;
	char buf[4096] = {};

	memory_holder_init(&worker);

	if (access("/proc/pressure/memory", R_OK) != 0) {
		printf("%s:SKIP:/proc/pressure/memory is not available\n",
		       __func__);
		test__skip();
		return;
	}

	err = setup_cgroup_environment();
	if (!ASSERT_OK(err, "setup_cgroup_environment"))
		goto cleanup;

	parent_fd = create_and_get_cgroup(parent_cg);
	if (!ASSERT_GE(parent_fd, 0, "create parent cgroup"))
		goto cleanup;

	err = write_cgroup_file(parent_cg, "cgroup.subtree_control", "+memory");
	if (!ASSERT_OK(err, "enable memory controller"))
		goto cleanup;

	target_fd = create_and_get_cgroup(target_cg);
	if (!ASSERT_GE(target_fd, 0, "create target cgroup"))
		goto cleanup;

	if (read_cgroup_file(target_cg, "memory.pressure", buf, sizeof(buf))) {
		printf("%s:SKIP:cgroup memory.pressure is not available\n",
		       __func__);
		test__skip();
		goto cleanup;
	}

	cg_id = get_cgroup_id(target_cg);
	if (!ASSERT_GT(cg_id, 0, "get_cgroup_id"))
		goto cleanup;

	snprintf(buf, sizeof(buf), "%lu", 40 * MB);
	err = write_cgroup_file(target_cg, "memory.high", buf);
	if (!ASSERT_OK(err, "set memory.high"))
		goto cleanup;
	write_cgroup_file(target_cg, "memory.swap.max", "0");

	err = memory_holder_spawn(&worker, 500 * MB, MB, 0, true);
	if (!ASSERT_OK(err, "spawn worker"))
		goto cleanup;

	snprintf(buf, sizeof(buf), "%d", worker.pid);
	err = write_cgroup_file(target_cg, "cgroup.procs", buf);
	if (!ASSERT_OK(err, "put child into cgroup"))
		goto cleanup;

	skel = test_psi__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		goto cleanup;

	skel->bss->high_pressure_cgroup_id = cg_id;
	skel->bss->my_pid = getpid();

	err = test_psi__attach(skel);
	if (!ASSERT_OK(err, "attach"))
		goto cleanup;

	/* Release worker now that it is inside target_cg and PSI BPF is attached */
	if (!ASSERT_OK(memory_holder_start(&worker), "release worker"))
		goto cleanup;

	if (!ASSERT_EQ(waitpid(worker.pid, &status, 0), worker.pid,
		       "waitpid worker"))
		goto cleanup;
	worker.pid = -1;

	ASSERT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
		    "worker terminated by SIGKILL");

	if (ASSERT_OK(read_cgroup_file(target_cg, "memory.events",
				       buf, sizeof(buf)),
		      "read memory.events"))
		ASSERT_HAS_SUBSTR(buf, "oom_kill 1", "oom_kill count check");

cleanup:
	memory_holder_cleanup(&worker);
	if (target_fd >= 0)
		close(target_fd);
	if (parent_fd >= 0)
		close(parent_fd);
	test_psi__destroy(skel);
	cleanup_cgroup_environment();
}
