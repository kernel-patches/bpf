// SPDX-License-Identifier: GPL-2.0-only
#include <errno.h>
#include <sys/wait.h>
#include <test_progs.h>
#include <bpf/bpf.h>

#include "memory_holder.h"
#include "progs/test_oom_proactive_kill.h"
#include "test_oom_proactive_kill.skel.h"
#include "test_oom_fail_syscall.skel.h"
#include "test_oom_fail_ops_oom.skel.h"
#include "test_oom_fail_ops_proactive.skel.h"

/*
 * Serialized because the global proactive kill subtest acquires oom_lock and
 * invokes the OOM killer, which can collide with other OOM tests under -j.
 */
void serial_test_oom_kfunc_neg(void)
{
	struct test_oom_proactive_kill *skel = NULL;
	struct proactive_kill_args args = {};
	struct memory_holder worker;
	int prog_fd, status = 0;
	LIBBPF_OPTS(bpf_test_run_opts, topts,
		.ctx_in = &args,
		.ctx_size_in = sizeof(args),
	);

	memory_holder_init(&worker);

	/* Verifier rejection checks for kfunc context restrictions */
	RUN_TESTS(test_oom_fail_syscall);
	RUN_TESTS(test_oom_fail_ops_oom);
	RUN_TESTS(test_oom_fail_ops_proactive);

	skel = test_oom_proactive_kill__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		return;

	prog_fd = bpf_program__fd(skel->progs.proactive_kill_prog);

	/* Init (pid 1) must be rejected with -EPERM via oom_unkillable_task() */
	args.cgroup_id = 0;
	args.pid = 1;
	args.wait_on_oom_lock = 1;
	if (ASSERT_OK(bpf_prog_test_run_opts(prog_fd, &topts), "run_init"))
		ASSERT_EQ((int)topts.retval, -EPERM, "reject_init");

	/* Invalid flags must be rejected with -EINVAL */
	if (!ASSERT_OK(memory_holder_spawn(&worker, 0, 0, 0, false), "spawn_child") ||
	    !ASSERT_OK(memory_holder_start(&worker), "start_child") ||
	    !ASSERT_OK(memory_holder_wait_ready(&worker), "wait_child"))
		goto cleanup;

	args.cgroup_id = 0;
	args.pid = worker.pid;
	args.flags = ~0ULL;
	args.wait_on_oom_lock = 0;
	if (ASSERT_OK(bpf_prog_test_run_opts(prog_fd, &topts), "run_bad_flags"))
		ASSERT_EQ((int)topts.retval, -EINVAL, "reject_bad_flags");

	/* Global proactive kill (origin__nullable == NULL) must succeed */
	args.cgroup_id = 0;
	args.pid = worker.pid;
	args.flags = 0;
	args.wait_on_oom_lock = 1;
	if (!ASSERT_OK(bpf_prog_test_run_opts(prog_fd, &topts), "run_global") ||
	    !ASSERT_OK((int)topts.retval, "global_retval"))
		goto cleanup;

	ASSERT_EQ(waitpid(worker.pid, &status, 0), worker.pid, "waitpid_global");
	worker.pid = -1;
	ASSERT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
		    "global_sigkill");

cleanup:
	memory_holder_cleanup(&worker);
	test_oom_proactive_kill__destroy(skel);
}
