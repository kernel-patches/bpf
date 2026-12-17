// SPDX-License-Identifier: GPL-2.0-only
#include <errno.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <test_progs.h>
#include <bpf/bpf.h>

#include "cgroup_helpers.h"
#include "memory_holder.h"
#include "progs/test_oom_proactive_kill.h"
#include "test_oom_proactive_kill.skel.h"
#include "test_oom_fail_ops_oom.skel.h"

#define CG_A "/oom_proactive_a"
#define CG_B "/oom_proactive_b"

struct test_ctx {
	struct test_oom_proactive_kill *skel;
	struct bpf_link *link;
	int root_fd;
	int cg_a_fd;
	int cg_b_fd;
	unsigned long long id_a;
	unsigned long long id_b;
	int prog_fd;
};

static int test_setup(struct test_ctx *ctx)
{
	LIBBPF_OPTS(bpf_cgroup_opts, copts,
		.flags = BPF_F_PREORDER,
	);

	memset(ctx, 0, sizeof(*ctx));
	ctx->root_fd = -1;
	ctx->cg_a_fd = -1;
	ctx->cg_b_fd = -1;

	if (!ASSERT_OK(setup_cgroup_environment(), "setup_cgroup_env"))
		return -1;

	ctx->root_fd = get_root_cgroup();
	ctx->cg_a_fd = create_and_get_cgroup(CG_A);
	ctx->cg_b_fd = create_and_get_cgroup(CG_B);
	if (!ASSERT_GE(ctx->root_fd, 0, "get_root_fd") ||
	    !ASSERT_GE(ctx->cg_a_fd, 0, "create_cg_a") ||
	    !ASSERT_GE(ctx->cg_b_fd, 0, "create_cg_b"))
		return -1;

	ctx->id_a = get_cgroup_id(CG_A);
	ctx->id_b = get_cgroup_id(CG_B);
	if (!ASSERT_GT(ctx->id_a, 0, "get_cgroup_id_a") ||
	    !ASSERT_GT(ctx->id_b, 0, "get_cgroup_id_b"))
		return -1;

	ctx->skel = test_oom_proactive_kill__open_and_load();
	if (!ASSERT_OK_PTR(ctx->skel, "open_and_load"))
		return -1;

	ctx->link = bpf_map__attach_cgroup_opts(ctx->skel->maps.proactive_kill_oom_ops,
						ctx->root_fd, &copts);
	if (!ASSERT_OK_PTR(ctx->link, "attach_oom_ops"))
		return -1;

	ctx->prog_fd = bpf_program__fd(ctx->skel->progs.proactive_kill_prog);
	return 0;
}

static void test_teardown(struct test_ctx *ctx)
{
	bpf_link__destroy(ctx->link);
	if (ctx->cg_a_fd >= 0)
		close(ctx->cg_a_fd);
	if (ctx->cg_b_fd >= 0)
		close(ctx->cg_b_fd);
	if (ctx->root_fd >= 0)
		close(ctx->root_fd);
	test_oom_proactive_kill__destroy(ctx->skel);
	cleanup_cgroup_environment();
}

static bool is_init_cgroup_root(int root_fd)
{
	struct {
		struct file_handle fh;
		__u64 cgid;
	} handle = { .fh.handle_bytes = sizeof(__u64) };
	int mount_id;

	if (name_to_handle_at(root_fd, "", &handle.fh, &mount_id,
			      AT_EMPTY_PATH) < 0)
		return false;
	return handle.cgid == 1;
}

static int spawn_in_cgroup(struct memory_holder *h, const char *cg,
			   int oom_score_adj)
{
	char pbuf[16];

	if (!ASSERT_OK(memory_holder_spawn(h, 0, 0, oom_score_adj, false),
		       "spawn_holder"))
		return -1;

	snprintf(pbuf, sizeof(pbuf), "%d", h->pid);
	if (!ASSERT_OK(write_cgroup_file(cg, "cgroup.procs", pbuf),
		       "place_holder") ||
	    !ASSERT_OK(memory_holder_start(h), "start_holder") ||
	    !ASSERT_OK(memory_holder_wait_ready(h), "wait_holder"))
		return -1;

	return 0;
}

static int run_proactive_prog(int prog_fd, struct proactive_kill_args *args,
			      int *retval)
{
	LIBBPF_OPTS(bpf_test_run_opts, topts,
		.ctx_in = args,
		.ctx_size_in = sizeof(*args),
	);
	int err;

	err = bpf_prog_test_run_opts(prog_fd, &topts);
	if (!err && retval)
		*retval = (int)topts.retval;
	return err;
}

static void test_empty_map_passthrough(void)
{
	struct test_ctx ctx;
	struct proactive_kill_args args = {};
	int retval = -1;

	if (test_setup(&ctx))
		goto cleanup;

	args.cgroup_id = ctx.id_b;
	args.pid = 0;
	args.wait_on_oom_lock = 1;
	if (ASSERT_OK(run_proactive_prog(ctx.prog_fd, &args, &retval),
		      "run_empty_map")) {
		ASSERT_EQ(retval, 0, "empty_map_retval");
		ASSERT_EQ(ctx.skel->bss->handler_misses, 1, "empty_map_misses");
	}

cleanup:
	test_teardown(&ctx);
}

static void test_reject_oom_score_adj_min(void)
{
	struct test_ctx ctx;
	struct memory_holder w_protected;
	struct proactive_kill_args args = {};
	int retval = 0;

	memory_holder_init(&w_protected);
	if (test_setup(&ctx))
		goto cleanup;
	if (spawn_in_cgroup(&w_protected, CG_A, -1000))
		goto cleanup;

	args.cgroup_id = ctx.id_a;
	args.pid = w_protected.pid;
	args.wait_on_oom_lock = 1;
	if (ASSERT_OK(run_proactive_prog(ctx.prog_fd, &args, &retval),
		      "run_protected"))
		ASSERT_EQ(retval, -EINVAL, "reject_oom_score_adj_min");

cleanup:
	memory_holder_cleanup(&w_protected);
	test_teardown(&ctx);
}

static void test_reject_wrong_hierarchy(void)
{
	struct test_ctx ctx;
	struct memory_holder w_target;
	struct proactive_kill_args args = {};
	int retval = 0;

	memory_holder_init(&w_target);
	if (test_setup(&ctx))
		goto cleanup;
	if (spawn_in_cgroup(&w_target, CG_A, 0))
		goto cleanup;

	args.cgroup_id = ctx.id_b;
	args.pid = w_target.pid;
	args.wait_on_oom_lock = 1;
	if (ASSERT_OK(run_proactive_prog(ctx.prog_fd, &args, &retval),
		      "run_wrong_cg"))
		ASSERT_EQ(retval, -EINVAL, "reject_wrong_hierarchy");

cleanup:
	memory_holder_cleanup(&w_target);
	test_teardown(&ctx);
}

static void test_memcg_termination(void)
{
	struct test_ctx ctx;
	struct memory_holder w_target;
	struct proactive_kill_args args = {};
	int retval = -1, status = 0;
	char buf[4096] = {};

	memory_holder_init(&w_target);
	if (test_setup(&ctx))
		goto cleanup;
	if (spawn_in_cgroup(&w_target, CG_A, 0))
		goto cleanup;

	args.cgroup_id = ctx.id_a;
	args.pid = w_target.pid;
	args.wait_on_oom_lock = 1;
	if (!ASSERT_OK(run_proactive_prog(ctx.prog_fd, &args, &retval),
		       "run_terminate") ||
	    !ASSERT_OK(retval, "proactive_terminate_retval"))
		goto cleanup;

	if (ASSERT_EQ(waitpid(w_target.pid, &status, 0), w_target.pid,
		      "waitpid_target")) {
		w_target.pid = -1;
		ASSERT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
			    "target_sigkill");
	}

	if (ASSERT_OK(read_cgroup_file(CG_A, "memory.events", buf, sizeof(buf)),
		      "read_memory_events"))
		ASSERT_TRUE(strstr(buf, "oom_kill 1") != NULL,
			    "oom_kill_incremented");

cleanup:
	memory_holder_cleanup(&w_target);
	test_teardown(&ctx);
}

static void test_reject_init(void)
{
	struct test_ctx ctx;
	struct proactive_kill_args args = {};
	int retval = 0;

	if (test_setup(&ctx))
		goto cleanup;
	if (!is_init_cgroup_root(ctx.root_fd)) {
		printf("%s:SKIP: not in initial cgroup namespace\n", __func__);
		test__skip();
		goto cleanup;
	}

	/* Init (pid 1) must be rejected with -EPERM via oom_unkillable_task() */
	args.cgroup_id = 0;
	args.pid = 1;
	args.wait_on_oom_lock = 1;
	if (ASSERT_OK(run_proactive_prog(ctx.prog_fd, &args, &retval), "run_init"))
		ASSERT_EQ(retval, -EPERM, "reject_init");

cleanup:
	test_teardown(&ctx);
}

static void test_reject_bad_flags(void)
{
	struct test_ctx ctx;
	struct memory_holder worker;
	struct proactive_kill_args args = {};
	int retval = 0;

	memory_holder_init(&worker);
	if (test_setup(&ctx))
		goto cleanup;
	if (spawn_in_cgroup(&worker, CG_A, 0))
		goto cleanup;

	args.cgroup_id = 0;
	args.pid = worker.pid;
	args.flags = ~0ULL;
	args.wait_on_oom_lock = 0;
	if (ASSERT_OK(run_proactive_prog(ctx.prog_fd, &args, &retval),
		      "run_bad_flags"))
		ASSERT_EQ(retval, -EINVAL, "reject_bad_flags");

cleanup:
	memory_holder_cleanup(&worker);
	test_teardown(&ctx);
}

static void test_global_termination(void)
{
	struct test_ctx ctx;
	struct memory_holder worker;
	struct proactive_kill_args args = {};
	int retval = -1, status = 0;

	memory_holder_init(&worker);
	if (test_setup(&ctx))
		goto cleanup;
	if (!is_init_cgroup_root(ctx.root_fd)) {
		printf("%s:SKIP: not in initial cgroup namespace\n", __func__);
		test__skip();
		goto cleanup;
	}
	/*
	 * Place the worker in an isolated cgroup under the test root so a
	 * global termination (origin == NULL) cannot trigger memory.oom.group
	 * on test_progs' own cgroup.
	 */
	if (spawn_in_cgroup(&worker, CG_A, 0))
		goto cleanup;

	args.cgroup_id = 0;
	args.pid = worker.pid;
	args.flags = 0;
	args.wait_on_oom_lock = 1;
	if (!ASSERT_OK(run_proactive_prog(ctx.prog_fd, &args, &retval),
		       "run_global") ||
	    !ASSERT_OK(retval, "global_retval"))
		goto cleanup;

	if (ASSERT_EQ(waitpid(worker.pid, &status, 0), worker.pid, "waitpid_global")) {
		worker.pid = -1;
		ASSERT_TRUE(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
			    "global_sigkill");
	}

cleanup:
	memory_holder_cleanup(&worker);
	test_teardown(&ctx);
}

/*
 * Serialized because bpf_out_of_memory() acquires the global oom_lock and
 * terminates processes via the OOM path, which would collide with other OOM
 * tests running in parallel under test_progs -j.
 */
void serial_test_oom_proactive_kill(void)
{
	if (test__start_subtest("empty_map_passthrough"))
		test_empty_map_passthrough();
	if (test__start_subtest("reject_oom_score_adj_min"))
		test_reject_oom_score_adj_min();
	if (test__start_subtest("reject_wrong_hierarchy"))
		test_reject_wrong_hierarchy();
	if (test__start_subtest("memcg_termination"))
		test_memcg_termination();
	if (test__start_subtest("reject_init"))
		test_reject_init();
	if (test__start_subtest("reject_bad_flags"))
		test_reject_bad_flags();
	if (test__start_subtest("global_termination"))
		test_global_termination();

	/* Verifier rejection check for bpf_out_of_memory() inside bpf_oom_ops */
	RUN_TESTS(test_oom_fail_ops_oom);
}
