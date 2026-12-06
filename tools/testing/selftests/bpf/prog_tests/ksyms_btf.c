// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2020 Google */

#define _GNU_SOURCE
#include <sched.h>
#include <sys/mount.h>
#include <sys/wait.h>
#include <test_progs.h>
#include <bpf/libbpf.h>
#include <bpf/btf.h>
#include "test_ksyms_btf.skel.h"
#include "test_ksyms_btf_null_check.skel.h"
#include "test_ksyms_weak.skel.h"
#include "test_ksyms_weak.lskel.h"
#include "test_ksyms_weak_no_btf.skel.h"
#include "test_ksyms_mixed_no_btf.skel.h"
#include "test_ksyms_btf_write_check.skel.h"
#include "test_ksyms_strong_typeless.lskel.h"

static int duration;

static void test_basic(void)
{
	__u64 runqueues_addr, bpf_prog_active_addr;
	__u32 this_rq_cpu;
	int this_bpf_prog_active;
	struct test_ksyms_btf *skel = NULL;
	struct test_ksyms_btf__data *data;
	int err;

	err = kallsyms_find("runqueues", &runqueues_addr);
	if (CHECK(err == -EINVAL, "kallsyms_fopen", "failed to open: %d\n", errno))
		return;
	if (CHECK(err == -ENOENT, "ksym_find", "symbol 'runqueues' not found\n"))
		return;

	err = kallsyms_find("bpf_prog_active", &bpf_prog_active_addr);
	if (CHECK(err == -EINVAL, "kallsyms_fopen", "failed to open: %d\n", errno))
		return;
	if (CHECK(err == -ENOENT, "ksym_find", "symbol 'bpf_prog_active' not found\n"))
		return;

	skel = test_ksyms_btf__open_and_load();
	if (CHECK(!skel, "skel_open", "failed to open and load skeleton\n"))
		goto cleanup;

	err = test_ksyms_btf__attach(skel);
	if (CHECK(err, "skel_attach", "skeleton attach failed: %d\n", err))
		goto cleanup;

	/* trigger tracepoint */
	usleep(1);

	data = skel->data;
	CHECK(data->out__runqueues_addr != runqueues_addr, "runqueues_addr",
	      "got %llu, exp %llu\n",
	      (unsigned long long)data->out__runqueues_addr,
	      (unsigned long long)runqueues_addr);
	CHECK(data->out__bpf_prog_active_addr != bpf_prog_active_addr, "bpf_prog_active_addr",
	      "got %llu, exp %llu\n",
	      (unsigned long long)data->out__bpf_prog_active_addr,
	      (unsigned long long)bpf_prog_active_addr);

	CHECK(data->out__rq_cpu == -1, "rq_cpu",
	      "got %u, exp != -1\n", data->out__rq_cpu);
	CHECK(data->out__bpf_prog_active < 0, "bpf_prog_active",
	      "got %d, exp >= 0\n", data->out__bpf_prog_active);
	CHECK(data->out__cpu_0_rq_cpu != 0, "cpu_rq(0)->cpu",
	      "got %u, exp 0\n", data->out__cpu_0_rq_cpu);

	this_rq_cpu = data->out__this_rq_cpu;
	CHECK(this_rq_cpu != data->out__rq_cpu, "this_rq_cpu",
	      "got %u, exp %u\n", this_rq_cpu, data->out__rq_cpu);

	this_bpf_prog_active = data->out__this_bpf_prog_active;
	CHECK(this_bpf_prog_active != data->out__bpf_prog_active, "this_bpf_prog_active",
	      "got %d, exp %d\n", this_bpf_prog_active,
	      data->out__bpf_prog_active);

cleanup:
	test_ksyms_btf__destroy(skel);
}

static void test_null_check(void)
{
	struct test_ksyms_btf_null_check *skel;

	skel = test_ksyms_btf_null_check__open_and_load();
	CHECK(skel, "skel_open", "unexpected load of a prog missing null check\n");

	test_ksyms_btf_null_check__destroy(skel);
}

static void test_weak_syms(void)
{
	struct test_ksyms_weak *skel;
	struct test_ksyms_weak__data *data;
	int err;

	skel = test_ksyms_weak__open_and_load();
	if (!ASSERT_OK_PTR(skel, "test_ksyms_weak__open_and_load"))
		return;

	err = test_ksyms_weak__attach(skel);
	if (!ASSERT_OK(err, "test_ksyms_weak__attach"))
		goto cleanup;

	/* trigger tracepoint */
	usleep(1);

	data = skel->data;
	ASSERT_EQ(data->out__existing_typed, 0, "existing typed ksym");
	ASSERT_NEQ(data->out__existing_typeless, -1, "existing typeless ksym");
	ASSERT_EQ(data->out__non_existent_typeless, 0, "nonexistent typeless ksym");
	ASSERT_EQ(data->out__non_existent_typed, 0, "nonexistent typed ksym");

cleanup:
	test_ksyms_weak__destroy(skel);
}

static void test_weak_syms_lskel(void)
{
	struct test_ksyms_weak_lskel *skel;
	struct test_ksyms_weak_lskel__data *data;
	int err;

	skel = test_ksyms_weak_lskel__open_and_load();
	if (!ASSERT_OK_PTR(skel, "test_ksyms_weak_lskel__open_and_load"))
		return;

	err = test_ksyms_weak_lskel__attach(skel);
	if (!ASSERT_OK(err, "test_ksyms_weak_lskel__attach"))
		goto cleanup;

	/* trigger tracepoint */
	usleep(1);

	data = skel->data;
	ASSERT_EQ(data->out__existing_typed, 0, "existing typed ksym");
	ASSERT_NEQ(data->out__existing_typeless, -1, "existing typeless ksym");
	ASSERT_EQ(data->out__non_existent_typeless, 0, "nonexistent typeless ksym");
	ASSERT_EQ(data->out__non_existent_typed, 0, "nonexistent typed ksym");

cleanup:
	test_ksyms_weak_lskel__destroy(skel);
}

enum {
	NO_BTF_OK,
	NO_BTF_SETUP,
	NO_BTF_SKIP,
	NO_BTF_OPEN,
	NO_BTF_LOAD,
	NO_BTF_RUN,
	NO_BTF_TYPED_VAR,
	NO_BTF_TYPELESS,
	NO_BTF_KFUNC,
	NO_BTF_CORE,
	NO_BTF_MIXED,
};

/* Runs in a child, in a mount namespace of its own: with /sys/kernel/btf
 * hidden, libbpf finds no kernel BTF, as on a kernel built without it.
 */
static int weak_syms_no_vmlinux_btf(const char *btf_file)
{
	LIBBPF_OPTS(bpf_object_open_opts, opts, .btf_custom_path = btf_file);
	LIBBPF_OPTS(bpf_test_run_opts, topts);
	struct test_ksyms_mixed_no_btf *mixed;
	struct test_ksyms_weak_no_btf *skel;
	struct btf *btf;
	int ret;

	if (unshare(CLONE_NEWNS) ||
	    mount("", "/", "", MS_REC | MS_PRIVATE, NULL) ||
	    mount("none", "/sys/kernel/btf", "tmpfs", 0, NULL))
		return NO_BTF_SETUP;

	/* libbpf also takes kernel BTF from a vmlinux image, if it finds one */
	btf = btf__load_vmlinux_btf();
	if (!libbpf_get_error(btf)) {
		btf__free(btf);
		return NO_BTF_SKIP;
	}

	/* a strong typed ksym still needs kernel BTF */
	mixed = test_ksyms_mixed_no_btf__open_opts(&opts);
	if (!mixed)
		return NO_BTF_OPEN;
	ret = test_ksyms_mixed_no_btf__load(mixed);
	test_ksyms_mixed_no_btf__destroy(mixed);
	if (ret != -ESRCH)
		return NO_BTF_MIXED;

	skel = test_ksyms_weak_no_btf__open_opts(&opts);
	if (!skel)
		return NO_BTF_OPEN;

	ret = NO_BTF_LOAD;
	if (test_ksyms_weak_no_btf__load(skel))
		goto cleanup;

	/* Run the program in this task. The CO-RE read and the helper both
	 * see the TGID of the initial PID namespace, whatever namespace the
	 * test runs in.
	 */
	ret = NO_BTF_RUN;
	if (bpf_prog_test_run_opts(bpf_program__fd(skel->progs.handler), &topts))
		goto cleanup;

	if (skel->data->out__typed_var != 0)
		ret = NO_BTF_TYPED_VAR;
	else if (skel->data->out__typeless == -1)
		ret = NO_BTF_TYPELESS;
	else if (skel->data->out__kfunc != 0)
		ret = NO_BTF_KFUNC;
	else if (skel->data->out__core_tgid != skel->data->out__tgid)
		ret = NO_BTF_CORE;
	else
		ret = NO_BTF_OK;

cleanup:
	test_ksyms_weak_no_btf__destroy(skel);
	return ret;
}

static void test_weak_syms_no_vmlinux_btf(void)
{
	char btf_file[] = "/tmp/ksyms_btf_no_vmlinux.btf.XXXXXX";
	int fd = -1, status = 0;
	const void *raw_data;
	struct btf *btf;
	__u32 raw_sz;
	pid_t pid;

	btf = btf__load_vmlinux_btf();
	if (!ASSERT_OK_PTR(btf, "vmlinux_btf"))
		return;

	fd = mkstemp(btf_file);
	if (!ASSERT_OK_FD(fd, "btf_tmp"))
		goto cleanup;

	raw_data = btf__raw_data(btf, &raw_sz);
	if (!ASSERT_OK_PTR(raw_data, "raw_data"))
		goto cleanup;
	if (!ASSERT_EQ(write(fd, raw_data, raw_sz), raw_sz, "btf_write"))
		goto cleanup;

	pid = fork();
	if (!ASSERT_GE(pid, 0, "fork"))
		goto cleanup;
	if (pid == 0)
		_exit(weak_syms_no_vmlinux_btf(btf_file));

	if (!ASSERT_EQ(waitpid(pid, &status, 0), pid, "waitpid"))
		goto cleanup;
	if (!ASSERT_TRUE(WIFEXITED(status), "child_exited"))
		goto cleanup;

	if (WEXITSTATUS(status) == NO_BTF_SKIP) {
		printf("%s:SKIP:kernel BTF is found outside of /sys/kernel/btf\n",
		       __func__);
		test__skip();
		goto cleanup;
	}
	ASSERT_EQ(WEXITSTATUS(status), NO_BTF_OK, "weak ksyms without vmlinux BTF");

cleanup:
	if (fd >= 0) {
		close(fd);
		remove(btf_file);
	}
	btf__free(btf);
}

static void test_strong_typeless_lskel(void)
{
	struct test_ksyms_strong_typeless_lskel *skel;
	int err;

	skel = test_ksyms_strong_typeless_lskel__open();
	if (!ASSERT_OK_PTR(skel, "test_ksyms_strong_typeless_lskel__open"))
		return;

	err = test_ksyms_strong_typeless_lskel__load(skel);
	ASSERT_EQ(err, -ENOENT, "strong_missing_ksym_load");

	test_ksyms_strong_typeless_lskel__destroy(skel);
}

static void test_write_check(bool test_handler1)
{
	struct test_ksyms_btf_write_check *skel;

	skel = test_ksyms_btf_write_check__open();
	if (!ASSERT_OK_PTR(skel, "test_ksyms_btf_write_check__open"))
		return;
	bpf_program__set_autoload(test_handler1 ? skel->progs.handler2 : skel->progs.handler1, false);
	ASSERT_ERR(test_ksyms_btf_write_check__load(skel),
		   "unexpected load of a prog writing to ksym memory\n");

	test_ksyms_btf_write_check__destroy(skel);
}

void test_ksyms_btf(void)
{
	int percpu_datasec;
	struct btf *btf;

	btf = libbpf_find_kernel_btf();
	if (!ASSERT_OK_PTR(btf, "btf_exists"))
		return;

	percpu_datasec = btf__find_by_name_kind(btf, ".data..percpu",
						BTF_KIND_DATASEC);
	btf__free(btf);
	if (percpu_datasec < 0) {
		printf("%s:SKIP:no PERCPU DATASEC in kernel btf\n",
		       __func__);
		test__skip();
		return;
	}

	if (test__start_subtest("basic"))
		test_basic();

	if (test__start_subtest("null_check"))
		test_null_check();

	if (test__start_subtest("weak_ksyms"))
		test_weak_syms();

	if (test__start_subtest("weak_ksyms_lskel"))
		test_weak_syms_lskel();

	if (test__start_subtest("weak_ksyms_no_vmlinux_btf"))
		test_weak_syms_no_vmlinux_btf();

	if (test__start_subtest("strong_typeless_lskel"))
		test_strong_typeless_lskel();

	if (test__start_subtest("write_check1"))
		test_write_check(true);

	if (test__start_subtest("write_check2"))
		test_write_check(false);
}
