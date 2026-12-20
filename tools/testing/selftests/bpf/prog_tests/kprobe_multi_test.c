// SPDX-License-Identifier: GPL-2.0
#include <errno.h>
#include <sys/prctl.h>
#include <test_progs.h>
#include "kprobe_multi.skel.h"
#include "trace_helpers.h"
#include "kprobe_multi_empty.skel.h"
#include "kprobe_multi_override.skel.h"
#include "kprobe_multi_session.skel.h"
#include "kprobe_multi_session_cookie.skel.h"
#include "kprobe_multi_verifier.skel.h"
#include "kprobe_write_ctx.skel.h"
#include "kprobe_multi_sleepable.skel.h"
#include "kprobe_multi_inline.skel.h"
#include "bpf/libbpf_internal.h"
#include "bpf/hashmap.h"

static void kprobe_multi_test_run(struct kprobe_multi *skel, bool test_return)
{
	LIBBPF_OPTS(bpf_test_run_opts, topts);
	int err, prog_fd;

	prog_fd = bpf_program__fd(skel->progs.trigger);
	err = bpf_prog_test_run_opts(prog_fd, &topts);
	ASSERT_OK(err, "test_run");
	ASSERT_EQ(topts.retval, 0, "test_run");

	ASSERT_EQ(skel->bss->kprobe_test1_result, 1, "kprobe_test1_result");
	ASSERT_EQ(skel->bss->kprobe_test2_result, 1, "kprobe_test2_result");
	ASSERT_EQ(skel->bss->kprobe_test3_result, 1, "kprobe_test3_result");
	ASSERT_EQ(skel->bss->kprobe_test4_result, 1, "kprobe_test4_result");
	ASSERT_EQ(skel->bss->kprobe_test5_result, 1, "kprobe_test5_result");
	ASSERT_EQ(skel->bss->kprobe_test6_result, 1, "kprobe_test6_result");
	ASSERT_EQ(skel->bss->kprobe_test7_result, 1, "kprobe_test7_result");
	ASSERT_EQ(skel->bss->kprobe_test8_result, 1, "kprobe_test8_result");

	if (test_return) {
		ASSERT_EQ(skel->bss->kretprobe_test1_result, 1, "kretprobe_test1_result");
		ASSERT_EQ(skel->bss->kretprobe_test2_result, 1, "kretprobe_test2_result");
		ASSERT_EQ(skel->bss->kretprobe_test3_result, 1, "kretprobe_test3_result");
		ASSERT_EQ(skel->bss->kretprobe_test4_result, 1, "kretprobe_test4_result");
		ASSERT_EQ(skel->bss->kretprobe_test5_result, 1, "kretprobe_test5_result");
		ASSERT_EQ(skel->bss->kretprobe_test6_result, 1, "kretprobe_test6_result");
		ASSERT_EQ(skel->bss->kretprobe_test7_result, 1, "kretprobe_test7_result");
		ASSERT_EQ(skel->bss->kretprobe_test8_result, 1, "kretprobe_test8_result");
	}
}

static void test_skel_api(void)
{
	struct kprobe_multi *skel = NULL;
	int err;

	skel = kprobe_multi__open_and_load();
	if (!ASSERT_OK_PTR(skel, "kprobe_multi__open_and_load"))
		goto cleanup;

	skel->bss->pid = getpid();
	err = kprobe_multi__attach(skel);
	if (!ASSERT_OK(err, "kprobe_multi__attach"))
		goto cleanup;

	kprobe_multi_test_run(skel, true);

cleanup:
	kprobe_multi__destroy(skel);
}

static void test_link_api(struct bpf_link_create_opts *opts)
{
	int prog_fd, link1_fd = -1, link2_fd = -1;
	struct kprobe_multi *skel = NULL;

	skel = kprobe_multi__open_and_load();
	if (!ASSERT_OK_PTR(skel, "fentry_raw_skel_load"))
		goto cleanup;

	skel->bss->pid = getpid();
	prog_fd = bpf_program__fd(skel->progs.test_kprobe);
	link1_fd = bpf_link_create(prog_fd, 0, BPF_TRACE_KPROBE_MULTI, opts);
	if (!ASSERT_GE(link1_fd, 0, "link_fd"))
		goto cleanup;

	opts->kprobe_multi.flags = BPF_F_KPROBE_MULTI_RETURN;
	prog_fd = bpf_program__fd(skel->progs.test_kretprobe);
	link2_fd = bpf_link_create(prog_fd, 0, BPF_TRACE_KPROBE_MULTI, opts);
	if (!ASSERT_GE(link2_fd, 0, "link_fd"))
		goto cleanup;

	kprobe_multi_test_run(skel, true);

cleanup:
	if (link1_fd != -1)
		close(link1_fd);
	if (link2_fd != -1)
		close(link2_fd);
	kprobe_multi__destroy(skel);
}

#define GET_ADDR(__sym, __addr) ({					\
	__addr = ksym_get_addr(__sym);					\
	if (!ASSERT_NEQ(__addr, 0, "kallsyms load failed for " #__sym))	\
		return;							\
})

static void test_link_api_addrs(void)
{
	LIBBPF_OPTS(bpf_link_create_opts, opts);
	unsigned long long addrs[8];

	GET_ADDR("bpf_fentry_test1", addrs[0]);
	GET_ADDR("bpf_fentry_test2", addrs[1]);
	GET_ADDR("bpf_fentry_test3", addrs[2]);
	GET_ADDR("bpf_fentry_test4", addrs[3]);
	GET_ADDR("bpf_fentry_test5", addrs[4]);
	GET_ADDR("bpf_fentry_test6", addrs[5]);
	GET_ADDR("bpf_fentry_test7", addrs[6]);
	GET_ADDR("bpf_fentry_test8", addrs[7]);

	opts.kprobe_multi.addrs = (const unsigned long*) addrs;
	opts.kprobe_multi.cnt = ARRAY_SIZE(addrs);
	test_link_api(&opts);
}

static void test_link_api_syms(void)
{
	LIBBPF_OPTS(bpf_link_create_opts, opts);
	const char *syms[8] = {
		"bpf_fentry_test1",
		"bpf_fentry_test2",
		"bpf_fentry_test3",
		"bpf_fentry_test4",
		"bpf_fentry_test5",
		"bpf_fentry_test6",
		"bpf_fentry_test7",
		"bpf_fentry_test8",
	};

	opts.kprobe_multi.syms = syms;
	opts.kprobe_multi.cnt = ARRAY_SIZE(syms);
	test_link_api(&opts);
}

static void
test_attach_api(const char *pattern, struct bpf_kprobe_multi_opts *opts)
{
	struct bpf_link *link1 = NULL, *link2 = NULL;
	struct kprobe_multi *skel = NULL;

	skel = kprobe_multi__open_and_load();
	if (!ASSERT_OK_PTR(skel, "fentry_raw_skel_load"))
		goto cleanup;

	skel->bss->pid = getpid();
	link1 = bpf_program__attach_kprobe_multi_opts(skel->progs.test_kprobe_manual,
						      pattern, opts);
	if (!ASSERT_OK_PTR(link1, "bpf_program__attach_kprobe_multi_opts"))
		goto cleanup;

	if (opts) {
		opts->retprobe = true;
		link2 = bpf_program__attach_kprobe_multi_opts(skel->progs.test_kretprobe_manual,
							      pattern, opts);
		if (!ASSERT_OK_PTR(link2, "bpf_program__attach_kprobe_multi_opts"))
			goto cleanup;
	}

	kprobe_multi_test_run(skel, !!opts);

cleanup:
	bpf_link__destroy(link2);
	bpf_link__destroy(link1);
	kprobe_multi__destroy(skel);
}

static void test_attach_api_pattern(void)
{
	LIBBPF_OPTS(bpf_kprobe_multi_opts, opts);

	test_attach_api("bpf_fentry_test*", &opts);
	test_attach_api("bpf_fentry_test?", NULL);
}

static void test_attach_api_addrs(void)
{
	LIBBPF_OPTS(bpf_kprobe_multi_opts, opts);
	unsigned long long addrs[8];

	GET_ADDR("bpf_fentry_test1", addrs[0]);
	GET_ADDR("bpf_fentry_test2", addrs[1]);
	GET_ADDR("bpf_fentry_test3", addrs[2]);
	GET_ADDR("bpf_fentry_test4", addrs[3]);
	GET_ADDR("bpf_fentry_test5", addrs[4]);
	GET_ADDR("bpf_fentry_test6", addrs[5]);
	GET_ADDR("bpf_fentry_test7", addrs[6]);
	GET_ADDR("bpf_fentry_test8", addrs[7]);

	opts.addrs = (const unsigned long *) addrs;
	opts.cnt = ARRAY_SIZE(addrs);
	test_attach_api(NULL, &opts);
}

static void test_attach_api_syms(void)
{
	LIBBPF_OPTS(bpf_kprobe_multi_opts, opts);
	const char *syms[8] = {
		"bpf_fentry_test1",
		"bpf_fentry_test2",
		"bpf_fentry_test3",
		"bpf_fentry_test4",
		"bpf_fentry_test5",
		"bpf_fentry_test6",
		"bpf_fentry_test7",
		"bpf_fentry_test8",
	};

	opts.syms = syms;
	opts.cnt = ARRAY_SIZE(syms);
	test_attach_api(NULL, &opts);
}

static void test_attach_api_fails(void)
{
	LIBBPF_OPTS(bpf_kprobe_multi_opts, opts);
	LIBBPF_OPTS(bpf_test_run_opts, topts);
	struct kprobe_multi *skel = NULL;
	struct kprobe_multi_sleepable *sl_skel = NULL;
	struct bpf_link *link = NULL;
	unsigned long long addrs[2];
	const char *syms[2] = {
		"bpf_fentry_test1",
		"bpf_fentry_test2",
	};
	__u64 cookies[2];
	int saved_error, err;

	addrs[0] = ksym_get_addr("bpf_fentry_test1");
	addrs[1] = ksym_get_addr("bpf_fentry_test2");

	if (!ASSERT_FALSE(!addrs[0] || !addrs[1], "ksym_get_addr"))
		goto cleanup;

	skel = kprobe_multi__open_and_load();
	if (!ASSERT_OK_PTR(skel, "fentry_raw_skel_load"))
		goto cleanup;

	skel->bss->pid = getpid();

	/* fail_1 - pattern and opts NULL */
	link = bpf_program__attach_kprobe_multi_opts(skel->progs.test_kprobe_manual,
						     NULL, NULL);
	saved_error = -errno;
	if (!ASSERT_ERR_PTR(link, "fail_1"))
		goto cleanup;

	if (!ASSERT_EQ(saved_error, -EINVAL, "fail_1_error"))
		goto cleanup;

	/* fail_2 - both addrs and syms set */
	opts.addrs = (const unsigned long *) addrs;
	opts.syms = syms;
	opts.cnt = ARRAY_SIZE(syms);
	opts.cookies = NULL;

	link = bpf_program__attach_kprobe_multi_opts(skel->progs.test_kprobe_manual,
						     NULL, &opts);
	saved_error = -errno;
	if (!ASSERT_ERR_PTR(link, "fail_2"))
		goto cleanup;

	if (!ASSERT_EQ(saved_error, -EINVAL, "fail_2_error"))
		goto cleanup;

	/* fail_3 - pattern and addrs set */
	opts.addrs = (const unsigned long *) addrs;
	opts.syms = NULL;
	opts.cnt = ARRAY_SIZE(syms);
	opts.cookies = NULL;

	link = bpf_program__attach_kprobe_multi_opts(skel->progs.test_kprobe_manual,
						     "ksys_*", &opts);
	saved_error = -errno;
	if (!ASSERT_ERR_PTR(link, "fail_3"))
		goto cleanup;

	if (!ASSERT_EQ(saved_error, -EINVAL, "fail_3_error"))
		goto cleanup;

	/* fail_4 - pattern and cnt set */
	opts.addrs = NULL;
	opts.syms = NULL;
	opts.cnt = ARRAY_SIZE(syms);
	opts.cookies = NULL;

	link = bpf_program__attach_kprobe_multi_opts(skel->progs.test_kprobe_manual,
						     "ksys_*", &opts);
	saved_error = -errno;
	if (!ASSERT_ERR_PTR(link, "fail_4"))
		goto cleanup;

	if (!ASSERT_EQ(saved_error, -EINVAL, "fail_4_error"))
		goto cleanup;

	/* fail_5 - pattern and cookies */
	opts.addrs = NULL;
	opts.syms = NULL;
	opts.cnt = 0;
	opts.cookies = cookies;

	link = bpf_program__attach_kprobe_multi_opts(skel->progs.test_kprobe_manual,
						     "ksys_*", &opts);
	saved_error = -errno;
	if (!ASSERT_ERR_PTR(link, "fail_5"))
		goto cleanup;

	if (!ASSERT_EQ(saved_error, -EINVAL, "fail_5_error"))
		goto cleanup;

	/* fail_6 - abnormal cnt */
	opts.addrs = (const unsigned long *) addrs;
	opts.syms = NULL;
	opts.cnt = INT_MAX;
	opts.cookies = NULL;

	link = bpf_program__attach_kprobe_multi_opts(skel->progs.test_kprobe_manual,
						     NULL, &opts);
	saved_error = -errno;
	if (!ASSERT_ERR_PTR(link, "fail_6"))
		goto cleanup;

	if (!ASSERT_EQ(saved_error, -E2BIG, "fail_6_error"))
		goto cleanup;

	/* fail_7 - non-existent wildcard pattern (slow path) */
	LIBBPF_OPTS_RESET(opts);

	link = bpf_program__attach_kprobe_multi_opts(skel->progs.test_kprobe_manual,
						     "__nonexistent_func_xyz_*",
						     &opts);
	saved_error = -errno;
	if (!ASSERT_ERR_PTR(link, "fail_7"))
		goto cleanup;

	if (!ASSERT_EQ(saved_error, -ENOENT, "fail_7_error"))
		goto cleanup;

	/* fail_8 - non-existent exact name (fast path), same error as wildcard */
	link = bpf_program__attach_kprobe_multi_opts(skel->progs.test_kprobe_manual,
						     "__nonexistent_func_xyz_123",
						     &opts);
	saved_error = -errno;
	if (!ASSERT_ERR_PTR(link, "fail_8"))
		goto cleanup;

	if (!ASSERT_EQ(saved_error, -ENOENT, "fail_8_error"))
		goto cleanup;

	/* fail_9 - sleepable kprobe multi should not attach */
	sl_skel = kprobe_multi_sleepable__open();
	if (!ASSERT_OK_PTR(sl_skel, "sleep_skel_open"))
		goto cleanup;

	sl_skel->bss->user_ptr = sl_skel;

	err = bpf_program__add_flags(sl_skel->progs.handle_kprobe_multi_sleepable, BPF_F_SLEEPABLE);
	if (!ASSERT_OK(err, "sleep_skel_set_flags"))
		goto cleanup;

	err = kprobe_multi_sleepable__load(sl_skel);
	if (!ASSERT_OK(err, "sleep_skel_load"))
		goto cleanup;

	link = bpf_program__attach_kprobe_multi_opts(sl_skel->progs.handle_kprobe_multi_sleepable,
						     "bpf_fentry_test1", NULL);
	saved_error = -errno;

	if (!ASSERT_ERR_PTR(link, "fail_9"))
		goto cleanup;

	if (!ASSERT_EQ(saved_error, -EINVAL, "fail_9_error"))
		goto cleanup;

	err = bpf_prog_test_run_opts(bpf_program__fd(sl_skel->progs.fentry), &topts);
	ASSERT_OK(err, "bpf_prog_test_run_opts");

cleanup:
	bpf_link__destroy(link);
	kprobe_multi__destroy(skel);
	kprobe_multi_sleepable__destroy(sl_skel);
}

static void test_session_skel_api(void)
{
	struct kprobe_multi_session *skel = NULL;
	LIBBPF_OPTS(bpf_kprobe_multi_opts, opts);
	LIBBPF_OPTS(bpf_test_run_opts, topts);
	struct bpf_link *link = NULL;
	int i, err, prog_fd;

	skel = kprobe_multi_session__open_and_load();
	if (!ASSERT_OK_PTR(skel, "kprobe_multi_session__open_and_load"))
		return;

	skel->bss->pid = getpid();

	err = kprobe_multi_session__attach(skel);
	if (!ASSERT_OK(err, " kprobe_multi_session__attach"))
		goto cleanup;

	prog_fd = bpf_program__fd(skel->progs.trigger);
	err = bpf_prog_test_run_opts(prog_fd, &topts);
	ASSERT_OK(err, "test_run");
	ASSERT_EQ(topts.retval, 0, "test_run");

	/*
	 * bpf_fentry_test1 is hit by both the wildcard probe and the exact
	 * name probe (test_kprobe_syms), so entry + return fires twice: 4.
	 * bpf_fentry_test2-4 are hit only by the wildcard probe: 2.
	 */
	ASSERT_EQ(skel->bss->kprobe_session_result[0], 4, "kprobe_session_result");
	for (i = 1; i < 4; i++)
		ASSERT_EQ(skel->bss->kprobe_session_result[i], 2, "kprobe_session_result");

	/* bpf_fentry_test5-8 trigger only entry probe, result is 1 */
	for (i = 4; i < 8; i++)
		ASSERT_EQ(skel->bss->kprobe_session_result[i], 1, "kprobe_session_result");

cleanup:
	bpf_link__destroy(link);
	kprobe_multi_session__destroy(skel);
}

static void test_session_cookie_skel_api(void)
{
	struct kprobe_multi_session_cookie *skel = NULL;
	LIBBPF_OPTS(bpf_kprobe_multi_opts, opts);
	LIBBPF_OPTS(bpf_test_run_opts, topts);
	struct bpf_link *link = NULL;
	int err, prog_fd;

	skel = kprobe_multi_session_cookie__open_and_load();
	if (!ASSERT_OK_PTR(skel, "fentry_raw_skel_load"))
		return;

	skel->bss->pid = getpid();

	err = kprobe_multi_session_cookie__attach(skel);
	if (!ASSERT_OK(err, " kprobe_multi_wrapper__attach"))
		goto cleanup;

	prog_fd = bpf_program__fd(skel->progs.trigger);
	err = bpf_prog_test_run_opts(prog_fd, &topts);
	ASSERT_OK(err, "test_run");
	ASSERT_EQ(topts.retval, 0, "test_run");

	ASSERT_EQ(skel->bss->test_kprobe_1_result, 1, "test_kprobe_1_result");
	ASSERT_EQ(skel->bss->test_kprobe_2_result, 2, "test_kprobe_2_result");
	ASSERT_EQ(skel->bss->test_kprobe_3_result, 3, "test_kprobe_3_result");

cleanup:
	bpf_link__destroy(link);
	kprobe_multi_session_cookie__destroy(skel);
}

static void test_unique_match(void)
{
	LIBBPF_OPTS(bpf_kprobe_multi_opts, opts);
	struct kprobe_multi *skel = NULL;
	struct bpf_link *link = NULL;

	skel = kprobe_multi__open_and_load();
	if (!ASSERT_OK_PTR(skel, "kprobe_multi__open_and_load"))
		return;

	opts.unique_match = true;
	skel->bss->pid = getpid();
	link = bpf_program__attach_kprobe_multi_opts(skel->progs.test_kprobe_manual,
						     "bpf_fentry_test*", &opts);
	if (!ASSERT_ERR_PTR(link, "bpf_program__attach_kprobe_multi_opts"))
		bpf_link__destroy(link);

	link = bpf_program__attach_kprobe_multi_opts(skel->progs.test_kprobe_manual,
						     "bpf_fentry_test8*", &opts);
	if (ASSERT_OK_PTR(link, "bpf_program__attach_kprobe_multi_opts"))
		bpf_link__destroy(link);

	kprobe_multi__destroy(skel);
}

static void do_bench_test(struct kprobe_multi_empty *skel, struct bpf_kprobe_multi_opts *opts)
{
	long attach_start_ns, attach_end_ns;
	long detach_start_ns, detach_end_ns;
	double attach_delta, detach_delta;
	struct bpf_link *link = NULL;

	attach_start_ns = get_time_ns();
	link = bpf_program__attach_kprobe_multi_opts(skel->progs.test_kprobe_empty,
						     NULL, opts);
	attach_end_ns = get_time_ns();

	if (!ASSERT_OK_PTR(link, "bpf_program__attach_kprobe_multi_opts"))
		return;

	detach_start_ns = get_time_ns();
	bpf_link__destroy(link);
	detach_end_ns = get_time_ns();

	attach_delta = (attach_end_ns - attach_start_ns) / 1000000000.0;
	detach_delta = (detach_end_ns - detach_start_ns) / 1000000000.0;

	printf("%s: found %lu functions\n", __func__, opts->cnt);
	printf("%s: attached in %7.3lfs\n", __func__, attach_delta);
	printf("%s: detached in %7.3lfs\n", __func__, detach_delta);
}

static void test_kprobe_multi_bench_attach(bool kernel)
{
	LIBBPF_OPTS(bpf_kprobe_multi_opts, opts);
	struct kprobe_multi_empty *skel = NULL;
	struct ksyms *ksyms = NULL;

	if (!ASSERT_OK(bpf_get_ksyms(&ksyms, kernel), "bpf_get_ksyms"))
		return;

	skel = kprobe_multi_empty__open_and_load();
	if (!ASSERT_OK_PTR(skel, "kprobe_multi_empty__open_and_load"))
		goto cleanup;

	opts.syms = (const char **)ksyms->filtered_syms;
	opts.cnt = ksyms->filtered_cnt;

	do_bench_test(skel, &opts);

cleanup:
	kprobe_multi_empty__destroy(skel);
	free_kallsyms_local(ksyms);
}

static void test_kprobe_multi_bench_attach_addr(bool kernel)
{
	LIBBPF_OPTS(bpf_kprobe_multi_opts, opts);
	struct kprobe_multi_empty *skel = NULL;
	unsigned long *addrs = NULL;
	size_t cnt = 0;
	int err;

	err = bpf_get_addrs(&addrs, &cnt, kernel);
	if (err == -ENOENT) {
		test__skip();
		return;
	}

	if (!ASSERT_OK(err, "bpf_get_addrs"))
		return;

	skel = kprobe_multi_empty__open_and_load();
	if (!ASSERT_OK_PTR(skel, "kprobe_multi_empty__open_and_load"))
		goto cleanup;

	opts.addrs = addrs;
	opts.cnt = cnt;

	do_bench_test(skel, &opts);

cleanup:
	kprobe_multi_empty__destroy(skel);
	free(addrs);
}

static void test_attach_override(void)
{
	struct kprobe_multi_override *skel = NULL;
	struct bpf_link *link = NULL;

	skel = kprobe_multi_override__open_and_load();
	if (!ASSERT_OK_PTR(skel, "kprobe_multi_empty__open_and_load"))
		goto cleanup;

	/* The test_override calls bpf_override_return so it should fail
	 * to attach to bpf_fentry_test1 function, which is not on error
	 * injection list.
	 */
	link = bpf_program__attach_kprobe_multi_opts(skel->progs.test_override,
						     "bpf_fentry_test1", NULL);
	if (!ASSERT_ERR_PTR(link, "override_attached_bpf_fentry_test1")) {
		bpf_link__destroy(link);
		goto cleanup;
	}

	/* The should_fail_bio function is on error injection list,
	 * attach should succeed.
	 */
	link = bpf_program__attach_kprobe_multi_opts(skel->progs.test_override,
						     "should_fail_bio", NULL);
	if (!ASSERT_OK_PTR(link, "override_attached_should_fail_bio"))
		goto cleanup;

	bpf_link__destroy(link);

cleanup:
	kprobe_multi_override__destroy(skel);
}

static void test_override(void)
{
	struct kprobe_multi_override *skel = NULL;
	int err;

	skel = kprobe_multi_override__open_and_load();
	if (!ASSERT_OK_PTR(skel, "kprobe_multi_empty__open_and_load"))
		goto cleanup;

	skel->bss->pid = getpid();

	/* no override */
	err = prctl(0xffff, 0);
	ASSERT_EQ(err, -1, "err");

	/* kprobe.multi override */
	skel->links.test_override = bpf_program__attach_kprobe_multi_opts(skel->progs.test_override,
						SYS_PREFIX "sys_prctl", NULL);
	if (!ASSERT_OK_PTR(skel->links.test_override, "bpf_program__attach_kprobe_multi_opts"))
		goto cleanup;

	err = prctl(0xffff, 0);
	ASSERT_EQ(err, 123, "err");

	bpf_link__destroy(skel->links.test_override);
	skel->links.test_override = NULL;

	/* kprobe override */
	skel->links.test_kprobe_override = bpf_program__attach_kprobe(skel->progs.test_kprobe_override,
							false, SYS_PREFIX "sys_prctl");
	if (!ASSERT_OK_PTR(skel->links.test_kprobe_override, "bpf_program__attach_kprobe"))
		goto cleanup;

	err = prctl(0xffff, 0);
	ASSERT_EQ(err, 123, "err");

cleanup:
	kprobe_multi_override__destroy(skel);
}

#ifdef __x86_64__
static void test_attach_write_ctx(void)
{
	struct kprobe_write_ctx *skel = NULL;
	struct bpf_link *link = NULL;

	skel = kprobe_write_ctx__open_and_load();
	if (!ASSERT_OK_PTR(skel, "kprobe_write_ctx__open_and_load"))
		return;

	link = bpf_program__attach_kprobe_opts(skel->progs.kprobe_multi_write_ctx,
						     "bpf_fentry_test1", NULL);
	if (!ASSERT_ERR_PTR(link, "bpf_program__attach_kprobe_opts"))
		bpf_link__destroy(link);

	kprobe_write_ctx__destroy(skel);
}
#else
static void test_attach_write_ctx(void)
{
	test__skip();
}
#endif

/*
 * Test kprobe_multi handles shadow symbols (vmlinux + module duplicate).
 * bpf_fentry_shadow_test exists in both vmlinux and bpf_testmod.
 * kprobe_multi resolves via ftrace_lookup_symbols() which finds the
 * vmlinux symbol first and stops, so this should always succeed.
 */
static void test_attach_probe_dup_sym(void)
{
	LIBBPF_OPTS(bpf_kprobe_multi_opts, opts);
	const char *syms[1] = { "bpf_fentry_shadow_test" };
	struct kprobe_multi *skel = NULL;
	struct bpf_link *link1 = NULL, *link2 = NULL;

	skel = kprobe_multi__open_and_load();
	if (!ASSERT_OK_PTR(skel, "kprobe_multi__open_and_load"))
		goto cleanup;

	skel->bss->pid = getpid();
	opts.syms = syms;
	opts.cnt = ARRAY_SIZE(syms);

	link1 = bpf_program__attach_kprobe_multi_opts(skel->progs.test_kprobe_manual,
						      NULL, &opts);
	if (!ASSERT_OK_PTR(link1, "attach_kprobe_multi_dup_sym"))
		goto cleanup;

	opts.retprobe = true;
	link2 = bpf_program__attach_kprobe_multi_opts(skel->progs.test_kretprobe_manual,
						      NULL, &opts);
	if (!ASSERT_OK_PTR(link2, "attach_kretprobe_multi_dup_sym"))
		goto cleanup;

cleanup:
	bpf_link__destroy(link2);
	bpf_link__destroy(link1);
	kprobe_multi__destroy(skel);
}

/* Attaching to inlined functions is supported only on x86_64. */
static bool inline_attach_supported(void)
{
#ifdef __x86_64__
	return true;
#else
	return false;
#endif
}

#define INLINE_MAX	8

/*
 * Get addresses of inlined instances of @func from inline.text LOCSEC
 * of @inline_btf, the offsets are relative to @base. Returns number of
 * instances or -ENOENT if there's no such LOCSEC.
 */
static int find_inline_sites(struct btf *inline_btf, unsigned long base, const char *func,
			     unsigned long *addrs, int max)
{
	const struct btf_type *t, *ft;
	struct btf_loc *l;
	int id, i, n, cnt = 0;

	id = btf__find_by_name_kind(inline_btf, "inline.text", BTF_KIND_LOCSEC);
	if (id < 0)
		return -ENOENT;

	t = btf__type_by_id(inline_btf, id);
	n = btf_vlen(t);
	for (i = 0, l = btf_locsec_locs(t); i < n; i++, l++) {
		ft = btf__type_by_id(inline_btf, l->func);
		if (!ft || strcmp(btf__name_by_offset(inline_btf, ft->name_off), func))
			continue;
		if (!ASSERT_LT(cnt, max, "inline_sites_max"))
			return -EINVAL;
		addrs[cnt++] = base + l->offset;
	}
	return cnt;
}

/* BTF used to find inlined instances, loaded once on first use. */
static struct btf *vmlinux_btf;
static struct btf *vmlinux_inline_btf;
static struct btf *testmod_btf;
static struct btf *testmod_inline_btf;

static struct btf *get_vmlinux_btf(void)
{
	if (!vmlinux_btf)
		vmlinux_btf = btf__load_vmlinux_btf();
	return vmlinux_btf;
}

/*
 * Get split BTF from @path on top of @base, it's parsed just once and
 * stored in @cache. Returns 0 on success or negative error.
 */
static int get_split_btf(struct btf **cache, const char *path, struct btf *base)
{
	struct btf *btf;
	int err;

	if (*cache)
		return 0;

	btf = btf__parse_split(path, base);
	err = libbpf_get_error(btf);
	if (err)
		return err;
	*cache = btf;
	return 0;
}

static void free_inline_btf(void)
{
	btf__free(testmod_inline_btf);
	btf__free(testmod_btf);
	btf__free(vmlinux_inline_btf);
	btf__free(vmlinux_btf);
	testmod_inline_btf = testmod_btf = vmlinux_inline_btf = vmlinux_btf = NULL;
}

/* Load vmlinux inline BTF, returns -ENOENT if there's no inline BTF. */
static int load_vmlinux_inline_btf(void)
{
	int err;

	if (!ASSERT_OK_PTR(get_vmlinux_btf(), "vmlinux_btf"))
		return -EINVAL;

	err = get_split_btf(&vmlinux_inline_btf, "/sys/kernel/btf/vmlinux.extra", vmlinux_btf);
	/* pahole may not have inline BTF feature support. */
	if (err && err != -ENOENT)
		ASSERT_OK(err, "parse_inline_btf");
	return err;
}

/*
 * Get addresses of inlined instances of @func from vmlinux inline BTF.
 * Returns number of instances or -ENOENT if there's no inline BTF.
 */
static int get_inline_sites(const char *func, unsigned long *addrs, int max)
{
	static unsigned long base;
	int err;

	/* LOCSEC offsets are relative to the .text section base. */
	if (!base)
		base = ksym_get_addr("_stext");
	if (!ASSERT_NEQ(base, 0, "stext_addr"))
		return -EINVAL;

	err = load_vmlinux_inline_btf();
	if (err)
		return err;

	return find_inline_sites(vmlinux_inline_btf, base, func, addrs, max);
}

/* Get address of bpf_testmod .text section, zero if it's not available. */
static unsigned long get_testmod_text_addr(void)
{
	static unsigned long addr;
	FILE *f;

	if (addr)
		return addr;

	f = fopen("/sys/module/bpf_testmod/sections/.text", "r");
	if (!f)
		return 0;
	if (fscanf(f, "%lx", &addr) != 1)
		addr = 0;
	fclose(f);
	return addr;
}

/*
 * Get addresses of inlined instances of @func from bpf_testmod inline BTF.
 * Returns number of instances or -ENOENT if there's no inline BTF.
 */
static int get_testmod_inline_sites(const char *func, unsigned long *addrs, int max)
{
	unsigned long base;
	int err;

	/* LOCSEC offsets are relative to the module .text section base. */
	base = get_testmod_text_addr();
	if (!ASSERT_NEQ(base, 0, "testmod_text_addr"))
		return -EINVAL;

	if (!ASSERT_OK_PTR(get_vmlinux_btf(), "vmlinux_btf"))
		return -EINVAL;

	err = get_split_btf(&testmod_btf, "/sys/kernel/btf/bpf_testmod", vmlinux_btf);
	if (!ASSERT_OK(err, "testmod_btf"))
		return -EINVAL;

	err = get_split_btf(&testmod_inline_btf, "/sys/kernel/btf/bpf_testmod.extra", testmod_btf);
	if (err) {
		/* pahole may not have inline BTF feature support. */
		if (err != -ENOENT)
			ASSERT_OK(err, "parse_testmod_inline_btf");
		return err;
	}

	return find_inline_sites(testmod_inline_btf, base, func, addrs, max);
}

static int inline_hits(struct kprobe_multi_inline *skel, unsigned long ip, __u64 cookie)
{
	int i, cnt = 0;

	for (i = 0; i < skel->bss->hits_cnt; i++) {
		if (skel->bss->hits_ip[i] == ip && skel->bss->hits_cookie[i] == cookie)
			cnt++;
	}
	return cnt;
}

static void inline_trigger(struct kprobe_multi_inline *skel)
{
	LIBBPF_OPTS(bpf_test_run_opts, topts);
	int err;

	skel->bss->hits_cnt = 0;
	err = bpf_prog_test_run_opts(bpf_program__fd(skel->progs.trigger), &topts);
	ASSERT_OK(err, "test_run");
	ASSERT_EQ(topts.retval, 0, "test_run");
}

/* Each inlined instance must be hit just once with its cookie. */
static void inline_check_sites(struct kprobe_multi_inline *skel, unsigned long *addrs,
			       __u64 *cookies, int cnt)
{
	int i;

	for (i = 0; i < cnt; i++) {
		ASSERT_EQ(inline_hits(skel, addrs[i], cookies ? cookies[i] : 0), 1,
			  "inline_site_hit");
	}
}

/*
 * Create kprobe multi link for @prog_fd on @addrs, the kernel log is
 * stored in @log_buf if it's provided. Returns link fd or negative error.
 */
static int inline_link_create(int prog_fd, enum bpf_attach_type type,
			      unsigned long *addrs, __u64 *cookies, int cnt,
			      __u32 flags, char *log_buf, size_t log_size)
{
	LIBBPF_OPTS(bpf_link_create_opts, lopts);
	LIBBPF_OPTS(bpf_log_opts, log_opts);
	int link_fd;

	lopts.kprobe_multi.addrs = addrs;
	lopts.kprobe_multi.cookies = cookies;
	lopts.kprobe_multi.cnt = cnt;
	lopts.kprobe_multi.flags = flags;

	if (log_buf) {
		log_buf[0] = '\0';
		log_opts.buf = log_buf;
		log_opts.size = log_size;
		log_opts.level = 1;
		lopts.log_opts = &log_opts;
	}

	link_fd = bpf_link_create(prog_fd, 0, type, &lopts);
	return link_fd < 0 ? -errno : link_fd;
}

/* Get number of addresses the kprobe multi link is attached to. */
static int inline_link_count(int link_fd)
{
	struct bpf_link_info info = {};
	__u32 len = sizeof(info);

	if (!ASSERT_OK(bpf_link_get_info_by_fd(link_fd, &info, &len), "link_info"))
		return -1;
	return info.kprobe_multi.count;
}

/*
 * Attach inlined instances of two functions, the outer function starts
 * with the inner one, so their instances share the address and need to
 * get their own cookie.
 */
static void test_inline_attach(void)
{
	unsigned long inner[INLINE_MAX], outer[INLINE_MAX], addrs[3];
	LIBBPF_OPTS(bpf_kprobe_multi_opts, opts);
	struct kprobe_multi_inline *skel = NULL;
	__u64 cookies[3] = { 1, 2, 3 };
	int inner_cnt, outer_cnt;

	inner_cnt = get_inline_sites("bpf_kprobe_multi_inline_inner", inner, INLINE_MAX);
	outer_cnt = get_inline_sites("bpf_kprobe_multi_inline_outer", outer, INLINE_MAX);
	if (inner_cnt == -ENOENT || outer_cnt == -ENOENT) {
		test__skip();
		return;
	}

	/* inner is inlined in both callers, outer just in the first one */
	if (!ASSERT_EQ(inner_cnt, 2, "inner_cnt") || !ASSERT_EQ(outer_cnt, 1, "outer_cnt"))
		return;

	skel = kprobe_multi_inline__open_and_load();
	if (!ASSERT_OK_PTR(skel, "kprobe_multi_inline__open_and_load"))
		return;

	skel->bss->pid = getpid();

	addrs[0] = inner[0];
	addrs[1] = inner[1];
	addrs[2] = outer[0];

	opts.addrs = addrs;
	opts.cookies = cookies;
	opts.cnt = ARRAY_SIZE(addrs);

	skel->links.test_kprobe_inline =
		bpf_program__attach_kprobe_multi_opts(skel->progs.test_kprobe_inline, NULL, &opts);
	if (!ASSERT_OK_PTR(skel->links.test_kprobe_inline, "attach_kprobe_multi_opts"))
		goto cleanup;

	inline_trigger(skel);

	ASSERT_EQ(skel->bss->hits_cnt, inner_cnt + outer_cnt, "hits_cnt");
	inline_check_sites(skel, inner, &cookies[0], inner_cnt);
	inline_check_sites(skel, outer, &cookies[2], outer_cnt);

	/* Make sure the probes are gone after detach. */
	kprobe_multi_inline__detach(skel);

	inline_trigger(skel);
	ASSERT_EQ(skel->bss->hits_cnt, 0, "hits_cnt_detached");

cleanup:
	kprobe_multi_inline__destroy(skel);
}

/* Attach function entry (fprobe) and inlined instances (kprobes) in single link. */
static void test_inline_mixed(void)
{
	LIBBPF_OPTS(bpf_kprobe_multi_opts, opts);
	struct kprobe_multi_inline *skel = NULL;
	unsigned long inner[INLINE_MAX], addrs[3];
	__u64 cookies[3] = { 5, 6, 7 };
	int inner_cnt;

	inner_cnt = get_inline_sites("bpf_kprobe_multi_inline_inner", inner, INLINE_MAX);
	if (inner_cnt == -ENOENT) {
		test__skip();
		return;
	}
	if (!ASSERT_EQ(inner_cnt, 2, "inner_cnt"))
		return;

	addrs[0] = ksym_get_addr("bpf_fentry_test1");
	if (!ASSERT_NEQ(addrs[0], 0, "bpf_fentry_test1_addr"))
		return;
	addrs[1] = inner[0];
	addrs[2] = inner[1];

	skel = kprobe_multi_inline__open_and_load();
	if (!ASSERT_OK_PTR(skel, "kprobe_multi_inline__open_and_load"))
		return;

	skel->bss->pid = getpid();

	opts.addrs = addrs;
	opts.cookies = cookies;
	opts.cnt = ARRAY_SIZE(addrs);

	skel->links.test_kprobe_inline =
		bpf_program__attach_kprobe_multi_opts(skel->progs.test_kprobe_inline, NULL, &opts);
	if (!ASSERT_OK_PTR(skel->links.test_kprobe_inline, "attach_kprobe_multi_opts"))
		goto cleanup;

	inline_trigger(skel);

	ASSERT_EQ(skel->bss->hits_cnt, inner_cnt + 1, "hits_cnt");
	ASSERT_EQ(inline_hits(skel, addrs[0], cookies[0]), 1, "entry_hit");
	inline_check_sites(skel, inner, &cookies[1], inner_cnt);

cleanup:
	kprobe_multi_inline__destroy(skel);
}

/*
 * Addresses refused by kprobes fail the attach, unless there's
 * BPF_F_KPROBE_MULTI_SKIP flag, which skips them.
 */
static void test_inline_skip(void)
{
	struct kprobe_multi_inline *skel = NULL;
	unsigned long sites[INLINE_MAX], nosites[INLINE_MAX], addrs[3];
	__u64 cookies[3] = { 8, 9, 10 };
	int cnt, nocnt, i, prog_fd, link_fd;
	char log_buf[1024];
	struct ksym *ksym;
	bool attached;

	cnt = get_inline_sites("bpf_kprobe_multi_inline_partial", sites, INLINE_MAX);
	nocnt = get_inline_sites("bpf_kprobe_multi_inline_nokprobe", nosites, INLINE_MAX);
	if (cnt == -ENOENT || nocnt == -ENOENT) {
		test__skip();
		return;
	}

	/* One instance in function that kprobes can attach and one that can't. */
	if (!ASSERT_EQ(cnt, 2, "inline_sites_cnt") || !ASSERT_EQ(nocnt, 1, "inline_nosites_cnt"))
		return;

	/* Plus function entry with its own cookie, it's attached through fprobe. */
	addrs[0] = sites[0];
	addrs[1] = sites[1];
	addrs[2] = ksym_get_addr("bpf_fentry_test1");
	if (!ASSERT_NEQ(addrs[2], 0, "bpf_fentry_test1_addr"))
		return;

	skel = kprobe_multi_inline__open_and_load();
	if (!ASSERT_OK_PTR(skel, "kprobe_multi_inline__open_and_load"))
		return;

	skel->bss->pid = getpid();
	prog_fd = bpf_program__fd(skel->progs.test_kprobe_inline);

	/* It's all or none without the flag. */
	link_fd = inline_link_create(prog_fd, BPF_TRACE_KPROBE_MULTI, addrs, cookies,
				     ARRAY_SIZE(addrs), 0, log_buf, sizeof(log_buf));
	if (!ASSERT_EQ(link_fd, -EINVAL, "link_create_noskip")) {
		if (link_fd >= 0)
			close(link_fd);
		goto cleanup;
	}
	ASSERT_HAS_SUBSTR(log_buf, "Failed to attach kprobe to", "link_create_noskip_log");

	inline_trigger(skel);
	ASSERT_EQ(skel->bss->hits_cnt, 0, "hits_cnt_noskip");

	link_fd = inline_link_create(prog_fd, BPF_TRACE_KPROBE_MULTI, addrs, cookies,
				     ARRAY_SIZE(addrs), BPF_F_KPROBE_MULTI_SKIP, NULL, 0);
	if (!ASSERT_GE(link_fd, 0, "link_create_skip"))
		goto cleanup;

	/* The skipped address is not part of the link. */
	ASSERT_EQ(inline_link_count(link_fd), 2, "link_count");

	inline_trigger(skel);

	/*
	 * Only the instance outside of the nokprobe function is hit, and
	 * the function entry, which still has its cookie.
	 */
	ASSERT_EQ(skel->bss->hits_cnt, 2, "hits_cnt");
	ASSERT_EQ(inline_hits(skel, addrs[2], cookies[2]), 1, "entry_hit");

	for (i = 0; i < cnt; i++) {
		ksym = ksym_search(sites[i]);
		if (!ASSERT_OK_PTR(ksym, "ksym_search"))
			continue;
		attached = !strcmp(ksym->name, "bpf_kprobe_multi_inline_test3");
		ASSERT_EQ(inline_hits(skel, sites[i], cookies[i]), attached ? 1 : 0,
			  "inline_site_hit");
	}

	close(link_fd);

	/* The attach fails if all the addresses are skipped. */
	link_fd = inline_link_create(prog_fd, BPF_TRACE_KPROBE_MULTI, nosites, NULL, nocnt,
				     BPF_F_KPROBE_MULTI_SKIP, log_buf, sizeof(log_buf));
	if (!ASSERT_EQ(link_fd, -ENOENT, "link_create_skip_all")) {
		if (link_fd >= 0)
			close(link_fd);
		goto cleanup;
	}
	ASSERT_HAS_SUBSTR(log_buf, "All addresses were skipped", "link_create_skip_all_log");

cleanup:
	kprobe_multi_inline__destroy(skel);
}

/* Attach inlined function in kernel module. */
static void test_inline_module(void)
{
	LIBBPF_OPTS(bpf_kprobe_multi_opts, opts);
	struct kprobe_multi_inline *skel = NULL;
	unsigned long sites[INLINE_MAX];
	__u64 cookies[1] = { 7 };
	struct ksym *ksym;
	int cnt;

	cnt = get_testmod_inline_sites("bpf_testmod_kprobe_multi_inline", sites, INLINE_MAX);
	if (cnt == -ENOENT) {
		test__skip();
		return;
	}
	if (!ASSERT_EQ(cnt, 1, "sites_cnt"))
		return;

	ksym = ksym_search(sites[0]);
	if (!ASSERT_OK_PTR(ksym, "ksym_search"))
		return;
	ASSERT_STREQ(ksym->name, "bpf_testmod_kprobe_multi_inline_test", "inline_site_caller");

	skel = kprobe_multi_inline__open_and_load();
	if (!ASSERT_OK_PTR(skel, "kprobe_multi_inline__open_and_load"))
		return;

	skel->bss->pid = getpid();

	opts.addrs = sites;
	opts.cookies = cookies;
	opts.cnt = cnt;

	skel->links.test_kprobe_inline =
		bpf_program__attach_kprobe_multi_opts(skel->progs.test_kprobe_inline, NULL, &opts);
	if (!ASSERT_OK_PTR(skel->links.test_kprobe_inline, "attach_kprobe_multi_opts"))
		goto cleanup;

	skel->bss->hits_cnt = 0;
	ASSERT_OK(trigger_module_test_read(1), "trigger_read");

	ASSERT_EQ(skel->bss->hits_cnt, 1, "hits_cnt");
	ASSERT_EQ(inline_hits(skel, sites[0], 7), 1, "inline_site_hit");

	/* Make sure the probe is gone after detach. */
	kprobe_multi_inline__detach(skel);

	skel->bss->hits_cnt = 0;
	ASSERT_OK(trigger_module_test_read(1), "trigger_read");
	ASSERT_EQ(skel->bss->hits_cnt, 0, "hits_cnt_detached");

cleanup:
	kprobe_multi_inline__destroy(skel);
}

/*
 * Return and session programs can be attached only to function entry
 * and address that is not kernel text can't be attached.
 */
static void test_inline_fails(void)
{
	struct kprobe_multi_inline *skel = NULL;
	unsigned long inner[INLINE_MAX], bogus = 1;
	char log_buf[1024];
	int cnt, link_fd;

	cnt = get_inline_sites("bpf_kprobe_multi_inline_inner", inner, INLINE_MAX);
	if (cnt == -ENOENT) {
		test__skip();
		return;
	}
	if (!ASSERT_EQ(cnt, 2, "inner_cnt"))
		return;

	skel = kprobe_multi_inline__open_and_load();
	if (!ASSERT_OK_PTR(skel, "kprobe_multi_inline__open_and_load"))
		return;

	/* return probe */
	link_fd = inline_link_create(bpf_program__fd(skel->progs.test_kprobe_inline),
				     BPF_TRACE_KPROBE_MULTI, inner, NULL, cnt,
				     BPF_F_KPROBE_MULTI_RETURN, log_buf, sizeof(log_buf));
	if (!ASSERT_EQ(link_fd, -ENOENT, "link_create_return")) {
		if (link_fd >= 0)
			close(link_fd);
		goto cleanup;
	}
	ASSERT_HAS_SUBSTR(log_buf, "is not function entry", "link_create_return_log");

	/* return probe, the skip flag is only for addresses refused by kprobes */
	link_fd = inline_link_create(bpf_program__fd(skel->progs.test_kprobe_inline),
				     BPF_TRACE_KPROBE_MULTI, inner, NULL, cnt,
				     BPF_F_KPROBE_MULTI_RETURN | BPF_F_KPROBE_MULTI_SKIP,
				     NULL, 0);
	if (!ASSERT_EQ(link_fd, -ENOENT, "link_create_return_skip")) {
		if (link_fd >= 0)
			close(link_fd);
		goto cleanup;
	}

	/* session */
	link_fd = inline_link_create(bpf_program__fd(skel->progs.test_session_inline),
				     BPF_TRACE_KPROBE_SESSION, inner, NULL, cnt,
				     0, log_buf, sizeof(log_buf));
	if (!ASSERT_EQ(link_fd, -ENOENT, "link_create_session")) {
		if (link_fd >= 0)
			close(link_fd);
		goto cleanup;
	}
	ASSERT_HAS_SUBSTR(log_buf, "is not function entry", "link_create_session_log");

	/* bogus address */
	link_fd = inline_link_create(bpf_program__fd(skel->progs.test_kprobe_inline),
				     BPF_TRACE_KPROBE_MULTI, &bogus, NULL, 1,
				     0, log_buf, sizeof(log_buf));
	if (!ASSERT_EQ(link_fd, -ENOENT, "link_create_bogus")) {
		if (link_fd >= 0)
			close(link_fd);
		goto cleanup;
	}
	ASSERT_HAS_SUBSTR(log_buf, "Failed to attach kprobe to", "link_create_bogus_log");

	/* bogus address, there's nothing left to attach with the skip flag */
	link_fd = inline_link_create(bpf_program__fd(skel->progs.test_kprobe_inline),
				     BPF_TRACE_KPROBE_MULTI, &bogus, NULL, 1,
				     BPF_F_KPROBE_MULTI_SKIP, log_buf, sizeof(log_buf));
	if (!ASSERT_EQ(link_fd, -ENOENT, "link_create_bogus_skip")) {
		if (link_fd >= 0)
			close(link_fd);
		goto cleanup;
	}
	ASSERT_HAS_SUBSTR(log_buf, "All addresses were skipped", "link_create_bogus_skip_log");

cleanup:
	kprobe_multi_inline__destroy(skel);
}

/* Attach inlined instances resolved by libbpf from the function name. */
static void test_inline_pattern(void)
{
	LIBBPF_OPTS(bpf_kprobe_multi_opts, opts, .inlined = true);
	struct kprobe_multi_inline *skel = NULL;
	unsigned long inner[INLINE_MAX];
	int inner_cnt;

	inner_cnt = get_inline_sites("bpf_kprobe_multi_inline_inner", inner, INLINE_MAX);
	if (inner_cnt == -ENOENT) {
		test__skip();
		return;
	}
	if (!ASSERT_EQ(inner_cnt, 2, "inner_cnt"))
		return;

	skel = kprobe_multi_inline__open_and_load();
	if (!ASSERT_OK_PTR(skel, "kprobe_multi_inline__open_and_load"))
		return;

	skel->bss->pid = getpid();

	/* The function has only inlined instances, there's no entry to attach. */
	skel->links.test_kprobe_inline =
		bpf_program__attach_kprobe_multi_opts(skel->progs.test_kprobe_inline,
						      "bpf_kprobe_multi_inline_inner", &opts);
	if (!ASSERT_OK_PTR(skel->links.test_kprobe_inline, "attach_kprobe_multi_opts"))
		goto cleanup;

	ASSERT_EQ(inline_link_count(bpf_link__fd(skel->links.test_kprobe_inline)),
		  inner_cnt, "link_count");

	inline_trigger(skel);

	ASSERT_EQ(skel->bss->hits_cnt, inner_cnt, "hits_cnt");
	inline_check_sites(skel, inner, NULL, inner_cnt);

cleanup:
	kprobe_multi_inline__destroy(skel);
}

/*
 * Attach functions and their inlined instances resolved by libbpf from
 * the wildcard pattern, it matches also instances that kprobes refuse.
 */
static void test_inline_wildcard(void)
{
	LIBBPF_OPTS(bpf_kprobe_multi_opts, opts, .inlined = true);
	unsigned long inner[INLINE_MAX], outer[INLINE_MAX];
	unsigned long partial[INLINE_MAX], nosites[INLINE_MAX];
	struct kprobe_multi_inline *skel = NULL;
	int inner_cnt, outer_cnt, partial_cnt, nocnt, cnt, i;
	const char *pattern = "bpf_kprobe_multi_inline_*";
	struct bpf_link *link;

	inner_cnt = get_inline_sites("bpf_kprobe_multi_inline_inner", inner, INLINE_MAX);
	outer_cnt = get_inline_sites("bpf_kprobe_multi_inline_outer", outer, INLINE_MAX);
	partial_cnt = get_inline_sites("bpf_kprobe_multi_inline_partial", partial, INLINE_MAX);
	nocnt = get_inline_sites("bpf_kprobe_multi_inline_nokprobe", nosites, INLINE_MAX);
	if (inner_cnt == -ENOENT || outer_cnt == -ENOENT ||
	    partial_cnt == -ENOENT || nocnt == -ENOENT) {
		test__skip();
		return;
	}
	if (!ASSERT_EQ(inner_cnt, 2, "inner_cnt") || !ASSERT_EQ(outer_cnt, 1, "outer_cnt") ||
	    !ASSERT_EQ(partial_cnt, 2, "partial_cnt") || !ASSERT_EQ(nocnt, 1, "nocnt"))
		return;

	skel = kprobe_multi_inline__open_and_load();
	if (!ASSERT_OK_PTR(skel, "kprobe_multi_inline__open_and_load"))
		return;

	skel->bss->pid = getpid();

	/* It's all or none without the skip option. */
	link = bpf_program__attach_kprobe_multi_opts(skel->progs.test_kprobe_inline,
						     pattern, &opts);
	if (!ASSERT_ERR_PTR(link, "attach_noskip")) {
		bpf_link__destroy(link);
		goto cleanup;
	}

	opts.skip = true;
	skel->links.test_kprobe_inline =
		bpf_program__attach_kprobe_multi_opts(skel->progs.test_kprobe_inline,
						      pattern, &opts);
	if (!ASSERT_OK_PTR(skel->links.test_kprobe_inline, "attach_skip"))
		goto cleanup;

	/*
	 * The entries of 4 test functions plus their inlined instances
	 * without the 2 in bpf_kprobe_multi_inline_test4 function.
	 */
	cnt = 4 + inner_cnt + outer_cnt + partial_cnt + nocnt - 2;
	ASSERT_EQ(inline_link_count(bpf_link__fd(skel->links.test_kprobe_inline)),
		  cnt, "link_count");

	inline_trigger(skel);

	ASSERT_EQ(skel->bss->hits_cnt, cnt, "hits_cnt");

	/*
	 * The outer function starts with the inlined inner one, so they have
	 * instance at the same address and there are two hits for it.
	 */
	ASSERT_EQ(inline_hits(skel, outer[0], 0), 2, "shared_site_hit");
	for (i = 0; i < inner_cnt; i++) {
		ASSERT_EQ(inline_hits(skel, inner[i], 0), inner[i] == outer[0] ? 2 : 1,
			  "inline_site_hit");
	}
	ASSERT_EQ(inline_hits(skel, nosites[0], 0), 0, "nokprobe_site_hit");

cleanup:
	kprobe_multi_inline__destroy(skel);
}

/*
 * Attach functions provided in syms array together with their inlined
 * instances resolved by libbpf, the instances get cookie of their symbol.
 */
static void test_inline_syms(void)
{
	const char *syms[] = {
		"bpf_fentry_test1",
		"bpf_kprobe_multi_inline_inner",
		"bpf_kprobe_multi_inline_outer",
	};
	/* There's no such function, so nothing to attach for it. */
	const char *syms_fail[] = {
		"bpf_fentry_test1",
		"bpf_kprobe_multi_inline_missing",
	};
	__u64 cookies[] = { 1, 2, 3 };
	LIBBPF_OPTS(bpf_kprobe_multi_opts, opts, .inlined = true);
	unsigned long inner[INLINE_MAX], outer[INLINE_MAX], entry;
	struct kprobe_multi_inline *skel = NULL;
	int inner_cnt, outer_cnt, i, err;
	struct bpf_link *link;

	inner_cnt = get_inline_sites("bpf_kprobe_multi_inline_inner", inner, INLINE_MAX);
	outer_cnt = get_inline_sites("bpf_kprobe_multi_inline_outer", outer, INLINE_MAX);
	if (inner_cnt == -ENOENT || outer_cnt == -ENOENT) {
		test__skip();
		return;
	}

	/* inner is inlined in both callers, outer just in the first one */
	if (!ASSERT_EQ(inner_cnt, 2, "inner_cnt") || !ASSERT_EQ(outer_cnt, 1, "outer_cnt"))
		return;

	entry = ksym_get_addr("bpf_fentry_test1");
	if (!ASSERT_NEQ(entry, 0, "bpf_fentry_test1_addr"))
		return;

	skel = kprobe_multi_inline__open_and_load();
	if (!ASSERT_OK_PTR(skel, "kprobe_multi_inline__open_and_load"))
		return;

	skel->bss->pid = getpid();

	opts.syms = syms;
	opts.cookies = cookies;
	opts.cnt = ARRAY_SIZE(syms);

	skel->links.test_kprobe_inline =
		bpf_program__attach_kprobe_multi_opts(skel->progs.test_kprobe_inline, NULL, &opts);
	if (!ASSERT_OK_PTR(skel->links.test_kprobe_inline, "attach_kprobe_multi_opts"))
		goto cleanup;

	/* The function entry and the inlined instances of the other two. */
	ASSERT_EQ(inline_link_count(bpf_link__fd(skel->links.test_kprobe_inline)),
		  1 + inner_cnt + outer_cnt, "link_count");

	inline_trigger(skel);

	ASSERT_EQ(skel->bss->hits_cnt, 1 + inner_cnt + outer_cnt, "hits_cnt");
	ASSERT_EQ(inline_hits(skel, entry, cookies[0]), 1, "entry_hit");
	/* Each inlined instance is hit once with cookie of its symbol. */
	for (i = 0; i < inner_cnt; i++)
		ASSERT_EQ(inline_hits(skel, inner[i], cookies[1]), 1, "inner_hit");
	for (i = 0; i < outer_cnt; i++)
		ASSERT_EQ(inline_hits(skel, outer[i], cookies[2]), 1, "outer_hit");

	kprobe_multi_inline__detach(skel);

	/* The attach fails if there's nothing to attach for the symbol. */
	opts.syms = syms_fail;
	opts.cnt = ARRAY_SIZE(syms_fail);

	link = bpf_program__attach_kprobe_multi_opts(skel->progs.test_kprobe_inline, NULL, &opts);
	err = -errno;
	if (!ASSERT_ERR_PTR(link, "attach_missing"))
		bpf_link__destroy(link);
	else
		ASSERT_EQ(err, -ENOENT, "attach_missing_err");

cleanup:
	kprobe_multi_inline__destroy(skel);
}

/* The inlined option is allowed only for pattern or syms and entry probe. */
static void test_inline_opts_fails(void)
{
	struct kprobe_multi_inline *skel = NULL;
	const char *pattern = "bpf_kprobe_multi_inline_inner";
	const char *syms[] = { pattern };
	unsigned long addr = 1;
	struct bpf_link *link;
	int i, err;
	struct {
		const char *name;
		const char *pattern;
		struct bpf_kprobe_multi_opts opts;
	} tests[] = {
		{ "retprobe", pattern, { .inlined = true, .retprobe = true } },
		{ "session", pattern, { .inlined = true, .session = true } },
		{ "unique_match", pattern, { .inlined = true, .unique_match = true } },
		{ "addrs", NULL, { .inlined = true, .addrs = &addr, .cnt = 1 } },
		{ "syms_retprobe", NULL,
		  { .inlined = true, .syms = syms, .cnt = 1, .retprobe = true } },
		{ "syms_session", NULL,
		  { .inlined = true, .syms = syms, .cnt = 1, .session = true } },
	};

	skel = kprobe_multi_inline__open_and_load();
	if (!ASSERT_OK_PTR(skel, "kprobe_multi_inline__open_and_load"))
		return;

	for (i = 0; i < ARRAY_SIZE(tests); i++) {
		tests[i].opts.sz = sizeof(tests[i].opts);
		link = bpf_program__attach_kprobe_multi_opts(skel->progs.test_kprobe_inline,
							     tests[i].pattern, &tests[i].opts);
		err = -errno;
		if (!ASSERT_ERR_PTR(link, tests[i].name))
			bpf_link__destroy(link);
		else
			ASSERT_EQ(err, -EINVAL, tests[i].name);
	}

	kprobe_multi_inline__destroy(skel);
}

static int inline_addr_cmp(const void *p1, const void *p2)
{
	unsigned long a1 = *(const unsigned long *)p1, a2 = *(const unsigned long *)p2;

	return a1 < a2 ? -1 : a1 > a2;
}

/*
 * Returns true if @addr is in function that has ftrace location in sorted
 * @faddrs array, which has addresses of functions that are safe to trace
 * (bpf_get_addrs).
 */
static bool inline_site_in_safe_func(unsigned long addr, unsigned long *faddrs, size_t fcnt)
{
	struct ksym *sym = ksym_search(addr);
	size_t start = 0, end = fcnt, mid;

	if (!sym)
		return false;

	/* Find the last ftrace location that's not above @addr. */
	while (start < end) {
		mid = start + (end - start) / 2;
		if (faddrs[mid] <= addr)
			start = mid + 1;
		else
			end = mid;
	}
	return start && faddrs[start - 1] >= sym->addr;
}

static size_t inline_name_hash(long key, void *ctx __maybe_unused)
{
	return str_hash((const char *)key);
}

static bool inline_name_equal(long key1, long key2, void *ctx __maybe_unused)
{
	return !strcmp((const char *)key1, (const char *)key2);
}

/*
 * Attach all attachable functions in kernel together with their inlined
 * instances, skip the instances that kprobes refuse.
 *
 * The inlined instance is used only if it's instance of attachable
 * function (it has also the out-of-line version that is safe to trace)
 * and it is inlined in function that is safe to trace.
 */
static void test_kprobe_multi_bench_attach_inline(void)
{
	long attach_start_ns, attach_end_ns, detach_start_ns, detach_end_ns;
	struct kprobe_multi_empty *skel = NULL;
	unsigned long *addrs = NULL, *faddrs = NULL, *sites, base, addr;
	const struct btf_type *t, *ft;
	struct ksyms *ksyms = NULL;
	struct hashmap *map = NULL;
	struct btf_loc *l;
	int id, i, n, cnt = 0, icnt = 0, link_fd, attached, err;
	const char *name;
	size_t fcnt = 0;

	if (!inline_attach_supported()) {
		test__skip();
		return;
	}

	err = bpf_get_addrs(&faddrs, &fcnt, true);
	if (err == -ENOENT) {
		test__skip();
		return;
	}
	if (!ASSERT_OK(err, "bpf_get_addrs"))
		return;
	qsort(faddrs, fcnt, sizeof(*faddrs), inline_addr_cmp);

	/* Names of attachable functions. */
	if (!ASSERT_OK(bpf_get_ksyms(&ksyms, true), "bpf_get_ksyms"))
		goto cleanup;

	map = hashmap__new(inline_name_hash, inline_name_equal, NULL);
	if (!ASSERT_OK_PTR(map, "hashmap__new")) {
		map = NULL;
		goto cleanup;
	}
	for (i = 0; i < ksyms->filtered_cnt; i++) {
		err = hashmap__add(map, ksyms->filtered_syms[i], 0);
		if (!ASSERT_OK(err, "hashmap__add"))
			goto cleanup;
	}

	if (!ASSERT_OK(load_kallsyms(), "load_kallsyms"))
		goto cleanup;

	err = load_vmlinux_inline_btf();
	if (err) {
		if (err == -ENOENT)
			test__skip();
		goto cleanup;
	}

	id = btf__find_by_name_kind(vmlinux_inline_btf, "inline.text", BTF_KIND_LOCSEC);
	if (!ASSERT_GT(id, 0, "inline_text_locsec"))
		goto cleanup;

	/* LOCSEC offsets are relative to the .text section base. */
	base = ksym_get_addr("_stext");
	if (!ASSERT_NEQ(base, 0, "stext_addr"))
		goto cleanup;
	t = btf__type_by_id(vmlinux_inline_btf, id);
	n = btf_vlen(t);

	/* Functions first, their inlined instances follow. */
	addrs = calloc(fcnt + n, sizeof(*addrs));
	if (!ASSERT_OK_PTR(addrs, "calloc"))
		goto cleanup;

	memcpy(addrs, faddrs, fcnt * sizeof(*addrs));
	sites = addrs + fcnt;

	for (i = 0, l = btf_locsec_locs(t); i < n; i++, l++) {
		addr = base + l->offset;
		ft = btf__type_by_id(vmlinux_inline_btf, l->func);
		if (!ft)
			continue;
		name = btf__name_by_offset(vmlinux_inline_btf, ft->name_off);
		if (!hashmap__find(map, name, NULL))
			continue;
		if (!inline_site_in_safe_func(addr, faddrs, fcnt))
			continue;
		sites[icnt++] = addr;
	}

	if (!ASSERT_GT(icnt, 0, "inline_sites_cnt"))
		goto cleanup;

	/* Instances of two functions can share the address. */
	qsort(sites, icnt, sizeof(*sites), inline_addr_cmp);
	for (i = 1, id = 1; i < icnt; i++) {
		if (sites[i] != sites[i - 1])
			sites[id++] = sites[i];
	}
	icnt = id;
	cnt = fcnt + icnt;

	skel = kprobe_multi_empty__open_and_load();
	if (!ASSERT_OK_PTR(skel, "kprobe_multi_empty__open_and_load"))
		goto cleanup;

	attach_start_ns = get_time_ns();
	link_fd = inline_link_create(bpf_program__fd(skel->progs.test_kprobe_empty),
				     BPF_TRACE_KPROBE_MULTI, addrs, NULL, cnt,
				     BPF_F_KPROBE_MULTI_SKIP, NULL, 0);
	attach_end_ns = get_time_ns();

	if (!ASSERT_GE(link_fd, 0, "link_create"))
		goto cleanup;

	attached = inline_link_count(link_fd);

	detach_start_ns = get_time_ns();
	close(link_fd);
	detach_end_ns = get_time_ns();

	printf("%s: found %zu functions, %d inlined instances (out of %d)\n",
	       __func__, fcnt, icnt, n);
	printf("%s: attached %d, skipped %d\n", __func__, attached, cnt - attached);
	printf("%s: attached in %7.3lfs\n", __func__,
	       (attach_end_ns - attach_start_ns) / 1000000000.0);
	printf("%s: detached in %7.3lfs\n", __func__,
	       (detach_end_ns - detach_start_ns) / 1000000000.0);

cleanup:
	kprobe_multi_empty__destroy(skel);
	free(addrs);
	free(faddrs);
	hashmap__free(map);
	free_kallsyms_local(ksyms);
	free_inline_btf();
}

void serial_test_kprobe_multi_bench_attach(void)
{
	if (test__start_subtest("kernel"))
		test_kprobe_multi_bench_attach(true);
	if (test__start_subtest("modules"))
		test_kprobe_multi_bench_attach(false);
	if (test__start_subtest("kernel"))
		test_kprobe_multi_bench_attach_addr(true);
	if (test__start_subtest("modules"))
		test_kprobe_multi_bench_attach_addr(false);
	if (test__start_subtest("inline"))
		test_kprobe_multi_bench_attach_inline();
}

static void test_inline_subtests(void)
{
	if (!inline_attach_supported())
		return;

	if (test__start_subtest("inline_attach"))
		test_inline_attach();
	if (test__start_subtest("inline_mixed"))
		test_inline_mixed();
	if (test__start_subtest("inline_skip"))
		test_inline_skip();
	if (test__start_subtest("inline_module"))
		test_inline_module();
	if (test__start_subtest("inline_fails"))
		test_inline_fails();
	if (test__start_subtest("inline_pattern"))
		test_inline_pattern();
	if (test__start_subtest("inline_wildcard"))
		test_inline_wildcard();
	if (test__start_subtest("inline_syms"))
		test_inline_syms();
	if (test__start_subtest("inline_opts_fails"))
		test_inline_opts_fails();

	free_inline_btf();
}

void test_kprobe_multi_test(void)
{
	if (!ASSERT_OK(load_kallsyms(), "load_kallsyms"))
		return;

	if (test__start_subtest("skel_api"))
		test_skel_api();
	if (test__start_subtest("link_api_addrs"))
		test_link_api_syms();
	if (test__start_subtest("link_api_syms"))
		test_link_api_addrs();
	if (test__start_subtest("attach_api_pattern"))
		test_attach_api_pattern();
	if (test__start_subtest("attach_api_addrs"))
		test_attach_api_addrs();
	if (test__start_subtest("attach_api_syms"))
		test_attach_api_syms();
	if (test__start_subtest("attach_api_fails"))
		test_attach_api_fails();
	if (test__start_subtest("attach_override"))
		test_attach_override();
	if (test__start_subtest("override"))
		test_override();
	if (test__start_subtest("session"))
		test_session_skel_api();
	if (test__start_subtest("session_cookie"))
		test_session_cookie_skel_api();
	if (test__start_subtest("unique_match"))
		test_unique_match();
	if (test__start_subtest("attach_write_ctx"))
		test_attach_write_ctx();
	if (test__start_subtest("dup_sym"))
		test_attach_probe_dup_sym();
	test_inline_subtests();
	RUN_TESTS(kprobe_multi_verifier);
}
