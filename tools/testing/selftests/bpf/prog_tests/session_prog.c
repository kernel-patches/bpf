// SPDX-License-Identifier: GPL-2.0
#include <test_progs.h>
#include "bpf/libbpf_internal.h"
#include "session_prog.skel.h"
#include "session_prog_manual.skel.h"
#include "session_prog_mismatch.skel.h"
#include "session_prog_bad_tag.skel.h"

/* test_run calls bpf_fentry_test2(2, 3), which returns 5 */
#define CHECK_SESSION_COUNTERS(bss)						\
	do {									\
		ASSERT_EQ((bss)->entry_cnt, 1, "entry_cnt");			\
		ASSERT_EQ((bss)->exit_cnt, 1, "exit_cnt");			\
		ASSERT_EQ((bss)->entry_a, 2, "entry_a");			\
		ASSERT_EQ((bss)->entry_b, 3, "entry_b");			\
		ASSERT_EQ((bss)->exit_ret, 5, "exit_ret");			\
		ASSERT_EQ((bss)->exit_cookie, 5, "exit_cookie");		\
	} while (0)

static int run_trigger(struct bpf_program *trigger)
{
	LIBBPF_OPTS(bpf_test_run_opts, topts);
	int err;

	err = bpf_prog_test_run_opts(bpf_program__fd(trigger), &topts);
	if (!ASSERT_OK(err, "test_run") || !ASSERT_EQ(topts.retval, 0, "test_run retval"))
		return -EINVAL;
	return 0;
}

/* make libbpf see a kernel with every feature but fsession */
static int fake_no_fsession(struct bpf_object *obj)
{
	struct kern_feature_cache *cache;

	cache = calloc(1, sizeof(*cache));
	if (!ASSERT_OK_PTR(cache, "alloc_feat_cache"))
		return -ENOMEM;
	for (int i = 0; i < __FEAT_CNT; i++)
		cache->res[i] = FEAT_SUPPORTED;
	cache->res[FEAT_FSESSION] = FEAT_MISSING;
	/* freed when the object is closed */
	bpf_object_set_feat_cache(obj, cache);
	return 0;
}

static void check_session_result(struct session_prog *skel)
{
	int err;

	skel->bss->pid = getpid();

	err = session_prog__attach(skel);
	if (!ASSERT_OK(err, "session_prog__attach"))
		return;

	if (run_trigger(skel->progs.trigger))
		return;

	CHECK_SESSION_COUNTERS(skel->bss);
}

static void test_session_prog_auto(void)
{
	struct session_prog *skel;
	bool fsession, ksession;
	int err;

	skel = session_prog__open();
	if (!ASSERT_OK_PTR(skel, "session_prog__open"))
		return;

	err = session_prog__load(skel);
	if (err == -EOPNOTSUPP) {
		test__skip();
		goto cleanup;
	}
	if (!ASSERT_OK(err, "session_prog__load"))
		goto cleanup;

	fsession = bpf_program__load_strategy(skel->progs.test2___fsession) ==
		   BPF_PROG_LOAD_STRATEGY_AUTO;
	ksession = bpf_program__load_strategy(skel->progs.test2___ksession) ==
		   BPF_PROG_LOAD_STRATEGY_AUTO;
	if (!ASSERT_NEQ(fsession, ksession, "exactly one of the pair is loaded"))
		goto cleanup;
	ASSERT_EQ(fsession, kernel_supports(skel->obj, FEAT_FSESSION), "fsession when supported");

	check_session_result(skel);
cleanup:
	session_prog__destroy(skel);
}

static void test_session_prog_ksession_fallback(void)
{
	struct session_prog *skel;
	int err;

	skel = session_prog__open();
	if (!ASSERT_OK_PTR(skel, "session_prog__open"))
		return;

	if (!kernel_supports(skel->obj, FEAT_KPROBE_SESSION)) {
		test__skip();
		goto cleanup;
	}

	if (fake_no_fsession(skel->obj))
		goto cleanup;

	err = session_prog__load(skel);
	if (!ASSERT_OK(err, "session_prog__load"))
		goto cleanup;

	ASSERT_EQ(bpf_program__load_strategy(skel->progs.test2___fsession),
		  BPF_PROG_LOAD_STRATEGY_DISABLED, "fsession disabled");
	ASSERT_EQ(bpf_program__load_strategy(skel->progs.test2___ksession),
		  BPF_PROG_LOAD_STRATEGY_AUTO, "ksession loaded");

	check_session_result(skel);
cleanup:
	session_prog__destroy(skel);
}

/* disabling one program of the pair chooses the other one */
static void test_session_prog_user_choice(void)
{
	struct session_prog *skel;
	int err;

	skel = session_prog__open();
	if (!ASSERT_OK_PTR(skel, "session_prog__open"))
		return;

	if (!kernel_supports(skel->obj, FEAT_KPROBE_SESSION)) {
		test__skip();
		goto cleanup;
	}

	err = bpf_program__set_autoload(skel->progs.test2___fsession, false);
	if (!ASSERT_OK(err, "disable fsession"))
		goto cleanup;

	err = session_prog__load(skel);
	if (!ASSERT_OK(err, "session_prog__load"))
		goto cleanup;

	ASSERT_EQ(bpf_program__load_strategy(skel->progs.test2___fsession),
		  BPF_PROG_LOAD_STRATEGY_DISABLED, "fsession stays disabled");
	ASSERT_EQ(bpf_program__load_strategy(skel->progs.test2___ksession),
		  BPF_PROG_LOAD_STRATEGY_AUTO, "ksession stays loaded");

	check_session_result(skel);
cleanup:
	session_prog__destroy(skel);
}

/* both programs disabled, or with different load strategies, is an error */
static void test_session_prog_bad_strategy(enum bpf_prog_load_strategy fstrategy,
					   enum bpf_prog_load_strategy kstrategy)
{
	struct session_prog *skel;
	int err;

	skel = session_prog__open();
	if (!ASSERT_OK_PTR(skel, "session_prog__open"))
		return;

	err = bpf_program__set_load_strategy(skel->progs.test2___fsession, fstrategy);
	err = err ?: bpf_program__set_load_strategy(skel->progs.test2___ksession, kstrategy);
	if (!ASSERT_OK(err, "set_load_strategy"))
		goto cleanup;

	ASSERT_EQ(bpf_object__prepare(skel->obj), -EINVAL, "bpf_object__prepare");
cleanup:
	session_prog__destroy(skel);
}

/*
 * BPF_SESSION_MANUAL_PROG(): the program that libbpf keeps stays MANUAL, isn't
 * loaded by the object load, and is loaded and attached by the user.
 */
static void test_session_prog_manual(bool fallback)
{
	struct bpf_program *keep, *drop;
	struct session_prog_manual *skel;
	struct bpf_link *link = NULL;
	int err;

	skel = session_prog_manual__open();
	if (!ASSERT_OK_PTR(skel, "session_prog_manual__open"))
		return;

	if (fallback) {
		if (!kernel_supports(skel->obj, FEAT_KPROBE_SESSION)) {
			test__skip();
			goto cleanup;
		}
		if (fake_no_fsession(skel->obj))
			goto cleanup;
	}

	err = session_prog_manual__load(skel);
	if (err == -EOPNOTSUPP) {
		test__skip();
		goto cleanup;
	}
	if (!ASSERT_OK(err, "session_prog_manual__load"))
		goto cleanup;

	keep = skel->progs.test2___fsession;
	drop = skel->progs.test2___ksession;
	if (bpf_program__load_strategy(keep) == BPF_PROG_LOAD_STRATEGY_DISABLED) {
		keep = skel->progs.test2___ksession;
		drop = skel->progs.test2___fsession;
	}
	ASSERT_EQ(bpf_program__load_strategy(keep), BPF_PROG_LOAD_STRATEGY_MANUAL, "kept is manual");
	ASSERT_EQ(bpf_program__load_strategy(drop), BPF_PROG_LOAD_STRATEGY_DISABLED, "other disabled");
	if (fallback)
		ASSERT_EQ(keep, skel->progs.test2___ksession, "ksession kept");
	else
		ASSERT_EQ(keep == skel->progs.test2___fsession,
			  kernel_supports(skel->obj, FEAT_FSESSION), "fsession when supported");

	/* the object load doesn't load MANUAL programs */
	if (!ASSERT_LT(bpf_program__fd(keep), 0, "not loaded by object load"))
		goto cleanup;

	if (!ASSERT_OK(bpf_program__load(keep), "bpf_program__load"))
		goto cleanup;
	ASSERT_ERR(bpf_program__load(drop), "load disabled program");

	skel->bss->pid = getpid();
	link = bpf_program__attach(keep);
	if (!ASSERT_OK_PTR(link, "bpf_program__attach"))
		goto cleanup;

	if (run_trigger(skel->progs.trigger))
		goto cleanup;

	CHECK_SESSION_COUNTERS(skel->bss);
cleanup:
	bpf_link__destroy(link);
	session_prog_manual__destroy(skel);
}

/* disabling one program of a MANUAL pair keeps the other one MANUAL */
static void test_session_prog_manual_user_choice(void)
{
	struct session_prog_manual *skel;
	int err;

	skel = session_prog_manual__open();
	if (!ASSERT_OK_PTR(skel, "session_prog_manual__open"))
		return;

	err = bpf_program__set_autoload(skel->progs.test2___ksession, false);
	if (!ASSERT_OK(err, "disable ksession"))
		goto cleanup;

	if (!ASSERT_OK(bpf_object__prepare(skel->obj), "bpf_object__prepare"))
		goto cleanup;

	ASSERT_EQ(bpf_program__load_strategy(skel->progs.test2___fsession),
		  BPF_PROG_LOAD_STRATEGY_MANUAL, "fsession stays manual");
	ASSERT_EQ(bpf_program__load_strategy(skel->progs.test2___ksession),
		  BPF_PROG_LOAD_STRATEGY_DISABLED, "ksession stays disabled");
cleanup:
	session_prog_manual__destroy(skel);
}

static void test_session_prog_no_tag(void)
{
	struct session_prog_mismatch *skel;

	skel = session_prog_mismatch__open();
	if (!ASSERT_OK_PTR(skel, "session_prog_mismatch__open"))
		return;

	/* prepare runs the pairing, without loading the programs */
	if (!ASSERT_OK(bpf_object__prepare(skel->obj), "bpf_object__prepare"))
		goto cleanup;

	ASSERT_EQ(bpf_program__load_strategy(skel->progs.test3___fsession),
		  BPF_PROG_LOAD_STRATEGY_AUTO, "fsession not paired");
	ASSERT_EQ(bpf_program__load_strategy(skel->progs.test3___ksession),
		  BPF_PROG_LOAD_STRATEGY_AUTO, "ksession not paired");
cleanup:
	session_prog_mismatch__destroy(skel);
}

static void test_session_prog_hook_mismatch(void)
{
	struct session_prog_bad_tag *skel;

	skel = session_prog_bad_tag__open();
	if (!ASSERT_OK_PTR(skel, "session_prog_bad_tag__open"))
		return;

	ASSERT_EQ(bpf_object__prepare(skel->obj), -EINVAL, "bpf_object__prepare");
	session_prog_bad_tag__destroy(skel);
}

void test_session_prog(void)
{
	if (test__start_subtest("auto"))
		test_session_prog_auto();
	if (test__start_subtest("ksession_fallback"))
		test_session_prog_ksession_fallback();
	if (test__start_subtest("user_choice"))
		test_session_prog_user_choice();
	if (test__start_subtest("mixed_manual"))
		test_session_prog_bad_strategy(BPF_PROG_LOAD_STRATEGY_AUTO,
					       BPF_PROG_LOAD_STRATEGY_MANUAL);
	if (test__start_subtest("both_disabled"))
		test_session_prog_bad_strategy(BPF_PROG_LOAD_STRATEGY_DISABLED,
					       BPF_PROG_LOAD_STRATEGY_DISABLED);
	if (test__start_subtest("manual"))
		test_session_prog_manual(false);
	if (test__start_subtest("manual_fallback"))
		test_session_prog_manual(true);
	if (test__start_subtest("manual_user_choice"))
		test_session_prog_manual_user_choice();
	if (test__start_subtest("no_tag"))
		test_session_prog_no_tag();
	if (test__start_subtest("hook_mismatch"))
		test_session_prog_hook_mismatch();
}
