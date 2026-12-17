// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */
#include <test_progs.h>
#include "arena_kfunc_trace.skel.h"
#include "arena_kfunc_trace_fexit.skel.h"

/*
 * Attach @tracers, let @prog call a kfunc that faults at a page of the arena that
 * nothing touched before, and check that the program is cancelled when the kfunc
 * returns through the tracers.
 */
static void run_traced(struct arena_kfunc_trace *skel, struct bpf_program *prog,
		       struct bpf_program **tracers, int page)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts);
	struct bpf_link *links[4] = {};
	int i, n, err;

	for (n = 0; n < ARRAY_SIZE(links) && tracers[n]; n++) {
		links[n] = bpf_program__attach(tracers[n]);
		if (!ASSERT_OK_PTR(links[n], "attach"))
			goto out;
	}
	skel->bss->page = page;
	skel->bss->traced = 0;
	err = bpf_prog_test_run_opts(bpf_program__fd(prog), &opts);
	ASSERT_OK(err, "run");
	ASSERT_EQ(opts.retval, -ECANCELED, "cancelled");
	ASSERT_EQ(skel->bss->traced, n, "traced");
out:
	for (i = 0; i < ARRAY_SIZE(links); i++)
		bpf_link__destroy(links[i]);
}

/*
 * The kfunc keeps the address, and an fexit program without an arena faults on
 * it after the kfunc returned. That is not code that the program called with
 * the address, so the program is not cancelled.
 */
static void run_kept_address(struct arena_kfunc_trace *skel, int page)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts);
	struct arena_kfunc_trace_fexit *fx;
	int err;

	fx = arena_kfunc_trace_fexit__open_and_load();
	if (!ASSERT_OK_PTR(fx, "open_and_load"))
		return;
	if (!ASSERT_OK(arena_kfunc_trace_fexit__attach(fx), "attach"))
		goto out;
	skel->bss->page = page;
	err = bpf_prog_test_run_opts(bpf_program__fd(skel->progs.stash_unpopulated), &opts);
	ASSERT_OK(err, "run");
	ASSERT_EQ(opts.retval, 0, "not cancelled");
	ASSERT_EQ(fx->bss->traced, 1, "traced");
out:
	arena_kfunc_trace_fexit__destroy(fx);
}

void serial_test_arena_kfunc_trace(void)
{
#if defined(__x86_64__) || defined(__aarch64__)
	struct arena_kfunc_trace *skel;
	int i;

	skel = arena_kfunc_trace__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		return;
	{
		struct bpf_program *prog = skel->progs.touch_unpopulated;
		struct bpf_program *nested = skel->progs.touch_unpopulated_nested;
		struct bpf_program *tail = skel->progs.touch_unpopulated_tail;
		struct bpf_program *kr = skel->progs.kretprobe_tail;
		struct bpf_program *kr_callee = skel->progs.kretprobe_tail_callee;
		struct bpf_program *multi = skel->progs.kretprobe_multi_tail;
		struct bpf_program *multi_callee = skel->progs.kretprobe_multi_tail_callee;
		struct {
			const char *name;
			struct bpf_program *prog;
			struct bpf_program *tracers[4];
		} cases[] = {
			{ "fexit", prog, { skel->progs.fexit } },
			{ "kretprobe", prog, { skel->progs.kretprobe } },
			/* the function graph tracer */
			{ "kretprobe_multi", prog, { skel->progs.kretprobe_multi } },
			/* the second one takes the trampoline of the first */
			{ "kretprobe_and_multi", prog,
			  { skel->progs.kretprobe, skel->progs.kretprobe_multi } },
			/*
			 * The kfunc jumps to a function that returns in its place.
			 * A tracer of each function saves what the previous one put
			 * in the same return address slot.
			 */
			{ "tail_kretprobe_and_multi", tail, { kr, kr_callee, multi, multi_callee } },
			{ "tail_multi_and_kretprobe", tail, { multi, multi_callee, kr, kr_callee } },
			{ "tail_fexit", tail, { kr, multi, skel->progs.fexit_tail_callee } },
			/* a trampoline on a function that the kfunc calls */
			{ "callee_fexit", nested, { skel->progs.fexit_callee } },
			{ "callee_and_kfunc_fexit", nested,
			  { skel->progs.fexit_callee, skel->progs.fexit_nested } },
		};

		for (i = 0; i < ARRAY_SIZE(cases); i++)
			if (test__start_subtest(cases[i].name))
				run_traced(skel, cases[i].prog, cases[i].tracers, i + 1);
	}
	if (test__start_subtest("fexit_faults_on_kept_address"))
		run_kept_address(skel, i + 1);
	arena_kfunc_trace__destroy(skel);
#else
	test__skip();
#endif
}
