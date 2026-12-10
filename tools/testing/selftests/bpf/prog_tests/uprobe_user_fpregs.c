// SPDX-License-Identifier: GPL-2.0
#include <test_progs.h>
#include "uprobe_user_fpregs.skel.h"

/* __weak stops inlining and constant propagation into the arguments. */
__weak double user_fpregs_trigger_fp8(double a, double b, double c, double d,
				      double e, double f, double g, double h)
{
	return a + b + c + d + e + f + g + h;
}

__weak void user_fpregs_trigger_wq(void)
{
	asm volatile ("");
}

static void subtest_uprobe(struct uprobe_user_fpregs *skel)
{
#if defined(__x86_64__) || defined(__aarch64__)
	static const double in[8] = { 1, 2, 4, 8, 16, 32, 64, 128 };
	size_t size = sizeof(skel->bss->fpregs);
	double sum;
	int i;

	memset(skel->bss->fpregs, 0xff, size);
	sum = user_fpregs_trigger_fp8(in[0], in[1], in[2], in[3],
				      in[4], in[5], in[6], in[7]);
	if (!ASSERT_EQ(skel->bss->entry_rc, size - 16, "entry_rc"))
		return;
	/* Each argument is in the low half of its 16-byte register. */
	for (i = 0; i < ARRAY_SIZE(in); i++)
		ASSERT_MEMEQ(&skel->bss->args[2 * i], &in[i], sizeof(in[i]), "arg");
	for (i = size - 16; i < size; i++)
		ASSERT_EQ(skel->bss->fpregs[i], 0, "tail");

	ASSERT_EQ(skel->bss->ret_rc, sizeof(skel->bss->ret_fpregs), "ret_rc");
	ASSERT_MEMEQ(&skel->bss->ret_val, &sum, sizeof(sum), "ret_val");
#else
	test__skip();
#endif
}

/* bpf_wq callbacks run in a kworker, not in the probed task. */
static void subtest_async_cb(struct uprobe_user_fpregs *skel)
{
	int i;

	user_fpregs_trigger_wq();
	/* bpf_wq_init() needs kmalloc_nolock(), which fails without cmpxchg_double */
	if (skel->bss->wq_init_rc == -ENOMEM) {
		test__skip();
		return;
	}
	for (i = 0; i < 10000 && !READ_ONCE(skel->bss->wq_done); i++)
		usleep(1000);
	if (!ASSERT_EQ(skel->bss->wq_done, 1, "wq_done"))
		return;
	ASSERT_EQ(skel->bss->wq_rc, -EPERM, "wq_rc");
	ASSERT_EQ(skel->bss->wq_val, 0, "wq_val");
}

void test_uprobe_user_fpregs(void)
{
	struct uprobe_user_fpregs *skel;

	skel = uprobe_user_fpregs__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		return;

	if (!ASSERT_OK(uprobe_user_fpregs__attach(skel), "attach"))
		goto cleanup;

	if (test__start_subtest("uprobe"))
		subtest_uprobe(skel);
	if (test__start_subtest("async_cb"))
		subtest_async_cb(skel);

cleanup:
	uprobe_user_fpregs__destroy(skel);
}
