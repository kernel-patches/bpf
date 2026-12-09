// SPDX-License-Identifier: GPL-2.0
#include <test_progs.h>
#include "uprobe_user_fpregs.skel.h"

/* __weak stops inlining and constant propagation into the arguments. */
__weak double user_fpregs_trigger_fp8(double a, double b, double c, double d,
				      double e, double f, double g, double h)
{
	return a + b + c + d + e + f + g + h;
}

static void subtest_uprobe(struct uprobe_user_fpregs *skel)
{
#if defined(__x86_64__) || defined(__aarch64__)
	static const double in[8] = { 1, 2, 4, 8, 16, 32, 64, 128 };
	double sum;
	int i;

	sum = user_fpregs_trigger_fp8(in[0], in[1], in[2], in[3],
				      in[4], in[5], in[6], in[7]);
	ASSERT_EQ(skel->bss->args_rc, 0, "args_rc");
	/* Each argument is in the low half of its 16-byte register. */
	for (i = 0; i < ARRAY_SIZE(in); i++)
		ASSERT_MEMEQ(&skel->bss->args[2 * i], &in[i], sizeof(in[i]), "arg");
	ASSERT_EQ(skel->bss->ret_rc, 0, "ret_rc");
	ASSERT_MEMEQ(&skel->bss->ret_val, &sum, sizeof(sum), "ret_val");
	ASSERT_EQ(skel->bss->past_end_rc, -EINVAL, "past_end_rc");
	ASSERT_EQ(skel->bss->wrap_rc, -EINVAL, "wrap_rc");
#else
	test__skip();
#endif
}

/* With interrupts disabled, the kfunc must not call the FP regset getters. */
static void subtest_irqs_disabled(struct uprobe_user_fpregs *skel)
{
	skel->bss->irq_rc = 0;
	user_fpregs_trigger_fp8(1, 2, 3, 4, 5, 6, 7, 8);
	ASSERT_EQ(skel->bss->irq_rc, -EAGAIN, "irq_rc");
}

/* Kernel probes must not read user registers; the destination is zeroed. */
static void subtest_kprobe_refused(struct uprobe_user_fpregs *skel)
{
	syscall(__NR_getpgid, 0);
	ASSERT_EQ(skel->bss->kprobe_rc, -EOPNOTSUPP, "kprobe_rc");
	ASSERT_EQ(skel->bss->kprobe_val, 0, "kprobe_val");
	ASSERT_EQ(skel->bss->kmulti_rc, -EOPNOTSUPP, "kmulti_rc");
	ASSERT_EQ(skel->bss->kmulti_val, 0, "kmulti_val");
}

void test_uprobe_user_fpregs(void)
{
	struct uprobe_user_fpregs *skel;

	skel = uprobe_user_fpregs__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		return;

	skel->bss->tid = sys_gettid();
	if (!ASSERT_OK(uprobe_user_fpregs__attach(skel), "attach"))
		goto cleanup;

	if (test__start_subtest("uprobe"))
		subtest_uprobe(skel);
	if (test__start_subtest("irqs_disabled"))
		subtest_irqs_disabled(skel);
	if (test__start_subtest("kprobe_refused"))
		subtest_kprobe_refused(skel);

cleanup:
	uprobe_user_fpregs__destroy(skel);
}
