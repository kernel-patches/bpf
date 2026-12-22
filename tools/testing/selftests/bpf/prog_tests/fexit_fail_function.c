// SPDX-License-Identifier: GPL-2.0
#include <sys/syscall.h>
#include <test_progs.h>
#include "fexit_sleep.lskel.h"

#define FAIL_FUNC_INJECT "/sys/kernel/debug/fail_function/inject"

/*
 * fail_function is IPMODIFY even when it injects nothing. With fexit on the
 * same function the trampoline has to reach regs->ip itself, which has no
 * ENDBR. An injection makes the return value garbage, so use a syscall.
 */
static void test_fail_function(bool inject)
{
	struct fexit_sleep_lskel *skel;

	skel = fexit_sleep_lskel__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		return;
	skel->bss->pid = getpid();

	if (!ASSERT_OK(fexit_sleep_lskel__attach(skel), "attach"))
		goto out;
	if (write_sysctl(FAIL_FUNC_INJECT, SYS_NANOSLEEP_KPROBE_NAME))
		goto out;
	if (inject && write_sysctl("/proc/thread-self/fail-nth", "1"))
		goto disarm;

	/* EFAULT, unless the call is redirected */
	errno = 0;
	syscall(__NR_nanosleep, NULL, NULL);
	if (inject)
		ASSERT_NEQ(errno, EFAULT, "redirected");
	else
		ASSERT_EQ(errno, EFAULT, "resumed");
	ASSERT_EQ(skel->bss->fexit_cnt, 1, "fexit_cnt");

disarm:
	write_sysctl(FAIL_FUNC_INJECT, "!" SYS_NANOSLEEP_KPROBE_NAME);
out:
	fexit_sleep_lskel__destroy(skel);
}

void serial_test_fexit_fail_function(void)
{
#ifndef __x86_64__
	test__skip();
	return;
#endif
	if (access(FAIL_FUNC_INJECT, W_OK)) {
		test__skip();
		return;
	}

	if (test__start_subtest("resume"))
		test_fail_function(false);
	if (test__start_subtest("redirect"))
		test_fail_function(true);
}
