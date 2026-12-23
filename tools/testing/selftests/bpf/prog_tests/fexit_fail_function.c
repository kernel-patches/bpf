// SPDX-License-Identifier: GPL-2.0
#include <sys/syscall.h>
#include <test_progs.h>
#include "fexit_sleep.lskel.h"

#define FAIL_FUNC_INJECT "/sys/kernel/debug/fail_function/inject"

static int arm_fail_function(void)
{
	int fd, i, ret;

	fd = open(FAIL_FUNC_INJECT, O_WRONLY);
	if (!ASSERT_OK_FD(fd, "open inject"))
		return -1;
	/* EAGAIN: the trampoline lock is busy */
	for (i = 0; i < 100; i++) {
		ret = write(fd, SYS_NANOSLEEP_KPROBE_NAME,
			    strlen(SYS_NANOSLEEP_KPROBE_NAME));
		if (ret >= 0 || errno != EAGAIN)
			break;
	}
	ASSERT_GT(ret, 0, "arm fail_function");
	close(fd);
	return ret > 0 ? 0 : -1;
}

/*
 * fail_function is IPMODIFY even when it injects nothing. With fexit on the
 * same function the trampoline has to reach regs->ip itself, which has no
 * ENDBR. An injection makes the return value garbage, so use a syscall.
 */
static void test_fail_function(bool inject)
{
	struct fexit_sleep_lskel *skel;
	int fd, err;

	fd = open("/proc/thread-self/fail-nth", O_WRONLY);
	if (!ASSERT_OK_FD(fd, "open fail-nth"))
		return;
	skel = fexit_sleep_lskel__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		goto out;
	skel->bss->pid = getpid();

	if (!ASSERT_OK(fexit_sleep_lskel__attach(skel), "attach"))
		goto out;
	if (arm_fail_function())
		goto out;

	/* Any fault type can consume fail-nth: no other syscalls while armed */
	errno = 0;
	if (!inject || write(fd, "1", 1) == 1)
		syscall(__NR_nanosleep, NULL, NULL);
	err = errno;
	ASSERT_EQ(write(fd, "0", 1), 1, "reset fail-nth");

	/* EFAULT, unless the call is redirected */
	if (inject)
		ASSERT_NEQ(err, EFAULT, "redirected");
	else
		ASSERT_EQ(err, EFAULT, "resumed");
	ASSERT_EQ(skel->bss->fexit_cnt, 1, "fexit_cnt");

	write_sysctl(FAIL_FUNC_INJECT, "!" SYS_NANOSLEEP_KPROBE_NAME);
out:
	fexit_sleep_lskel__destroy(skel);
	close(fd);
}

void serial_test_fexit_fail_function(void)
{
#ifndef __x86_64__
	test__skip();
	return;
#endif
	if (access(FAIL_FUNC_INJECT, W_OK)) {
		printf("%s:SKIP:cannot write %s\n", __func__, FAIL_FUNC_INJECT);
		test__skip();
		return;
	}

	if (test__start_subtest("resume"))
		test_fail_function(false);
	if (test__start_subtest("redirect"))
		test_fail_function(true);
}
