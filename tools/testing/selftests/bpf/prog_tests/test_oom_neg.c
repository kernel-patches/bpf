// SPDX-License-Identifier: GPL-2.0
#include <test_progs.h>
#include "test_oom_fail_syscall.skel.h"
#include "test_oom_fail_dummy_ops.skel.h"
#include "test_oom_fail_ops_sleepable.skel.h"
#include "test_oom_fail_ops_dual_mode.skel.h"

void test_oom_neg(void)
{
	RUN_TESTS(test_oom_fail_syscall);
	RUN_TESTS(test_oom_fail_dummy_ops);
	RUN_TESTS(test_oom_fail_ops_sleepable);
	RUN_TESTS(test_oom_fail_ops_dual_mode);
}
