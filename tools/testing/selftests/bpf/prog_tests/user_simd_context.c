// SPDX-License-Identifier: GPL-2.0
#include <errno.h>
#include <sys/syscall.h>
#include <test_progs.h>
#include "user_simd_context.skel.h"

void test_user_simd_context(void)
{
	struct user_simd_context *skel;
	int err;

	skel = user_simd_context__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		return;
	skel->bss->tid = syscall(__NR_gettid);
	err = user_simd_context__attach(skel);
	if (!ASSERT_OK(err, "attach"))
		goto out;
	syscall(__NR_getpgid, 0);
	ASSERT_EQ(skel->bss->rc, -EAGAIN, "kernel_probe_refused");
	ASSERT_EQ(skel->bss->value, 42, "destination_unchanged");
out:
	user_simd_context__destroy(skel);
}
