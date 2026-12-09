// SPDX-License-Identifier: GPL-2.0
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char _license[] SEC("license") = "GPL";

int pid = 0;

__u64 entry_cnt = 0;
__u64 exit_cnt = 0;
__u64 entry_a = 0;
__u64 entry_b = 0;
__u64 exit_ret = 0;
__u64 exit_cookie = 0;

/* bpf_fentry_test2(int a, u64 b) returns a + b */
int BPF_SESSION_AUTO_PROG("bpf_fentry_test2", test2, int a, __u64 b)
{
	__u64 *cookie = bpf_session_cookie(ctx);

	if (bpf_get_current_pid_tgid() >> 32 != pid)
		return 0;

	if (!is_return) {
		entry_cnt++;
		entry_a = a;
		entry_b = b;
		/* pass state to the return side, which can't read the arguments */
		*cookie = a + b;
		return 0;
	}

	exit_cnt++;
	exit_ret = ret;
	exit_cookie = *cookie;
	return 0;
}

/* trigger bpf_fentry_test*() through tracing test_run */
SEC("fentry/bpf_modify_return_test")
int BPF_PROG(trigger)
{
	return 0;
}
