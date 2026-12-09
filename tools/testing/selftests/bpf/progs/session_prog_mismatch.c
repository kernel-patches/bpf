// SPDX-License-Identifier: GPL-2.0
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char _license[] SEC("license") = "GPL";

/*
 * The names of these programs match the pair that BPF_SESSION_AUTO_PROG()
 * would generate, but they don't carry its "session:" decl tag, so libbpf must
 * not pair them and disable one of them.
 */
SEC("fsession/bpf_fentry_test3")
int test3___fsession(void *ctx)
{
	return 0;
}

SEC("kprobe.session/bpf_fentry_test1")
int test3___ksession(struct pt_regs *ctx)
{
	return 0;
}
