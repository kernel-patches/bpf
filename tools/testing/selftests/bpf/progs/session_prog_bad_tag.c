// SPDX-License-Identifier: GPL-2.0
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char _license[] SEC("license") = "GPL";

/*
 * These programs carry the "session:" decl tag of BPF_SESSION_AUTO_PROG(),
 * added by hand, but they hook different functions, so libbpf must reject the
 * object.
 */
SEC("fsession/bpf_fentry_test3") __attribute__((btf_decl_tag("session:test4")))
int test4___fsession(void *ctx)
{
	return 0;
}

SEC("kprobe.session/bpf_fentry_test1") __attribute__((btf_decl_tag("session:test4")))
int test4___ksession(struct pt_regs *ctx)
{
	return 0;
}
