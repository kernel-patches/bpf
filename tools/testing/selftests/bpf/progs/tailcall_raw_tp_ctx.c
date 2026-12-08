// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} jmp_table SEC(".maps");

SEC("raw_tracepoint/sched_switch")
int caller(void *ctx)
{
	bpf_tail_call(ctx, &jmp_table, 0);
	return 0;
}

SEC("raw_tracepoint/sched_switch")
int target(void *ctx)
{
	__u64 *a = ctx;

	/*
	 * The test runs the caller with an 8-byte or empty ctx.  Everything
	 * past the supplied bytes must read as zero: without the test_run
	 * ctx backing, these reads go out of bounds.  The verifier only
	 * accepts constant-offset ctx loads, so the loop must unroll.
	 */
	for (int i = 1; i < 12; i++) {
		if (a[i])
			return 1;
	}
	return 42;
}

char LICENSE[] SEC("license") = "GPL";
