// SPDX-License-Identifier: GPL-2.0

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"

char _license[] SEC("license") = "GPL";

/* The kfuncs are registered for syscall programs only. */
SEC("?fentry.s/" SYS_PREFIX "sys_getpgid")
__failure __msg("calling kernel function bpf_iter_bpf_prog_new is not allowed")
int BPF_PROG(iter_bpf_prog_not_syscall)
{
	struct bpf_prog *p;

	bpf_for_each(bpf_prog, p) {
	}
	return 0;
}

/* KF_SLEEPABLE keeps them out of bpf_timer callbacks. */
struct timer_value {
	struct bpf_timer timer;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct timer_value);
} timer_map SEC(".maps");

static int walk_in_timer(void *map, int *key, struct bpf_timer *timer)
{
	struct bpf_prog *p;

	bpf_for_each(bpf_prog, p) {
	}
	return 0;
}

SEC("?syscall")
__failure __msg("program must be sleepable to call sleepable kfunc bpf_iter_bpf_prog_new")
int iter_bpf_prog_in_timer_cb(void *ctx)
{
	struct timer_value *value;
	__u32 key = 0;

	value = bpf_map_lookup_elem(&timer_map, &key);
	if (!value)
		return 0;
	bpf_timer_init(&value->timer, &timer_map, 1 /* CLOCK_MONOTONIC */);
	bpf_timer_set_callback(&value->timer, walk_in_timer);
	return 0;
}

/* destroy() drops the reference on the last program and ends the walk. */
SEC("?syscall")
__failure __msg("expected an initialized iter_bpf_prog")
int iter_bpf_prog_next_after_destroy(void *ctx)
{
	struct bpf_iter_bpf_prog it;

	bpf_iter_bpf_prog_new(&it);
	bpf_iter_bpf_prog_destroy(&it);
	bpf_iter_bpf_prog_next(&it);
	return 0;
}

/* Every new() must be paired with destroy(). */
SEC("?syscall")
__failure __msg("Unreleased reference")
int iter_bpf_prog_no_destroy(void *ctx)
{
	struct bpf_iter_bpf_prog it;

	bpf_iter_bpf_prog_new(&it);
	bpf_iter_bpf_prog_next(&it);
	return 0;
}
