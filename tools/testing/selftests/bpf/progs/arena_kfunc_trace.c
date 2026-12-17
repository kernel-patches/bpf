// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

#define BPF_NO_KFUNC_PROTOTYPES
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"
#include <bpf_arena_common.h>
#include "../test_kmods/bpf_testmod_kfunc.h"

struct {
	__uint(type, BPF_MAP_TYPE_ARENA);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(max_entries, 1);
} arena SEC(".maps");

/* A global in page 0, through which the program uses the arena */
u64 __arena calls;
/* Where the kfunc touches the arena, in pages from its start. No page is there. */
volatile u64 page;
int traced;

SEC("syscall")
int touch_unpopulated(void *ctx)
{
	calls++;
	bpf_kfunc_arena_arg_test((u64 *)(page * PAGE_SIZE));
	return 0;
}

SEC("syscall")
int touch_unpopulated_nested(void *ctx)
{
	calls++;
	bpf_kfunc_arena_arg_nested_test((u64 *)(page * PAGE_SIZE));
	return 0;
}

SEC("syscall")
int stash_unpopulated(void *ctx)
{
	calls++;
	bpf_kfunc_arena_stash((u64 *)(page * PAGE_SIZE));
	return 0;
}

SEC("syscall")
int touch_unpopulated_tail(void *ctx)
{
	calls++;
	bpf_kfunc_arena_tail_test((u64 *)(page * PAGE_SIZE));
	return 0;
}

SEC("fexit/bpf_kfunc_arena_arg_test")
int BPF_PROG(fexit, u64 *val, u64 ret)
{
	traced++;
	return 0;
}

SEC("kretprobe/bpf_kfunc_arena_arg_test")
int BPF_KRETPROBE(kretprobe)
{
	traced++;
	return 0;
}

SEC("kretprobe.multi/bpf_kfunc_arena_arg_test")
int BPF_KRETPROBE(kretprobe_multi)
{
	traced++;
	return 0;
}

/* A function that the kfunc calls, and the kfunc */
SEC("fexit/bpf_testmod_arena_read")
int BPF_PROG(fexit_callee, u64 *val, u64 ret)
{
	traced++;
	return 0;
}

SEC("fexit/bpf_kfunc_arena_arg_nested_test")
int BPF_PROG(fexit_nested, u64 *val, u64 ret)
{
	traced++;
	return 0;
}

/* The kfunc that ends in a sibling call, and the function it jumps to */
SEC("kretprobe/bpf_kfunc_arena_tail_test")
int BPF_KRETPROBE(kretprobe_tail)
{
	traced++;
	return 0;
}

SEC("kretprobe/bpf_testmod_arena_tail")
int BPF_KRETPROBE(kretprobe_tail_callee)
{
	traced++;
	return 0;
}

SEC("kretprobe.multi/bpf_kfunc_arena_tail_test")
int BPF_KRETPROBE(kretprobe_multi_tail)
{
	traced++;
	return 0;
}

SEC("kretprobe.multi/bpf_testmod_arena_tail")
int BPF_KRETPROBE(kretprobe_multi_tail_callee)
{
	traced++;
	return 0;
}

SEC("fexit/bpf_testmod_arena_tail")
int BPF_PROG(fexit_tail_callee, u64 *val, u64 ret)
{
	traced++;
	return 0;
}

char _license[] SEC("license") = "GPL";
