// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

#define BPF_NO_KFUNC_PROTOTYPES
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "../test_kmods/bpf_testmod_kfunc.h"

int traced;

/*
 * In an object without an arena, so that the program has none: read the
 * address that the kfunc kept, after the kfunc returned.
 */
SEC("fexit/bpf_kfunc_arena_stash")
int BPF_PROG(fexit_stash_read, u64 *val)
{
	traced++;
	bpf_kfunc_arena_stash_read();
	return 0;
}

char _license[] SEC("license") = "GPL";
