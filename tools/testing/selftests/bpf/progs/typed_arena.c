// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "bpf_experimental.h"
#include "bpf_arena_common.h"
#include "../test_kmods/bpf_testmod_kfunc.h"

struct {
	__uint(type, BPF_MAP_TYPE_ARENA);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(max_entries, 8);
#ifdef __TARGET_ARCH_arm64
	__ulong(map_extra, 0x1ull << 32);
#else
	__ulong(map_extra, 0x1ull << 44);
#endif
} arena SEC(".maps");

/* 32 bytes, in 32-byte slots. The timer is there for a helper to touch. */
struct obj {
	struct prog_test_ref_kfunc __kptr *ref;
	__u64 value;
	struct bpf_timer timer;
};

/*
 * The address of an object, set by user space between runs. The programs
 * cast it, so any value names an object.
 */
void *addr;

/* The cast registers a typed arena, so this loads only where the kernel has them. */
SEC("typed_arena")
int probe(void *ctx)
{
	struct obj *o = bpf_arena_type_cast(addr, struct obj);

	barrier_var(o);
	return 0;
}

/* The cast registers a typed arena, then the load fails. */
SEC("!typed_arena")
int cast_then_fail(void *ctx)
{
	struct obj *o = bpf_arena_type_cast(addr, struct obj);

	return o->ref != NULL;
}

char _license[] SEC("license") = "GPL";
