// SPDX-License-Identifier: GPL-2.0

#define BPF_NO_KFUNC_PROTOTYPES
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "bpf_experimental.h"
#include <bpf_arena_common.h>

extern __u64 bpf_kfunc_arena_arg_test(__u64 *val__arena) __weak __ksym;

struct {
	__uint(type, BPF_MAP_TYPE_ARENA);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(max_entries, 128);
#ifdef __TARGET_ARCH_arm64
	__ulong(map_extra, 0x1ull << 32);
#else
	__ulong(map_extra, 0x1ull << 44);
#endif
} arena SEC(".maps");

bool skip;
volatile u64 stash;

SEC("?syscall")
int kfunc_shared_shadow(void *ctx)
{
#ifdef __BPF_FEATURE_ADDR_SPACE_CAST
	u64 __arena *val;
	u64 old;

	val = bpf_arena_alloc_pages(&arena, NULL, 1, NUMA_NO_NODE, 0);
	if (!val)
		return 1;

	*val = 0x55;
	old = bpf_kfunc_arena_arg_test((u64 *)val);
	if (old != 0x55 || *val != 0x56) {
		bpf_arena_free_pages(&arena, val, 1);
		return 2;
	}

	/* Unpopulated interior offset must pass KASAN and recover via scratch. */
	stash = (u64)val + 64ULL * PAGE_SIZE;
	bpf_kfunc_arena_arg_test((u64 *)stash);

	/* Release and reallocate to verify allocation/free lifecycle. */
	bpf_arena_free_pages(&arena, val, 1);

	val = bpf_arena_alloc_pages(&arena, NULL, 1, NUMA_NO_NODE, 0);
	if (!val)
		return 3;
	*val = 0xaa;
	old = bpf_kfunc_arena_arg_test((u64 *)val);
	bpf_arena_free_pages(&arena, val, 1);
	if (old != 0xaa)
		return 4;

	return 0;
#else
	skip = true;
	return 0;
#endif
}

char _license[] SEC("license") = "GPL";
