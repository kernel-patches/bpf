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

#define CLOCK_MONOTONIC 1
#define TYPE_ID(T) bpf_core_type_id_local(T)

/* The number of pages to allocate or free */
__u32 page_cnt = 1;
/* What read_value() read, and what write_value() writes */
__u64 value;
/* See read_ref_cnt() */
__u64 ref_cnt;

SEC("typed_arena")
int alloc_any(void *ctx)
{
	struct obj *o;

	o = bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct obj), NULL, page_cnt, NUMA_NO_NODE);
	if (!o)
		return 1;
	addr = o;
	return 0;
}

/* Allocate the chunk of addr. Return 0 if that worked, 1 if not. */
SEC("typed_arena")
int alloc_at(void *ctx)
{
	struct obj *o = bpf_arena_type_cast(addr, struct obj);

	return !bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct obj), o, page_cnt, NUMA_NO_NODE);
}

SEC("typed_arena")
int free_at(void *ctx)
{
	bpf_typed_arena_free_pages(&arena, bpf_arena_type_cast(addr, struct obj), page_cnt);
	return 0;
}

SEC("typed_arena")
int read_value(void *ctx)
{
	struct obj *o = bpf_arena_type_cast(addr, struct obj);

	value = o->value;
	return 0;
}

SEC("typed_arena")
int write_value(void *ctx)
{
	struct obj *o = bpf_arena_type_cast(addr, struct obj);

	o->value = value;
	return 0;
}

/* Put a new reference to the test module's object in the kptr of the object at addr. */
SEC("typed_arena")
int stash_ref(void *ctx)
{
	struct prog_test_ref_kfunc *p;
	unsigned long sp = 0;
	struct obj *o;

	p = bpf_kfunc_call_test_acquire(&sp);
	if (!p)
		return 1;
	o = bpf_arena_type_cast(addr, struct obj);
	p = bpf_kptr_xchg(&o->ref, p);
	if (p)
		bpf_kfunc_call_test_release(p);
	return 0;
}

/* The reference count of the test module's object, less the reference taken here */
SEC("typed_arena")
int read_ref_cnt(void *ctx)
{
	struct prog_test_ref_kfunc *p;
	unsigned long sp = 0;

	p = bpf_kfunc_call_test_acquire(&sp);
	if (!p)
		return 1;
	ref_cnt = p->cnt.refs.counter - 1;
	bpf_kfunc_call_test_release(p);
	return 0;
}

/* A helper touches the object at addr. */
SEC("typed_arena")
int helper_touch(void *ctx)
{
	struct obj *o = bpf_arena_type_cast(addr, struct obj);

	return bpf_timer_init(&o->timer, &arena, CLOCK_MONOTONIC);
}

SEC("typed_arena")
int store_holding_ref(void *ctx)
{
	struct prog_test_ref_kfunc *p;
	unsigned long sp = 0;
	struct obj *o;

	p = bpf_kfunc_call_test_acquire(&sp);
	if (!p)
		return 1;
	o = bpf_arena_type_cast(addr, struct obj);
	o->value = value;
	bpf_kfunc_call_test_release(p);
	return 0;
}

SEC("typed_arena")
int helper_holding_ref(void *ctx)
{
	struct prog_test_ref_kfunc *p;
	unsigned long sp = 0;
	struct obj *o;

	p = bpf_kfunc_call_test_acquire(&sp);
	if (!p)
		return 1;
	o = bpf_arena_type_cast(addr, struct obj);
	bpf_timer_init(&o->timer, &arena, CLOCK_MONOTONIC);
	bpf_kfunc_call_test_release(p);
	return 0;
}

/* 64 KiB, a chunk of several pages, with a timer and a kptr in its last page */
struct big_obj {
	struct prog_test_ref_kfunc __kptr *ref;
	__u64 value;
	char pad[65536 - 24 - sizeof(struct bpf_timer)];
	struct bpf_timer timer;
	struct prog_test_ref_kfunc __kptr *tail;
};

struct bpf_spin_lock alloc_lock __hidden SEC(".data.alloc_lock");

/* Allocate page_cnt pages anywhere, under a BPF spin lock, where the kfunc must not sleep. */
SEC("typed_arena")
int big_alloc(void *ctx)
{
	struct big_obj *o;

	bpf_spin_lock(&alloc_lock);
	o = bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct big_obj), NULL, page_cnt,
					NUMA_NO_NODE);
	bpf_spin_unlock(&alloc_lock);
	if (!o)
		return 1;
	addr = o;
	return 0;
}

/* Allocate the chunk of addr. Return 0 if that worked, 1 if not. */
SEC("typed_arena")
int big_alloc_at(void *ctx)
{
	struct big_obj *o = bpf_arena_type_cast(addr, struct big_obj);

	return !bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct big_obj), o, page_cnt,
					    NUMA_NO_NODE);
}

SEC("typed_arena")
int big_free(void *ctx)
{
	bpf_typed_arena_free_pages(&arena, bpf_arena_type_cast(addr, struct big_obj), page_cnt);
	return 0;
}

/* Write the first and the last scalar byte of the object at addr and read them back. */
SEC("typed_arena")
int big_write_ends(void *ctx)
{
	struct big_obj *o = bpf_arena_type_cast(addr, struct big_obj);

	o->value = 1;
	o->pad[sizeof(o->pad) - 1] = 2;
	barrier_var(o);
	return o->value != 1 || o->pad[sizeof(o->pad) - 1] != 2;
}

SEC("typed_arena")
int big_stash_tail(void *ctx)
{
	struct prog_test_ref_kfunc *p;
	unsigned long sp = 0;
	struct big_obj *o;

	p = bpf_kfunc_call_test_acquire(&sp);
	if (!p)
		return 1;
	o = bpf_arena_type_cast(addr, struct big_obj);
	p = bpf_kptr_xchg(&o->tail, p);
	if (p)
		bpf_kfunc_call_test_release(p);
	return 0;
}

/* A helper touches the last page of the object at addr. */
SEC("typed_arena")
int big_helper_touch_tail(void *ctx)
{
	struct big_obj *o = bpf_arena_type_cast(addr, struct big_obj);

	return bpf_timer_init(&o->timer, &arena, CLOCK_MONOTONIC);
}

char _license[] SEC("license") = "GPL";
