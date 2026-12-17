// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

#include <vmlinux.h>
#include <errno.h>
#include <bpf/bpf_helpers.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"
#include "bpf_arena_common.h"

/*
 * Programs in SEC("typed_arena") are syscall programs, loaded with the handler
 * of typed_arena_setup() in prog_tests/typed_arena.c. A program in
 * SEC("typed_arena/no_map") is loaded without the arena.
 */

struct {
	__uint(type, BPF_MAP_TYPE_ARENA);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(max_entries, 1);
#ifdef __TARGET_ARCH_arm64
	__ulong(map_extra, 1ull << 32);
#else
	__ulong(map_extra, 1ull << 44);
#endif
} arena SEC(".maps");

/* 16 bytes, in 16-byte slots */
struct typed_obj {
	struct task_struct __kptr *task;
	__u64 value;
};

/* 24 bytes, in 32-byte slots */
struct other_obj {
	struct task_struct __kptr *task;
	__u64 a;
	__u64 b;
};

/* No special fields, so no typed arena */
struct plain_obj {
	__u64 value;
};

/* Unknown to the verifier. The tests that run leave it 0. */
void *addr;

#define TYPE_ID(T) bpf_core_type_id_local(T)

/* The first object of a newly allocated chunk of T, or NULL */
#define alloc_obj(T) \
	((T *)bpf_typed_arena_alloc_pages(&arena, TYPE_ID(T), NULL, 1, NUMA_NO_NODE))

SEC("typed_arena")
__description("a cast keeps the slot index of a 32-byte slot and adds the base of the region")
__success __log_level(2)
__msg("R{{[0-9]}}=typed_arena_ptr_other_obj(")
__xlated("w1 &= -32")
__xlated("r13 = 0x{{[0-9a-f]+}}")
__xlated("r1 += r13")
int cast_lowers_to_mask_and_base(void *ctx)
{
	struct other_obj *obj = bpf_arena_type_cast(addr, struct other_obj);

	return obj->b;
}

/*
 * The second cast gets the start of an object of the same struct, so it is
 * removed. The builtin casts in place and leaves nothing; with the asm of
 * bpf_experimental.h the move into r1 is followed by the move out of r1.
 */
SEC("typed_arena")
__description("a cast of a pointer to the start of an object of the same struct emits nothing")
__success
__xlated("w1 &= -16")
__xlated("r13 = 0x{{[0-9a-f]+}}")
__xlated("r1 += r13")
#ifdef __BPF_FEATURE_ARENA_TYPE_CAST
__xlated("r0 = *(u64 *)(r1 +8)")
#else
__xlated("...")
__xlated("r1 = r{{[0-9]}}")
__xlated("r{{[0-9]}} = r1")
#endif
int cast_again_emits_nothing(void *ctx)
{
	struct typed_obj *obj;

	obj = bpf_arena_type_cast(addr, struct typed_obj);
	obj = bpf_arena_type_cast(obj, struct typed_obj);
	return obj->value;
}

SEC("typed_arena")
__description("a cast keeps bit 31 and ignores the high 32 bits")
__success __retval(0)
int cast_uses_low_32_bits(void *ctx)
{
	struct typed_obj *first, *upper, *same;

	first = bpf_arena_type_cast(0, struct typed_obj);
	upper = bpf_arena_type_cast(0x80000000ULL, struct typed_obj);
	same = bpf_arena_type_cast(0xffffffff80000000ULL, struct typed_obj);
	return upper == first || upper != same;
}

SEC("typed_arena")
__description("a raw arena pointer casts to the object that its low 32 bits select")
__success __retval(0)
int cast_arena_pointer(void *ctx)
{
	struct typed_obj *from_ptr, *from_scalar;
	void __arena *page;

	page = bpf_arena_alloc_pages(&arena, NULL, 1, NUMA_NO_NODE, 0);
	if (!page)
		return 1;
	from_ptr = bpf_arena_type_cast((void *)page, struct typed_obj);
	from_scalar = bpf_arena_type_cast((__u32)(unsigned long)page, struct typed_obj);
	return from_ptr != from_scalar;
}

SEC("typed_arena")
__description("a pointer into an object casts back to the start of the object")
__success __retval(0)
int cast_interior_pointer(void *ctx)
{
	struct typed_obj *obj, *again;
	void *p;

	obj = bpf_arena_type_cast(addr, struct typed_obj);
	p = (void *)obj + 8;
	barrier_var(p);
	again = bpf_arena_type_cast(p, struct typed_obj);
	return obj != again;
}

SEC("typed_arena")
__description("a typed arena pointer casts to an object of another struct")
__success
int cast_to_other_struct(void *ctx)
{
	struct typed_obj *obj = bpf_arena_type_cast(addr, struct typed_obj);
	struct other_obj *other = bpf_arena_type_cast(obj, struct other_obj);

	/* Past the end of struct typed_obj */
	return other->b;
}

/* NULL is not special: test a pointer before the cast if it can be NULL. */
SEC("typed_arena")
__description("a cast of a pointer that may be NULL gives a pointer that is not NULL")
__success __retval(0)
int cast_maybe_null(void *ctx)
{
	struct typed_obj *obj;

	obj = alloc_obj(struct typed_obj);
	obj = bpf_arena_type_cast(obj, struct typed_obj);
	obj->value = 0;
	return obj->value;
}

SEC("typed_arena")
__description("a cast does not take an object allocated by bpf_obj_new()")
__failure __msg("arena_type_cast takes a scalar or a pointer into arena, R{{[0-9]}} is ptr_")
int cast_rejects_allocated_object(void *ctx)
{
	struct typed_obj *obj;

	obj = bpf_obj_new(struct typed_obj);
	if (!obj)
		return 1;
	obj = bpf_arena_type_cast(obj, struct typed_obj);
	bpf_obj_drop(obj);
	return 0;
}

SEC("typed_arena")
__description("a cast does not take a stack pointer, even to a struct without special fields")
__failure __msg("arena_type_cast takes a scalar or a pointer into arena, R{{[0-9]}} is fp")
int cast_rejects_stack(void *ctx)
{
	struct plain_obj local = {};
	struct plain_obj *obj = &local;

	obj = bpf_arena_type_cast(obj, struct plain_obj);
	return obj->value;
}

SEC("typed_arena")
__description("a cast to a type without special fields copies a raw arena pointer")
__success __retval(0) __log_level(2)
__not_msg("typed arena for struct")
int cast_plain_copies_arena_pointer(void *ctx)
{
	struct plain_obj __arena *page;
	struct plain_obj *obj;
	__u64 *word;

	page = bpf_arena_alloc_pages(&arena, NULL, 1, NUMA_NO_NODE, 0);
	if (!page)
		return 1;
	page->value = 7;
	obj = bpf_arena_type_cast((void *)page, struct plain_obj);
	word = bpf_arena_type_cast((void *)page, __u64);
	return obj->value != 7 || *word != 7;
}

/* A pointer to a struct with special fields is not a special field. */
struct head_obj {
	struct typed_obj *first;
};

SEC("typed_arena")
__description("a cast of a scalar to a struct that only points to typed objects leaves a scalar")
__failure __msg("invalid mem access 'scalar'")
int cast_plain_leaves_scalar(void *ctx)
{
	struct head_obj *head = bpf_arena_type_cast(addr, struct head_obj);

	return head->first != NULL;
}

SEC("typed_arena/no_map")
__description("a cast to a struct with special fields needs the program's arena")
__failure __msg("struct typed_obj has special fields but the program has no arena")
int cast_needs_arena(void *ctx)
{
	struct typed_obj *obj = bpf_arena_type_cast(addr, struct typed_obj);

	return obj->value;
}

SEC("typed_arena")
__description("a cast needs a positive type ID")
__failure __msg("arena_type_cast requires a positive type ID")
int cast_zero_type_id(void *ctx)
{
	asm volatile("r1 = 0; .byte 0xbf, 0x11; .short %[off]; .long 0;"
		     :: [off] "i"(BPF_ARENA_TYPE_CAST)
		     : "r1");
	return 0;
}

SEC("typed_arena")
__description("a cast needs a type ID of the program's BTF")
__failure __msg("type ID 2147483647 is not in the program's BTF")
int cast_unknown_type_id(void *ctx)
{
	asm volatile("r1 = 0; .byte 0xbf, 0x11; .short %[off]; .long 0x7fffffff;"
		     :: [off] "i"(BPF_ARENA_TYPE_CAST)
		     : "r1");
	return 0;
}

struct locked_obj {
	struct bpf_spin_lock lock;
	__u64 value;
};

SEC("typed_arena")
__description("a struct with a special field that typed arenas do not support has no typed arena")
__failure __msg("bpf_spin_lock in struct locked_obj is not supported in a typed arena")
int cast_rejects_spin_lock(void *ctx)
{
	struct locked_obj *obj = bpf_arena_type_cast(addr, struct locked_obj);

	return obj->value;
}

struct misaligned_obj {
	__u8 pad;
	struct typed_obj inner;
} __attribute__((packed));

SEC("typed_arena")
__description("a kptr of an embedded struct must be aligned in the outer struct")
__failure __msg("struct misaligned_obj has a misaligned special field at offset 1")
int cast_misaligned_kptr(void *ctx)
{
	struct misaligned_obj *obj = bpf_arena_type_cast(addr, struct misaligned_obj);

	barrier_var(obj);
	return 0;
}

/* 8 bytes more than the largest struct of a typed arena */
struct oversized_obj {
	struct task_struct __kptr *task;
	char pad[2 * 1024 * 1024];
};

SEC("typed_arena")
__description("a struct larger than 2 MiB has no typed arena")
__failure __msg("struct oversized_obj is too large for a typed arena, the limit is 2097152 bytes")
int cast_rejects_oversized(void *ctx)
{
	struct oversized_obj *obj = bpf_arena_type_cast(addr, struct oversized_obj);

	return obj->pad[0];
}

char _license[] SEC("license") = "GPL";
