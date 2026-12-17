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

SEC("typed_arena")
__description("a program reads and writes the scalar fields of an object, up to its last byte")
__success __retval(0)
int access_scalar_field(void *ctx)
{
	struct typed_obj *obj = alloc_obj(struct typed_obj);
	volatile __u8 *last;

	if (!obj)
		return 1;
	obj->value = 7;
	barrier();
	if (obj->value != 7)
		return 2;
	last = (void *)obj + sizeof(*obj) - 1;
	*last = 9;
	return *last != 9;
}

SEC("typed_arena")
__description("atomic operations work on a scalar field")
__success __retval(7)
int access_atomic(void *ctx)
{
	struct typed_obj *obj = alloc_obj(struct typed_obj);

	if (!obj)
		return 1;
	obj->value = 1;
	__sync_fetch_and_add(&obj->value, 2);
	if (__sync_fetch_and_or(&obj->value, 4) != 3)
		return 2;
	return obj->value;
}

SEC("typed_arena")
__description("an access to an object without a page cancels the program")
__success __retval(-ECANCELED)
__stderr("ERROR: Arena WRITE access to struct typed_obj at unmapped offset 0x{{[0-9a-f]+}}. The program is unwound")
int access_without_page(void *ctx)
{
	struct typed_obj *obj = bpf_arena_type_cast(addr, struct typed_obj);

	obj->value = 7;
	return 0;
}

SEC("typed_arena")
__description("an atomic operation on an object without a page cancels the program")
__success __retval(-ECANCELED)
int access_atomic_without_page(void *ctx)
{
	struct typed_obj *obj = bpf_arena_type_cast(addr, struct typed_obj);

	return __sync_fetch_and_or(&obj->value, 4);
}

SEC("typed_arena")
__description("the slot padding after the struct is not part of the object")
__failure __msg("access beyond struct other_obj at off 24 size 1")
int access_past_struct(void *ctx)
{
	struct other_obj *obj = bpf_arena_type_cast(addr, struct other_obj);

	return *((__u8 *)obj + sizeof(*obj));
}

SEC("typed_arena")
__description("an access to an object needs a constant offset")
__failure __msg("variable offset access to struct typed_obj in a typed arena")
int access_variable_offset(void *ctx)
{
	struct typed_obj *obj = bpf_arena_type_cast(addr, struct typed_obj);
	void *p;

	p = (void *)obj + (bpf_get_prandom_u32() & 8);
	return *(__u64 *)p;
}

/* 24 bytes, in 32-byte slots, with a link to another node */
struct node_obj {
	struct task_struct __kptr *task;
	struct node_obj *next;
	__u64 value;
};

SEC("typed_arena")
__description("a pointer member of an object loads as a scalar")
__failure __msg("invalid mem access 'scalar'")
int ptr_member_loads_scalar(void *ctx)
{
	struct node_obj *node = bpf_arena_type_cast(addr, struct node_obj);

	return node->next->value;
}

SEC("typed_arena")
__description("objects linked by pointer members are walked by testing each link and casting it")
__success __retval(3)
int ptr_member_walk(void *ctx)
{
	struct node_obj *first, *second, *node, *next;
	__u64 sum = 0;
	int i;

	first = alloc_obj(struct node_obj);
	second = alloc_obj(struct node_obj);
	if (!first || !second)
		return -1;
	first->value = 1;
	first->next = second;
	second->value = 2;
	second->next = NULL;

	node = first;
	for (i = 0; i < 3; i++) {
		sum += node->value;
		next = node->next;
		if (!next)
			break;
		node = bpf_arena_type_cast(next, struct node_obj);
	}
	return sum;
}

/* 32-byte slot with a link that has no struct type */
struct void_link_obj {
	struct task_struct __kptr *task;
	void *link;
	__u64 value;
};

SEC("typed_arena")
__description("a void pointer member loads as a scalar, which casts to an object")
__success __retval(0)
int void_member_cast(void *ctx)
{
	struct void_link_obj *obj, *next;

	obj = bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct void_link_obj), NULL, 1,
					  NUMA_NO_NODE);
	if (!obj)
		return 1;
	obj->value = 3;
	obj->link = obj;
	barrier();
	next = bpf_arena_type_cast(obj->link, struct void_link_obj);
	return next->value - 3;
}

SEC("typed_arena")
__description("a helper does not take a typed arena pointer as memory")
__failure __msg("R1 type=typed_arena_ptr_ expected=")
int helper_rejects_typed_pointer(void *ctx)
{
	struct typed_obj *obj = bpf_arena_type_cast(addr, struct typed_obj);
	__u64 src = 0;

	bpf_probe_read_kernel(&obj->value, sizeof(obj->value), &src);
	return 0;
}

SEC("typed_arena")
__description("bpf_obj_drop() does not take a typed arena object")
__failure __msg("R1 type=typed_arena_ptr_ expected=ptr_, percpu_ptr_")
int obj_drop_rejects_typed_pointer(void *ctx)
{
	struct typed_obj *obj = bpf_arena_type_cast(addr, struct typed_obj);

	bpf_obj_drop(obj);
	return 0;
}

/*
 * A load from a typed arena object becomes an access to arena, which can fault,
 * and a load from an allocated object does not. One insn cannot be both.
 */
SEC("typed_arena")
__description("one load cannot serve a typed arena object and an allocated object")
__failure __msg("same insn cannot be used with different pointers")
int load_typed_or_allocated(void *ctx)
{
	struct node_obj *node, *allocated;

	allocated = bpf_obj_new(struct node_obj);
	if (!allocated)
		return 1;
	node = bpf_arena_type_cast(addr, struct node_obj);
	asm volatile("call %[bpf_get_prandom_u32];"
		     "if r0 == 0 goto 1f;"
		     "r1 = %[node];"
		     "goto 2f;"
		     "1: r1 = %[allocated];"
		     "2: r2 = *(u64 *)(r1 + 16);"
		     :: [node] "r"(node), [allocated] "r"(allocated), __imm(bpf_get_prandom_u32)
		     : "r0", "r1", "r2", "r3", "r4", "r5", "memory");
	bpf_obj_drop(allocated);
	return 0;
}

struct local_node {
	__u64 value;
};

struct kptr_obj {
	struct task_struct __kptr *task;
	struct local_node __kptr *node;
	__u64 value;
};

SEC("typed_arena")
__description("a task moves into a kptr with bpf_kptr_xchg() and out with the atomic exchange")
__success __retval(0)
int kptr_xchg(void *ctx)
{
	struct task_struct *task;
	struct kptr_obj *obj;

	obj = alloc_obj(struct kptr_obj);
	if (!obj)
		return 1;
	task = bpf_task_acquire(bpf_get_current_task_btf());
	if (!task)
		return 2;
	/* The object is new, so the field held NULL. */
	task = bpf_kptr_xchg(&obj->task, task);
	if (task) {
		bpf_task_release(task);
		return 3;
	}
	task = __sync_lock_test_and_set(&obj->task, NULL);
	if (!task)
		return 4;
	bpf_task_release(task);
	return 0;
}

/* bpf_kptr_xchg() is inlined to the atomic exchange, an access like any other. */
SEC("typed_arena")
__description("an exchange in an object without a page cancels the program before it is made")
__success __retval(-ECANCELED)
__stderr("ERROR: Arena WRITE access to struct kptr_obj at unmapped offset 0x{{[0-9a-f]+}}. The program is unwound")
int kptr_xchg_without_page(void *ctx)
{
	struct kptr_obj *obj = bpf_arena_type_cast(addr, struct kptr_obj);
	struct task_struct *task;

	task = bpf_task_acquire(bpf_get_current_task_btf());
	if (!task)
		return 2;
	task = bpf_kptr_xchg(&obj->task, task);
	if (task)
		bpf_task_release(task);
	return 0;
}

/*
 * Whether the program still holds the task in keep depends on own, so the landing pad of the
 * exchange would need a hidden slot for it. The exchange can fault before it takes task, which a
 * hidden slot cleared in front of the call would lose. So the function gets no hidden slots for
 * references.
 */
SEC("typed_arena")
__description("an exchange that can fault leaves its function without hidden slots for references")
__failure __msg("landing pad of arena access at {{[0-9]+}}: conflict: a resource is held on some paths only")
int kptr_xchg_own(void *ctx)
{
	struct kptr_obj *obj = bpf_arena_type_cast(addr, struct kptr_obj);
	struct task_struct *cur = bpf_get_current_task_btf(), *task, *keep;
	__u64 own = bpf_get_prandom_u32() & 1;

	keep = own ? bpf_task_acquire(cur) : cur;
	if (!keep)
		return 1;
	task = bpf_task_acquire(cur);
	if (task) {
		task = bpf_kptr_xchg(&obj->task, task);
		if (task)
			bpf_task_release(task);
	}
	if (own)
		bpf_task_release(keep);
	return 0;
}

struct kptr_value {
	struct task_struct __kptr *task;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, int);
	__type(value, struct kptr_value);
} kptr_map SEC(".maps");

/*
 * Inlined, the exchange in a typed arena object is an access that can fault, and the exchange in
 * a map value is not. One insn cannot be both.
 */
SEC("typed_arena")
__description("a call cannot take a typed arena object on some paths only")
__failure __msg("same call cannot be used with and without arena pointer")
int kptr_xchg_arena_or_map(void *ctx)
{
	struct kptr_obj *obj = bpf_arena_type_cast(addr, struct kptr_obj);
	struct task_struct *task, **dst;
	struct kptr_value *v;
	int key = 0;

	v = bpf_map_lookup_elem(&kptr_map, &key);
	if (!v)
		return 1;
	task = bpf_task_acquire(bpf_get_current_task_btf());
	if (!task)
		return 2;
	dst = bpf_get_prandom_u32() & 1 ? &obj->task : &v->task;
	task = bpf_kptr_xchg(dst, task);
	if (task)
		bpf_task_release(task);
	return 0;
}

/* The object goes away with the map, and the kernel drops the node then. */
SEC("typed_arena")
__description("an object can keep a kptr to an object of bpf_obj_new()")
__success __retval(0)
int kptr_local_object(void *ctx)
{
	struct local_node *node;
	struct kptr_obj *obj;

	obj = alloc_obj(struct kptr_obj);
	if (!obj)
		return 1;
	node = bpf_obj_new(struct local_node);
	if (!node)
		return 2;
	node = bpf_kptr_xchg(&obj->node, node);
	if (node)
		bpf_obj_drop(node);
	return 0;
}

SEC("typed_arena")
__description("a kptr is not written directly")
__failure __msg("direct access to kptr is disallowed")
int kptr_write_directly(void *ctx)
{
	struct kptr_obj *obj = bpf_arena_type_cast(addr, struct kptr_obj);

	obj->task = NULL;
	return 0;
}

SEC("typed_arena")
__description("an exchange checks the pointer against the type of the kptr")
__failure __msg("invalid kptr access, R2 type=ptr_local_node expected=ptr_task_struct")
int kptr_xchg_wrong_type(void *ctx)
{
	struct kptr_obj *obj = bpf_arena_type_cast(addr, struct kptr_obj);
	struct local_node *node;

	node = bpf_obj_new(struct local_node);
	if (!node)
		return 2;
	node = bpf_kptr_xchg(&obj->task, node);
	if (node)
		bpf_obj_drop(node);
	return 0;
}

SEC("typed_arena")
__description("the allocation kfunc gets the typed arena in place of the type ID")
__success __retval(0)
__xlated("r2 = 0x{{[0-9a-f]+[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]}}")
__xlated("call kernel-function")
int pages_alloc(void *ctx)
{
	struct typed_obj *obj = alloc_obj(struct typed_obj);

	if (!obj)
		return 1;
	obj->value = 5;
	barrier();
	return obj->value != 5;
}

SEC("typed_arena")
__description("an allocation at an allocated chunk fails")
__success __retval(0)
int pages_alloc_at_allocated_chunk(void *ctx)
{
	struct typed_obj *obj, *second;

	obj = bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct typed_obj), NULL, 2, NUMA_NO_NODE);
	if (!obj)
		return 1;
	if (bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct typed_obj), obj, 1, NUMA_NO_NODE))
		return 2;
	second = bpf_arena_type_cast((void *)obj + __PAGE_SIZE, struct typed_obj);
	if (bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct typed_obj), second, 1, NUMA_NO_NODE))
		return 3;
	return 0;
}

SEC("typed_arena")
__description("an allocation must fit in the 4 GiB region")
__success __retval(0)
int pages_alloc_past_region_end(void *ctx)
{
	struct typed_obj *last, *obj;

	last = bpf_arena_type_cast(0x100000000ULL - __PAGE_SIZE, struct typed_obj);
	if (bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct typed_obj), last, 2, NUMA_NO_NODE))
		return 1;
	obj = bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct typed_obj), last, 1, NUMA_NO_NODE);
	return obj != last;
}

/*
 * The free worker waits for the programs that run, so a freed object stays
 * until the program ends, and no allocation takes its chunk before then.
 */
SEC("typed_arena")
__description("a freed object stays usable until the program ends")
__success __retval(0)
int pages_free_is_deferred(void *ctx)
{
	struct typed_obj *obj = alloc_obj(struct typed_obj);

	if (!obj)
		return 1;
	obj->value = 7;
	bpf_typed_arena_free_pages(&arena, obj, 1);
	barrier();
	if (obj->value != 7)
		return 2;
	if (bpf_typed_arena_alloc_pages(&arena, TYPE_ID(struct typed_obj), obj, 1, NUMA_NO_NODE))
		return 3;
	return 0;
}

SEC("typed_arena")
__description("the allocation kfunc needs a struct with special fields")
__failure __msg("kfunc bpf_typed_arena_alloc_pages needs a struct with special fields, plain_obj has none")
int pages_alloc_plain_struct(void *ctx)
{
	return alloc_obj(struct plain_obj) == NULL;
}

/* The verifier puts the typed arena of the type into the call, once for all paths. */
SEC("typed_arena")
__description("one call of the allocation kfunc takes one type")
__failure __msg("same call cannot be used with different types")
int pages_alloc_one_type_per_call(void *ctx)
{
	asm volatile("r6 = %[typed];"
		     "r7 = %[other];"
		     "call %[bpf_get_prandom_u32];"
		     "r2 = r6;"
		     "if r0 == 0 goto 1f;"
		     "r2 = r7;"
		     "1: r1 = %[arena] ll;"
		     "r3 = 0;"
		     "r4 = 1;"
		     "r5 = -1;"
		     "call %[bpf_typed_arena_alloc_pages];"
		     :: [typed] "r"(TYPE_ID(struct typed_obj)), [other] "r"(TYPE_ID(struct other_obj)),
			__imm_addr(arena), __imm(bpf_get_prandom_u32),
			__imm(bpf_typed_arena_alloc_pages)
		     : "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "memory");
	return 0;
}

/* 24 bytes, in 32-byte slots */
struct timer_obj {
	struct bpf_timer timer;
	__u64 value;
};

SEC("typed_arena")
__description("a helper that faults in an object without a page works on scratch memory, and the program is cancelled when it returns")
__success __retval(-ECANCELED)
__stderr("ERROR: Arena {{READ|WRITE}} access to struct timer_obj at unmapped offset 0x{{[0-9a-f]+}}. The program is unwound")
int helper_without_page(void *ctx)
{
	struct timer_obj *obj = bpf_arena_type_cast(addr, struct timer_obj);

	/* CLOCK_MONOTONIC */
	return bpf_timer_init(&obj->timer, &arena, 1);
}

struct split_timer {
	char pad[__PAGE_SIZE - 8];
	struct bpf_timer timer;
};

SEC("typed_arena")
__description("a timer must not cross a page boundary")
__failure __msg("bpf_timer in struct split_timer crosses a page boundary")
int cast_rejects_split_timer(void *ctx)
{
	struct split_timer *obj = bpf_arena_type_cast(addr, struct split_timer);

	return obj->pad[0];
}

struct wq_obj {
	struct bpf_wq wq;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} not_an_arena SEC(".maps");

SEC("typed_arena")
__description("a workqueue in a typed arena object takes the arena as its map")
__failure __msg("doesn't match map pointer")
int wq_wrong_map(void *ctx)
{
	struct wq_obj *obj = bpf_arena_type_cast(addr, struct wq_obj);

	return bpf_wq_init(&obj->wq, &not_an_arena, 0);
}

static int wq_write_field(void *map, int *key, void *value)
{
	struct wq_obj *obj = value;

	*(__u64 *)&obj->wq = 0;
	return 0;
}

SEC("typed_arena")
__description("a workqueue callback gets the object and cannot write its special fields directly")
__failure __msg("direct access to bpf_wq is disallowed")
int wq_callback_writes_field(void *ctx)
{
	struct wq_obj *obj = bpf_arena_type_cast(addr, struct wq_obj);

	return bpf_wq_set_callback(&obj->wq, wq_write_field, 0);
}

char _license[] SEC("license") = "GPL";
