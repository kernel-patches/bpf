// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */
#include <vmlinux.h>
#include <errno.h>
#include <bpf/bpf_helpers.h>
#include "bpf_experimental.h"
#include "bpf_arena_common.h"

#define CLOCK_MONOTONIC 1
#define ONE_HOUR_NS (3600ULL * 1000000000)

struct {
	__uint(type, BPF_MAP_TYPE_ARENA);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(max_entries, 2);
#ifdef __TARGET_ARCH_arm64
	__ulong(map_extra, 1ULL << 32);
#else
	__ulong(map_extra, 1ULL << 44);
#endif
} arena SEC(".maps");

struct async_obj {
	__u64 cookie;
	struct bpf_timer timer;
	struct bpf_wq wq;
	struct bpf_task_work tw;
};

#define SLOT_SIZE 64
_Static_assert(sizeof(struct async_obj) > SLOT_SIZE / 2 && sizeof(struct async_obj) <= SLOT_SIZE,
	       "struct async_obj takes 64-byte slots");

#define TYPE_ID bpf_core_type_id_local(struct async_obj)

/* The object that init_callbacks() sets up */
void *obj_addr;
/* Each callback sets its counter to 1, or to -1 if it got the wrong arguments. */
int timer_fired, wq_fired, tw_fired;
/* The key that each callback got */
__u64 timer_key, wq_key, tw_key;

static bool valid_args(void *map, struct async_obj *obj)
{
	return map == &arena && obj == obj_addr && obj->cookie == 42;
}

static int timer_cb(void *map, int *key, struct async_obj *obj)
{
	timer_key = (__u64)key;
	timer_fired = valid_args(map, obj) ? 1 : -1;
	return 0;
}

static int wq_cb(void *map, int *key, void *obj)
{
	wq_key = (__u64)key;
	wq_fired = valid_args(map, obj) ? 1 : -1;
	return 0;
}

static int tw_cb(struct bpf_map *map, void *key, void *obj)
{
	tw_key = (__u64)key;
	tw_fired = valid_args(map, obj) ? 1 : -1;
	return 0;
}

/*
 * Allocate the first chunk and set up the timer and the workqueue of its
 * second object. A callback that gets the start of the chunk instead fails
 * valid_args().
 */
SEC("typed_arena")
int init_callbacks(void *ctx)
{
	struct async_obj *first, *obj;

	first = bpf_arena_type_cast(0, struct async_obj);
	first = bpf_typed_arena_alloc_pages(&arena, TYPE_ID, first, 1, NUMA_NO_NODE);
	if (!first)
		return 1;
	obj = bpf_arena_type_cast((void *)first + SLOT_SIZE, struct async_obj);
	obj_addr = obj;
	obj->cookie = 42;
	if (bpf_timer_init(&obj->timer, &arena, CLOCK_MONOTONIC) ||
	    bpf_timer_set_callback(&obj->timer, timer_cb))
		return 2;
	if (bpf_wq_init(&obj->wq, &arena, 0) || bpf_wq_set_callback(&obj->wq, wq_cb, 0))
		return 3;
	return 0;
}

SEC("typed_arena")
int start_callbacks(void *ctx)
{
	struct async_obj *obj = bpf_arena_type_cast(obj_addr, struct async_obj);
	struct task_struct *task = bpf_get_current_task_btf();

	if (bpf_timer_start(&obj->timer, 0, 0))
		return 1;
	if (bpf_wq_start(&obj->wq, 0))
		return 2;
	return bpf_task_work_schedule_signal(task, &obj->tw, &arena, tw_cb);
}

/* An object of the scratch test, set by user space. Any value names an object. */
void *addr;
__u32 page_cnt = 1;

SEC("typed_arena")
int timer_init_at(void *ctx)
{
	struct async_obj *obj = bpf_arena_type_cast(addr, struct async_obj);

	return bpf_timer_init(&obj->timer, &arena, CLOCK_MONOTONIC);
}

SEC("typed_arena")
int set_callback_at(void *ctx)
{
	struct async_obj *obj = bpf_arena_type_cast(addr, struct async_obj);

	return bpf_timer_set_callback(&obj->timer, timer_cb);
}

/* Allocate the chunk of addr. Return 0 if that worked, 1 if not. */
SEC("typed_arena")
int alloc_at(void *ctx)
{
	struct async_obj *obj = bpf_arena_type_cast(addr, struct async_obj);

	return !bpf_typed_arena_alloc_pages(&arena, TYPE_ID, obj, page_cnt, NUMA_NO_NODE);
}

SEC("typed_arena")
int free_at(void *ctx)
{
	bpf_typed_arena_free_pages(&arena, bpf_arena_type_cast(addr, struct async_obj), page_cnt);
	return 0;
}

SEC("typed_arena")
int free_with_pending_timer(void *ctx)
{
	struct async_obj *obj = bpf_arena_type_cast(obj_addr, struct async_obj);

	if (bpf_timer_start(&obj->timer, ONE_HOUR_NS, 0))
		return 1;
	bpf_typed_arena_free_pages(&arena, obj, 1);
	return 0;
}

static int free_cb(void *map, int *key, void *value)
{
	struct async_obj *obj = value;

	bpf_typed_arena_free_pages(&arena, obj, 1);
	wq_fired = obj->cookie == 42 ? 1 : -1;
	return 0;
}

SEC("typed_arena")
int free_in_wq_callback(void *ctx)
{
	struct async_obj *obj = bpf_arena_type_cast(obj_addr, struct async_obj);

	if (bpf_wq_set_callback(&obj->wq, free_cb, 0))
		return 1;
	return bpf_wq_start(&obj->wq, 0);
}

SEC("typed_arena")
int arm_timer(void *ctx)
{
	struct async_obj *obj = bpf_arena_type_cast(obj_addr, struct async_obj);

	return bpf_timer_start(&obj->timer, ONE_HOUR_NS, 0);
}

/*
 * Run after the last user reference went away and a new one was taken: the
 * timer of the object is gone, and the first object of the chunk can have one.
 */
SEC("typed_arena")
int timer_after_uref(void *ctx)
{
	struct async_obj *first = bpf_arena_type_cast(0, struct async_obj);
	struct async_obj *obj = bpf_arena_type_cast(obj_addr, struct async_obj);

	if (bpf_timer_start(&obj->timer, ONE_HOUR_NS, 0) != -EINVAL)
		return 1;
	if (bpf_timer_init(&first->timer, &arena, CLOCK_MONOTONIC))
		return 2;
	if (bpf_timer_set_callback(&first->timer, timer_cb))
		return 3;
	return bpf_timer_start(&first->timer, ONE_HOUR_NS, 0);
}

char _license[] SEC("license") = "GPL";
