// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */
#include <test_progs.h>
#include <bpf/btf.h>
#include <unistd.h>

#include "typed_arena.h"
#include "typed_arena.skel.h"
#include "typed_arena_async.skel.h"

/*
 * bpf_arena_type_cast() in bpf_experimental.h leaves -1 - N in imm, and the
 * typedef __ta_type_N names the type. Look the typedef up in the BTF that the
 * program is loaded with and put its ID in imm.
 */
static int set_cast_type_ids(struct bpf_program *prog, int btf_fd)
{
	size_t count = bpf_program__insn_cnt(prog), i;
	struct bpf_btf_info info = {};
	__u32 info_len = sizeof(info);
	struct bpf_insn *insns;
	struct btf *btf;
	void *raw;
	int err;

	err = bpf_btf_get_info_by_fd(btf_fd, &info, &info_len);
	if (err)
		return err;
	raw = malloc(info.btf_size);
	if (!raw)
		return -ENOMEM;
	info.btf = (__u64)(uintptr_t)raw;
	err = bpf_btf_get_info_by_fd(btf_fd, &info, &info_len);
	btf = err ? NULL : btf__new(raw, info.btf_size);
	free(raw);
	if (!btf)
		return err ?: -errno;

	insns = malloc(count * sizeof(*insns));
	if (!insns) {
		err = -ENOMEM;
		goto out;
	}
	memcpy(insns, bpf_program__insns(prog), count * sizeof(*insns));
	for (i = 0; i < count; i++) {
		struct bpf_insn *insn = &insns[i];
		char name[32];
		int id;

		if (insn->code != (BPF_ALU64 | BPF_MOV | BPF_X) ||
		    insn->off != BPF_ARENA_TYPE_CAST || insn->imm >= 0)
			continue;
		snprintf(name, sizeof(name), "__ta_type_%d", -1 - insn->imm);
		id = btf__find_by_name_kind(btf, name, BTF_KIND_TYPEDEF);
		if (!ASSERT_GT(id, 0, name)) {
			err = -EINVAL;
			goto out;
		}
		insn->imm = id;
	}
	err = bpf_program__set_insns(prog, insns, count);
out:
	free(insns);
	btf__free(btf);
	return err;
}

/*
 * Load a program in SEC("typed_arena") as a sleepable syscall program, as
 * SEC("syscall") is. libbpf passes the arena map with each program of an
 * object that has one. Pass no maps with a program in
 * SEC("typed_arena/no_map"), so that it has no arena.
 */
static int prepare_typed_arena(struct bpf_program *prog, struct bpf_prog_load_opts *opts,
			       long cookie)
{
	opts->prog_flags |= BPF_F_SLEEPABLE;
	if (!strcmp(bpf_program__section_name(prog), "typed_arena/no_map"))
		opts->fd_array_cnt = 0;
	return set_cast_type_ids(prog, opts->prog_btf_fd);
}

bool typed_arena_setup(void)
{
	LIBBPF_OPTS(libbpf_prog_handler_opts, opts,
		.prog_prepare_load_fn = prepare_typed_arena,
	);
	static int handler_id;
	struct bpf_program *prog;
	struct typed_arena *skel;
	int err;

	if (sizeof(void *) != 8 || !is_jit_enabled()) {
		test__skip();
		return false;
	}
	if (!handler_id) {
		err = libbpf_register_prog_handler("typed_arena+", BPF_PROG_TYPE_SYSCALL, 0, &opts);
		if (!ASSERT_GT(err, 0, "register_prog_handler"))
			return false;
		handler_id = err;
	}

	/* Kernels without typed arenas fail the load with -EOPNOTSUPP. */
	skel = typed_arena__open();
	if (!ASSERT_OK_PTR(skel, "probe_open"))
		return false;
	bpf_object__for_each_program(prog, skel->obj)
		bpf_program__set_autoload(prog, prog == skel->progs.probe);
	err = typed_arena__load(skel);
	typed_arena__destroy(skel);
	if (err == -EOPNOTSUPP) {
		test__skip();
		return false;
	}
	return ASSERT_OK(err, "probe_load");
}

/* The memory that the map uses, the "memlock:" line of its fdinfo */
static long map_memlock(int map_fd)
{
	char path[64], line[128];
	long memlock = -1;
	FILE *f;

	snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", map_fd);
	f = fopen(path, "r");
	if (!ASSERT_OK_PTR(f, "open_fdinfo"))
		return -1;
	while (fgets(line, sizeof(line), f)) {
		if (sscanf(line, "memlock:\t%ld", &memlock) == 1)
			break;
	}
	fclose(f);
	ASSERT_NEQ(memlock, -1, "parse_memlock");
	return memlock;
}

/*
 * A load that fails after its cast registered a typed arena leaves nothing
 * behind. The first load that succeeds keeps the typed arena in the map, and
 * later loads of the same BTF use it again.
 */
static void test_registration(void)
{
	long base, registered = 0;
	struct typed_arena *skel;
	char log[4096] = {};
	int fd, err, i;

	skel = typed_arena__open();
	if (!ASSERT_OK_PTR(skel, "open"))
		return;
	/* Load the programs one by one, with the same map and BTF. */
	err = bpf_program__set_load_strategy(skel->progs.probe, BPF_PROG_LOAD_STRATEGY_MANUAL);
	if (!ASSERT_OK(err, "manual") || !ASSERT_OK(bpf_object__prepare(skel->obj), "prepare"))
		goto out;
	fd = bpf_map__fd(skel->maps.arena);
	base = map_memlock(fd);

	bpf_program__set_log_buf(skel->progs.cast_then_fail, log, sizeof(log));
	if (!ASSERT_ERR(bpf_program__load(skel->progs.cast_then_fail), "cast_then_fail") ||
	    !ASSERT_HAS_SUBSTR(log, "direct access to kptr is disallowed", "reason"))
		goto out;
	ASSERT_EQ(map_memlock(fd), base, "failed_load_left_nothing");

	for (i = 0; i < 3; i++) {
		if (!ASSERT_OK(bpf_program__load(skel->progs.probe), "load"))
			goto out;
		if (!i) {
			registered = map_memlock(fd);
			ASSERT_GT(registered, base, "registered");
		}
		bpf_program__unload(skel->progs.probe);
		ASSERT_EQ(map_memlock(fd), registered, "kept_after_unload");
	}
out:
	typed_arena__destroy(skel);
}

/* Run @prog once and return what it returned. */
static int run(struct bpf_program *prog)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts);
	int err;

	err = bpf_prog_test_run_opts(bpf_program__fd(prog), &opts);
	if (!ASSERT_OK(err, bpf_program__name(prog)))
		return -1;
	return opts.retval;
}

/* The reference count of the test module's object */
static long ref_cnt(struct typed_arena *skel)
{
	if (!ASSERT_OK(run(skel->progs.read_ref_cnt), "read_ref_cnt"))
		return -1;
	return skel->bss->ref_cnt;
}

/*
 * The free worker and the teardown of a map run after a grace period, and
 * callbacks run asynchronously. Wait up to five seconds for @cond to hold.
 */
#define poll_until(cond) ({						\
	bool __ok;							\
	int __i;							\
									\
	for (__i = 0; !(__ok = (cond)) && __i < 500; __i++)		\
		usleep(10000);						\
	__ok;								\
})

/*
 * An object is zeroed when it is allocated and keeps what a program writes
 * until it is freed. The free unmaps it and drops its kptrs, and then its
 * chunk can be allocated again.
 */
static void test_lifecycle(void)
{
	long ps = getpagesize(), base, refs;
	struct typed_arena *skel;
	int fd;

	skel = typed_arena__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		return;
	fd = bpf_map__fd(skel->maps.arena);
	base = map_memlock(fd);
	refs = ref_cnt(skel);

	if (!ASSERT_OK(run(skel->progs.alloc_any), "alloc_any"))
		goto out;
	ASSERT_EQ(map_memlock(fd), base + ps, "page_mapped");
	skel->bss->value = 1;
	ASSERT_OK(run(skel->progs.read_value), "read_value");
	ASSERT_EQ(skel->bss->value, 0, "zeroed");
	skel->bss->value = 42;
	ASSERT_OK(run(skel->progs.write_value), "write_value");
	skel->bss->value = 0;
	ASSERT_OK(run(skel->progs.read_value), "read_value");
	ASSERT_EQ(skel->bss->value, 42, "kept_between_runs");
	ASSERT_OK(run(skel->progs.stash_ref), "stash_ref");
	ASSERT_EQ(ref_cnt(skel), refs + 1, "ref_stashed");

	/* The worker unmaps the page, then drops the kptr and frees the page. */
	ASSERT_OK(run(skel->progs.free_at), "free_at");
	ASSERT_TRUE(poll_until(ref_cnt(skel) == refs), "ref_dropped");
	ASSERT_EQ(map_memlock(fd), base, "page_freed");
	ASSERT_EQ(run(skel->progs.read_value), -ECANCELED, "freed_object_cancels");

	/* Last, the worker gives the chunk back. */
	ASSERT_TRUE(poll_until(run(skel->progs.alloc_at) == 0), "allocated_again");
	skel->bss->value = 1;
	ASSERT_OK(run(skel->progs.read_value), "read_value");
	ASSERT_EQ(skel->bss->value, 0, "zeroed_again");
out:
	typed_arena__destroy(skel);
}

/*
 * A program that is cancelled releases the references it holds: after its
 * own access, after the exchange that bpf_kptr_xchg() is inlined to, and when
 * a helper returns.
 */
static void test_cancel_releases_refs(void)
{
	struct typed_arena *skel;
	long refs;

	skel = typed_arena__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		return;
	refs = ref_cnt(skel);
	/* Nothing is allocated there. */
	skel->bss->addr = (void *)(7L * getpagesize());

	ASSERT_EQ(run(skel->progs.store_holding_ref), -ECANCELED, "store_cancelled");
	ASSERT_EQ(ref_cnt(skel), refs, "store_released");
	ASSERT_EQ(run(skel->progs.stash_ref), -ECANCELED, "xchg_cancelled");
	ASSERT_EQ(ref_cnt(skel), refs, "xchg_released");
	ASSERT_EQ(run(skel->progs.helper_holding_ref), -ECANCELED, "helper_cancelled");
	ASSERT_EQ(ref_cnt(skel), refs, "helper_released");
	typed_arena__destroy(skel);
}

/* The sizes of struct obj and struct big_obj in progs/typed_arena.c */
#define OBJ_SIZE 32
#define BIG_OBJ_SIZE 65536

/*
 * Kernel code that faults in a typed arena gets scratch memory there, which
 * stays until the typed arena goes away, so its chunk is never allocated. An
 * allocation that meets scratch memory fails. The whole chunks that it mapped
 * in front of the scratch chunk are freed again, and the pages of the scratch
 * chunk in front of the scratch page stay.
 */
static void test_alloc_meets_scratch(void)
{
	long ps = getpagesize(), chunk_pages, base;
	struct typed_arena *skel;
	int fd;

	chunk_pages = BIG_OBJ_SIZE > ps ? BIG_OBJ_SIZE / ps : 1;
	skel = typed_arena__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		return;
	fd = bpf_map__fd(skel->maps.arena);
	base = map_memlock(fd);

	/* The last page of the second chunk */
	skel->bss->addr = (void *)BIG_OBJ_SIZE;
	ASSERT_EQ(run(skel->progs.big_helper_touch_tail), -ECANCELED, "helper_cancelled");
	/* Two chunks anywhere: the first two, up to the scratch page */
	skel->data->page_cnt = 2 * chunk_pages;
	ASSERT_EQ(run(skel->progs.big_alloc), 1, "alloc_failed");
	ASSERT_TRUE(poll_until(map_memlock(fd) == base + (chunk_pages - 1) * ps),
		    "front_of_scratch_kept");

	skel->data->page_cnt = 1;
	skel->bss->addr = NULL;
	ASSERT_TRUE(poll_until(run(skel->progs.big_alloc_at) == 0), "first_chunk_given_back");
	if (!ASSERT_OK(run(skel->progs.big_alloc), "alloc_anywhere"))
		goto out;
	ASSERT_EQ((unsigned long)skel->bss->addr % (1ULL << 32), 2 * BIG_OBJ_SIZE,
		  "scratch_chunk_skipped");
out:
	typed_arena__destroy(skel);
}

/*
 * A free names a chunk by any object in it and frees whole chunks: one page
 * from the second object of a two-chunk allocation frees the first chunk.
 */
static void test_free_from_second_object(void)
{
	struct typed_arena *skel;
	long ps = getpagesize();
	void *obj;

	skel = typed_arena__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		return;
	skel->data->page_cnt = 2;
	if (!ASSERT_OK(run(skel->progs.alloc_any), "alloc_any"))
		goto out;
	obj = skel->bss->addr;

	skel->data->page_cnt = 1;
	skel->bss->addr = obj + OBJ_SIZE;
	ASSERT_OK(run(skel->progs.free_at), "free_at");
	skel->bss->addr = obj;
	ASSERT_TRUE(poll_until(run(skel->progs.alloc_at) == 0), "first_chunk_freed");
	skel->bss->addr = obj + ps;
	ASSERT_EQ(run(skel->progs.alloc_at), 1, "second_chunk_allocated");
out:
	typed_arena__destroy(skel);
}

/*
 * An object larger than a page has a chunk of several pages. An allocation of
 * one page gets the whole chunk, a free of one page frees it, and a kptr in
 * its last page is dropped then.
 */
static void test_multi_page_object(void)
{
	long ps = getpagesize(), chunk_pages, base, refs;
	struct typed_arena *skel;
	int fd;

	chunk_pages = BIG_OBJ_SIZE > ps ? BIG_OBJ_SIZE / ps : 1;
	skel = typed_arena__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		return;
	fd = bpf_map__fd(skel->maps.arena);
	base = map_memlock(fd);
	refs = ref_cnt(skel);

	if (!ASSERT_OK(run(skel->progs.big_alloc), "big_alloc"))
		goto out;
	ASSERT_EQ(map_memlock(fd), base + chunk_pages * ps, "whole_chunk");
	ASSERT_OK(run(skel->progs.big_write_ends), "big_write_ends");
	ASSERT_OK(run(skel->progs.big_stash_tail), "big_stash_tail");
	ASSERT_EQ(ref_cnt(skel), refs + 1, "ref_stashed");

	ASSERT_OK(run(skel->progs.big_free), "big_free");
	ASSERT_TRUE(poll_until(ref_cnt(skel) == refs), "ref_dropped");
	ASSERT_EQ(map_memlock(fd), base, "chunk_freed");
out:
	typed_arena__destroy(skel);
}

/*
 * A typed arena belongs to the BTF of the program that registered it. Two
 * loads of one object that share an arena map have two BTFs, so an address
 * names an object of a different typed arena in each.
 */
static void test_typed_arena_per_btf(void)
{
	struct typed_arena *skel1, *skel2 = NULL;

	skel1 = typed_arena__open_and_load();
	if (!ASSERT_OK_PTR(skel1, "open_and_load1"))
		return;
	skel2 = typed_arena__open();
	if (!ASSERT_OK_PTR(skel2, "open2"))
		goto out;
	if (!ASSERT_OK(bpf_map__reuse_fd(skel2->maps.arena, bpf_map__fd(skel1->maps.arena)),
		       "reuse_fd") ||
	    !ASSERT_OK(typed_arena__load(skel2), "load2"))
		goto out;

	if (!ASSERT_OK(run(skel1->progs.alloc_any), "alloc_any"))
		goto out;
	skel1->bss->value = 7;
	ASSERT_OK(run(skel1->progs.write_value), "write_value");
	skel2->bss->addr = skel1->bss->addr;
	ASSERT_EQ(run(skel2->progs.read_value), -ECANCELED, "not_allocated_in_second");
	ASSERT_OK(run(skel1->progs.read_value), "read_value");
	ASSERT_EQ(skel1->bss->value, 7, "allocated_in_first");
out:
	typed_arena__destroy(skel2);
	typed_arena__destroy(skel1);
}

/*
 * When the map goes away, the kptrs in allocated objects and in scratch memory
 * are dropped. Every unallocated page in this typed arena maps the same scratch
 * page, so a kptr stored through a second such page replaces the first.
 */
static void test_teardown_drops_kptrs(void)
{
	long ps = getpagesize(), refs;
	struct typed_arena *skel;

	skel = typed_arena__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		return;
	refs = ref_cnt(skel);
	if (!ASSERT_OK(run(skel->progs.alloc_any), "alloc_any"))
		goto out;
	ASSERT_OK(run(skel->progs.stash_ref), "stash_in_object");

	skel->bss->addr = (void *)(3 * ps);
	ASSERT_EQ(run(skel->progs.helper_touch), -ECANCELED, "scratch_mapped");
	ASSERT_OK(run(skel->progs.stash_ref), "stash_in_scratch");
	skel->bss->addr = (void *)(4 * ps);
	ASSERT_EQ(run(skel->progs.helper_touch), -ECANCELED, "scratch_mapped_again");
	ASSERT_OK(run(skel->progs.stash_ref), "stash_in_scratch_again");
	ASSERT_EQ(ref_cnt(skel), refs + 2, "one_ref_in_scratch");
	typed_arena__destroy(skel);

	skel = typed_arena__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		return;
	ASSERT_TRUE(poll_until(ref_cnt(skel) == refs), "refs_dropped");
out:
	typed_arena__destroy(skel);
}

/* Wait for the map with @map_id to go away. Opening it would add a user reference. */
static void check_arena_released(__u32 map_id)
{
	__u32 id = 0;
	int err;

	ASSERT_TRUE(poll_until((err = bpf_map_get_next_id(map_id - 1, &id)) == -ENOENT ||
			       (!err && id != map_id)), "arena_released");
}

static __u32 map_id(struct bpf_map *map)
{
	struct bpf_map_info info = {};
	__u32 len = sizeof(info);

	if (!ASSERT_OK(bpf_map_get_info_by_fd(bpf_map__fd(map), &info, &len), "map_info"))
		return 0;
	return info.id;
}

/* Timer, workqueue and task work callbacks get the arena, a NULL key and the object. */
static void test_async_callbacks(void)
{
	struct typed_arena_async *skel;

	skel = typed_arena_async__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		return;
	skel->bss->timer_key = skel->bss->wq_key = skel->bss->tw_key = ~0ULL;
	if (!ASSERT_OK(run(skel->progs.init_callbacks), "init_callbacks") ||
	    !ASSERT_OK(run(skel->progs.start_callbacks), "start_callbacks"))
		goto out;
	poll_until(READ_ONCE(skel->bss->timer_fired) && READ_ONCE(skel->bss->wq_fired) &&
		   READ_ONCE(skel->bss->tw_fired));
	ASSERT_EQ(skel->bss->timer_fired, 1, "timer_fired");
	ASSERT_EQ(skel->bss->wq_fired, 1, "wq_fired");
	ASSERT_EQ(skel->bss->tw_fired, 1, "tw_fired");
	ASSERT_EQ(skel->bss->timer_key, 0, "timer_key");
	ASSERT_EQ(skel->bss->wq_key, 0, "wq_key");
	ASSERT_EQ(skel->bss->tw_key, 0, "tw_key");
out:
	typed_arena_async__destroy(skel);
}

/*
 * A helper that faults at an unallocated object x sets up its timer in scratch
 * memory. The chunk of x keeps the scratch memory, even when a free covers it,
 * so x is never allocated, and the timer never gets a callback, not even
 * through an unallocated object y that maps the same scratch page. A callback
 * would keep its program, and the program the arena.
 */
static void test_async_scratch(void)
{
	long ps = getpagesize();
	void *x = (void *)ps, *z = (void *)(2 * ps), *y = (void *)(3 * ps);
	struct typed_arena_async *skel;
	__u32 id;

	skel = typed_arena_async__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		return;
	id = map_id(skel->maps.arena);
	skel->bss->addr = x;
	ASSERT_EQ(run(skel->progs.timer_init_at), -ECANCELED, "timer_in_scratch");
	ASSERT_EQ(run(skel->progs.alloc_at), 1, "x_not_allocated");

	/* Free x together with z, whose allocation shows when the free is done. */
	skel->bss->addr = z;
	if (!ASSERT_OK(run(skel->progs.alloc_at), "alloc_z"))
		goto out;
	skel->bss->addr = x;
	skel->data->page_cnt = 2;
	ASSERT_OK(run(skel->progs.free_at), "free_x_and_z");
	skel->data->page_cnt = 1;
	skel->bss->addr = z;
	ASSERT_TRUE(poll_until(run(skel->progs.alloc_at) == 0), "z_freed");
	skel->bss->addr = x;
	ASSERT_EQ(run(skel->progs.alloc_at), 1, "x_still_not_allocated");

	skel->bss->addr = y;
	ASSERT_EQ(run(skel->progs.set_callback_at), -ECANCELED, "scratch_at_y");
	ASSERT_EQ(run(skel->progs.set_callback_at), -ENOENT, "no_callback");
out:
	typed_arena_async__destroy(skel);
	check_arena_released(id);
}

/*
 * A free cancels the timer of the object. Otherwise the timer would keep its
 * program, and the program the arena.
 */
static void test_async_free_cancels_timer(void)
{
	struct typed_arena_async *skel;
	long base;
	__u32 id;
	int fd;

	skel = typed_arena_async__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		return;
	id = map_id(skel->maps.arena);
	fd = bpf_map__fd(skel->maps.arena);
	base = map_memlock(fd);
	if (!ASSERT_OK(run(skel->progs.init_callbacks), "init_callbacks") ||
	    !ASSERT_OK(run(skel->progs.free_with_pending_timer), "free_with_pending_timer"))
		goto out;
	/* Wait for the free: from then on, only it can cancel the timer. */
	ASSERT_TRUE(poll_until(map_memlock(fd) == base), "freed");
out:
	typed_arena_async__destroy(skel);
	check_arena_released(id);
}

/* A workqueue callback can free its own object and still read it. */
static void test_async_free_in_callback(void)
{
	struct typed_arena_async *skel;
	__u32 id;

	skel = typed_arena_async__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		return;
	id = map_id(skel->maps.arena);
	if (!ASSERT_OK(run(skel->progs.init_callbacks), "init_callbacks") ||
	    !ASSERT_OK(run(skel->progs.free_in_wq_callback), "free_in_wq_callback"))
		goto out;
	poll_until(READ_ONCE(skel->bss->wq_fired));
	ASSERT_EQ(skel->bss->wq_fired, 1, "read_after_free");
out:
	typed_arena_async__destroy(skel);
	check_arena_released(id);
}

/*
 * A callback keeps its program, and the program keeps the arena. When the last
 * user reference to the arena goes away, the callbacks of all objects are
 * cancelled, as in other maps, so that the arena can go away.
 */
static void test_async_uref(void)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts);
	struct typed_arena_async *skel;
	int prog_fd, map_fd, err;
	__u32 id;

	skel = typed_arena_async__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		return;
	id = map_id(skel->maps.arena);
	if (!ASSERT_OK(run(skel->progs.init_callbacks), "init_callbacks") ||
	    !ASSERT_OK(run(skel->progs.arm_timer), "arm_timer")) {
		typed_arena_async__destroy(skel);
		return;
	}
	/* A program keeps the arena, without a user reference. */
	prog_fd = dup(bpf_program__fd(skel->progs.timer_after_uref));
	typed_arena_async__destroy(skel);
	if (!ASSERT_OK_FD(prog_fd, "dup_prog"))
		return;
	map_fd = bpf_map_get_fd_by_id(id);
	if (ASSERT_OK_FD(map_fd, "new_uref")) {
		err = bpf_prog_test_run_opts(prog_fd, &opts);
		if (ASSERT_OK(err, "timer_after_uref"))
			ASSERT_OK((int)opts.retval, "timer_after_uref_ret");
		close(map_fd);
	}
	close(prog_fd);
	check_arena_released(id);
}

void serial_test_typed_arena(void)
{
	if (!typed_arena_setup())
		return;
	if (test__start_subtest("registration"))
		test_registration();
	if (test__start_subtest("lifecycle"))
		test_lifecycle();
	if (test__start_subtest("cancel_releases_refs"))
		test_cancel_releases_refs();
	if (test__start_subtest("alloc_meets_scratch"))
		test_alloc_meets_scratch();
	if (test__start_subtest("free_from_second_object"))
		test_free_from_second_object();
	if (test__start_subtest("multi_page_object"))
		test_multi_page_object();
	if (test__start_subtest("typed_arena_per_btf"))
		test_typed_arena_per_btf();
	if (test__start_subtest("teardown_drops_kptrs"))
		test_teardown_drops_kptrs();
	if (test__start_subtest("async_callbacks"))
		test_async_callbacks();
	if (test__start_subtest("async_scratch"))
		test_async_scratch();
	if (test__start_subtest("async_free_cancels_timer"))
		test_async_free_cancels_timer();
	if (test__start_subtest("async_free_in_callback"))
		test_async_free_in_callback();
	if (test__start_subtest("async_uref"))
		test_async_uref();
}
