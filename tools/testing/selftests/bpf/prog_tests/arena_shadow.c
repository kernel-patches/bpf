// SPDX-License-Identifier: GPL-2.0

#include <sys/mman.h>
#include <test_progs.h>
#ifndef PAGE_SIZE /* on some archs it comes in sys/user.h */
#include <unistd.h>
#define PAGE_SIZE getpagesize()
#endif

#include "arena_shadow.skel.h"

/*
 * Verify two concurrent BPF arenas with user mmap and page accesses spanning
 * both boundary pages and multiple shared-shadow interior buckets.
 */
static void test_basic_lifecycle(void)
{
	const int nr_arenas = 2;
	const size_t nr_pages = 128;
	const size_t offsets[] = { 0, 1, 16, 64, 127 };
	int fds[2] = { -1, -1 };
	void *maps[2] = { MAP_FAILED, MAP_FAILED };
	size_t map_sz = nr_pages * PAGE_SIZE;
	int i, j;

	for (i = 0; i < nr_arenas; i++) {
		LIBBPF_OPTS(bpf_map_create_opts, opts,
			    .map_flags = BPF_F_MMAPABLE,
		);

		fds[i] = bpf_map_create(BPF_MAP_TYPE_ARENA, NULL, 0, 0,
					nr_pages, &opts);
		if (fds[i] == -EOPNOTSUPP) {
			test__skip();
			goto cleanup;
		}
		if (!ASSERT_GE(fds[i], 0, "arena_create"))
			goto cleanup;

		maps[i] = mmap(NULL, map_sz, PROT_READ | PROT_WRITE,
			       MAP_SHARED, fds[i], 0);
		if (!ASSERT_NEQ(maps[i], MAP_FAILED, "arena_mmap"))
			goto cleanup;

		for (j = 0; j < ARRAY_SIZE(offsets); j++) {
			__u64 *p = (__u64 *)((char *)maps[i] +
					     offsets[j] * PAGE_SIZE);
			__u64 val = 0x1000ULL + ((__u64)i << 16) + offsets[j];

			WRITE_ONCE(*p, val);
			ASSERT_EQ(READ_ONCE(*p), val, "arena_rw");
		}
	}

cleanup:
	for (i = 0; i < nr_arenas; i++) {
		if (maps[i] != MAP_FAILED)
			munmap(maps[i], map_sz);
		if (fds[i] >= 0)
			close(fds[i]);
	}
}

/*
 * Verify kfunc reads/writes on allocated arena pages, scratch-page recovery on
 * an unpopulated interior offset, and page allocation/free reuse.
 */
static void test_kfunc_shared_shadow(void)
{
	struct bpf_test_run_opts opts = { .sz = sizeof(opts) };
	struct arena_shadow *skel;
	int err;

#if !defined(__x86_64__) && !defined(__aarch64__)
	test__skip();
	return;
#endif
	if (!env.has_testmod) {
		test__skip();
		return;
	}

	skel = arena_shadow__open();
	if (!ASSERT_OK_PTR(skel, "open"))
		return;

	err = bpf_program__set_autoload(skel->progs.kfunc_shared_shadow, true);
	if (!ASSERT_OK(err, "autoload"))
		goto out;

	err = arena_shadow__load(skel);
	if (err == -EOPNOTSUPP) {
		test__skip();
		goto out;
	}
	if (!ASSERT_OK(err, "load"))
		goto out;

	err = bpf_prog_test_run_opts(bpf_program__fd(skel->progs.kfunc_shared_shadow),
				     &opts);
	if (!ASSERT_OK(err, "kfunc_run"))
		goto out;
	if (skel->bss->skip)
		test__skip();
	else
		ASSERT_OK(opts.retval, "kfunc_ret");

out:
	arena_shadow__destroy(skel);
}

void serial_test_arena_shadow(void)
{
	if (test__start_subtest("basic_lifecycle"))
		test_basic_lifecycle();
	if (test__start_subtest("kfunc_shared_shadow"))
		test_kfunc_shared_shadow();
}
