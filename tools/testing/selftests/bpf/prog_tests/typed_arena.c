// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */
#include <test_progs.h>
#include <bpf/btf.h>
#include <unistd.h>

#include "typed_arena.h"
#include "typed_arena.skel.h"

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

void serial_test_typed_arena(void)
{
	if (!typed_arena_setup())
		return;
	if (test__start_subtest("registration"))
		test_registration();
}
