// SPDX-License-Identifier: GPL-2.0-only
/* Check map relocations and subprogram rewrites at instruction page boundaries. */
#include <test_progs.h>

static void check_map_load(int map_fd, __u32 first, __u32 loads)
{
	struct bpf_insn load[] = {
		BPF_LD_MAP_VALUE(BPF_REG_1, map_fd, sizeof(__u32)),
		BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_1, 0),
		BPF_ALU64_REG(BPF_ADD, BPF_REG_6, BPF_REG_2),
	};
	struct bpf_insn end[] = {
		BPF_CALL_REL(2),
		BPF_ALU64_REG(BPF_ADD, BPF_REG_0, BPF_REG_6),
		BPF_EXIT_INSN(),
		BPF_MOV64_IMM(BPF_REG_0, 7),
		BPF_EXIT_INSN(),
	};
	__u32 i, key = 0, value[2] = { 91, 13 };
	struct bpf_insn *insns, *p;
	char packet[64] = {};
	int fd, err;

	LIBBPF_OPTS(bpf_test_run_opts, opts,
		    .data_in = packet,
		    .data_size_in = sizeof(packet),
		    .repeat = 1,
	);

	insns = calloc(first + loads * ARRAY_SIZE(load) + ARRAY_SIZE(end), sizeof(*insns));
	if (!ASSERT_OK_PTR(insns, "insns"))
		return;
	p = insns;
	*p++ = BPF_MOV64_IMM(BPF_REG_6, 0);
	for (i = 1; i < first; i++)
		*p++ = BPF_ALU64_IMM(BPF_ADD, BPF_REG_6, 1);
	for (i = 0; i < loads; i++) {
		memcpy(p, load, sizeof(load));
		p += ARRAY_SIZE(load);
	}
	memcpy(p, end, sizeof(end));

	fd = bpf_prog_load(BPF_PROG_TYPE_SCHED_CLS, NULL, "GPL", insns,
			   p - insns + ARRAY_SIZE(end), NULL);
	free(insns);
	if (!ASSERT_OK_FD(fd, "prog_load"))
		return;

	/* Both runs must observe the live map at the requested value offset. */
	for (i = 0; i < 2; i++) {
		err = bpf_map_update_elem(map_fd, &key, value, BPF_ANY);
		if (!ASSERT_OK(err, "map_update"))
			break;
		err = bpf_prog_test_run_opts(fd, &opts);
		if (!ASSERT_OK(err, "prog_run"))
			break;
		ASSERT_EQ(opts.retval, first - 1 + loads * value[1] + 7, "result");
		value[1] += 11;
	}
	close(fd);
}

void test_insn_pages(void)
{
	__u32 n = getpagesize() / sizeof(struct bpf_insn);
	int fd;

	fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, NULL, sizeof(__u32), 2 * sizeof(__u32), 1, NULL);
	if (!ASSERT_OK_FD(fd, "map_create"))
		return;

	/* The two halves of an LD_IMM64 can occupy different pages. */
	if (test__start_subtest("before_boundary"))
		check_map_load(fd, n - 2, 1);
	if (test__start_subtest("split_pair"))
		check_map_load(fd, n - 1, 1);
	if (test__start_subtest("after_boundary"))
		check_map_load(fd, n, 1);
	if (test__start_subtest("consecutive_pairs"))
		check_map_load(fd, n - 1, 33);
	close(fd);
}
