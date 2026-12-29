// SPDX-License-Identifier: GPL-2.0
#include <test_progs.h>
#include <network_helpers.h>
#include "pkt_jmp32_shared.skel.h"

/* The class of the only jump of the program that compares two registers */
static int jump_class(const struct bpf_program *prog, __u8 op)
{
	struct bpf_insn *insns = NULL;
	int class = -ENOENT;
	__u32 i, cnt = 0;

	if (!ASSERT_OK(get_xlated_program(bpf_program__fd(prog), &insns, &cnt), "xlated"))
		return -EINVAL;
	for (i = 0; i < cnt; i++)
		if (BPF_OP(insns[i].code) == op && BPF_SRC(insns[i].code) == BPF_X &&
		    (BPF_CLASS(insns[i].code) == BPF_JMP || BPF_CLASS(insns[i].code) == BPF_JMP32))
			class = BPF_CLASS(insns[i].code);
	free(insns);
	return class;
}

static int shared_loads, failed_shared_loads, unsupported_shared_loads;
static libbpf_print_fn_t old_print;

static int count_shared_loads(enum libbpf_print_level level, const char *fmt, va_list args)
{
	va_list copy;
	char msg[256];

	if (!strstr(fmt, "load with %u entries"))
		return old_print(level, fmt, args);
	va_copy(copy, args);
	vsnprintf(msg, sizeof(msg), fmt, copy);
	va_end(copy);
	shared_loads++;
	failed_shared_loads += !!strstr(msg, "entries: -");
	unsupported_shared_loads += !!strstr(msg, "entries: -EOPNOTSUPP");
	return old_print(level, fmt, args);
}

/*
 * A 32-bit jump that compares packet pointers becomes a 64-bit jump. Two programs share one, and
 * for the second it compares numbers. The first must not end up with the 32-bit jump, so they are
 * loaded one by one. The other three pairs can be loaded together.
 */
void test_pkt_jmp32(void)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = &pkt_v4, .data_size_in = sizeof(pkt_v4));
	struct pkt_jmp32_shared *skel;

	old_print = libbpf_set_print(count_shared_loads);
	skel = pkt_jmp32_shared__open_and_load();
	libbpf_set_print(old_print);
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		return;
	ASSERT_EQ(shared_loads, 4, "shared loads");
	/* not every JIT can load programs together, then all of them are loaded one by one */
	if (unsupported_shared_loads != shared_loads)
		ASSERT_EQ(failed_shared_loads, 1, "failed shared loads");
	ASSERT_EQ(jump_class(skel->progs.with_packet, BPF_JGT), BPF_JMP, "jump with pointers");
	ASSERT_EQ(jump_class(skel->progs.with_numbers, BPF_JGT), BPF_JMP32, "jump with numbers");
	ASSERT_EQ(jump_class(skel->progs.one_pointer, BPF_JGT), BPF_JMP32, "one pointer");
	ASSERT_EQ(jump_class(skel->progs.common_bits, BPF_JSET), BPF_JMP32, "jset");
	/* the program that shares the jump and comes later must not change it */
	ASSERT_OK(bpf_prog_test_run_opts(bpf_program__fd(skel->progs.numbers_first), &opts), "run");
	ASSERT_EQ(opts.retval, 1, "retval");
	pkt_jmp32_shared__destroy(skel);
}
