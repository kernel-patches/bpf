// SPDX-License-Identifier: GPL-2.0
#include <test_progs.h>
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

/*
 * A 32-bit jump that compares packet pointers becomes a 64-bit jump. Two programs share this one,
 * and for the second it compares numbers. The first must not end up with the 32-bit jump.
 */
void test_pkt_jmp32(void)
{
	struct pkt_jmp32_shared *skel = pkt_jmp32_shared__open_and_load();

	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		return;
	ASSERT_EQ(jump_class(skel->progs.with_packet, BPF_JGT), BPF_JMP, "jump with pointers");
	ASSERT_EQ(jump_class(skel->progs.with_numbers, BPF_JGT), BPF_JMP32, "jump with numbers");
	ASSERT_EQ(jump_class(skel->progs.one_pointer, BPF_JGT), BPF_JMP32, "one pointer");
	ASSERT_EQ(jump_class(skel->progs.common_bits, BPF_JSET), BPF_JMP32, "jset");
	pkt_jmp32_shared__destroy(skel);
}
