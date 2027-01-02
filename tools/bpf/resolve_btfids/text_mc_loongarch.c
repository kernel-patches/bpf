// SPDX-License-Identifier: GPL-2.0-only
/* LoongArch64 for text_mc.cpp */

#include <elf.h>
#include <linux/bits.h>

#include "text_mc.h"

enum {
	ZERO, RA, TP, SP, A0, A1, A2, A3, A4, A5, A6, A7,
	T0, T1, T2, T3, T4, T5, T6, T7, T8, U0, FP, S0,
};

/* The condition codes of the branches which compare a register with 0 */
enum { EQ, NE, LT, GE };

static const struct mc_pattern loongarch_patterns[] = {
	/* li.w and li.d of a 12-bit immediate. Both sign extend it */
	{ "ADDI_W",	TEXT_MOV_IMM, .imm = 2, .predicates = { ZERO_REG(1) } },
	{ "ADDI_D",	TEXT_MOV_IMM, .imm = 2, .predicates = { ZERO_REG(1) } },
	/* lu12i.w rd, -1 of IS_ERR(): -MAX_ERRNO - 1, or -MAX_ERRNO with an ori */
	{ "LU12I_W",	TEXT_MOV_IMM, VALUE(-4096), .predicates = { IMM(1, -1) } },
	{ "ORI",	TEXT_ALU_IMM, .src = 1, .imm = 2, .op = TEXT_OR },
	/* move */
	{ "OR",		TEXT_MOV, .src = 1, .predicates = { ZERO_REG(2) } },
	{ "OR",		TEXT_MOV, .src = 2, .predicates = { ZERO_REG(1) } },
	{ "ADDI_D",	TEXT_MOV, .src = 1, .predicates = { IMM(2, 0) } },
	/* The 32-bit instructions sign extend their result: sext.w of clang and of GCC */
	{ "ADDI_W",	TEXT_SEXT32, .src = 1, .predicates = { IMM(2, 0) } },
	{ "SLLI_W",	TEXT_SEXT32, .src = 1, .predicates = { IMM(2, 0) } },
	/* A masked value, or two complementary masks combined by OR */
	{ "MASKEQZ",	TEXT_MASK_EQZ, .src = 1, .src2 = 2 },
	{ "MASKNEZ",	TEXT_MASK_NEZ, .src = 1, .src2 = 2 },
	{ "OR",		TEXT_OR_REG, .src = 1, .src2 = 2 },
	/* The compares of IS_ERR(): with a register which holds -MAX_ERRNO or one less */
	{ "SLTU",	TEXT_CMP, .src = 1, .src2 = 2 },
	{ "BLTU",	TEXT_COND_BRANCH, .src = 0, .src2 = 1 },
	{ "BGEU",	TEXT_COND_BRANCH, .src = 0, .src2 = 1 },
	/* andi $zero, $zero, 0 */
	{ "ANDI",	TEXT_OTHER, .nop = true, .predicates = { ZERO_REG(0) } },
	/* beqz, bnez, and blt and bge with the zero register: bltz and bgez */
	{ "BEQZ", .cond = true, VALUE(EQ) }, { "BNEZ", .cond = true, VALUE(NE) },
	{ "BLT", .cond = true, VALUE(LT), .predicates = { ZERO_REG(1) } },
	{ "BGE", .cond = true, VALUE(GE), .predicates = { ZERO_REG(1) } },
	/* The address of a load, a store, or an addi.d */
	{ "LD_B", ADDRESS(1, 2, 1) }, { "LD_H", ADDRESS(1, 2, 1) },
	{ "LD_W", ADDRESS(1, 2, 1) }, { "LD_D", ADDRESS(1, 2, 1) },
	{ "LD_BU", ADDRESS(1, 2, 1) }, { "LD_HU", ADDRESS(1, 2, 1) },
	{ "LD_WU", ADDRESS(1, 2, 1) },
	{ "ST_B", ADDRESS(1, 2, 1) }, { "ST_H", ADDRESS(1, 2, 1) },
	{ "ST_W", ADDRESS(1, 2, 1) }, { "ST_D", ADDRESS(1, 2, 1) },
	{ "LDPTR_W", ADDRESS(1, 2, 1) }, { "LDPTR_D", ADDRESS(1, 2, 1) },
	{ "STPTR_W", ADDRESS(1, 2, 1) }, { "STPTR_D", ADDRESS(1, 2, 1) },
	{ "ADDI_D", ADDRESS(1, 2, 1) },
	/* hasUnmodeledSideEffects(), but they write what MCInstrDesc says */
	{ "DBAR", TEXT_OTHER },
	/* break BRK_BUG of BUG() and WARN(), which LLVM does not call a trap */
	{ "BREAK", TEXT_OTHER, .defs = TEXT_ALL_REGS, .trap = true, .predicates = { IMM(0, 1) } },
	{ "CSRRD", TEXT_OTHER }, { "CSRWR", TEXT_OTHER }, { "CSRXCHG", TEXT_OTHER },
	/* jr $ra. With other registers JIRL is an indirect call or jump */
	{ "JIRL",	TEXT_RETURN, .predicates = { ZERO_REG(0), REG(1, RA) } },
	{}
};

#define T(code, insn_kind, ...)	{ code, { .kind = insn_kind, __VA_ARGS__ } }
#define IMMS(a, b)		.imm = a, .imm2 = b
#define SRC(reg)		.src = reg, .src2 = reg

/* Each pattern, and what must not match it */
static const struct mc_test loongarch_tests[] = {
	T("04 a8 bf 02", TEXT_MOV_IMM, .dst = A0, IMMS(-22, -22)),	/* li.w a0, -22 */
	T("04 a8 ff 02", TEXT_MOV_IMM, .dst = A0, IMMS(-22, -22)),	/* li.d a0, -22 */
	T("ec ff ff 15", TEXT_MOV_IMM, .dst = T0, IMMS(-4096, -4096)),	/* lu12i.w t0, -1 */
	T("2c 00 00 14", TEXT_OTHER, .defs = BIT(T0)),			/* lu12i.w t0, 1 */
	/* ori t0, t0, 1 */
	T("8c 05 80 03", TEXT_ALU_IMM, .dst = T0, SRC(T0), .op = TEXT_OR, IMMS(1, 1)),
	T("04 04 80 03", TEXT_OTHER, .defs = BIT(A0)),			/* ori a0, zero, 1 */
	T("e4 02 15 00", TEXT_MOV, .dst = A0, SRC(S0)),			/* move a0, s0 */
	T("04 5c 15 00", TEXT_MOV, .dst = A0, SRC(S0)),			/* or a0, zero, s0 */
	T("a4 18 15 00", TEXT_OR_REG, .dst = A0, .src = A1, .src2 = A2), /* or a0, a1, a2 */
	T("e4 02 c0 02", TEXT_MOV, .dst = A0, SRC(S0)),			/* addi.d a0, s0, 0 */
	T("e4 02 80 02", TEXT_SEXT32, .dst = A0, SRC(S0)),		/* addi.w a0, s0, 0 */
	T("e4 82 40 00", TEXT_SEXT32, .dst = A0, SRC(S0)),		/* slli.w a0, s0, 0 */
	T("e4 86 40 00", TEXT_OTHER, .defs = BIT(A0)),			/* slli.w a0, s0, 1 */
	T("e4 aa bf 02", TEXT_OTHER, .defs = BIT(A0)),			/* addi.w a0, s0, -22 */
	T("84 15 13 00", TEXT_MASK_EQZ, .dst = A0, .src = T0, .src2 = A1), /* maskeqz a0, t0, a1 */
	T("84 95 13 00", TEXT_MASK_NEZ, .dst = A0, .src = T0, .src2 = A1), /* masknez a0, t0, a1 */
	T("04 94 13 00", TEXT_OTHER, .defs = BIT(A0)),			/* masknez a0, zero, a1 */
	T("84 01 13 00", TEXT_OTHER, .defs = BIT(A0)),			/* maskeqz a0, t0, zero */
	T("a4 94 13 00", TEXT_OTHER, .defs = BIT(A0)),			/* masknez a0, a1, a1 */
	/* text_flow_fold() makes it a TEXT_CMP_IMM or a TEXT_OTHER */
	T("8c 91 12 00", TEXT_CMP, .src = T0, .src2 = A0, .defs = BIT(T0)), /* sltu t0, t0, a0 */
	T("04 94 12 00", TEXT_CMP, SRC(A1), .defs = BIT(A0)),		/* sltu a0, zero, a1 */
	T("8c 11 12 00", TEXT_OTHER, .defs = BIT(T0)),			/* slt t0, t0, a0 */
	T("00 00 40 03", TEXT_OTHER, .nop = true),			/* nop */
	T("a4 00 40 03", TEXT_OTHER, .defs = BIT(A0)),			/* andi a0, a1, 0 */
	T("00 00 72 38", TEXT_OTHER),					/* dbar 0 */
	T("04 c0 00 04", TEXT_OTHER, .defs = BIT(A0)),			/* csrrd a0, 0x30 */
	T("24 c0 00 04", TEXT_OTHER, .defs = BIT(A0)),			/* csrwr a0, 0x30 */
	T("a4 c0 00 04", TEXT_OTHER, .defs = BIT(A0)),			/* csrxchg a0, a1, 0x30 */
	/* hasUnmodeledSideEffects() */
	T("a4 08 48 06", TEXT_OTHER, .defs = TEXT_ALL_REGS),		/* iocsrrd.w a0, a1 */
	T("00 80 72 38", TEXT_OTHER, .defs = TEXT_ALL_REGS),		/* ibar 0 */
	/* The break of BUG() has no next instruction. No return value passes a break */
	T("01 00 2a 00", TEXT_OTHER, .defs = TEXT_ALL_REGS, .trap = true),	/* break 1 */
	T("00 00 2a 00", TEXT_OTHER, .defs = TEXT_ALL_REGS),		/* break 0 */
	T("00 00 2b 00", TEXT_OTHER, .defs = TEXT_ALL_REGS),		/* syscall 0 */
	T("00 80 48 06", TEXT_OTHER, .defs = TEXT_ALL_REGS),		/* idle 0 */
	/* A write of these which is missed would change the errors of a function in some kernel */
	T("a4 00 80 28", TEXT_OTHER, .defs = BIT(A0)),			/* ld.w a0, a1, 0 */
	T("a4 00 00 20", TEXT_OTHER, .defs = BIT(A0)),			/* ll.w a0, a1, 0 */
	T("a4 00 00 21", TEXT_OTHER, .defs = BIT(A0)),			/* sc.w a0, a1, 0 */
	T("c4 14 69 38", TEXT_OTHER, .defs = BIT(A0)),			/* amswap_db.w a0, a1, a2 */
	T("a4 18 10 00", TEXT_OTHER, .defs = BIT(A0)),			/* add.w a0, a1, a2 */
	T("04 94 11 00", TEXT_OTHER, .defs = BIT(A0)),			/* sub.d a0, zero, a1 */
	T("a4 fc 49 00", TEXT_OTHER, .defs = BIT(A0)),			/* srai.d a0, a1, 63 */
	T("a4 5c 00 00", TEXT_OTHER, .defs = BIT(A0)),			/* ext.w.b a0, a1 */
	T("a4 00 df 00", TEXT_OTHER, .defs = BIT(A0)),			/* bstrpick.d a0,a1,31,0 */
	T("a4 04 c0 03", TEXT_OTHER, .defs = BIT(A0)),			/* xori a0, a1, 1 */
	T("a4 fc 43 03", TEXT_OTHER, .defs = BIT(A0)),			/* andi a0, a1, 255 */
	T("04 00 00 1a", TEXT_OTHER, .defs = BIT(A0)),			/* pcalau12i a0, 0 */
	/* What is read, and the address */
	/* addi.d a0, a1, 64 */
	T("a4 00 c1 02", TEXT_OTHER, .defs = BIT(A0), .uses = BIT(A1), .base = BIT(A1), .off = 64),
	/* ld.d a0, a1, 64 */
	T("a4 00 c1 28", TEXT_OTHER, .defs = BIT(A0), .uses = BIT(A1), .load = true,
	  .base = BIT(A1), .off = 64),
	/* st.d a0, a1, 0 */
	T("a4 00 c0 29", TEXT_OTHER, .uses = BIT(A0) | BIT(A1), .base = BIT(A1), .store = true),
	/* st.w a0, sp, -12 */
	T("64 d0 bf 29", TEXT_OTHER, .uses = BIT(A0) | BIT(SP), .base = BIT(SP), .off = -12,
	  .store = true),
	/* ld.bu a0, a1, 1 */
	T("a4 04 00 2a", TEXT_OTHER, .defs = BIT(A0), .base = BIT(A1), .off = 1),
	/* ldptr.d a0, a1, 8 */
	T("a4 08 00 26", TEXT_OTHER, .defs = BIT(A0), .base = BIT(A1), .off = 8),
	/* stptr.w a0, a1, 8 */
	T("a4 08 00 25", TEXT_OTHER, .base = BIT(A1), .off = 8, .store = true),
	/* The control flow */
	T("00 40 00 50", TEXT_BRANCH, .imm = MC_TEST_ADDR + 0x40),	/* b */
	T("00 40 00 54", TEXT_CALL, .defs = BIT(RA), .imm = MC_TEST_ADDR + 0x40), /* bl */
	T("81 01 00 4c", TEXT_CALL, .defs = BIT(RA)),			/* jirl ra, t0, 0 */
	T("80 01 00 4c", TEXT_BRANCH),					/* jr t0 */
	T("20 00 00 4c", TEXT_RETURN),					/* ret */
	T("00 38 48 06", TEXT_OTHER, .defs = TEXT_ALL_REGS),		/* ertn */
	/* beqz a0, bnez a0, bltz a0, bgez a0 */
	T("80 40 00 40", TEXT_COND_BRANCH, .cond = TEXT_EQ, .imm = MC_TEST_ADDR + 0x40),
	T("80 40 00 44", TEXT_COND_BRANCH, .cond = (u8)~TEXT_EQ, .imm = MC_TEST_ADDR + 0x40),
	T("80 40 00 60", TEXT_COND_BRANCH, .cond = TEXT_LT, .imm = MC_TEST_ADDR + 0x40),
	T("80 40 00 64", TEXT_COND_BRANCH, .cond = (u8)~TEXT_LT, .imm = MC_TEST_ADDR + 0x40),
	/* bgtz a0 = blt zero, a0: no condition */
	T("04 40 00 60", TEXT_COND_BRANCH, .imm = MC_TEST_ADDR + 0x40),
	/* bltu t0, a0 */
	T("84 41 00 68", TEXT_COND_BRANCH, .src = T0, .src2 = A0, .imm = MC_TEST_ADDR + 0x40),
	/* bgeu a0, t0 */
	T("8c 40 00 6c", TEXT_COND_BRANCH, .src = A0, .src2 = T0, .imm = MC_TEST_ADDR + 0x40),
	T("8c 40 00 60", TEXT_COND_BRANCH, .imm = MC_TEST_ADDR + 0x40),	/* blt a0, t0 */
	T("04 40 00 68", TEXT_COND_BRANCH, .imm = MC_TEST_ADDR + 0x40),	/* bltu zero, a0 */
	{}
};

const struct mc_arch mc_arch = {
	.arch = {
		.retval = A0,
		.args = { A0, A1, A2, A3, A4, A5, A6, A7 },
		.nr_args = 8,
		/* LP64: $ra, $a0 to $a7 and $t0 to $t8. $r21 is the percpu base of the kernel */
		.caller_saved = BIT(RA) | GENMASK(T8, A0),
		.stack_pointer = BIT(SP),
	},
	.machine = EM_LOONGARCH,
	.triple = "loongarch64-unknown-linux-gnu",
	.features = "",
	.regs = "R0 R1 R2 R3 R4 R5 R6 R7 R8 R9 R10 R11 R12 R13 R14 R15 R16 R17 R18 R19 R20 "
		"R21 R22 R23 R24 R25 R26 R27 R28 R29 R30 R31",
	.zero_regs = "R0",
	/* eq, lt. The sign is tested by a compare with 0 */
	.conds = { TEXT_EQ, TEXT_LT },
	.patterns = loongarch_patterns,
	.tests = loongarch_tests,
};
