// SPDX-License-Identifier: GPL-2.0-only
/* Which values does a function return? See text_flow.h */

#include <string.h>

#include <linux/bits.h>
#include <linux/compiler.h>
#include <linux/err.h>

#include "text_flow.h"

/* Return the index of the instruction which runs after I if I does not branch */
static u32 next_insn(const struct text_flow *flow, u32 i)
{
	const struct text_insn *insn = &flow->insns[i];

	/* A function and its cold subfunctions are not adjacent */
	return i + 1 < flow->nr_insns && insn[1].addr == insn->addr + insn->len ?
	       i + 1 : TEXT_NO_INSN;
}

u32 text_flow_fallthrough(const struct text_flow *flow, u32 i)
{
	const struct text_insn *insn = &flow->insns[i];

	if (insn->kind == TEXT_BRANCH || insn->kind == TEXT_RETURN || insn->noreturn)
		return TEXT_NO_INSN;
	return next_insn(flow, i);
}

u32 text_flow_defs(const struct text_flow *flow, const struct text_insn *insn)
{
	/* endbr64, the ud2 or brk of WARN(): LLVM does not say what it writes. It may be nothing */
	if (insn->defs == TEXT_ALL_REGS)
		return 0;
	if (insn->kind == TEXT_CALL)
		return insn->defs | flow->arch->caller_saved;
	if (insn->kind != TEXT_OTHER && insn->kind != TEXT_CMP_IMM && insn->kind != TEXT_CMP &&
	    insn->kind < TEXT_BRANCH)
		return insn->defs | BIT(insn->dst);
	return insn->defs;
}

static u64 alu(const struct text_insn *insn, u64 v)
{
	switch (insn->op) {
	case TEXT_AND:
		v &= insn->imm;
		break;
	case TEXT_XOR:
		v ^= insn->imm;
		break;
	case TEXT_SUB:
		v -= insn->imm;
		break;
	case TEXT_OR:
		v |= insn->imm;
		break;
	}
	return insn->is32 ? (u32)v : v;
}

static bool is_err_limit(u64 value)
{
	return value == -(u64)MAX_ERRNO || value == -(u64)MAX_ERRNO - 1;
}

/* Does the constant of instruction I, if any, stand for a single value? */
static bool is_constant(const struct text_flow *flow, u32 i)
{
	return i != TEXT_NO_INSN && flow->insns[i].imm == flow->insns[i].imm2;
}

/*
 * A compare of two registers, one of which holds a constant: compare the other
 * one with the constant. A TEXT_CMP which does not become a TEXT_CMP_IMM is any
 * other instruction.
 */
static void fold_cmp(struct text_flow *flow, struct text_insn *insn, const u32 *def)
{
	u32 left = def[insn->src], right = def[insn->src2];
	u8 src = insn->src;
	u32 c = right;

	/*
	 * Both operands may be constants, e.g. IS_ERR(ERR_PTR(-ENOMEM)).
	 * Prefer the limit so that transfer() drops the error, whichever
	 * way round the compiler compares the two registers.
	 */
	if (is_constant(flow, left) &&
	    (!is_constant(flow, right) || is_err_limit(flow->insns[left].imm))) {
		c = left;
		src = insn->src2;
	}
	if (insn->src == insn->src2 || !is_constant(flow, c)) {
		if (insn->kind == TEXT_CMP)
			insn->kind = TEXT_OTHER;
		return;
	}
	if (insn->kind == TEXT_CMP)
		insn->kind = TEXT_CMP_IMM;
	insn->src = insn->src2 = src;
	insn->imm2 = flow->insns[c].imm;
	/* The target of a branch stays */
	if (insn->kind == TEXT_CMP_IMM)
		insn->imm = insn->imm2;
}

void text_flow_fold(struct text_flow *flow)
{
	/* The instruction which has left a constant in each register */
	u32 def[TEXT_MAX_REGS], i, r;

	for (i = 0; i < flow->nr_insns; i++) {
		struct text_insn *insn = &flow->insns[i];
		u32 defs = insn->defs;

		/* The function or a cold subfunction begins */
		if (!i || next_insn(flow, i - 1) == TEXT_NO_INSN)
			for (r = 0; r < TEXT_MAX_REGS; r++)
				def[r] = TEXT_NO_INSN;
		if (insn->kind == TEXT_ALU_IMM && def[insn->src] != TEXT_NO_INSN) {
			insn->kind = TEXT_MOV_IMM;
			insn->imm2 = alu(insn, flow->insns[def[insn->src]].imm2);
			insn->imm = alu(insn, flow->insns[def[insn->src]].imm);
		}
		if (insn->kind == TEXT_CMP || insn->kind == TEXT_COND_BRANCH)
			fold_cmp(flow, insn, def);
		if (insn->kind == TEXT_BRANCH || insn->kind == TEXT_RETURN)
			defs = TEXT_ALL_REGS;
		else if (insn->kind == TEXT_CALL)
			defs |= flow->arch->caller_saved;
		else if (insn->kind != TEXT_OTHER && insn->kind != TEXT_CMP_IMM &&
			 insn->kind != TEXT_COND_BRANCH)
			defs |= BIT(insn->dst);
		for (r = 0; defs && r < TEXT_MAX_REGS; r++)
			if (defs & BIT(r))
				def[r] = TEXT_NO_INSN;
		if (insn->kind == TEXT_MOV_IMM)
			def[insn->dst] = i;
	}
}

static u32 insn_at(const struct text_flow *flow, u64 addr)
{
	u32 lo = 0, hi = flow->nr_insns;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		if (flow->insns[mid].addr < addr)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo < flow->nr_insns && flow->insns[lo].addr == addr ? lo : TEXT_NO_INSN;
}

void text_flow_resolve_branches(struct text_flow *flow)
{
	u32 i;

	for (i = 0; i < flow->nr_insns; i++) {
		struct text_insn *insn = &flow->insns[i];

		insn->target = TEXT_NO_INSN;
		if ((insn->kind == TEXT_BRANCH || insn->kind == TEXT_COND_BRANCH) && insn->imm) {
			insn->target = insn_at(flow, insn->imm);
			if (insn->target != TEXT_NO_INSN)
				flow->insns[insn->target].branch_target = true;
		}
	}
}

static void join(struct text_facts *facts, const struct text_flow *flow, u32 i)
{
	if (i == TEXT_NO_INSN)
		return;
	facts->same |= flow->facts[i].same;
	facts->zext |= flow->facts[i].zext;
	facts->sext |= flow->facts[i].sext;
}

static void kill(struct text_facts *facts, u32 regs)
{
	facts->same &= ~regs;
	facts->zext &= ~regs;
	facts->sext &= ~regs;
}

enum cast { SAME, ZEXT, SEXT };

/* The facts of DST behind "dst = cast(src)" are those of SRC before it */
static void copy(struct text_facts *in, const struct text_facts *out, u8 dst, u8 src,
		 enum cast cast)
{
	bool same = out->same & BIT(dst), zext = out->zext & BIT(dst), sext = out->sext & BIT(dst);

	if (same && cast == SAME)
		in->same |= BIT(src);
	if (zext || (same && cast == ZEXT))
		in->zext |= BIT(src);
	if (sext || (same && cast == SEXT))
		in->sext |= BIT(src);
}

/* Return the facts before instruction I */
static struct text_facts transfer(const struct text_flow *flow, u32 i)
{
	const struct text_insn *insn = &flow->insns[i];
	struct text_facts out = {}, in;
	enum cast cast;

	switch (insn->kind) {
	case TEXT_RETURN:
		out.same = BIT(flow->arch->retval);
		return out;
	case TEXT_BRANCH:
		join(&out, flow, insn->target);
		return out;
	case TEXT_COND_BRANCH:
		join(&out, flow, insn->target);
		break;
	}
	join(&out, flow, next_insn(flow, i));
	/* An effect: the paths without one end here */
	if (insn->pointers)
		out = (struct text_facts){};

	in = out;
	kill(&in, insn->defs);
	switch (insn->kind) {
	case TEXT_CALL:
		kill(&in, flow->arch->caller_saved);
		break;
	case TEXT_MOV_IMM:
	case TEXT_ALU_IMM:
	case TEXT_AND_REG:
	case TEXT_OR_REG:
		kill(&in, BIT(insn->dst));
		break;
	case TEXT_MASK_EQZ:
	case TEXT_MASK_NEZ:
	case TEXT_MOV:
	case TEXT_SEXT32:
	case TEXT_SELECT:
	case TEXT_SELECT_IMM:
		cast = insn->kind == TEXT_SEXT32 ? SEXT : insn->is32 ? ZEXT : SAME;
		kill(&in, BIT(insn->dst));
		copy(&in, &out, insn->dst, insn->src, cast);
		if (insn->kind == TEXT_SELECT)
			copy(&in, &out, insn->dst, insn->src2, cast);
		break;
	case TEXT_CMP_IMM:
	case TEXT_COND_BRANCH:
		/* IS_ERR(src) ? NULL : src. Count no error which the function tests itself */
		if (!insn->is32 && is_err_limit(insn->imm2))
			kill(&in, BIT(insn->src));
		break;
	}
	return in;
}

/* Return the registers which hold a based pointer behind INSN, if BASED do before it */
static u32 transfer_based(const struct text_flow *flow, const struct text_insn *insn, u32 based)
{
	u32 defs = text_flow_defs(flow, insn);

	if (insn->kind == TEXT_CALL || insn->kind == TEXT_MOV_IMM || insn->load ||
	    !(insn->uses & based))
		return based & ~defs;
	/* push %rdi reads a based pointer and writes the stack pointer */
	return (based | defs) & ~flow->arch->stack_pointer;
}

/* Join OUT into the facts before instruction I. Return true if they change */
static bool join_reach(struct text_flow *flow, u32 i, const struct text_reach *out)
{
	struct text_reach *in, old;

	if (i == TEXT_NO_INSN)
		return false;
	in = &flow->reach[i];
	old = *in;
	in->based |= out->based;
	if (in->path < out->path)
		in->path = out->path;
	return memcmp(in, &old, sizeof(old));
}

/* Sweep from the first instruction to the last one until nothing changes */
static void solve_forward(struct text_flow *flow)
{
	const struct text_reach entry = { flow->args, TEXT_CLEAN_PATH };
	bool changed;
	u32 i;

	memset(flow->reach, 0, flow->nr_insns * sizeof(*flow->reach));
	join_reach(flow, insn_at(flow, flow->entry), &entry);
	do {
		changed = false;
		for (i = 0; i < flow->nr_insns; i++) {
			const struct text_insn *insn = &flow->insns[i];
			struct text_reach out = flow->reach[i];

			out.based = transfer_based(flow, insn, out.based);
			if (insn->pointers)
				out.path = TEXT_EFFECT_PATH;
			if (insn->kind == TEXT_BRANCH || insn->kind == TEXT_COND_BRANCH)
				changed |= join_reach(flow, insn->target, &out);
			if (insn->kind != TEXT_BRANCH && insn->kind != TEXT_RETURN)
				changed |= join_reach(flow, next_insn(flow, i), &out);
		}
	} while (changed);
}

/*
 * (c ? x : 0) | (c ? 0 : y) selects x or y. GCC emits the masks next
 * to each other. Clang may load the second constant between them.
 * Do not follow an ordinary OR, or a path that bypasses either mask.
 */
static bool masked_select(const struct text_flow *flow, u32 i)
{
	const struct text_insn *or_insn = &flow->insns[i], *a, *b;
	u32 j;

	if (i < 2)
		return false;
	b = &flow->insns[i - 1];
	j = i - 2;
	if (j && flow->insns[j].kind == TEXT_MOV_IMM)
		j--;
	a = &flow->insns[j];
	if (!((a->kind == TEXT_MASK_EQZ && b->kind == TEXT_MASK_NEZ) ||
	      (a->kind == TEXT_MASK_NEZ && b->kind == TEXT_MASK_EQZ)))
		return false;
	if (a->src2 != b->src2 || a->dst == a->src2 || a->dst == b->dst)
		return false;
	if ((BIT(or_insn->src) | BIT(or_insn->src2)) != (BIT(a->dst) | BIT(b->dst)))
		return false;
	if (j + 3 == i && (a[1].dst == a->dst || a[1].dst == a->src2))
		return false;
	for (; j < i; j++)
		if (next_insn(flow, j) != j + 1 || flow->insns[j + 1].branch_target)
			return false;
	return true;
}

/*
 * Sweep from the last instruction to the first one until nothing changes. The
 * sets only grow, and one more sweep is needed only for what goes around a loop.
 */
void text_flow_solve(struct text_flow *flow)
{
	bool changed;
	u32 i;

	memset(flow->facts, 0, flow->nr_insns * sizeof(*flow->facts));
	for (i = 0; i < flow->nr_insns; i++)
		if (flow->insns[i].kind == TEXT_OR_REG && masked_select(flow, i))
			flow->insns[i].kind = TEXT_SELECT;
	/* Where do the pointers go? A call which gets none is not an effect. Then the paths */
	solve_forward(flow);
	for (i = 0; i < flow->nr_insns; i++)
		flow->insns[i].pointers &= flow->reach[i].based;
	solve_forward(flow);
	do {
		changed = false;
		for (i = flow->nr_insns; i--; ) {
			struct text_facts *old = &flow->facts[i], new = transfer(flow, i);

			if (new.same == old->same && new.zext == old->zext && new.sext == old->sext)
				continue;
			*old = new;
			changed = true;
		}
	} while (changed);
}

struct text_facts text_flow_out(const struct text_flow *flow, u32 i)
{
	struct text_facts out = {};

	join(&out, flow, next_insn(flow, i));
	return out;
}
