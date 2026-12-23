// SPDX-License-Identifier: GPL-2.0-only
/* Check the permissions of real verifier allocations without faulting on them. */
#include <kunit/test.h>
#include <linux/bpf_verifier.h>
#include <linux/fdtable.h>
#include <linux/filter.h>
#include <linux/mm.h>
#include <linux/vmalloc.h>

#ifdef CONFIG_ARM64
#include <linux/mmu_context.h>
#endif

static void free_fixup_env(void *ptr)
{
	struct bpf_verifier_env *env = ptr;

	bpf_patch_list_free(env);
	vfree(env->insn_aux_data);
	if (env->prog)
		__bpf_prog_free(env->prog);
}

static struct bpf_verifier_env *fixup_env(struct kunit *test, const struct bpf_insn *insns,
					  u32 len)
{
	static const struct bpf_verifier_ops ops = { .get_func_proto = bpf_base_func_proto };
	struct bpf_verifier_env *env;

	env = kunit_kzalloc(test, sizeof(*env), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, env);
	env->subprog_info = kunit_kcalloc(test, 2, sizeof(*env->subprog_info), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, env->subprog_info);
	KUNIT_ASSERT_EQ(test, kunit_add_action_or_reset(test, free_fixup_env, env), 0);
	env->ops = &ops;
	env->subprog_cnt = 1;
	env->subprog_info[1].start = len;
	env->insn_aux_data = vzalloc(array_size(len, sizeof(*env->insn_aux_data)));
	KUNIT_ASSERT_NOT_NULL(test, env->insn_aux_data);
	env->insn_aux_data_len = len;
	env->prog = bpf_prog_alloc_for_verifier(bpf_prog_size(len), GFP_KERNEL, true);
	KUNIT_ASSERT_NOT_NULL(test, env->prog);
	env->prog->type = BPF_PROG_TYPE_SCHED_CLS;
	env->prog->len = len;
	memcpy(env->prog->insnsi, insns, len * sizeof(*insns));
	KUNIT_ASSERT_EQ(test, bpf_prog_seal_insns(env->prog), 0);
	return env;
}

/* Exercise both helper prefixes and the ordinary call in the same pass. */
static void insn_ro_helper_calls(struct kunit *test)
{
	const struct bpf_insn calls[] = {
		BPF_RAW_INSN(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_timer_set_callback),
		BPF_RAW_INSN(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_per_cpu_ptr),
		BPF_RAW_INSN(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_ktime_get_ns),
		BPF_EXIT_INSN(),
	};
	struct bpf_verifier_env *env = fixup_env(test, calls, ARRAY_SIZE(calls));
	const u32 pos[] = { 2, 4, 5 };
	struct bpf_insn *out;
	u32 i;

	env->insn_aux_data[0].arg_prog = BPF_REG_3;
	env->insn_aux_data[1].call_with_percpu_alloc_ptr = 1;
	for (i = 0; i < ARRAY_SIZE(pos); i++)
		KUNIT_ASSERT_NOT_NULL(test, bpf_base_func_proto(calls[i].imm, env->prog));
	KUNIT_ASSERT_EQ(test, bpf_do_misc_fixups(env), 0);
	KUNIT_ASSERT_EQ(test, env->prog->len, 7U);
	out = env->prog->insnsi;
	KUNIT_EXPECT_EQ(test, out[0].code, BPF_LD | BPF_IMM | BPF_DW);
	KUNIT_EXPECT_EQ(test, (int)out[0].dst_reg, BPF_REG_3);
	KUNIT_EXPECT_EQ(test, out[3].code, BPF_LDX | BPF_MEM | BPF_DW);
	for (i = 0; i < ARRAY_SIZE(pos); i++) {
		const struct bpf_func_proto *fn = bpf_base_func_proto(calls[i].imm, env->prog);
		struct bpf_insn expected = BPF_EMIT_CALL(fn->func);

		KUNIT_EXPECT_MEMEQ(test, &out[pos[i]], &expected, sizeof(expected));
	}
	KUNIT_EXPECT_EQ(test, out[6].code, BPF_JMP | BPF_EXIT);
}

/* The first three instructions already have liveness and stack annotations. */
static void insn_ro_probe_metadata(struct kunit *test)
{
	const struct bpf_insn insns[] = {
		BPF_LDX_MEM(BPF_W, BPF_REG_0, BPF_REG_1, 0),
		BPF_LDX_MEM(BPF_H, BPF_REG_0, BPF_REG_1, 0),
		BPF_ATOMIC_OP(BPF_W, BPF_CMPXCHG, BPF_REG_1, BPF_REG_2, 0),
		BPF_LDX_MEM(BPF_B, BPF_REG_0, BPF_REG_1, 0),
		BPF_EXIT_INSN(),
	};
	struct bpf_verifier_env *env = fixup_env(test, insns, ARRAY_SIZE(insns));
	struct bpf_insn_aux_data *aux = env->insn_aux_data;
	const struct bpf_insn *out;
	int i;

	aux[0].ptr_type = PTR_TO_BTF_ID;
	aux[1].ptr_type = PTR_TO_ARENA;
	aux[2].ptr_type = PTR_TO_ARENA;
	aux[3].ptr_type = PTR_TO_ARENA;
	aux[3].nospec = true;
	for (i = 0; i < 3; i++)
		aux[i].non_stack_access = true;
	KUNIT_ASSERT_EQ(test, bpf_convert_ctx_accesses(env), 0);
	KUNIT_ASSERT_EQ(test, env->prog->len, 6U);
	out = env->prog->insnsi;
	KUNIT_EXPECT_EQ(test, out[0].code, BPF_LDX | BPF_PROBE_MEM | BPF_W);
	KUNIT_EXPECT_EQ(test, out[1].code, BPF_LDX | BPF_PROBE_MEM32 | BPF_H);
	KUNIT_EXPECT_EQ(test, out[2].code, BPF_STX | BPF_PROBE_ATOMIC | BPF_W);
	KUNIT_EXPECT_EQ(test, out[3].code, BPF_ST | BPF_NOSPEC);
	KUNIT_EXPECT_EQ(test, out[4].code, BPF_LDX | BPF_PROBE_MEM32 | BPF_B);
	KUNIT_EXPECT_EQ(test, out[5].code, BPF_JMP | BPF_EXIT);
	for (i = 0; i < 3; i++) {
		KUNIT_EXPECT_FALSE(test, env->insn_aux_data[i].zext_dst);
		KUNIT_EXPECT_TRUE(test, env->insn_aux_data[i].non_stack_access);
	}
	KUNIT_EXPECT_EQ(test, env->prog->aux->num_exentries, 4U);
}

static void insn_ro_reserve_limit(struct kunit *test)
{
	struct bpf_patch_list pl = {
		.insn_cnt = BPF_PROG_MAX_LEN,
		.insn_cap = BPF_PROG_MAX_LEN,
	};

	KUNIT_EXPECT_EQ(test, bpf_patch_list_reserve_insns(&pl, 0), 0);
	KUNIT_EXPECT_EQ(test, bpf_patch_list_reserve_insns(&pl, 1), -E2BIG);
	KUNIT_EXPECT_EQ(test, bpf_patch_list_reserve_insns(&pl, U32_MAX), -E2BIG);
	pl.insn_cnt--;
	KUNIT_EXPECT_EQ(test, bpf_patch_list_reserve_insns(&pl, 1), 0);
}

#ifdef CONFIG_BPF_PROG_INSN_RO
#define INSNS_PER_PAGE (PAGE_SIZE / sizeof(struct bpf_insn))

/* Each test owns its allocation, so the page tables remain live throughout. */
static void expect_pte(struct kunit *test, const void *ptr, bool writable)
{
	unsigned long addr = (unsigned long)kasan_reset_tag(ptr);
	pgd_t *pgd = pgd_offset_k(addr);
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;
	pte_t pte;

	KUNIT_ASSERT_FALSE(test, pgd_none(*pgd) || pgd_leaf(*pgd) || pgd_bad(*pgd));
	p4d = p4d_offset(pgd, addr);
	KUNIT_ASSERT_FALSE(test, p4d_none(*p4d) || p4d_leaf(*p4d) || p4d_bad(*p4d));
	pud = pud_offset(p4d, addr);
	KUNIT_ASSERT_FALSE(test, pud_none(*pud) || pud_leaf(*pud) || pud_bad(*pud));
	pmd = pmd_offset(pud, addr);
	KUNIT_ASSERT_FALSE(test, pmd_none(*pmd) || pmd_leaf(*pmd) || pmd_bad(*pmd));
	pte = ptep_get(pte_offset_kernel(pmd, addr));
	KUNIT_ASSERT_TRUE(test, pte_present(pte));
	KUNIT_EXPECT_EQ(test, !!pte_write(pte), writable);
}

static void expect_sealed(struct kunit *test, const struct bpf_prog *prog)
{
	u32 i;

	KUNIT_ASSERT_TRUE(test, PAGE_ALIGNED(prog->insnsi));
	KUNIT_ASSERT_GE(test, prog->pages, 2);
	expect_pte(test, prog, true);
	for (i = 0; i < prog->pages - 1; i++) {
		const void *addr = prog->insnsi + i * INSNS_PER_PAGE;
		struct page *page;

		expect_pte(test, addr, false);
#ifdef CONFIG_ARM64
		if (!rodata_full)
			continue;
#endif
		page = vmalloc_to_page(addr);
		KUNIT_ASSERT_NOT_NULL(test, page);
		expect_pte(test, page_address(page), false);
	}
}

static void alloc_prog(struct kunit *test, u32 len, bool stats)
{
	struct bpf_prog *prog;

	prog = bpf_prog_alloc_for_verifier(bpf_prog_size(len), GFP_KERNEL, stats);
	KUNIT_ASSERT_NOT_NULL(test, prog);
	test->priv = prog;
	prog->len = len;
	prog->insnsi[0] = BPF_MOV64_IMM(BPF_REG_0, 7);
	prog->insnsi[len - 1] = BPF_EXIT_INSN();
	KUNIT_ASSERT_EQ(test, bpf_prog_seal_insns(prog), 0);
	expect_sealed(test, prog);
}

static void free_prog(struct kunit *test)
{
	if (test->priv)
		__bpf_prog_free(test->priv);
}

static void insn_ro_reuse(struct kunit *test)
{
	const struct bpf_insn insns[] = { BPF_MOV64_IMM(BPF_REG_0, 7), BPF_EXIT_INSN() };
	const struct bpf_insn patch[] = {
		BPF_MOV64_IMM(BPF_REG_0, 4),
		BPF_MOV64_IMM(BPF_REG_0, 5),
	};
	struct bpf_verifier_env *env = fixup_env(test, insns, ARRAY_SIZE(insns));
	struct bpf_prog *orig = env->prog, *second;
	struct bpf_prog_aux *aux = orig->aux;
	const struct bpf_insn *last;

	last = bpf_patch_list_add(env, 0, patch, ARRAY_SIZE(patch));
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, last);
	KUNIT_ASSERT_EQ(test, bpf_patch_list_commit(env), 0);
	second = env->prog;
	KUNIT_ASSERT_PTR_NE(test, second, orig);
	KUNIT_ASSERT_PTR_EQ(test, env->patch_list.spare, orig);
	KUNIT_EXPECT_NULL(test, orig->aux);
	KUNIT_EXPECT_FALSE(test, orig->stats);
	expect_sealed(test, orig);
	expect_sealed(test, second);

	last = bpf_patch_list_add(env, 1, patch, ARRAY_SIZE(patch));
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, last);
	KUNIT_ASSERT_EQ(test, bpf_patch_list_commit(env), 0);
	KUNIT_ASSERT_PTR_EQ(test, env->prog, orig);
	KUNIT_ASSERT_PTR_EQ(test, env->patch_list.spare, second);
	KUNIT_ASSERT_PTR_EQ(test, orig->aux, aux);
	KUNIT_ASSERT_PTR_EQ(test, aux->prog, orig);
	KUNIT_EXPECT_EQ(test, orig->len, 4U);
	KUNIT_EXPECT_EQ(test, orig->insnsi[2].imm, 5);
	KUNIT_EXPECT_EQ(test, orig->insnsi[3].code, BPF_JMP | BPF_EXIT);
	expect_sealed(test, orig);
	expect_sealed(test, second);
}

static void insn_ro_batch(struct kunit *test)
{
	const struct bpf_insn first = BPF_MOV64_IMM(BPF_REG_0, 11);
	const struct bpf_insn gap = BPF_MOV64_IMM(BPF_REG_0, 23);
	const struct bpf_insn last = BPF_MOV64_IMM(BPF_REG_0, 37);
	struct bpf_insn_batch batch __free(bpf_insn_batch) = {};
	struct bpf_prog *prog;

	alloc_prog(test, 5, true);
	prog = test->priv;
	KUNIT_ASSERT_EQ(test, bpf_prog_queue_insns(prog, &batch, 0, &first, 1), 0);
	KUNIT_ASSERT_EQ(test, bpf_prog_replace_insn(prog, 1, gap), 0);
	KUNIT_ASSERT_EQ(test, bpf_prog_queue_insns(prog, &batch, 2, &last, 1), 0);
	KUNIT_EXPECT_EQ(test, batch.cnt, 3U);
	KUNIT_ASSERT_EQ(test, bpf_prog_queue_insns(prog, &batch, 0, &last, 1), 0);
	KUNIT_EXPECT_EQ(test, prog->insnsi[0].imm, 11);
	KUNIT_EXPECT_EQ(test, prog->insnsi[1].imm, 23);
	KUNIT_EXPECT_EQ(test, prog->insnsi[2].imm, 37);
	KUNIT_ASSERT_EQ(test, bpf_prog_flush_insns(prog, &batch), 0);
	KUNIT_EXPECT_EQ(test, prog->insnsi[0].imm, 37);
	KUNIT_EXPECT_EQ(test, bpf_prog_queue_insns(prog, &batch, U32_MAX, &last, 1), -EINVAL);
	KUNIT_EXPECT_EQ(test, bpf_prog_replace_insns(prog, prog->len, &last, 0), 0);
	expect_sealed(test, prog);
}

static void insn_ro_rewrite(struct kunit *test)
{
	struct bpf_insn mov = BPF_MOV64_IMM(BPF_REG_0, 19);
	struct bpf_prog *prog;

	alloc_prog(test, 2, true);
	prog = test->priv;
	KUNIT_ASSERT_EQ(test, bpf_prog_replace_insn(prog, 0, mov), 0);
	KUNIT_EXPECT_MEMEQ(test, prog->insnsi, &mov, sizeof(mov));
	KUNIT_EXPECT_EQ(test, bpf_prog_replace_insn(prog, prog->len, mov), -EINVAL);
	KUNIT_EXPECT_EQ(test, bpf_prog_replace_insn(prog, U32_MAX, mov), -EINVAL);
	KUNIT_EXPECT_EQ(test, prog->insnsi[1].code, BPF_JMP | BPF_EXIT);
	expect_sealed(test, prog);
}

static void insn_ro_limits(struct kunit *test)
{
	struct bpf_insn_batch batch __free(bpf_insn_batch) = {};
	struct bpf_patch_list pl = {};
	struct bpf_patch_image img;
	struct bpf_insn mov = BPF_MOV64_IMM(BPF_REG_0, 19);
	struct bpf_prog *prog;

	prog = bpf_prog_alloc(bpf_prog_size(2), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, prog);
	KUNIT_EXPECT_EQ(test, bpf_prog_seal_insns(prog), -EINVAL);
	__bpf_prog_free(prog);

	alloc_prog(test, 2, true);
	prog = test->priv;
	KUNIT_EXPECT_EQ(test, bpf_prog_queue_imm64(prog, &batch, 1, 0), -EINVAL);
	prog->len = INSNS_PER_PAGE + 1;
	KUNIT_EXPECT_EQ(test, bpf_prog_replace_insn(prog, 0, mov), -EINVAL);
	prog->len = 2;
	KUNIT_ASSERT_EQ(test, bpf_prog_lock_ro(prog), 0);
	KUNIT_EXPECT_TRUE(test, prog->insns_final);
	KUNIT_EXPECT_EQ(test, bpf_prog_replace_insn(prog, 0, mov), -EPERM);
	KUNIT_EXPECT_EQ(test, bpf_prog_queue_insns(prog, &batch, 0, &mov, 1), -EPERM);
	KUNIT_EXPECT_EQ(test, bpf_patch_list_build(&pl, prog, &img), -EPERM);
	bpf_patch_image_free(&img);
	KUNIT_EXPECT_EQ(test, prog->insnsi[0].imm, 7);
	expect_pte(test, prog->insnsi, false);
}

#ifndef CONFIG_BPF_JIT_ALWAYS_ON
static void insn_ro_interpreter(struct kunit *test)
{
	struct bpf_prog *prog;

	alloc_prog(test, 2, true);
	prog = test->priv;
	KUNIT_ASSERT_EQ(test, bpf_prog_lock_ro(prog), 0);
	expect_pte(test, prog, false);
	expect_pte(test, prog->insnsi, false);
}
#endif

static void insn_ro_cross_page(struct kunit *test)
{
	struct bpf_insn_batch batch __free(bpf_insn_batch) = {};
	const struct bpf_insn pair[] = { BPF_LD_IMM64(BPF_REG_0, 1) };
	const u64 value = 0x1234567887654321ULL;
	u32 off = INSNS_PER_PAGE - 1;
	struct bpf_prog *prog;

	alloc_prog(test, off + 3, false);
	prog = test->priv;
	KUNIT_ASSERT_FALSE(test, prog->stats);
	KUNIT_ASSERT_EQ(test, bpf_prog_replace_insns(prog, off, pair, ARRAY_SIZE(pair)), 0);
	KUNIT_ASSERT_EQ(test, bpf_prog_queue_imm64(prog, &batch, off, value), 0);
	KUNIT_ASSERT_EQ(test, bpf_prog_flush_insns(prog, &batch), 0);
	KUNIT_EXPECT_EQ(test, (u32)prog->insnsi[off].imm, lower_32_bits(value));
	KUNIT_EXPECT_EQ(test, (u32)prog->insnsi[off + 1].imm, upper_32_bits(value));
	expect_sealed(test, prog);
}

static void insn_ro_resize(struct kunit *test)
{
	struct bpf_prog *prog, *new;
	struct bpf_prog_aux *aux;

	alloc_prog(test, 2, true);
	prog = test->priv;
	aux = prog->aux;
	new = bpf_prog_realloc(prog, bpf_prog_size(2 * INSNS_PER_PAGE + 1), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, new);
	test->priv = new;
	KUNIT_EXPECT_PTR_EQ(test, new->aux, aux);
	KUNIT_EXPECT_PTR_EQ(test, aux->prog, new);
	KUNIT_EXPECT_EQ(test, new->len, 2U);
	KUNIT_EXPECT_EQ(test, new->insnsi[0].imm, 7);
	KUNIT_EXPECT_EQ(test, new->insnsi[1].code, BPF_JMP | BPF_EXIT);
	KUNIT_EXPECT_EQ(test, new->pages, 4);
	KUNIT_EXPECT_NULL(test, bpf_prog_realloc(new, U32_MAX, GFP_KERNEL));
	KUNIT_EXPECT_PTR_EQ(test, aux->prog, new);
	expect_sealed(test, new);
}

KUNIT_DEFINE_ACTION_WRAPPER(free_test_image, bpf_patch_image_free, struct bpf_patch_image *);
KUNIT_DEFINE_ACTION_WRAPPER(put_test_prog, bpf_prog_put, struct bpf_prog *);

KUNIT_DEFINE_ACTION_WRAPPER(free_test_queue, bpf_patch_list_release, struct bpf_patch_list *);

/* Queue edits leave the source program intact. */
static void insn_ro_queue(struct kunit *test)
{
	const struct bpf_insn patch[] = {
		BPF_MOV64_IMM(BPF_REG_0, 1),
		BPF_ALU64_IMM(BPF_ADD, BPF_REG_0, 2),
	};
	struct bpf_insn tail = BPF_ALU64_IMM(BPF_ADD, BPF_REG_0, 3);
	struct bpf_insn head = BPF_MOV64_IMM(BPF_REG_0, 4);
	struct bpf_patch_list *pl;
	const struct bpf_insn *last;
	struct bpf_insn *insns;
	struct bpf_prog *prog;
	int ret;

	alloc_prog(test, 2, true);
	prog = test->priv;
	pl = kunit_kzalloc(test, sizeof(*pl), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, pl);
	ret = kunit_add_action_or_reset(test, free_test_queue, pl);
	KUNIT_ASSERT_EQ(test, ret, 0);
	last = __bpf_patch_list_add(pl, prog, 0, patch, ARRAY_SIZE(patch));
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, last);
	last = __bpf_patch_list_add(pl, prog, 0, &tail, 1);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, last);
	KUNIT_ASSERT_EQ(test, __bpf_patch_list_insert(pl, prog, 0, &head, 1, false), 0);
	KUNIT_EXPECT_MEMEQ(test, &pl->insns[0], &head, sizeof(head));
	KUNIT_EXPECT_MEMEQ(test, &pl->insns[1], &patch[0], sizeof(head));
	KUNIT_EXPECT_MEMEQ(test, &pl->insns[2], &tail, sizeof(tail));

	insns = kunit_kzalloc(test, PAGE_SIZE, GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, insns);
	insns[INSNS_PER_PAGE - 1] = tail;
	ret = __bpf_patch_list_insert(pl, prog, 0, insns, INSNS_PER_PAGE, true);
	KUNIT_ASSERT_EQ(test, ret, 0);
	KUNIT_ASSERT_EQ(test, pl->insn_cnt, (u32)INSNS_PER_PAGE + 3);
	KUNIT_EXPECT_MEMEQ(test, &pl->insns[0], &head, sizeof(head));
	KUNIT_EXPECT_MEMEQ(test, &pl->insns[3], insns, PAGE_SIZE);
	KUNIT_EXPECT_EQ(test, prog->insnsi[0].imm, 7);
	expect_sealed(test, prog);
}

/* Build a replacement, discard it, then repeat and install it. */
static void insn_ro_patch_image(struct kunit *test)
{
	struct bpf_insn insns[] = {
		BPF_MOV64_IMM(BPF_REG_0, 3),
		BPF_ALU64_IMM(BPF_ADD, BPF_REG_0, 4),
	};
	struct bpf_insn_patch patch = { .off = 0, .len = ARRAY_SIZE(insns), .self = 1 };
	struct bpf_patch_list pl = {
		.patches = &patch, .cnt = 1,
		.insns = insns, .insn_cnt = ARRAY_SIZE(insns),
	};
	struct bpf_patch_image *img;
	struct bpf_prog *prog;
	int ret;

	alloc_prog(test, 2, true);
	prog = test->priv;
	img = kunit_kzalloc(test, sizeof(*img), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, img);
	ret = kunit_add_action_or_reset(test, free_test_image, img);
	KUNIT_ASSERT_EQ(test, ret, 0);
	KUNIT_ASSERT_EQ(test, bpf_patch_list_build(&pl, prog, img), 0);
	KUNIT_ASSERT_NOT_NULL(test, img->replacement);
	expect_sealed(test, img->replacement);
	bpf_patch_image_free(img);
	KUNIT_ASSERT_PTR_EQ(test, prog->aux->prog, prog);
	KUNIT_ASSERT_EQ(test, prog->insnsi[0].imm, 7);
	expect_sealed(test, prog);

	KUNIT_ASSERT_EQ(test, bpf_patch_list_build(&pl, prog, img), 0);
	prog = bpf_patch_image_install(prog, img, &pl);
	test->priv = prog;
	KUNIT_ASSERT_NOT_NULL(test, pl.spare);
	__bpf_prog_free(pl.spare);
	KUNIT_EXPECT_PTR_EQ(test, prog->aux->prog, prog);
	KUNIT_EXPECT_EQ(test, prog->len, 3U);
	KUNIT_EXPECT_MEMEQ(test, prog->insnsi, insns, sizeof(insns));
	KUNIT_EXPECT_EQ(test, prog->insnsi[2].code, BPF_JMP | BPF_EXIT);
	expect_sealed(test, prog);
}

/* Keep the unblinded image unchanged until the JIT chooses its result. */
static void insn_ro_blinding(struct kunit *test)
{
	struct bpf_insn mov = BPF_MOV64_IMM(BPF_REG_0, 0);
	struct bpf_prog *orig, *new;

	alloc_prog(test, 2, true);
	orig = test->priv;
	orig->blinding_requested = 1;

	/* Multi-insn replacement and fallback to the original. */
	new = bpf_jit_blind_constants(NULL, orig);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, new);
	KUNIT_ASSERT_PTR_NE(test, new, orig);
	KUNIT_EXPECT_TRUE(test, new->blinded);
	KUNIT_EXPECT_GT(test, new->len, orig->len);
	KUNIT_EXPECT_EQ(test, orig->insnsi[0].imm, 7);
	expect_sealed(test, new);
	expect_sealed(test, orig);
	bpf_jit_prog_release_other(orig, new);
	KUNIT_EXPECT_PTR_EQ(test, orig->aux->prog, orig);

	/* A zero MOV becomes one XOR. It still needs its own image. */
	KUNIT_ASSERT_EQ(test, bpf_prog_replace_insn(orig, 0, mov), 0);
	new = bpf_jit_blind_constants(NULL, orig);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, new);
	KUNIT_ASSERT_PTR_NE(test, new, orig);
	KUNIT_EXPECT_EQ(test, new->len, orig->len);
	KUNIT_EXPECT_EQ(test, BPF_OP(new->insnsi[0].code), BPF_XOR);
	KUNIT_EXPECT_MEMEQ(test, orig->insnsi, &mov, sizeof(mov));
	expect_sealed(test, new);
	bpf_jit_prog_release_other(orig, new);

	/* With no constants, promotion still transfers ownership once. */
	mov = BPF_MOV64_REG(BPF_REG_0, BPF_REG_1);
	KUNIT_ASSERT_EQ(test, bpf_prog_replace_insn(orig, 0, mov), 0);
	new = bpf_jit_blind_constants(NULL, orig);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, new);
	KUNIT_ASSERT_PTR_NE(test, new, orig);
	KUNIT_EXPECT_EQ(test, new->len, orig->len);
	KUNIT_EXPECT_MEMEQ(test, orig->insnsi, new->insnsi, bpf_prog_insn_size(orig));
	bpf_jit_prog_release_other(new, orig);
	test->priv = new;
	KUNIT_EXPECT_PTR_EQ(test, new->aux->prog, new);
	expect_sealed(test, new);
}

/* Use the in-kernel loader to exercise real verification and both JIT passes. */
static void insn_ro_jit(struct kunit *test)
{
	const struct bpf_insn insns[] = {
		BPF_CALL_REL(1),
		BPF_EXIT_INSN(),
		BPF_MOV64_IMM(BPF_REG_0, 7),
		BPF_EXIT_INSN(),
	};
	union bpf_attr attr = {
		.prog_type = BPF_PROG_TYPE_SYSCALL,
		.prog_flags = BPF_F_SLEEPABLE,
		.insn_cnt = ARRAY_SIZE(insns),
		.insns = (unsigned long)insns,
		.license = (unsigned long)"GPL",
	};
	struct bpf_prog *prog;
	int fd, ret;
	u32 i;

	if (!ebpf_jit_enabled())
		kunit_skip(test, "BPF JIT disabled at boot");
	fd = kern_sys_bpf(BPF_PROG_LOAD, &attr, sizeof(attr));
	KUNIT_ASSERT_GE(test, fd, 0);
	prog = bpf_prog_get(fd);
	close_fd(fd);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, prog);
	ret = kunit_add_action_or_reset(test, put_test_prog, prog);
	KUNIT_ASSERT_EQ(test, ret, 0);
	KUNIT_ASSERT_TRUE(test, prog->jited);
	KUNIT_EXPECT_TRUE(test, prog->insns_final);
	expect_sealed(test, prog);
	KUNIT_ASSERT_EQ(test, prog->aux->func_cnt, 2U);
	KUNIT_ASSERT_NOT_NULL(test, prog->aux->func[0]->aux->subprog_pack);
	KUNIT_EXPECT_PTR_EQ(test, prog->aux->func[0]->aux->subprog_pack,
			    prog->aux->func[1]->aux->subprog_pack);
	for (i = 0; i < prog->aux->func_cnt; i++) {
		KUNIT_EXPECT_TRUE(test, prog->aux->func[i]->insns_final);
		expect_sealed(test, prog->aux->func[i]);
	}
}

#endif

static struct kunit_case insn_ro_cases[] = {
	KUNIT_CASE(insn_ro_reserve_limit),
	KUNIT_CASE(insn_ro_helper_calls),
	KUNIT_CASE(insn_ro_probe_metadata),
#ifdef CONFIG_BPF_PROG_INSN_RO
	KUNIT_CASE(insn_ro_batch),
	KUNIT_CASE(insn_ro_reuse),
	KUNIT_CASE(insn_ro_rewrite),
	KUNIT_CASE(insn_ro_limits),
#ifndef CONFIG_BPF_JIT_ALWAYS_ON
	KUNIT_CASE(insn_ro_interpreter),
#endif
	KUNIT_CASE(insn_ro_queue),
	KUNIT_CASE(insn_ro_cross_page),
	KUNIT_CASE(insn_ro_resize),
	KUNIT_CASE(insn_ro_patch_image),
	KUNIT_CASE(insn_ro_blinding),
	KUNIT_CASE(insn_ro_jit),
#endif
	{}
};

static struct kunit_suite insn_ro_suite = {
	.name = "bpf-insn-ro",
#ifdef CONFIG_BPF_PROG_INSN_RO
	.exit = free_prog,
#endif
	.test_cases = insn_ro_cases,
};

kunit_test_suite(insn_ro_suite);
