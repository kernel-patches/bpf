// SPDX-License-Identifier: GPL-2.0

#include <test_progs.h>
#include "linked_gotox.skel.h"

struct jt_ctx {
	__u64 x;
	__u64 y;
};

/* What case x of switch n in progs/linked_gotox[12].c computes */
static __u64 expected(__u64 x, __u64 y, int n)
{
	if (x >= 16)
		return n;
	switch (x % 4) {
	case 0:
		return y * (x + 3 + n);
	case 1:
		return y ^ (0x11 * x + n);
	case 2:
		return y + 31 * x + n;
	default:
		return y << (x % 5 + n);
	}
}

static void run(struct bpf_program *prog, struct jt_ctx *ctx)
{
	LIBBPF_OPTS(bpf_test_run_opts, topts,
		    .ctx_in = ctx,
		    .ctx_size_in = sizeof(*ctx),
	);

	ASSERT_OK(bpf_prog_test_run_opts(bpf_program__fd(prog), &topts), "test_run");
}

void test_linked_gotox(void)
{
	struct jt_ctx ctx = { .y = 0x1234 };
	struct linked_gotox *skel;

	skel = linked_gotox__open_and_load();
	if (!ASSERT_OK_PTR(skel, "skel_open_and_load"))
		return;

	if (skel->data->skip) {
		test__skip();
		goto out;
	}

	for (ctx.x = 0; ctx.x <= 16; ctx.x++) {
		run(skel->progs.jt_prog1, &ctx);
		ASSERT_EQ(skel->bss->ret1, expected(ctx.x, ctx.y, 1), "ret1");
		run(skel->progs.jt_sub_prog1, &ctx);
		ASSERT_EQ(skel->bss->ret2, expected(ctx.x, ctx.y, 2), "ret2");
		run(skel->progs.jt_prog2, &ctx);
		ASSERT_EQ(skel->bss->ret3, expected(ctx.x, ctx.y, 3), "ret3");
		run(skel->progs.jt_sub_prog2, &ctx);
		ASSERT_EQ(skel->bss->ret4, expected(ctx.x, ctx.y, 4), "ret4");
	}
out:
	linked_gotox__destroy(skel);
}
