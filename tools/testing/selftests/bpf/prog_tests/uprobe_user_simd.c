// SPDX-License-Identifier: GPL-2.0
#include <errno.h>
#include <test_progs.h>
#include "uprobe_user_simd.skel.h"

#ifdef __x86_64__
/* All eight floating-point argument registers, XMM0-XMM7. */
static noinline double trigger_fp8(double a, double b, double c, double d,
				   double e, double f, double g, double h)
{
	asm volatile ("");
	return a + b + c + d + e + f + g + h;
}

void trigger_xmm15(void);
void trigger_xmm15_probe(void);

/*
 * Load a known 128-bit pattern into XMM15, the highest register the x86-64
 * implementation exposes, and provide a probe point where it is live.
 */
asm(".pushsection .rodata\n"
	".balign 16\n"
	".Lxmm15_pattern:\n"
	".quad 0x0123456789abcdef, 0xfedcba9876543210\n"
	".popsection\n"
	".pushsection .text\n"
	".globl trigger_xmm15\n"
	".hidden trigger_xmm15\n"
	".type trigger_xmm15,@function\n"
	"trigger_xmm15:\n"
	"movdqu .Lxmm15_pattern(%rip), %xmm15\n"
	".globl trigger_xmm15_probe\n"
	".hidden trigger_xmm15_probe\n"
	".type trigger_xmm15_probe,@function\n"
	"trigger_xmm15_probe:\n"
	"ret\n"
	".size trigger_xmm15_probe, .-trigger_xmm15_probe\n"
	".size trigger_xmm15, .-trigger_xmm15\n"
	".popsection\n");

static __u64 as_u64(double d)
{
	union { double d; __u64 u; } v = { .d = d };

	return v.u;
}
#endif

void test_uprobe_user_simd(void)
{
#ifdef __x86_64__
	static const double in[] = { 1, 2, 4, 8, 16, 32, 64, 128 };
	struct uprobe_user_simd *skel;
	ssize_t off;
	double sum;
	int i;

	skel = uprobe_user_simd__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		return;

	off = get_uprobe_offset(&trigger_fp8);
	if (!ASSERT_GE(off, 0, "offset"))
		goto cleanup;
	skel->links.handle_entry8 = bpf_program__attach_uprobe(skel->progs.handle_entry8,
				false, getpid(), "/proc/self/exe", off);
	if (!ASSERT_OK_PTR(skel->links.handle_entry8, "attach_entry"))
		goto cleanup;
	skel->links.handle_ret = bpf_program__attach_uprobe(skel->progs.handle_ret,
				true, getpid(), "/proc/self/exe", off);
	if (!ASSERT_OK_PTR(skel->links.handle_ret, "attach_ret"))
		goto cleanup;

	sum = trigger_fp8(in[0], in[1], in[2], in[3], in[4], in[5], in[6], in[7]);
	ASSERT_EQ(as_u64(sum), as_u64(255.0), "sum");
	ASSERT_EQ(skel->bss->ret_rc, 8, "ret_rc");
	ASSERT_EQ(skel->bss->ret0, as_u64(sum), "return_value");
	for (i = 0; i < ARRAY_SIZE(in); i++) {
		char name[32];

		snprintf(name, sizeof(name), "xmm%d", i);
		ASSERT_EQ(skel->bss->args8[i], as_u64(in[i]), name);
	}
	ASSERT_EQ(skel->bss->bad_size_rc, -EINVAL, "bad_size");
	ASSERT_EQ(skel->bss->bad_regno_rc, -EINVAL, "bad_regno");

	off = get_uprobe_offset(&trigger_xmm15_probe);
	if (!ASSERT_GE(off, 0, "xmm15_offset"))
		goto cleanup;
	skel->links.handle_xmm15 = bpf_program__attach_uprobe(skel->progs.handle_xmm15,
				false, getpid(), "/proc/self/exe", off);
	if (!ASSERT_OK_PTR(skel->links.handle_xmm15, "attach_xmm15"))
		goto cleanup;
	trigger_xmm15();
	ASSERT_EQ(skel->bss->xmm15_rc, 16, "xmm15_rc");
	ASSERT_EQ(skel->bss->xmm15[0], 0x0123456789abcdefULL, "xmm15_low");
	ASSERT_EQ(skel->bss->xmm15[1], 0xfedcba9876543210ULL, "xmm15_high");

cleanup:
	uprobe_user_simd__destroy(skel);
#else
	test__skip();
#endif
}
