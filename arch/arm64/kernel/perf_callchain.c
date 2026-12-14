// SPDX-License-Identifier: GPL-2.0-only
/*
 * arm64 callchain support
 *
 * Copyright (C) 2015 ARM Limited
 */
#include <linux/perf_event.h>
#include <linux/stacktrace.h>
#include <linux/uaccess.h>

#include <asm/pointer_auth.h>

static bool callchain_trace(void *data, unsigned long pc)
{
	struct perf_callchain_entry_ctx *entry = data;

	return perf_callchain_store(entry, pc) == 0;
}

void perf_callchain_user(struct perf_callchain_entry_ctx *entry,
			 struct pt_regs *regs)
{
	if (perf_guest_state()) {
		/* We don't support guest os callchain now */
		return;
	}

	arch_stack_walk_user(callchain_trace, entry, regs);
}

struct kernel_callchain {
	struct perf_callchain_entry_ctx *entry;
	unsigned long leaf;
	unsigned int nr;
};

static bool kernel_callchain_trace(void *data, unsigned long pc)
{
	struct kernel_callchain *kc = data;

	if (kc->nr++ == 1 && pc == kc->leaf)
		return true;
	return callchain_trace(kc->entry, pc);
}

void perf_callchain_kernel(struct perf_callchain_entry_ctx *entry,
			   struct pt_regs *regs)
{
	struct kernel_callchain kc = { .entry = entry, .leaf = regs->pc };

	if (perf_guest_state()) {
		/* We don't support guest os callchain now */
		return;
	}

	arch_stack_walk(kernel_callchain_trace, &kc, current, regs);
}
