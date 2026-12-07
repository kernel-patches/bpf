/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __ASM_PERCPU_H
#define __ASM_PERCPU_H

#include <linux/bits.h>
#include <linux/stringify.h>
#include <linux/thread_info.h>

#include <asm/asm.h>
#include <asm/current.h>
#include <asm/gpr-num.h>

#ifdef CONFIG_SMP
#define __my_cpu_offset (((struct thread_info *)current)->pcpu_offset)

#define PCPU_GPR_PCP_SHIFT	0
#define PCPU_GPR_PCP		GENMASK(4, 0)
#define PCPU_GPR_OFF_SHIFT	5
#define PCPU_GPR_OFF		GENMASK(9, 5)
#define PCPU_GPR_ADDR_SHIFT	10
#define PCPU_GPR_ADDR		GENMASK(14, 10)

#define __PCPU_GPR_NUM(gpr)	".L__gpr_num_%[" __stringify(gpr) "]"

#define __PCPU_GPRS_VALUE						\
	"("								\
		"(.L__pcpu_gpr_pcp << " __stringify(PCPU_GPR_PCP_SHIFT) ") | " \
		"(.L__pcpu_gpr_off << " __stringify(PCPU_GPR_OFF_SHIFT) ") | " \
		"(.L__pcpu_gpr_addr << " __stringify(PCPU_GPR_ADDR_SHIFT) ")" \
	")"

#define __PCPU_GPRS_ASSERT_DISTINCT(pcp, off, addr)			\
	".set .L__pcpu_gpr_pcp, " __PCPU_GPR_NUM(pcp) "\n" \
	".set .L__pcpu_gpr_off, " __PCPU_GPR_NUM(off) "\n" \
	".set .L__pcpu_gpr_addr, " __PCPU_GPR_NUM(addr) "\n" \
	".if ((.L__pcpu_gpr_pcp == .L__pcpu_gpr_off) || " \
	      "(.L__pcpu_gpr_pcp == .L__pcpu_gpr_addr) || " \
	      "(.L__pcpu_gpr_off == .L__pcpu_gpr_addr))\n" \
	".error \"PCPU GPRs overlap\"\n" \
	".endif\n"

/*
 * Mark a region where the per-CPU offset and address registers may need to
 * be rewritten by exception return after migration.  The three registers
 * must remain distinct for the whole region.
 */
#define __PCPU_GPRS_BEGIN(gprs, pcp, off, addr, pcpu_offset)		\
	__DEFINE_ASM_GPR_NUMS						\
	__PCPU_GPRS_ASSERT_DISTINCT(pcp, off, addr)			\
	"li %[" __stringify(off) "], " __PCPU_GPRS_VALUE "\n"	\
	REG_S " %[" __stringify(off) "], %[" __stringify(gprs) "]\n"	\
	REG_L " %[" __stringify(off) "], %[" __stringify(pcpu_offset) "]\n" \
	"add %[" __stringify(addr) "], %[" __stringify(pcp) "], "	\
	     "%[" __stringify(off) "]\n"

#define __PCPU_GPRS_END(gprs)						\
	REG_S " zero, %[" __stringify(gprs) "]\n"

#endif /* CONFIG_SMP */

#include <asm-generic/percpu.h>

#endif /* __ASM_PERCPU_H */
