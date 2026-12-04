/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __ASM_PERCPU_H
#define __ASM_PERCPU_H

#include <linux/bits.h>
#include <linux/compiler.h>
#include <linux/stringify.h>
#include <linux/thread_info.h>

#include <asm/asm.h>
#include <asm/cmpxchg.h>
#include <asm/cpufeature-macros.h>
#include <asm/current.h>
#include <asm/gpr-num.h>
#include <asm/hwcap.h>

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
	"sh %[" __stringify(off) "], %[" __stringify(gprs) "]\n"	\
	REG_L " %[" __stringify(off) "], %[" __stringify(pcpu_offset) "]\n" \
	"add %[" __stringify(addr) "], %[" __stringify(pcp) "], "	\
	     "%[" __stringify(off) "]\n"

#define __PCPU_GPRS_END(gprs)						\
	"sh zero, %[" __stringify(gprs) "]\n"

#define __PCPU_OP_CONTEXT()						\
	struct thread_info *__ti = (struct thread_info *)current;	\
	unsigned long __off, __addr

#define PERCPU_8_16_GET_SHIFT(pcp)					\
	(((__force unsigned long)(pcp) & 0x3) * BITS_PER_BYTE)
#define PERCPU_8_16_GET_MASK(sz)	GENMASK((sz) - 1, 0)
#define PERCPU_8_16_GET_PCP32(pcp)					\
	((void __percpu *)((__force unsigned long)(pcp) & ~0x3UL))

#ifdef CONFIG_AS_HAS_OPTION_ARCH
#define __PCPU_AMO_OPTION(isa)					\
	".option push\n"					\
	".option arch, +" isa "\n"
#define __PCPU_AMO_OPTION_END					\
	".option pop\n"
#else
#define __PCPU_AMO_OPTION(isa)
#define __PCPU_AMO_OPTION_END
#endif

/*
 * Keep address generation and the AMO in one recoverable region. A real
 * output register is required even when the caller discards the old value,
 * to favor execution near the CPU for CPU-local data.
 */
#define __PERCPU_AMO(insn, isa, ret_arg, pcp_arg, val_arg)		\
do {									\
	__PCPU_OP_CONTEXT();						\
									\
	asm volatile (__PCPU_GPRS_BEGIN(gprs, pcp, off, addr, pcpu_offset)		\
		__PCPU_AMO_OPTION(isa)					\
		insn " %[ret], %[val], 0(%[addr])\n"			\
		__PCPU_AMO_OPTION_END				\
		__PCPU_GPRS_END(gprs)					\
		: [gprs] "=m" (__ti->pcpu_gprs),			\
		  [off] "=&r" (__off), [addr] "=&r" (__addr),		\
		  [ret] "=&r" (ret_arg)					\
		: [pcpu_offset] "m" (__ti->pcpu_offset),		\
		  [pcp] "r" (pcp_arg), [val] "r" (val_arg)		\
		: "memory");						\
									\
} while (0)

/* Generate RMW helpers returning the new value; void interfaces discard it. */
#define __PERCPU_AMO_OP_CASE(name, sz, sfx, op)				\
static __always_inline unsigned long					\
__percpu_##name##_amo_case_##sz(void __percpu *pcp, unsigned long val)	\
{									\
	u##sz tmp;							\
									\
	__PERCPU_AMO("amo" #name #sfx, "a", tmp, pcp, (u##sz)val);	\
									\
	tmp = tmp op val;						\
	return tmp;							\
}

#define __PERCPU_8_16_OP_CASE(name, sz, sfx, op)			\
static __always_inline unsigned long					\
__percpu_##name##_amo_case_##sz(void __percpu *pcp, unsigned long val)	\
{									\
	if (IS_ENABLED(CONFIG_RISCV_ISA_ZABHA) &&			\
	    riscv_has_extension_unlikely(RISCV_ISA_EXT_ZABHA)) {	\
		u##sz tmp;						\
									\
		__PERCPU_AMO("amo" #name #sfx, "zabha",			\
			     tmp, pcp, (u##sz)val);			\
									\
		tmp = tmp op val;					\
		return tmp;						\
	}								\
									\
	__PCPU_OP_CONTEXT();						\
	const u32 field_mask = PERCPU_8_16_GET_MASK(sz);		\
	const unsigned long shift = PERCPU_8_16_GET_SHIFT(pcp);		\
	const u32 mask = field_mask << shift;				\
	const u32 val_trunc = val & field_mask;				\
	void __percpu *pcp32 = PERCPU_8_16_GET_PCP32(pcp);		\
	u32 old, new, field;						\
									\
	asm volatile (__PCPU_GPRS_BEGIN(gprs, pcp, off, addr, pcpu_offset)		\
		"0: lr.w %[old], 0(%[addr])\n"				\
		"and %[field], %[old], %[mask]\n"			\
		"srl %[field], %[field], %[shift]\n"			\
		#name " %[field], %[field], %[val]\n"			\
		"and %[field], %[field], %[field_mask]\n"		\
		"sll %[field], %[field], %[shift]\n"			\
		"and %[new], %[old], %[inv_mask]\n"			\
		"or %[new], %[new], %[field]\n"				\
		"sc.w %[new], %[new], 0(%[addr])\n"			\
		"bnez %[new], 0b\n"					\
		__PCPU_GPRS_END(gprs)					\
		: [gprs] "=m" (__ti->pcpu_gprs),			\
		  [off] "=&r" (__off), [addr] "=&r" (__addr),		\
		  [old] "=&r" (old), [new] "=&r" (new),			\
		  [field] "=&r" (field)					\
		: [pcpu_offset] "m" (__ti->pcpu_offset),		\
		  [pcp] "r" (pcp32), [mask] "r" (mask),			\
		  [shift] "r" (shift), [val] "r" (val_trunc),		\
		  [field_mask] "r" (field_mask),			\
		  [inv_mask] "r" (~mask)				\
		: "memory");						\
									\
	return (u##sz)(field >> shift);					\
}

#define _pcp_wrap(op, pcp, ...)						\
({									\
	(void)op(&(pcp), __VA_ARGS__);					\
})

#define _pcp_wrap_return(op, pcp, args...)				\
({									\
	__auto_type __pcp_ptr = &(pcp);					\
									\
	(__force TYPEOF_UNQUAL(*__pcp_ptr))op(__pcp_ptr, ##args);	\
})

#define PERCPU_RW_OPS(load, store, sz)					\
static __always_inline unsigned long					\
__percpu_read_##sz(const void __percpu *pcp)				\
{									\
	__PCPU_OP_CONTEXT();						\
	unsigned long val;						\
									\
	asm volatile (__PCPU_GPRS_BEGIN(gprs, pcp, off, addr, pcpu_offset)	\
		load " %[val], 0(%[addr])\n"				\
		__PCPU_GPRS_END(gprs)					\
		: [gprs] "=m" (__ti->pcpu_gprs),			\
		  [off] "=&r" (__off), [addr] "=&r" (__addr),		\
		  [val] "=&r" (val)					\
		: [pcpu_offset] "m" (__ti->pcpu_offset),		\
		  [pcp] "r" (pcp)					\
		: "memory");						\
									\
	return (u##sz)val;						\
}									\
									\
static __always_inline void __percpu_write_##sz(void __percpu *pcp,	\
				       unsigned long val)		\
{									\
	__PCPU_OP_CONTEXT();						\
									\
	asm volatile (__PCPU_GPRS_BEGIN(gprs, pcp, off, addr, pcpu_offset)	\
		store " %[val], 0(%[addr])\n"				\
		__PCPU_GPRS_END(gprs)					\
		: [gprs] "=m" (__ti->pcpu_gprs),			\
		  [off] "=&r" (__off), [addr] "=&r" (__addr)		\
		: [pcpu_offset] "m" (__ti->pcpu_offset),		\
		  [pcp] "r" (pcp), [val] "r" ((u##sz)val)		\
		: "memory");						\
}

PERCPU_RW_OPS("lbu", "sb", 8)
PERCPU_RW_OPS("lhu", "sh", 16)

#ifdef CONFIG_64BIT
PERCPU_RW_OPS("lwu", "sw", 32)
PERCPU_RW_OPS("ld", "sd", 64)
#else
PERCPU_RW_OPS("lw", "sw", 32)
#endif

__PERCPU_AMO_OP_CASE(add, 32, .w, +)
__PERCPU_AMO_OP_CASE(and, 32, .w, &)
__PERCPU_AMO_OP_CASE(or, 32, .w, |)

#ifdef CONFIG_64BIT
__PERCPU_AMO_OP_CASE(add, 64, .d, +)
__PERCPU_AMO_OP_CASE(and, 64, .d, &)
__PERCPU_AMO_OP_CASE(or, 64, .d, |)
#endif

__PERCPU_8_16_OP_CASE(add, 8, .b, +)
__PERCPU_8_16_OP_CASE(add, 16, .h, +)
__PERCPU_8_16_OP_CASE(and, 8, .b, &)
__PERCPU_8_16_OP_CASE(and, 16, .h, &)
__PERCPU_8_16_OP_CASE(or, 8, .b, |)
__PERCPU_8_16_OP_CASE(or, 16, .h, |)

#define __PERCPU_XCHG_AMO_CASE(sfx, sz)					\
static __always_inline unsigned long					\
__percpu_xchg_case_##sz(void __percpu *pcp, unsigned long val)		\
{									\
	u##sz ret;							\
									\
	__PERCPU_AMO("amoswap" #sfx, "a", ret, pcp, (u##sz)val);	\
	return ret;							\
}

__PERCPU_XCHG_AMO_CASE(.w, 32)
#ifdef CONFIG_64BIT
__PERCPU_XCHG_AMO_CASE(.d, 64)
#endif

#define __PERCPU_8_16_XCHG_CASE(sz, sfx)				\
static __always_inline unsigned long					\
__percpu_xchg_case_##sz(void __percpu *pcp, unsigned long val)		\
{									\
	u##sz ret;							\
									\
	if (IS_ENABLED(CONFIG_RISCV_ISA_ZABHA) &&			\
	    riscv_has_extension_unlikely(RISCV_ISA_EXT_ZABHA)) {	\
		__PERCPU_AMO("amoswap" #sfx, "zabha", ret, pcp,		\
			     (u##sz)val);				\
		return ret;						\
	}								\
									\
	__PCPU_OP_CONTEXT();						\
	const u32 field_mask = PERCPU_8_16_GET_MASK(sz);		\
	const unsigned long shift = PERCPU_8_16_GET_SHIFT(pcp);		\
	const u32 mask = field_mask << shift;				\
	const u32 new_field = (val & field_mask) << shift;		\
	void __percpu *pcp32 = PERCPU_8_16_GET_PCP32(pcp);		\
	u32 old, new, rc;						\
									\
	asm volatile (__PCPU_GPRS_BEGIN(gprs, pcp, off, addr, pcpu_offset)	\
		"0: lr.w %[old], 0(%[addr])\n"				\
		"and %[new], %[old], %[inv_mask]\n"			\
		"or %[new], %[new], %[new_field]\n"			\
		"sc.w %[rc], %[new], 0(%[addr])\n"			\
		"bnez %[rc], 0b\n"					\
		__PCPU_GPRS_END(gprs)					\
		: [gprs] "=m" (__ti->pcpu_gprs),			\
		  [off] "=&r" (__off), [addr] "=&r" (__addr),		\
		  [old] "=&r" (old), [new] "=&r" (new), [rc] "=&r" (rc)	\
		: [pcpu_offset] "m" (__ti->pcpu_offset),		\
		  [pcp] "r" (pcp32), [inv_mask] "r" (~mask),		\
		  [new_field] "r" (new_field)				\
		: "memory");						\
									\
	return (old & mask) >> shift;					\
}

__PERCPU_8_16_XCHG_CASE(8, .b)
__PERCPU_8_16_XCHG_CASE(16, .h)

#define __PERCPU_CMPXCHG_CASE(sz, lr_sfx, sc_sfx, cas_sfx)		\
static __always_inline unsigned long					\
__percpu_cmpxchg_case_##sz(void __percpu *pcp, unsigned long old,	\
			   unsigned long new)				\
{									\
	__PCPU_OP_CONTEXT();						\
	const long cmp = (long)(s##sz)(u##sz)old;			\
	unsigned long rc;						\
	u##sz ret = (u##sz)old;						\
									\
	if (IS_ENABLED(CONFIG_RISCV_ISA_ZACAS) &&			\
	    IS_ENABLED(CONFIG_TOOLCHAIN_HAS_ZACAS) &&			\
	    riscv_has_extension_unlikely(RISCV_ISA_EXT_ZACAS)) {	\
		asm volatile (__PCPU_GPRS_BEGIN(gprs, pcp, off, addr, pcpu_offset)\
			".option push\n"				\
			".option arch, +zacas\n"			\
			"amocas" #cas_sfx " %[ret], %[new], 0(%[addr])\n"	\
			".option pop\n"					\
			__PCPU_GPRS_END(gprs)				\
			: [gprs] "=m" (__ti->pcpu_gprs),		\
			  [off] "=&r" (__off), [addr] "=&r" (__addr),	\
			  [ret] "+&r" (ret)				\
			: [pcpu_offset] "m" (__ti->pcpu_offset),	\
			  [pcp] "r" (pcp), [new] "r" ((u##sz)new)	\
			: "memory");					\
	} else {							\
		asm volatile (__PCPU_GPRS_BEGIN(gprs, pcp, off, addr, pcpu_offset)\
			"0: lr" #lr_sfx " %[ret], 0(%[addr])\n"		\
			"bne %[ret], %[old], 1f\n"			\
			"sc" #sc_sfx " %[rc], %[new], 0(%[addr])\n"	\
			"bnez %[rc], 0b\n"				\
			"1:\n"						\
			__PCPU_GPRS_END(gprs)				\
			: [gprs] "=m" (__ti->pcpu_gprs),		\
			  [off] "=&r" (__off), [addr] "=&r" (__addr),	\
			  [ret] "=&r" (ret), [rc] "=&r" (rc)		\
			: [pcpu_offset] "m" (__ti->pcpu_offset),	\
			  [pcp] "r" (pcp), [old] "r" (cmp),		\
			  [new] "r" ((u##sz)new)			\
			: "memory");					\
	}								\
									\
	return ret;							\
}

__PERCPU_CMPXCHG_CASE(32, .w, .w, .w)
#ifdef CONFIG_64BIT
__PERCPU_CMPXCHG_CASE(64, .d, .d, .d)
#endif

/*
 * Use XLEN-wide masks to clear the upper bits of an RV64 sign-extended
 * LR.W result before comparing a high byte or halfword.
 */
#define __PERCPU_8_16_CMPXCHG_CASE(sz, sfx)				\
static __always_inline unsigned long					\
__percpu_cmpxchg_case_##sz(void __percpu *pcp, unsigned long old,	\
			   unsigned long new)				\
{									\
	__PCPU_OP_CONTEXT();						\
	const unsigned long shift = PERCPU_8_16_GET_SHIFT(pcp);		\
	const unsigned long field_mask = PERCPU_8_16_GET_MASK(sz);	\
	const unsigned long mask = field_mask << shift;			\
	const unsigned long old_field = (old & field_mask) << shift;	\
	const unsigned long new_field = (new & field_mask) << shift;	\
	void __percpu *pcp32 = PERCPU_8_16_GET_PCP32(pcp);		\
	unsigned long ret32, tmp, rc;					\
	u##sz ret = (u##sz)old;						\
									\
	if (IS_ENABLED(CONFIG_RISCV_ISA_ZABHA) &&			\
	    IS_ENABLED(CONFIG_RISCV_ISA_ZACAS) &&			\
	    IS_ENABLED(CONFIG_TOOLCHAIN_HAS_ZACAS) &&			\
	    riscv_has_extension_unlikely(RISCV_ISA_EXT_ZABHA) &&	\
	    riscv_has_extension_unlikely(RISCV_ISA_EXT_ZACAS)) {	\
		asm volatile (__PCPU_GPRS_BEGIN(gprs, pcp, off, addr, pcpu_offset)\
			".option push\n"				\
			".option arch, +zacas, +zabha\n"		\
			"amocas" #sfx " %[ret], %[new], 0(%[addr])\n"	\
			".option pop\n"					\
			__PCPU_GPRS_END(gprs)				\
			: [gprs] "=m" (__ti->pcpu_gprs),		\
			  [off] "=&r" (__off), [addr] "=&r" (__addr),	\
			  [ret] "+&r" (ret)				\
			: [pcpu_offset] "m" (__ti->pcpu_offset),	\
			  [pcp] "r" (pcp), [new] "r" ((u##sz)new)	\
			: "memory");					\
	} else {							\
		asm volatile (__PCPU_GPRS_BEGIN(gprs, pcp, off, addr, pcpu_offset)\
			"0: lr.w %[ret], 0(%[addr])\n"			\
			"and %[tmp], %[ret], %[mask]\n"			\
			"bne %[tmp], %[old], 1f\n"			\
			"and %[tmp], %[ret], %[inv_mask]\n"		\
			"or %[tmp], %[tmp], %[new]\n"			\
			"sc.w %[rc], %[tmp], 0(%[addr])\n"		\
			"bnez %[rc], 0b\n"				\
			"1:\n"						\
			__PCPU_GPRS_END(gprs)				\
			: [gprs] "=m" (__ti->pcpu_gprs),		\
			  [off] "=&r" (__off), [addr] "=&r" (__addr),	\
			  [ret] "=&r" (ret32), [tmp] "=&r" (tmp),	\
			  [rc] "=&r" (rc)				\
			: [pcpu_offset] "m" (__ti->pcpu_offset),	\
			  [pcp] "r" (pcp32), [mask] "r" (mask),		\
			  [old] "r" (old_field),			\
			  [new] "r" (new_field),			\
			  [inv_mask] "r" (~mask)			\
			: "memory");					\
									\
		ret = (ret32 & mask) >> shift;				\
	}								\
									\
	return ret;							\
}

__PERCPU_8_16_CMPXCHG_CASE(8, .b)
__PERCPU_8_16_CMPXCHG_CASE(16, .h)

#ifdef system_has_cmpxchg128
static __always_inline u128
__percpu_cmpxchg128_case(void __percpu *pcp, u128 old, u128 new)
{
	__PCPU_OP_CONTEXT();
	union __u128_halves old_halves = { .full = old };
	union __u128_halves new_halves = { .full = new };

	register unsigned long new_lo asm("t1") = new_halves.low;
	register unsigned long new_hi asm("t2") = new_halves.high;
	register unsigned long old_lo asm("t3") = old_halves.low;
	register unsigned long old_hi asm("t4") = old_halves.high;

	asm volatile (__PCPU_GPRS_BEGIN(gprs, pcp, off, addr, pcpu_offset)
		".option push\n"
		".option arch, +zacas\n"
		"amocas.q %[old_lo], %[new_lo], 0(%[addr])\n"
		".option pop\n"
		__PCPU_GPRS_END(gprs)
		: [gprs] "=m" (__ti->pcpu_gprs),
		  [off] "=&r" (__off), [addr] "=&r" (__addr),
		  [old_lo] "+&r" (old_lo), [old_hi] "+&r" (old_hi)
		: [pcpu_offset] "m" (__ti->pcpu_offset),
		  [pcp] "r" (pcp), [new_lo] "r" (new_lo),
		  [new_hi] "r" (new_hi)
		: "memory");

	return ((u128)old_hi << 64) | old_lo;
}

#endif

#define this_cpu_read_1(pcp)	_pcp_wrap_return(__percpu_read_8, pcp)
#define this_cpu_read_2(pcp)	_pcp_wrap_return(__percpu_read_16, pcp)
#define this_cpu_read_4(pcp)	_pcp_wrap_return(__percpu_read_32, pcp)

#ifdef CONFIG_64BIT
#define this_cpu_read_8(pcp)	_pcp_wrap_return(__percpu_read_64, pcp)
#endif

#define this_cpu_write_1(pcp, val)					\
	_pcp_wrap(__percpu_write_8, pcp, (__force unsigned long)(val))
#define this_cpu_write_2(pcp, val)					\
	_pcp_wrap(__percpu_write_16, pcp, (__force unsigned long)(val))
#define this_cpu_write_4(pcp, val)					\
	_pcp_wrap(__percpu_write_32, pcp, (__force unsigned long)(val))

#ifdef CONFIG_64BIT
#define this_cpu_write_8(pcp, val)					\
	_pcp_wrap(__percpu_write_64, pcp, (__force unsigned long)(val))
#endif

#define this_cpu_add_1(pcp, val)	_pcp_wrap(__percpu_add_amo_case_8, pcp, val)
#define this_cpu_add_2(pcp, val)	_pcp_wrap(__percpu_add_amo_case_16, pcp, val)
#define this_cpu_add_4(pcp, val)	_pcp_wrap(__percpu_add_amo_case_32, pcp, val)
#ifdef CONFIG_64BIT
#define this_cpu_add_8(pcp, val)	_pcp_wrap(__percpu_add_amo_case_64, pcp, val)
#endif

#define this_cpu_and_1(pcp, val)	_pcp_wrap(__percpu_and_amo_case_8, pcp, val)
#define this_cpu_and_2(pcp, val)	_pcp_wrap(__percpu_and_amo_case_16, pcp, val)
#define this_cpu_and_4(pcp, val)	_pcp_wrap(__percpu_and_amo_case_32, pcp, val)
#ifdef CONFIG_64BIT
#define this_cpu_and_8(pcp, val)	_pcp_wrap(__percpu_and_amo_case_64, pcp, val)
#endif

#define this_cpu_or_1(pcp, val)		_pcp_wrap(__percpu_or_amo_case_8, pcp, val)
#define this_cpu_or_2(pcp, val)		_pcp_wrap(__percpu_or_amo_case_16, pcp, val)
#define this_cpu_or_4(pcp, val)		_pcp_wrap(__percpu_or_amo_case_32, pcp, val)
#ifdef CONFIG_64BIT
#define this_cpu_or_8(pcp, val)		_pcp_wrap(__percpu_or_amo_case_64, pcp, val)
#endif

#define this_cpu_add_return_1(pcp, val)					\
	_pcp_wrap_return(__percpu_add_amo_case_8, pcp, val)
#define this_cpu_add_return_2(pcp, val)					\
	_pcp_wrap_return(__percpu_add_amo_case_16, pcp, val)
#define this_cpu_add_return_4(pcp, val)					\
	_pcp_wrap_return(__percpu_add_amo_case_32, pcp, val)
#ifdef CONFIG_64BIT
#define this_cpu_add_return_8(pcp, val)					\
	_pcp_wrap_return(__percpu_add_amo_case_64, pcp, val)
#endif

#define this_cpu_xchg_1(pcp, val)					\
	_pcp_wrap_return(__percpu_xchg_case_8, pcp, (__force unsigned long)(val))
#define this_cpu_xchg_2(pcp, val)					\
	_pcp_wrap_return(__percpu_xchg_case_16, pcp, (__force unsigned long)(val))
#define this_cpu_xchg_4(pcp, val)					\
	_pcp_wrap_return(__percpu_xchg_case_32, pcp, (__force unsigned long)(val))
#ifdef CONFIG_64BIT
#define this_cpu_xchg_8(pcp, val)					\
	_pcp_wrap_return(__percpu_xchg_case_64, pcp, (__force unsigned long)(val))
#endif

#define this_cpu_cmpxchg_1(pcp, o, n)					\
	_pcp_wrap_return(__percpu_cmpxchg_case_8, pcp,			\
			 (__force unsigned long)(o), (__force unsigned long)(n))
#define this_cpu_cmpxchg_2(pcp, o, n)					\
	_pcp_wrap_return(__percpu_cmpxchg_case_16, pcp,			\
			 (__force unsigned long)(o), (__force unsigned long)(n))
#define this_cpu_cmpxchg_4(pcp, o, n)					\
	_pcp_wrap_return(__percpu_cmpxchg_case_32, pcp,			\
			 (__force unsigned long)(o), (__force unsigned long)(n))
#ifdef CONFIG_64BIT
#define this_cpu_cmpxchg_8(pcp, o, n)					\
	_pcp_wrap_return(__percpu_cmpxchg_case_64, pcp,			\
			 (__force unsigned long)(o), (__force unsigned long)(n))
#define this_cpu_cmpxchg64(pcp, o, n)	this_cpu_cmpxchg_8(pcp, o, n)
#endif

#ifdef system_has_cmpxchg128
#define this_cpu_cmpxchg128(pcp, o, n)					\
({									\
	__auto_type __pcpu_cmpxchg128_ptr = &(pcp);			\
	u128 __pcpu_cmpxchg128_old = (u128)(o);				\
	u128 __pcpu_cmpxchg128_new = (u128)(n);				\
									\
	system_has_cmpxchg128() ?					\
		__percpu_cmpxchg128_case(__pcpu_cmpxchg128_ptr,		\
					 __pcpu_cmpxchg128_old,		\
					 __pcpu_cmpxchg128_new) :		\
		this_cpu_generic_cmpxchg(*__pcpu_cmpxchg128_ptr,		\
					 __pcpu_cmpxchg128_old,		\
					 __pcpu_cmpxchg128_new);		\
})
#endif

#undef __PERCPU_AMO
#undef PERCPU_RW_OPS
#undef __PERCPU_AMO_OP_CASE
#undef __PCPU_AMO_OPTION
#undef __PCPU_AMO_OPTION_END
#undef __PERCPU_8_16_OP_CASE
#undef __PERCPU_XCHG_AMO_CASE
#undef __PERCPU_8_16_XCHG_CASE
#undef __PERCPU_CMPXCHG_CASE
#undef __PERCPU_8_16_CMPXCHG_CASE
#undef PERCPU_8_16_GET_SHIFT
#undef PERCPU_8_16_GET_MASK
#undef PERCPU_8_16_GET_PCP32
#undef __PCPU_OP_CONTEXT

#endif /* CONFIG_SMP */

#include <asm-generic/percpu.h>

#endif /* __ASM_PERCPU_H */
