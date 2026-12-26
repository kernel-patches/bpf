// SPDX-License-Identifier: GPL-2.0
/*
 * Pairs of programs that call the same function. libbpf tries to load each pair with one copy of
 * it. The last two programs share nothing.
 */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "bpf_misc.h"

static __used __naked int last_byte_of_header(void)
{
	asm volatile ("				\
	r4 = r1;				\
	r4 += 14;				\
	if w4 > w2 goto 1f;			\
	if r3 == 0 goto 1f;			\
	r0 = *(u8 *)(r1 + 13);			\
	exit;					\
1:	r0 = 0;					\
	exit;					\
"	::: __clobber_all);
}

SEC("tc")
__naked int with_packet(void)
{
	asm volatile ("				\
	r2 = *(u32 *)(r1 + %[data_end]);	\
	r1 = *(u32 *)(r1 + %[data]);		\
	r3 = 1;					\
	call last_byte_of_header;		\
	r0 = 0;					\
	exit;					\
"	:
	: __imm_const(data, offsetof(struct __sk_buff, data)),
	  __imm_const(data_end, offsetof(struct __sk_buff, data_end))
	: __clobber_all);
}

SEC("tc")
__naked int with_numbers(void)
{
	asm volatile ("				\
	r1 = *(u32 *)(r1 + %[len]);		\
	r2 = 100;				\
	r3 = 0;					\
	call last_byte_of_header;		\
	r0 = 0;					\
	exit;					\
"	:
	: __imm_const(len, offsetof(struct __sk_buff, len))
	: __clobber_all);
}

static __used __naked int compare_if_r3(void)
{
	asm volatile ("				\
	r0 = 0;					\
	if r3 == 0 goto 1f;			\
	if w1 > w2 goto 1f;			\
	r0 = 1;					\
1:	exit;					\
"	::: __clobber_all);
}

SEC("tc")
__naked int skips_jump(void)
{
	asm volatile ("				\
	r1 = 0;					\
	r2 = 0;					\
	r3 = 0;					\
	call compare_if_r3;			\
	r0 = 0;					\
	exit;					\
"	::: __clobber_all);
}

/* The jump gets 64 bits, and then it has to be a 32-bit jump again. Nothing is proven with it. */
SEC("tc")
__naked int packet_then_numbers(void)
{
	asm volatile ("				\
	r6 = r1;				\
	r2 = *(u32 *)(r6 + %[data_end]);	\
	r1 = *(u32 *)(r6 + %[data]);		\
	r3 = 1;					\
	call compare_if_r3;			\
	r1 = *(u32 *)(r6 + %[len]);		\
	r2 = 100;				\
	r3 = 1;					\
	call compare_if_r3;			\
	r0 = 0;					\
	exit;					\
"	:
	: __imm_const(data, offsetof(struct __sk_buff, data)),
	  __imm_const(data_end, offsetof(struct __sk_buff, data_end)),
	  __imm_const(len, offsetof(struct __sk_buff, len))
	: __clobber_all);
}

static __used __naked int compare_only(void)
{
	asm volatile ("				\
	r0 = 0;					\
	if w1 > w2 goto 1f;			\
	r0 = 1;					\
1:	exit;					\
"	::: __clobber_all);
}

/* Returns 1: the lower halves are 0 and 5. With a 64-bit jump it would return 0. */
SEC("tc")
__naked int numbers_first(void)
{
	asm volatile ("				\
	r1 = 1;					\
	r1 <<= 32;				\
	r2 = 5;					\
	call compare_only;			\
	exit;					\
"	::: __clobber_all);
}

/* Nothing needs the 64-bit jump here, so both can be loaded together with the 32-bit one */
SEC("tc")
__naked int packet_second(void)
{
	asm volatile ("				\
	r2 = *(u32 *)(r1 + %[data_end]);	\
	r1 = *(u32 *)(r1 + %[data]);		\
	call compare_only;			\
	r0 = 0;					\
	exit;					\
"	:
	: __imm_const(data, offsetof(struct __sk_buff, data)),
	  __imm_const(data_end, offsetof(struct __sk_buff, data_end))
	: __clobber_all);
}

static __used __naked int read_if_r3(void)
{
	asm volatile ("				\
	r0 = 0;					\
	if r3 == 0 goto 1f;			\
	r4 = r1;				\
	r4 += 14;				\
	if w4 > w2 goto 1f;			\
	r0 = *(u8 *)(r1 + 13);			\
1:	exit;					\
"	::: __clobber_all);
}

SEC("tc")
__naked int skips_read(void)
{
	asm volatile ("				\
	r1 = 0;					\
	r2 = 0;					\
	r3 = 0;					\
	call read_if_r3;			\
	r0 = 0;					\
	exit;					\
"	::: __clobber_all);
}

/* The program before it did not get to the jump, so it can still get 64 bits */
SEC("tc")
__naked int reads_second(void)
{
	asm volatile ("				\
	r2 = *(u32 *)(r1 + %[data_end]);	\
	r1 = *(u32 *)(r1 + %[data]);		\
	r3 = 1;					\
	call read_if_r3;			\
	r0 = 0;					\
	exit;					\
"	:
	: __imm_const(data, offsetof(struct __sk_buff, data)),
	  __imm_const(data_end, offsetof(struct __sk_buff, data_end))
	: __clobber_all);
}

/* A packet pointer and a number: the lower halves are compared, and it stays a 32-bit jump */
SEC("tc")
__naked int one_pointer(void)
{
	asm volatile ("				\
	r2 = *(u32 *)(r1 + %[len]);		\
	r1 = *(u32 *)(r1 + %[data]);		\
	r0 = 0;					\
	if w1 > w2 goto 1f;			\
	r0 = 1;					\
1:	exit;					\
"	:
	: __imm_const(data, offsetof(struct __sk_buff, data)),
	  __imm_const(len, offsetof(struct __sk_buff, len))
	: __clobber_all);
}

/* Not a test of the order, the upper halves would change it */
SEC("tc")
__naked int common_bits(void)
{
	asm volatile ("				\
	r2 = *(u32 *)(r1 + %[data_end]);	\
	r1 = *(u32 *)(r1 + %[data]);		\
	r0 = 0;					\
	if w1 & w2 goto 1f;			\
	r0 = 1;					\
1:	exit;					\
"	:
	: __imm_const(data, offsetof(struct __sk_buff, data)),
	  __imm_const(data_end, offsetof(struct __sk_buff, data_end))
	: __clobber_all);
}

char _license[] SEC("license") = "GPL";
