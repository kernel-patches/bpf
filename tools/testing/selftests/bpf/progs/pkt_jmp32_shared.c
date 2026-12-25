// SPDX-License-Identifier: GPL-2.0
/* Two programs that call the same function. libbpf loads them with one copy of it. */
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
