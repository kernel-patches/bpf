// SPDX-License-Identifier: GPL-2.0

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include "bpf_misc.h"

#define BAD_PKT __failure __msg("invalid access to packet")
#define UNBOUNDED __failure __msg("R4 unbounded memory access")

/* r6 = data, r7 = data_end, r8 = 0..60, r9 = 0..255. @body leaves a pointer in r3, a size in r4 */
#define PKT_TEST(name, verdict, body)					\
SEC("tc")								\
verdict									\
__naked void name(void)							\
{									\
	asm volatile (							\
	"r8 = *(u32 *)(r1 + %[mark]);"					\
	"r9 = *(u32 *)(r1 + %[priority]);"				\
	"r7 = *(u32 *)(r1 + %[data_end]);"				\
	"r6 = *(u32 *)(r1 + %[data]);"					\
	"r8 &= 60;"							\
	"r9 &= 255;"							\
	body								\
	"r1 = 0;"							\
	"r2 = 0;"							\
	"r5 = 0;"							\
	"call %[bpf_csum_diff];"					\
"9:"									\
	"r0 = 0;"							\
	"exit;"								\
	:: __imm(bpf_csum_diff),					\
	   __imm_const(mark, offsetof(struct __sk_buff, mark)),		\
	   __imm_const(priority, offsetof(struct __sk_buff, priority)),	\
	   __imm_const(data, offsetof(struct __sk_buff, data)),		\
	   __imm_const(data_end, offsetof(struct __sk_buff, data_end))	\
	: __clobber_all);						\
}

/* if (p + len > data_end) return; csum(p, len + @more); */
#define CHECKED_LEN(jump, more)						\
	"r2 = r6; r2 += r8;" jump					\
	"r3 = r6; r4 = r8; r4 += " #more ";"

PKT_TEST(len_gt, __success, CHECKED_LEN("if r2 > r7 goto 9f;", 0))
PKT_TEST(len_gt_bad, BAD_PKT, CHECKED_LEN("if r2 > r7 goto 9f;", 1))
PKT_TEST(len_lt, __success, CHECKED_LEN("if r7 < r2 goto 9f;", 0))
PKT_TEST(len_lt_bad, BAD_PKT, CHECKED_LEN("if r7 < r2 goto 9f;", 1))
/* p + len < data_end: one more byte is there */
PKT_TEST(len_ge, __success, CHECKED_LEN("if r2 >= r7 goto 9f;", 1))
PKT_TEST(len_ge_bad, BAD_PKT, CHECKED_LEN("if r2 >= r7 goto 9f;", 2))
PKT_TEST(len_le, __success, CHECKED_LEN("if r7 <= r2 goto 9f;", 1))
PKT_TEST(len_le_bad, BAD_PKT, CHECKED_LEN("if r7 <= r2 goto 9f;", 2))
PKT_TEST(len_eq, __success, CHECKED_LEN("if r2 != r7 goto 9f;", 0))
PKT_TEST(len_eq_bad, BAD_PKT, CHECKED_LEN("if r2 != r7 goto 9f;", 1))
PKT_TEST(len_eq_swapped, __success, CHECKED_LEN("if r7 != r2 goto 9f;", 0))
PKT_TEST(len_eq_swapped_bad, BAD_PKT, CHECKED_LEN("if r7 != r2 goto 9f;", 1))
/* no packet is next to the sign change of an address */
PKT_TEST(len_sgt, __success, CHECKED_LEN("if r2 s> r7 goto 9f;", 0))
PKT_TEST(len_sgt_bad, BAD_PKT, CHECKED_LEN("if r2 s> r7 goto 9f;", 1))
PKT_TEST(len_sge, __success, CHECKED_LEN("if r7 s<= r2 goto 9f;", 1))
PKT_TEST(len_sge_bad, BAD_PKT, CHECKED_LEN("if r7 s<= r2 goto 9f;", 2))
PKT_TEST(wrong_way_bad, BAD_PKT, CHECKED_LEN("if r2 < r7 goto 9f;", 0))
PKT_TEST(no_check_bad, BAD_PKT, CHECKED_LEN("", 0))

/* The part with the variable length is behind a header */
#define BEHIND_HEADER(header, end)					\
	"r2 = r6; r2 += " #header "; if r2 > r7 goto 9f;"		\
	"r3 = r6; r3 += " #end "; r2 = r3; r2 += r8;"			\
	"if r2 > r7 goto 9f;"						\
	"r3 = r6; r3 += 34; r4 = r8;"

PKT_TEST(len_behind_header, __success, BEHIND_HEADER(34, 34))
PKT_TEST(len_behind_header_bad, BAD_PKT, BEHIND_HEADER(34, 33))

/* Two headers with variable lengths, one behind the other */
PKT_TEST(two_lens, __success,
	"r3 = r6; r3 += r8; r2 = r3; r2 += r9;"
	"if r2 > r7 goto 9f;"
	"r4 = r9;")
PKT_TEST(two_lens_bad, BAD_PKT,
	"r3 = r6; r3 += r8; r2 = r3; r2 += r9;"
	"if r2 > r7 goto 9f;"
	"r4 = r9; r4 += r8;")

/* len = data_end - p; */
#define REST(check, sub, limit, size)					\
	"r3 = r6; r3 += 34;" check					\
	"r4 = r7;" sub							\
	"if r4 > " #limit " goto 9f;"					\
	"r4 += " #size ";"

PKT_TEST(rest, __success, REST("if r3 > r7 goto 9f;", "r4 -= r3;", 1500, 0))
PKT_TEST(rest_bad, BAD_PKT, REST("if r3 > r7 goto 9f;", "r4 -= r3;", 1500, 1))
PKT_TEST(rest_32bit, __success, REST("if r3 > r7 goto 9f;", "w4 -= w3;", 1500, 0))
PKT_TEST(rest_32bit_bad, BAD_PKT, REST("if r3 > r7 goto 9f;", "w4 -= w3;", 1500, 1))
/* The bound itself shows that the difference is not negative */
PKT_TEST(rest_without_check, __success, REST("", "r4 -= r3;", 1500, 0))
/* bpf_csum_diff(0, 0, data, data_end - data, 0) */
PKT_TEST(whole_packet, __success, "r3 = r6; r4 = r7; r4 -= r6;")
PKT_TEST(whole_packet_32bit, __success, "r3 = r6; r4 = r7; w4 -= w6;")
PKT_TEST(whole_packet_bad, BAD_PKT, "r3 = r6; r3 += 1; r4 = r7; r4 -= r6; if r4 > 1500 goto 9f;")
PKT_TEST(whole_packet_add_bad, UNBOUNDED, "r3 = r6; r4 = r7; r4 -= r6; r4 += 1;")
/* This one can be negative */
PKT_TEST(rest_no_limit_bad, __failure __msg("R4 min value is negative"),
	"r3 = r6; r3 += 34; r4 = r7; r4 -= r3;")
PKT_TEST(rest_32bit_negative_bad, BAD_PKT,
	"r3 = r6; r3 += r8; r4 = r7; w4 -= w3; if r4 s< 0 goto 9f; r4 &= 0xfff;")
/* The low bits and the high bits together are the number again */
#define SPLIT(more)							\
	"r4 = r7; r4 -= r6; r5 = r4; r5 >>= 8; r5 <<= 8; r4 &= 255;"	\
	"r4 += r5; r4 += " #more "; if r4 > 1500 goto 9f; r3 = r6;"
PKT_TEST(rest_split, __success, SPLIT(0))
PKT_TEST(rest_split_bad, BAD_PKT, SPLIT(1))
/* A mask makes a positive number of a negative one */
PKT_TEST(rest_mask, __success,
	"r3 = r6; r3 += 34; if r3 > r7 goto 9f;"
	"r4 = r7; r4 -= r3; r4 &= 0xffff;")
PKT_TEST(rest_mask_more_bad, BAD_PKT,
	"r3 = r6; r3 += 34; if r3 > r7 goto 9f;"
	"r4 = r7; r4 -= r3; r4 &= 0xffff; r4 += 1;")
PKT_TEST(rest_mask_bad, BAD_PKT,
	"r3 = r6; r3 += 34;"
	"r4 = r7; r4 -= r3; r4 &= 0xffff;")

/* The check ends before the part does */
PKT_TEST(short_check, __success,
	"if r8 < 4 goto 9f; r2 = r6; r2 += r8; r2 += -4; if r2 > r7 goto 9f;"
	"r3 = r6; r4 = r8; r4 += -4;")
PKT_TEST(short_check_bad, BAD_PKT,
	"if r8 < 4 goto 9f; r2 = r6; r2 += r8; r2 += -4; if r2 > r7 goto 9f;"
	"r3 = r6; r4 = r8;")

/* The offset has a limit of 1 GB. Without a limit p + len could wrap. */
#define FAR_LEN(mask, shift)						\
	"r9 = *(u32 *)(r1 + %[mark]); r9 &= " #mask "; r9 <<= " #shift ";" \
	"r2 = r6; r2 += r9; if r2 > r7 goto 9f;"			\
	"r3 = r6; r4 = r9;"

#define FAR_LEN_SWAPPED(mask, shift)					\
	"r9 = *(u32 *)(r1 + %[mark]); r9 &= " #mask "; r9 <<= " #shift ";" \
	"r2 = r6; r2 += r9; if r7 < r2 goto 9f;"			\
	"r3 = r6; r4 = r9;"

PKT_TEST(offset_limit, __success __skip_without_far_pkt_ptr, FAR_LEN(0x1fffffff, 1))
PKT_TEST(offset_limit_bad, UNBOUNDED, FAR_LEN(0x3fffffff, 1))
PKT_TEST(offset_wraps_bad, UNBOUNDED, FAR_LEN(0x7fffffff, 32))
/*
 * Both are safe. But in the first r2 can be before the packet at the jump, and the verifier learns
 * nothing from such a jump.
 */
#define BEFORE_PACKET(first, second)					\
	"r2 = r6; r2 += -3; r2 += r8;" first second			\
	"r3 = r6; r4 = r8; r4 += -3;"
PKT_TEST(before_packet_bad, BAD_PKT,
	 BEFORE_PACKET("if r2 > r7 goto 9f;", "if r8 < 4 goto 9f;"))
PKT_TEST(before_packet_test_first, __success,
	 BEFORE_PACKET("if r8 < 4 goto 9f;", "if r2 > r7 goto 9f;"))

PKT_TEST(offset_limit_swapped, __success __skip_without_far_pkt_ptr, FAR_LEN_SWAPPED(0x1fffffff, 1))
PKT_TEST(offset_limit_swapped_bad, UNBOUNDED, FAR_LEN_SWAPPED(0x3fffffff, 1))

/* The two paths have different headers. The length is the same for both. */
PKT_TEST(join, __success,
	"r3 = r6; r3 += 34; if r9 > 7 goto 1f; r3 += 20;"
"1:"	"r2 = r3; r2 += r8; if r2 > r7 goto 9f;"
	"r4 = r8;")
PKT_TEST(join_after_check, __success,
	"r3 = r6; if r9 > 7 goto 1f;"
	"r2 = r3; r2 += r8; if r2 > r7 goto 9f; goto 2f;"
"1:"	"r2 = r3; r2 += r8; r2 += 4; if r2 > r7 goto 9f;"
"2:"	"r4 = r8;")
PKT_TEST(join_after_check_bad, BAD_PKT,
	"r3 = r6; if r9 > 7 goto 1f;"
	"r2 = r3; r2 += r8; if r2 > r7 goto 9f; goto 2f;"
"1:"	"r2 = r3; r2 += r8; r2 += -4; if r2 > r7 goto 9f;"
"2:"	"r4 = r8;")

/* r0 = p[@index] */
#define PKT_LOAD(name, verdict, body)					\
SEC("tc")								\
verdict									\
__naked void name(void)							\
{									\
	asm volatile (							\
	"r8 = *(u32 *)(r1 + %[mark]);"					\
	"r9 = *(u32 *)(r1 + %[priority]);"				\
	"r7 = *(u32 *)(r1 + %[data_end]);"				\
	"r6 = *(u32 *)(r1 + %[data]);"					\
	"r8 &= 255;"							\
	"r9 &= 255;"							\
	body								\
"9:"									\
	"r0 = 0;"							\
	"exit;"								\
	:: __imm_const(mark, offsetof(struct __sk_buff, mark)),		\
	   __imm_const(priority, offsetof(struct __sk_buff, priority)),	\
	   __imm_const(data, offsetof(struct __sk_buff, data)),		\
	   __imm_const(data_end, offsetof(struct __sk_buff, data_end))	\
	: __clobber_all);						\
}

/* if (p + len > data_end || i >= len) return; p[i]; */
#define INDEX(jump, off)						\
	"r2 = r6; r2 += r8; if r2 > r7 goto 9f;" jump			\
	"r6 += r9;"							\
	"r6 = *(u8 *)(r6 + " #off ");"

PKT_LOAD(index_below_len, __success, INDEX("if r9 >= r8 goto 9f;", 0))
PKT_LOAD(index_below_len_bad, BAD_PKT, INDEX("if r9 >= r8 goto 9f;", 1))
PKT_LOAD(index_gt_bad, BAD_PKT, INDEX("if r9 > r8 goto 9f;", 0))
PKT_LOAD(index_check_len_last, __success,
	"if r9 >= r8 goto 9f; r2 = r6; r2 += r8; if r2 > r7 goto 9f;"
	"r6 += r9; r0 = *(u8 *)(r6 + 0);")

/* if (p + a + b > data_end || i >= b) return; p[a + i]; */
PKT_LOAD(index_in_second_part, __success,
	"r5 = *(u32 *)(r1 + %[mark]); r5 >>= 24;"
	"r2 = r6; r2 += r8; r2 += r9; if r2 > r7 goto 9f; if r5 >= r9 goto 9f;"
	"r6 += r8; r6 += r5; r0 = *(u8 *)(r6 + 0); r0 = r9;")
PKT_LOAD(index_in_second_part_bad, BAD_PKT,
	"r5 = *(u32 *)(r1 + %[mark]); r5 >>= 24;"
	"r2 = r6; r2 += r8; r2 += r9; if r2 > r7 goto 9f; if r5 > r9 goto 9f;"
	"r6 += r8; r6 += r5; r0 = *(u8 *)(r6 + 0); r0 = r9;")

/* The end of the packet minus itself is 0, not the length */
PKT_LOAD(end_minus_end_bad, BAD_PKT,
	"r4 = r7; r4 -= r7; if r4 > 255 goto 9f; r6 += r4; r0 = *(u8 *)(r6 + 0);")

/* The address of the end is not the length */
PKT_LOAD(end_and_number_bad, BAD_PKT,
	"if r7 <= r9 goto 9f; r6 += r9; r0 = *(u8 *)(r6 + 0);")

/* n = data - data_end: the length with a minus */
#define MINUS_LEN(add)							\
	"r2 = r6; r2 -= r7; r2 += r8; r2 += " #add "; if r2 s> 0 goto 9f;" \
	"r6 += r8; r0 = *(u8 *)(r6 + 0);"
PKT_LOAD(minus_len, __success, MINUS_LEN(1))
PKT_LOAD(minus_len_bad, BAD_PKT, MINUS_LEN(0))

/* a | b is not a + b */
#define CHECKED_OR(index)						\
	"r3 = r8; r3 |= r9; r2 = r6; r2 += r3; if r2 >= r7 goto 9f;"	\
	index "r0 = *(u8 *)(r6 + 0); r0 = r3;"
PKT_LOAD(index_or, __success, CHECKED_OR("r6 += r3;"))
PKT_LOAD(index_or_sum_bad, BAD_PKT, CHECKED_OR("r6 += r8; r6 += r9;"))

/* The log has the length. The number of its sym can change. */
PKT_LOAD(length_in_log,
	 __success __log_level(2) __msg("pkt_len=1*sym{{[0-9]+}}"),
	 "r2 = r6; r2 += r8; if r2 >= r7 goto 9f; r6 += r8; r0 = *(u8 *)(r6 + 0);")

/* A 32-bit op on a pointer clears the upper half of the number that it makes */
#define LOW_HALF(shift, off)						\
	"r2 = r6; r2 += 16; if r2 > r7 goto 9f;"			\
	"r2 = r7; w2 += 1; r2 >>= " #shift "; r6 += r2; r0 = *(u8 *)(r6 + " #off ");"
PKT_LOAD(low_half, __success, LOW_HALF(32, 15))
PKT_LOAD(low_half_off_bad, BAD_PKT, LOW_HALF(32, 16))
PKT_LOAD(low_half_shift_bad, BAD_PKT, LOW_HALF(31, 15))

#define LOW_HALF_OP(op)							\
	"r2 = r6; r2 += 16; if r2 > r7 goto 9f;"			\
	"r2 = r6; " op " r2 >>= 32; r6 += r2; r0 = *(u8 *)(r6 + 15);"
PKT_LOAD(low_half_or, __success, LOW_HALF_OP("w2 |= 1;"))
PKT_LOAD(low_half_or64_bad, BAD_PKT, LOW_HALF_OP("r2 |= 1;"))
PKT_LOAD(low_half_xor, __success, LOW_HALF_OP("w2 ^= w7;"))
PKT_LOAD(low_half_xor64_bad, BAD_PKT, LOW_HALF_OP("r2 ^= r7;"))

/* The checked bytes are a lower bound of the length */
PKT_LOAD(min_len, __success,
	"r2 = r6; r2 += 14; if r2 > r7 goto 9f;"
	"r2 = r7; r2 -= r6; r2 -= r8; if r2 s< 14 goto 9f;"
	"r6 += r8; r0 = *(u8 *)(r6 + 13);")
PKT_LOAD(min_len_bad, BAD_PKT,
	"r2 = r6; r2 += 14; if r2 > r7 goto 9f;"
	"r2 = r7; r2 -= r6; if r2 == r8 goto +0;"
	"r0 = *(u8 *)(r6 + 14);")

/* if (end - data < x + 4) return; *(u32 *)(data + x); */
#define REST_ABOVE(off)							\
	"r2 = r7; r2 -= r6; r3 = r9; r3 += 4; if r2 < r3 goto 9f;"	\
	"r6 += r9; r0 = *(u32 *)(r6 + " #off ");"

PKT_LOAD(rest_above, __success, REST_ABOVE(0))
PKT_LOAD(rest_above_bad, BAD_PKT, REST_ABOVE(1))

/* The length has one value, also after a join */
#define EXACT_LEN(test, off)						\
	test "if r8 > 7 goto 1f; r9 = 0;"				\
"1:"	"r0 = *(u8 *)(r6 + " #off "); r0 += r9;"

PKT_LOAD(exact_len, __success, EXACT_LEN("r2 = r6; r2 += 64; if r2 != r7 goto 9f;", 63))
PKT_LOAD(exact_len_bad, BAD_PKT, EXACT_LEN("r2 = r6; r2 += 64; if r2 != r7 goto 9f;", 64))
PKT_LOAD(exact_len_diff, __success, EXACT_LEN("r2 = r7; r2 -= r6; if r2 != 64 goto 9f;", 63))
PKT_LOAD(exact_len_diff_bad, BAD_PKT, EXACT_LEN("r2 = r7; r2 -= r6; if r2 != 64 goto 9f;", 64))

/* n = data_end - data; data[n - 1]; The packet has a byte if data is not data_end. */
#define LAST_BYTE(test, off)						\
	test "r2 = r7; r2 -= r6; if r2 > 255 goto 9f;"			\
	"r6 += r2; r0 = *(u8 *)(r6 " #off ");"

PKT_LOAD(last_byte, __success, LAST_BYTE("if r6 == r7 goto 9f;", -1))
PKT_LOAD(last_byte_swapped, __success, LAST_BYTE("if r7 == r6 goto 9f;", -1))
PKT_LOAD(last_byte_no_test_bad, BAD_PKT, LAST_BYTE("", -1))
PKT_LOAD(last_byte_wrong_way_bad, BAD_PKT, LAST_BYTE("if r6 != r7 goto 9f;", -1))
PKT_LOAD(last_byte_off_bad, BAD_PKT, LAST_BYTE("if r6 == r7 goto 9f;", -2))

/* The load overwrites its own address. A store and a wide load. */
#define AT_INDEX(insn)							\
	"r2 = r6; r2 += r8; if r2 > r7 goto 9f;"			\
	"r3 = r9; r3 += 2; if r3 > r8 goto 9f; r6 += r9;" insn

PKT_LOAD(wide_load, __success, AT_INDEX("r6 = *(u16 *)(r6 + 0);"))
PKT_LOAD(wide_load_bad, BAD_PKT, AT_INDEX("r6 = *(u32 *)(r6 + 0);"))
PKT_LOAD(store, __success, AT_INDEX("*(u16 *)(r6 + 0) = r8;"))
PKT_LOAD(store_bad, BAD_PKT, AT_INDEX("*(u16 *)(r6 + 1) = r8;"))
PKT_LOAD(store_imm_bad, BAD_PKT, AT_INDEX("*(u32 *)(r6 + 0) = 0;"))

/* For the compiler __sk_buff->data is a u32, so it can compare 32 bits. That is a 64-bit jump. */
PKT_LOAD(jmp32_gt, __success, "r2 = r6; r2 += 4; if w2 > w7 goto 9f; r0 = *(u8 *)(r6 + 3);")
PKT_LOAD(jmp32_gt_bad, BAD_PKT, "r2 = r6; r2 += 4; if w2 > w7 goto 9f; r0 = *(u8 *)(r6 + 4);")
PKT_LOAD(jmp32_ge, __success, "if w6 >= w7 goto 9f; r0 = *(u8 *)(r6 + 0);")
PKT_LOAD(jmp32_ge_bad, BAD_PKT, "if w6 >= w7 goto 9f; r0 = *(u8 *)(r6 + 1);")
PKT_LOAD(jmp32_len, __success,
	"r2 = r6; r2 += r8; if w2 >= w7 goto 9f; r6 += r8; r0 = *(u8 *)(r6 + 0);")
PKT_LOAD(jmp32_len_bad, BAD_PKT,
	"r2 = r6; r2 += r8; if w2 > w7 goto 9f; r6 += r8; r0 = *(u8 *)(r6 + 0);")
/* The jump has pointers on one path and numbers on the other. It stays as it is. */
#define TWO_KINDS							\
	"r2 = r6; r2 += 4; r3 = r7;"					\
	"if r8 > 7 goto 1f; r2 = r8; r3 = r9;"				\
"1:"	"if w2 > w3 goto 9f;"
PKT_LOAD(jmp32_two_kinds, __success, TWO_KINDS "r0 = 0;")
PKT_LOAD(jmp32_two_kinds_bad, BAD_PKT, TWO_KINDS "if r8 <= 7 goto 9f; r0 = *(u8 *)(r6 + 3);")
/* The same, but the path with the numbers comes first */
#define TWO_KINDS_SWAPPED						\
	"r2 = r6; r2 += 4; r3 = r7;"					\
	"if r8 > 7 goto 2f; goto 1f; 2: r2 = r8; r3 = r9;"		\
"1:"	"if w2 > w3 goto 9f;"
PKT_LOAD(jmp32_two_kinds_swapped, __success, TWO_KINDS_SWAPPED "r0 = 0;")
PKT_LOAD(jmp32_two_kinds_swapped_bad, BAD_PKT,
	TWO_KINDS_SWAPPED "if r8 > 7 goto 9f; r0 = *(u8 *)(r6 + 3);")
/* The first pass has no proof for r2 += r3, so r2 is a number in it. The jump has two pointers. */
#define UNPROVEN_OPERAND(off)						\
	"r3 = r9; r3 <<= 56; r4 = 0;"					\
	"if r8 > 7 goto 1f; r3 = r9; r4 = 1;"				\
"1:"	"if r4 != 1 goto 9f; r2 = r6; r2 += r3; r2 += 1;"		\
	"if w2 > w7 goto 9f; r6 += r3; r0 = *(u8 *)(r6 + " #off ");"
PKT_LOAD(jmp32_unproven, __success, UNPROVEN_OPERAND(0))
PKT_LOAD(jmp32_unproven_bad, BAD_PKT, UNPROVEN_OPERAND(1))
/* The first pass loads a number from one of the two slots, the next pass loads a pointer */
#define UNPROVEN_SLOT(off)						\
	"r2 = r6; *(u64 *)(r10 - 16) = r2; r2 += 4; *(u64 *)(r10 - 8) = r2;" \
	"r9 &= 1; r9 <<= 3; r3 = r10; r3 += -16; r3 += r9; r3 = *(u64 *)(r3 + 0);" \
	"r4 = r3; r4 += 14; if w4 > w7 goto 9f; r0 = *(u8 *)(r3 + " #off ");"
PKT_LOAD(jmp32_slot, __success, UNPROVEN_SLOT(13))
PKT_LOAD(jmp32_slot_bad, BAD_PKT, UNPROVEN_SLOT(14))
/* The jump does not use r0 */
PKT_LOAD(jmp32_imm_bad, BAD_PKT,
	"r2 = r6; r2 += 4; r0 = r7; if w2 > 0 goto 9f; r0 = *(u8 *)(r6 + 3);")
/* Only a comparison of two pointers gets 64 bits */
PKT_LOAD(jmp32_ptrs, __success __xlated("if r6 > r7 goto"), "if w6 > w7 goto 9f; r0 = 1;")
PKT_LOAD(jmp32_jset, __success __xlated("if w6 & w7 goto"), "if w6 & w7 goto 9f; r0 = 1;")
PKT_LOAD(jmp32_number_ptr, __success __xlated("if w8 > w7 goto"), "if w8 > w7 goto 9f; r0 = 1;")
PKT_LOAD(jmp32_ptr_number, __success __xlated("if w7 > w8 goto"), "if w7 > w8 goto 9f; r0 = 1;")

/* The largest offset of r2 is above the longest packet, that of the byte is not */
#define FAR_END(off)							\
	"r8 = *(u32 *)(r1 + %[mark]); r8 &= 0x1fffffff;"		\
	"r2 = r6; r2 += r8; if r2 >= r7 goto 9f;"			\
	"r2 += 8; r0 = *(u8 *)(r2 - " #off ");"
PKT_LOAD(far_end, __success __skip_without_far_pkt_ptr, FAR_END(8))
PKT_LOAD(far_end_bad, BAD_PKT, FAR_END(7))

/* A jump finds r2 behind data_end, or at it. The bytes in front of r2 can be in the packet. */
#define OUTSIDE __failure __msg("offset is outside of the packet")
#define BACK_FROM_BEHIND(off)						\
	"if r6 >= r7 goto 9f; r2 = r6; r2 += 8; if r2 <= r7 goto 9f;"	\
	"r0 = *(u8 *)(r2 - " #off ");"
#define BACK_FROM_END(off)						\
	"r2 = r6; r2 += r8; r2 += 1; if r2 > r7 goto 9f; if r2 < r7 goto 9f;" \
	"r0 = *(u8 *)(r2 - " #off ");"
PKT_LOAD(back_from_behind, __success, BACK_FROM_BEHIND(8))
PKT_LOAD(back_from_behind_bad, OUTSIDE, BACK_FROM_BEHIND(7))
PKT_LOAD(back_from_end, __success, BACK_FROM_END(1))
PKT_LOAD(back_from_end_bad, OUTSIDE, BACK_FROM_END(0))

/* p < data_end: one byte is at p, also if p is data */
PKT_LOAD(first_byte, __success, "if r6 >= r7 goto 9f; r0 = *(u8 *)(r6 + 0);")
PKT_LOAD(first_byte_swapped, __success, "if r7 <= r6 goto 9f; r0 = *(u8 *)(r6 + 0);")
PKT_LOAD(first_byte_bad, BAD_PKT, "if r6 > r7 goto 9f; r0 = *(u8 *)(r6 + 0);")

/* A jump of a register against itself always goes the same way, wherever the pointer is */
#define SELF(move, op)							\
	move "if r6 " op " r6 goto 1f; goto 9f; 1: r0 = *(u8 *)(r6 + 100);"
#define MAYBE_BEFORE	"r6 += r8; r6 += -3;"
#define AHEAD		"r6 += r8; r6 += 4;"
#define FAR_BEHIND	"r8 = *(u32 *)(r1 + %[mark]); r8 &= 0x1fffffff; r6 += r8; r6 += r8;"
PKT_LOAD(self_gt_before, __success, SELF(MAYBE_BEFORE, ">"))
PKT_LOAD(self_ge_before_bad, BAD_PKT, SELF(MAYBE_BEFORE, ">="))
PKT_LOAD(self_gt_ahead, __success, SELF(AHEAD, ">"))
PKT_LOAD(self_ge_ahead_bad, BAD_PKT, SELF(AHEAD, ">="))
PKT_LOAD(self_gt_behind, __success, SELF(FAR_BEHIND, ">"))
PKT_LOAD(self_ge_behind_bad, BAD_PKT, SELF(FAR_BEHIND, ">="))
PKT_LOAD(second_byte_bad, BAD_PKT, "if r6 >= r7 goto 9f; r0 = *(u8 *)(r6 + 1);")

/* The length keeps its lower bound when the header length turns out to be a constant */
#define KNOWN_HEADER(off)						\
	"r8 &= 60; r2 = r6; r2 += r8; if r2 > r7 goto 9f;"		\
	"r3 = r9; r3 &= 20; r3 += r6; r3 += 80; if r3 > r7 goto 9f;"	\
	"if r8 != 20 goto 9f; r6 += r8; r0 = *(u8 *)(r6 + " #off ");"
PKT_LOAD(known_header, __success, KNOWN_HEADER(59))
PKT_LOAD(known_header_bad, BAD_PKT, KNOWN_HEADER(60))

/* if (p + len > data_end) return; if (p + len > data_end) p[1000]; */
#define CHECKED_TWICE(test)						\
	"r2 = r6; r2 += r8; if r2 > r7 goto 9f;"			\
	"if " test " goto 1f; goto 9f;"					\
"1:"	"r0 = *(u8 *)(r6 + 1000);"
PKT_LOAD(checked_twice, __success, CHECKED_TWICE("r2 > r7"))
PKT_LOAD(checked_twice_swapped, __success, CHECKED_TWICE("r7 < r2"))
PKT_LOAD(checked_twice_bad, BAD_PKT, CHECKED_TWICE("r2 >= r7"))

/* A constant offset below the smallest checked length */
PKT_LOAD(const_index, __success,
	"if r8 < 4 goto 9f; r2 = r6; r2 += r8; if r2 > r7 goto 9f;"
	"r0 = *(u8 *)(r6 + 3);")
PKT_LOAD(const_index_bad, BAD_PKT,
	"if r8 < 4 goto 9f; r2 = r6; r2 += r8; if r2 > r7 goto 9f;"
	"r0 = *(u8 *)(r6 + 4);")

/* for (end = p + len; p < end; p++) *p; */
#define WALK(step)							\
	"r2 = r6; r2 += r8; if r2 > r7 goto 9f;"			\
"1:"	"if r6 >= r2 goto 9f;"						\
	"r0 = *(u8 *)(r6 + 0); r6 += " #step "; goto 1b;"

PKT_LOAD(walk, __success, WALK(1))
PKT_LOAD(walk_step, __success, WALK(3))
PKT_LOAD(walk_bad, BAD_PKT,
	"r2 = r6; r2 += r8; if r2 > r7 goto 9f;"
"1:"	"if r6 > r2 goto 9f;"
	"r0 = *(u8 *)(r6 + 0); r6 += 1; goto 1b;")

/* TLV options: only the end of the options is compared with the end of the packet */
#define OPTIONS(need)							\
	"r2 = r6; r2 += r8; if r2 > r7 goto 9f;"			\
	"r9 = 0;"							\
"1:"	"r9 += 1; if r9 > 40 goto 9f;"					\
	"r3 = r6; r3 += " #need "; if r3 > r2 goto 9f;"			\
	"r0 = *(u8 *)(r6 + 1); r6 += r0; goto 1b;"

PKT_LOAD(options, __success, OPTIONS(2))
PKT_LOAD(options_bad, BAD_PKT, OPTIONS(1))

/* r8 = data_meta, r6 = data, r7 = data_end, r9 = 0..255 */
#define META_LOAD(name, verdict, body)					\
SEC("xdp")								\
verdict									\
__naked void name(void)							\
{									\
	asm volatile (							\
	"r8 = *(u32 *)(r1 + %[data_meta]);"				\
	"r9 = *(u32 *)(r1 + %[rx_queue_index]);"			\
	"r7 = *(u32 *)(r1 + %[data_end]);"				\
	"r6 = *(u32 *)(r1 + %[data]);"					\
	"r9 &= 255;"							\
	body								\
"9:"									\
	"r0 = 0;"							\
	"exit;"								\
	:: __imm_const(data_meta, offsetof(struct xdp_md, data_meta)),	\
	   __imm_const(rx_queue_index, offsetof(struct xdp_md, rx_queue_index)), \
	   __imm_const(data, offsetof(struct xdp_md, data)),		\
	   __imm_const(data_end, offsetof(struct xdp_md, data_end))	\
	: __clobber_all);						\
}

/* The packet has an offset that the metadata does not have */
#define META_INDEX(ptr)							\
	"r2 = r6; r2 += r9; if r2 >= r7 goto 9f;"			\
	ptr "r2 += r9; r0 = *(u8 *)(r2 + 0);"
META_LOAD(meta_index, __success, META_INDEX("r2 = r6;"))
META_LOAD(meta_index_bad, BAD_PKT, META_INDEX("r2 = r8;"))

/* p < data: one byte is at p, also if p is data_meta. The length does not help here. */
META_LOAD(meta_first_byte, __success, "if r8 >= r6 goto 9f; r0 = *(u8 *)(r8 + 0);")
META_LOAD(meta_first_byte_bad, BAD_PKT, "if r8 > r6 goto 9f; r0 = *(u8 *)(r8 + 0);")
META_LOAD(meta_second_byte_bad, BAD_PKT, "if r8 >= r6 goto 9f; r0 = *(u8 *)(r8 + 1);")

/* The bytes that are checked in the metadata are not in the packet */
#define META_LAST_BYTES(check)						\
	"r2 = r8; r2 += 4; if r2 > r6 goto 9f;" check			\
	"r2 = r7; r2 -= r6; if r2 > 1500 goto 9f;"			\
	"r6 += r2; r0 = *(u8 *)(r6 - 4); r0 = *(u8 *)(r8 + 3);"
META_LOAD(meta_last_bytes, __success, META_LAST_BYTES("r2 = r6; r2 += 4; if r2 > r7 goto 9f;"))
META_LOAD(meta_last_bytes_bad, BAD_PKT, META_LAST_BYTES(""))

/* An offset from data_meta says nothing about the same offset from data */
META_LOAD(meta_to_end_bad, BAD_PKT,
	  "r2 = r8; r2 += 8; if r2 > r7 goto 9f; r0 = *(u8 *)(r6 + 7);")
META_LOAD(meta_index_to_end_bad, BAD_PKT,
	  "r2 = r8; r2 += r9; if r2 >= r7 goto 9f; r6 += r9; r0 = *(u8 *)(r6 + 0);")

/* r9 <= 15 if both pointers start at data */
#define META_AND_DATA(ptr)						\
	"r2 = r6; r2 += 16; if r2 > r7 goto 9f;"			\
	ptr "r2 += r9; r3 = r6; r3 += 15; if r2 > r3 goto 9f;"		\
	"r6 += r9; r0 = *(u8 *)(r6 + 0);"
META_LOAD(meta_and_data, __success, META_AND_DATA("r2 = r6;"))
META_LOAD(meta_and_data_bad, BAD_PKT, META_AND_DATA("r2 = r8;"))

/* Two parts of the packet in one call */
#define TWO_PARTS(name, verdict, checked, len)				\
SEC("tc")								\
verdict									\
__naked void name(void)							\
{									\
	asm volatile (							\
	"r8 = *(u32 *)(r1 + %[mark]);"					\
	"r9 = *(u32 *)(r1 + %[priority]);"				\
	"r7 = *(u32 *)(r1 + %[data_end]);"				\
	"r6 = *(u32 *)(r1 + %[data]);"					\
	"r8 &= 60;"							\
	"r9 &= 252;"							\
	"r3 = r6; r3 += r8; r2 = r3; r2 += " checked ";"		\
	"if r2 > r7 goto 9f;"						\
	"r1 = r6; r2 = r8; r4 = " len "; r5 = 0;"			\
	"call %[bpf_csum_diff];"					\
"9:"									\
	"r0 = 0;"							\
	"exit;"								\
	:: __imm(bpf_csum_diff),					\
	   __imm_const(mark, offsetof(struct __sk_buff, mark)),		\
	   __imm_const(priority, offsetof(struct __sk_buff, priority)),	\
	   __imm_const(data, offsetof(struct __sk_buff, data)),		\
	   __imm_const(data_end, offsetof(struct __sk_buff, data_end))	\
	: __clobber_all);						\
}

TWO_PARTS(two_parts, __success, "r9", "r9")
TWO_PARTS(two_parts_bad, BAD_PKT, "r8", "r9")

/* A length belongs to one version of the packet */
#define OLD_LEN(name, verdict, change)					\
SEC("tc")								\
verdict									\
__naked void name(void)							\
{									\
	asm volatile (							\
	"r9 = r1;"							\
	"r8 = *(u32 *)(r1 + %[data_end]);"				\
	"r3 = *(u32 *)(r1 + %[data]);"					\
	"r8 -= r3;"							\
	"if r8 > 1500 goto 9f;"						\
	change								\
	"r4 = r8;"							\
	"r1 = 0;"							\
	"r2 = 0;"							\
	"r5 = 0;"							\
	"call %[bpf_csum_diff];"					\
"9:"									\
	"r0 = 0;"							\
	"exit;"								\
	:: __imm(bpf_csum_diff),					\
	   __imm(bpf_skb_pull_data),					\
	   __imm_const(data, offsetof(struct __sk_buff, data)),		\
	   __imm_const(data_end, offsetof(struct __sk_buff, data_end))	\
	: __clobber_all);						\
}

OLD_LEN(same_packet, __success,
	"r7 = *(u32 *)(r9 + %[data_end]);"
	"r3 = *(u32 *)(r9 + %[data]);")
OLD_LEN(old_len_bad, BAD_PKT,
	"r1 = r9; r2 = 0; call %[bpf_skb_pull_data];"
	"r7 = *(u32 *)(r9 + %[data_end]);"
	"r3 = *(u32 *)(r9 + %[data]);")
OLD_LEN(old_len_new_compare_bad, BAD_PKT,
	"r1 = r9; r2 = 0; call %[bpf_skb_pull_data];"
	"r7 = *(u32 *)(r9 + %[data_end]);"
	"r3 = *(u32 *)(r9 + %[data]);"
	"r1 = r7; r1 -= r3; if r1 > 1500 goto 9f;")

/* The callee changes the packet. The caller has the old length. */
static __noinline __used __naked int change_packet(void)
{
	asm volatile (
	"r2 = 0;"
	"call %[bpf_skb_pull_data];"
	"r0 = 0;"
	"exit;"
	:: __imm(bpf_skb_pull_data) : __clobber_all);
}

OLD_LEN(old_len_after_call_bad, BAD_PKT,
	"r1 = r9; call change_packet;"
	"r7 = *(u32 *)(r9 + %[data_end]);"
	"r3 = *(u32 *)(r9 + %[data]);")

/* The callee has the check, or the caller has it */
static __noinline __used __naked int csum_checked(void)
{
	asm volatile (
	"r5 = r1; r5 += r2; if r5 > r3 goto 1f;"
	"r4 = r2; r3 = r1; r1 = 0; r2 = 0; r5 = 0;"
	"call %[bpf_csum_diff];"
"1:"	"r0 = 0;"
	"exit;"
	:: __imm(bpf_csum_diff) : __clobber_all);
}

PKT_TEST(callee_checks, __success,
	"r1 = r6; r2 = r8; r3 = r7; call csum_checked; r3 = r10; r3 += -8; r4 = 0;")

static __noinline __used __naked int csum_unchecked(void)
{
	asm volatile (
	"r4 = r2; r3 = r1; r1 = 0; r2 = 0; r5 = 0;"
	"call %[bpf_csum_diff];"
	"r0 = 0;"
	"exit;"
	:: __imm(bpf_csum_diff) : __clobber_all);
}

PKT_TEST(caller_checks, __success,
	"r2 = r6; r2 += r8; if r2 > r7 goto 9f;"
	"r1 = r6; r2 = r8; call csum_unchecked; r3 = r10; r3 += -8; r4 = 0;")
PKT_TEST(caller_checks_bad, BAD_PKT,
	"r2 = r6; r2 += r8; if r2 > r7 goto 9f;"
	"r1 = r6; r2 = r8; r2 += 1; call csum_unchecked; r3 = r10; r3 += -8; r4 = 0;")

/* The size is r8 + 1 on one path, r8 + 2 on the other. The join after the call keeps the larger */
#define JOIN_DISTANCES(first, second, checked)				\
	"if r9 > 7 goto 1f;"						\
	"r5 = r8; r5 += " first "; goto 2f;"				\
"1:"	"r5 = r8; r5 += " second ";"					\
"2:"	"*(u64 *)(r10 - 16) = r5;"					\
	"r1 = 0; r2 = 0; r3 = 0; r4 = 0; r5 = 0;"			\
	"call %[bpf_csum_diff];"					\
	"r2 = r6; r2 += r8; r2 += " checked "; if r2 > r7 goto 9f;"	\
	"r3 = r6; r4 = *(u64 *)(r10 - 16);"

PKT_TEST(join_distances, __success, JOIN_DISTANCES("1", "2", "2"))
PKT_TEST(join_distances_bad, BAD_PKT, JOIN_DISTANCES("1", "2", "1"))
PKT_TEST(join_distances_swapped, __success, JOIN_DISTANCES("2", "1", "2"))
PKT_TEST(join_distances_swapped_bad, BAD_PKT, JOIN_DISTANCES("2", "1", "1"))

/* The callee is entered with fewer and fewer bytes behind the pointer. No loop is around that. */
static __noinline __used __naked int four_bytes(void)
{
	asm volatile (
	"r0 = *(u8 *)(r1 + 0);"
	"r1 = *(u8 *)(r1 + 3);"
	"r0 += r1;"
	"exit;"
	::: __clobber_all);
}

#define FOUR_BYTES_TWICE(second)					\
	"r3 = r6; r3 += 16; if r3 > r7 goto 9f;"			\
	"r1 = r6; call four_bytes;"					\
	"r1 = r6; r1 += " second "; call four_bytes;" \
	"r3 = r6; r4 = 16;"

PKT_TEST(callee_twice, __success, FOUR_BYTES_TWICE("12"))
PKT_TEST(callee_twice_bad, BAD_PKT, FOUR_BYTES_TWICE("13"))

/* The size is what is left. Only the caller knows that it is not negative. */
static __noinline __used __naked int csum_rest(void)
{
	asm volatile (
	"r4 = r2; r4 -= r1; if r4 s> 64 goto 1f;"
	"r3 = r1; r1 = 0; r2 = 0; r5 = 0;"
	"call %[bpf_csum_diff];"
"1:"	"r0 = 0;"
	"exit;"
	:: __imm(bpf_csum_diff) : __clobber_all);
}

PKT_TEST(rest_in_callee, __success,
	"r1 = r6; r1 += 14; if r1 > r7 goto 9f;"
	"r2 = r7; call csum_rest; r3 = r10; r3 += -8; r4 = 0;")
PKT_TEST(rest_in_callee_bad, __failure __msg("R4 min value is negative"),
	"r1 = r6; r1 += 14; r2 = r1; r2 += -1; if r2 > r7 goto 9f;"
	"r2 = r7; call csum_rest; r3 = r10; r3 += -8; r4 = 0;")

/* What people write in C. test_tcp_custom_syncookie.c and xdp_synproxy_kern.c have this. */
SEC("tc")
__success
int tcp_header_csum(struct __sk_buff *skb)
{
	void *data = (void *)(long)skb->data, *data_end = (void *)(long)skb->data_end;
	struct tcphdr *tcp = data + sizeof(struct ethhdr) + sizeof(struct iphdr);
	__u32 len;

	if ((void *)(tcp + 1) > data_end)
		return 0;
	len = tcp->doff * 4;
	if (len < sizeof(*tcp) || (void *)tcp + len > data_end)
		return 0;
	return bpf_csum_diff(0, 0, (void *)tcp, len, 0) & 1;
}

SEC("xdp")
__success
int payload_csum(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data, *data_end = (void *)(long)ctx->data_end;
	void *payload = data + sizeof(struct ethhdr);
	__u64 len;

	if (payload > data_end)
		return XDP_PASS;
	len = data_end - payload;
	if (len > 1500)
		return XDP_PASS;
	return bpf_csum_diff(0, 0, payload, len, 0) & 1 ? XDP_PASS : XDP_DROP;
}

char _license[] SEC("license") = "GPL";
