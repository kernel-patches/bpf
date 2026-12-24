// SPDX-License-Identifier: GPL-2.0

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "bpf_misc.h"

/* An offset and a size, or an index in a part of a buffer: one equation is not enough. */

#define NEGATIVE __failure __msg("R2 min value is negative")
#define BAD_PAIR __failure __msg("memory, len pair leads to invalid memory access")
#define BAD_VALUE __failure __msg("invalid access to map value")

char words[64] SEC(".bss.words");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1);
	__type(key, __u64);
	__type(value, __u64);
} hash SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4096);
} ringbuf SEC(".maps");

/* r6, r7 and r8 are unknown. @body leaves a pointer in r1 and a size in r2. */
#define SIZE_TEST(name, verdict, body)					\
SEC("raw_tp")								\
verdict									\
__naked void name(void)							\
{									\
	asm volatile (							\
	"call %[bpf_ktime_get_ns]; r6 = r0;"				\
	"call %[bpf_ktime_get_ns]; r7 = r0;"				\
	"call %[bpf_ktime_get_ns]; r8 = r0;"				\
	body								\
	"r3 = 0;"							\
	"call %[bpf_probe_read_kernel];"				\
"9:"									\
	"r0 = 0;"							\
	"exit;"								\
	:: __imm(bpf_ktime_get_ns), __imm(bpf_probe_read_kernel),	\
	   __imm_addr(words) : __clobber_all);				\
}

#define WORDS		"r1 = %[words] ll;"
#define STACK		"r1 = r10; r1 += -64;"

/* if (len > size || off > len) return; read(buf + off, len - off); */
#define ORDERED(buf, size, test)					\
	"if r7 > " #size " goto 9f; if " test " goto 9f;"		\
	buf "r1 += r6; r2 = r7; r2 -= r6;"

SIZE_TEST(ordered_map_value, __success, ORDERED(WORDS, 64, "r6 > r7"))
SIZE_TEST(ordered_map_value_bad, BAD_PAIR, ORDERED(WORDS, 65, "r6 > r7"))
SIZE_TEST(ordered_stack, __success, ORDERED(STACK, 64, "r6 > r7"))
SIZE_TEST(ordered_stack_bad, BAD_PAIR, ORDERED(STACK, 65, "r6 > r7"))
SIZE_TEST(ordered_signed, __success, "r6 &= 127;" ORDERED(WORDS, 64, "r6 s> r7"))
SIZE_TEST(wrong_order_bad, NEGATIVE, "r6 &= 63;" ORDERED(WORDS, 64, "r7 > r6"))
/* the low 32 bits are ordered, the numbers are not */
SIZE_TEST(ordered_32bit_bad, __failure __msg("unbounded min value is not allowed"),
	  ORDERED(WORDS, 64, "w6 > w7"))

/*
 * if (off + len > @max || i >= len) return; read(buf, off + i);
 * The offset of the pointer is a constant, and the size alone has the sum.
 */
#define SIZE_IS_SUM(buf, max)						\
	"r6 &= 127; r7 &= 127; r8 &= 127; r3 = r6; r3 += r7;"		\
	"if r3 > " #max " goto 9f; if r8 >= r7 goto 9f;"		\
	buf "r2 = r6; r2 += r8;"

SIZE_TEST(size_is_sum_map_value, __success, SIZE_IS_SUM(WORDS, 65))
SIZE_TEST(size_is_sum_map_value_bad, BAD_PAIR, SIZE_IS_SUM(WORDS, 66))
SIZE_TEST(size_is_sum_stack, __success, SIZE_IS_SUM(STACK, 65))
SIZE_TEST(size_is_sum_stack_bad, BAD_PAIR, SIZE_IS_SUM(STACK, 66))

/* r7 is 1 to 8 above r6, so a test is always true or never */
#define SIZE_AFTER(test)						\
	"r6 &= 63; r8 &= 7; r8 += 1; r7 = r6; r7 += r8;"		\
	WORDS "r2 = 65;"						\
	"if " test " goto 1f; r2 = 64;"					\
"1:"

SIZE_TEST(never_lt, __success, SIZE_AFTER("r7 < r6"))
SIZE_TEST(never_le, __success, SIZE_AFTER("r7 <= r6"))
SIZE_TEST(never_gt, __success, SIZE_AFTER("r6 > r7"))
SIZE_TEST(never_ge, __success, SIZE_AFTER("r6 >= r7"))
SIZE_TEST(never_sgt, __success, SIZE_AFTER("r6 s> r7"))
SIZE_TEST(always_gt_bad, BAD_PAIR, SIZE_AFTER("r7 > r6"))
SIZE_TEST(always_ge_bad, BAD_PAIR, SIZE_AFTER("r7 >= r6"))

/* p = buf + off; read(buf, p - buf); */
#define USED_PART(mask)							\
	"r6 &= " #mask ";" WORDS "r2 = r1; r2 += r6; r2 -= r1;"

SIZE_TEST(used_part, __success, USED_PART(63))
SIZE_TEST(used_part_bad, BAD_PAIR, USED_PART(127))

/* p = buf + off; end = buf + 64; n = end - p; if (n > 64) return; read(p, n); */
#define TO_THE_END(buf, end, sub)					\
	"r6 &= 63;" buf "r2 = r1; r2 += " #end "; r1 += r6;" sub	\
	"if r2 > 64 goto 9f;"

SIZE_TEST(to_the_end, __success, TO_THE_END(WORDS, 64, "r2 -= r1;"))
SIZE_TEST(to_the_end_bad, BAD_PAIR, TO_THE_END(WORDS, 72, "r2 -= r1;"))
SIZE_TEST(to_the_end_32bit, __success, TO_THE_END(WORDS, 64, "w2 -= w1;"))
SIZE_TEST(to_the_end_32bit_bad, BAD_PAIR, TO_THE_END(WORDS, 72, "w2 -= w1;"))
SIZE_TEST(stack_to_the_end, __success, TO_THE_END(STACK, 64, "r2 -= r1;"))
/* pointers to two objects: the difference is any number */
SIZE_TEST(two_objects_bad, BAD_PAIR,
	"r6 &= 63;" WORDS "r2 = r10; r2 -= r1; if r2 > 65 goto 9f;")

/* x - (s32)x is 0 or 2^32: the low bits with a sign are not x - 2^32 * (x >> 32) */
#define MINUS_SIGNED_LOW_HALF(op)					\
	op "r7 = r6; r7 <<= 32; r7 s>>= 32; r6 -= r7;"			\
	WORDS "r1 += r6; r2 = 1;"

SIZE_TEST(signed_low_half, __success, MINUS_SIGNED_LOW_HALF("w6 &= 0x7fffffff;"))
SIZE_TEST(signed_low_half_bad, __failure __msg("R1 unbounded memory access"),
	  MINUS_SIGNED_LOW_HALF("w6 = w6;"))

/* The part [off, off + len) is in the buffer. The part [i, i + n) is in that part. */
#define NESTED(size)							\
	"r6 &= 127; r7 &= 127; r8 &= 127;"				\
	"r3 = r6; r3 += r7; if r3 > " #size " goto 9f;"			\
	"if r8 > r7 goto 9f;"						\
	WORDS "r1 += r6; r1 += r8; r2 = r7; r2 -= r8;"

SIZE_TEST(nested, __success, NESTED(64))
SIZE_TEST(nested_bad, BAD_PAIR, NESTED(65))

/* if (a + b > max) return; buf[a + b]; No jump compares two registers. */
#define TWO_ADDS(max)							\
	"r6 &= 127; r7 &= 127; r3 = r6; r3 += r7;"			\
	"if r3 > " #max " goto 9f;"					\
	WORDS "r1 += r6; r1 += r7; *(u8 *)(r1 + 0) = 0; r2 = 1;"

SIZE_TEST(two_adds, __success, TWO_ADDS(63))
SIZE_TEST(two_adds_bad, BAD_VALUE, TWO_ADDS(64))
/* if (a + b > max) return; read(buf + a, b); */
#define TWO_ARGS(max)							\
	"r6 &= 127; r7 &= 127; r3 = r6; r3 += r7;"			\
	"if r3 > " #max " goto 9f; r1 = %[words] ll; r1 += r6; r2 = r7;"

SIZE_TEST(two_args, __success, TWO_ARGS(64))
SIZE_TEST(two_args_bad, BAD_PAIR, TWO_ARGS(65))

/* The size is masked too: r1 = buf + off; len = (size - off) & 63; */
#define MASKED_REST(size)						\
	"r6 &= 63; r7 = " #size "; r7 -= r6;" WORDS "r1 += r6; r2 = r7; w2 &= 63;"

SIZE_TEST(masked_rest, __success, MASKED_REST(64))
SIZE_TEST(masked_rest_bad, BAD_PAIR, MASKED_REST(65))

/*
 * for (i = 0; i < 8 && len <= rest; i++) { read(buf + off, len); off += len; rest -= len; }
 * Each trip changes both numbers that the jump compares, and it gets the next len.
 */
#define APPEND(buf, size)						\
	"r6 = 0; r7 = " #size "; r9 = 0;"				\
"1:"	"if r8 > r7 goto 9f;"						\
	buf "r1 += r6; r2 = r8; r3 = 0; call %[bpf_probe_read_kernel];"	\
	"r6 += r8; r7 -= r8;"						\
	"call %[bpf_ktime_get_ns]; r8 = r0;"				\
	"r9 += 1; if r9 < 8 goto 1b;"					\
	WORDS "r2 = 1;"

SIZE_TEST(append_map_value, __success, APPEND(WORDS, 64))
SIZE_TEST(append_map_value_bad, BAD_PAIR, APPEND(WORDS, 65))
SIZE_TEST(append_stack, __success, APPEND(STACK, 64))
SIZE_TEST(append_stack_bad, BAD_PAIR __log_level(4) __msg("processed {{[0-9]{2} }}insns"),
	  APPEND(STACK, 65))

/* The loop does not subtract, but rest is 64 - off */
#define SLIDE(size)							\
	"r6 &= 31; r7 = " #size "; r7 -= r6; r9 = 0;"			\
"1:"	"if r8 > r7 goto 9f;"						\
	WORDS "r1 += r6; r2 = r8; r3 = 0; call %[bpf_probe_read_kernel];" \
	"r6 += 4; r7 += -4;"						\
	"call %[bpf_ktime_get_ns]; r8 = r0;"				\
	"r9 += 1; if r9 < 8 goto 1b;"					\
	WORDS "r2 = 1;"

SIZE_TEST(slide, __success, SLIDE(64))
SIZE_TEST(slide_bad, BAD_PAIR, SLIDE(65))

/* The loop writes neither len nor rest = size - (a + b), and no register keeps a + b */
#define FIXED_REST(size)						\
	"r6 &= 31; r7 &= 31; r1 = r6; r1 += r7;"			\
	"r9 = " #size "; r9 -= r1; r1 = 0; *(u64 *)(r10 - 8) = r1;"	\
"1:"	"if r8 > r9 goto 9f;"						\
	WORDS "r1 += r6; r1 += r7; r2 = r8; r3 = 0;"			\
	"call %[bpf_probe_read_kernel];"				\
	"r1 = *(u64 *)(r10 - 8); r1 += 1; *(u64 *)(r10 - 8) = r1;"	\
	"if r1 < 8 goto 1b;"						\
	WORDS "r2 = 1;"

SIZE_TEST(fixed_rest, __success, FIXED_REST(64))
SIZE_TEST(fixed_rest_bad, BAD_PAIR, FIXED_REST(65))

/* The offset of a pointer into the stack, and the rest of a buffer behind that offset */
#define SUB_FP(size)							\
	"r6 &= 63; r9 = r10; r9 += -64; r9 += r6; r9 -= r10; r9 += 64;"	\
	"r8 = " #size "; r8 -= r6; if r7 > r8 goto 9f;"			\
	WORDS "r1 += r9; r2 = r7; r3 = 0;"				\
	"call %[bpf_probe_read_kernel];" WORDS "r2 = 1;"

SIZE_TEST(sub_fp, __success, SUB_FP(64))
SIZE_TEST(sub_fp_bad, BAD_PAIR, SUB_FP(65))

/* r1 is a pointer into the stack of the caller. How far that is from this stack is not known. */
static __naked __noinline __used int sub_frames(void)
{
	asm volatile (
	"r2 = r1; r2 -= r10; r2 += 8;"
	WORDS "r1 += r2;"
	"r0 = *(u8 *)(r1 + 0);"
	"exit;"
	:: __imm_addr(words) : __clobber_all);
}

#define UNKNOWN_FRAME __failure __msg("unbounded min value is not allowed")
SIZE_TEST(two_frames_bad, UNKNOWN_FRAME,
	  "r1 = r10; r1 += -8; call sub_frames;" WORDS "r2 = 1;")
SIZE_TEST(two_frames_var_bad, UNKNOWN_FRAME,
	  "r6 &= 7; r1 = r10; r1 += -8; r1 += r6; call sub_frames;" WORDS "r2 = 1;")

/* A binary search that reads the part [low, high) in each trip */
#define SEARCH(size)							\
	"if r7 > " #size " goto 9f; r6 = 0; r9 = 0;"			\
"1:"	"r9 += 1; if r9 > 7 goto 3f; if r6 >= r7 goto 3f;"		\
	WORDS "r1 += r6; r2 = r7; r2 -= r6; r3 = 0; call %[bpf_probe_read_kernel];" \
	"call %[bpf_ktime_get_ns]; r8 = r6; r8 += r7; r8 >>= 1;"	\
	"if r0 == 0 goto 2f; r6 = r8; r6 += 1; goto 1b;"		\
"2:"	"r7 = r8; goto 1b;"						\
"3:"	WORDS "r2 = 1;"

SIZE_TEST(search, __success, SEARCH(64))
SIZE_TEST(search_bad, BAD_PAIR, SEARCH(65))

/* if (off + len > size || i >= len) return; buf[off + i]; */
#define INDEX_TEST(name, verdict, size, test)				\
SEC("raw_tp")								\
verdict									\
__naked void name(void)							\
{									\
	asm volatile (							\
	"call %[bpf_ktime_get_ns]; r6 = r0;"				\
	"call %[bpf_ktime_get_ns]; r7 = r0;"				\
	"call %[bpf_ktime_get_ns]; r8 = r0;"				\
	"r6 &= 127; r7 &= 127; r8 &= 127;"				\
	"r3 = r6; r3 += r7; if r3 > " #size " goto 9f;"			\
	"if " test " goto 9f;"						\
	"r6 += r8;"							\
	"r1 = %[words] ll; r1 += r6;"					\
	"r0 = *(u8 *)(r1 + 0);"						\
"9:"									\
	"r0 = 0;"							\
	"exit;"								\
	:: __imm(bpf_ktime_get_ns), __imm_addr(words) : __clobber_all);	\
}

/*
 * The proof needs "x = off + i" and "off + len <= size". There are 32 more sums with x, and no form
 * of the sum may count twice against the limit of 64.
 */
#define SLOTS_8(X, a, b, c, d, e, f, g, h) X(a) X(b) X(c) X(d) X(e) X(f) X(g) X(h)
#define SLOTS_32(X)							\
	SLOTS_8(X, 8, 16, 24, 32, 40, 48, 56, 64)			\
	SLOTS_8(X, 72, 80, 88, 96, 104, 112, 120, 128)			\
	SLOTS_8(X, 136, 144, 152, 160, 168, 176, 184, 192)		\
	SLOTS_8(X, 200, 208, 216, 224, 232, 240, 248, 256)
#define MAKE_SUM(slot)							\
	"call %[bpf_ktime_get_ns]; r0 &= 1023; r0 += r6; *(u64 *)(r10 - " #slot ") = r0;"
#define USE_SUM(slot)	"r1 = *(u64 *)(r10 - " #slot "); r0 += r1;"

#define MANY_SUMS(name, verdict, size)					\
SEC("raw_tp")								\
verdict									\
__naked void name(void)							\
{									\
	asm volatile (							\
	"call %[bpf_ktime_get_ns]; r6 = r0; r6 &= 127;"			\
	SLOTS_32(MAKE_SUM)						\
	"call %[bpf_ktime_get_ns]; r7 = r0; r7 &= 127;"			\
	"call %[bpf_ktime_get_ns]; r8 = r0; r8 &= 127;"			\
	"r3 = r7; r3 += r8; if r3 > " #size " goto 9f;"			\
	"if r6 < r7 goto 9f; r9 = r6; r9 -= r7; if r9 >= r8 goto 9f;"	\
	"r1 = %[words] ll; r1 += r6; r0 = *(u8 *)(r1 + 0);"		\
	"r0 += r3; r0 += r7; r0 += r8; r0 += r9;"			\
	SLOTS_32(USE_SUM)						\
"9:"									\
	"r0 = 0;"							\
	"exit;"								\
	:: __imm(bpf_ktime_get_ns), __imm_addr(words) : __clobber_all);	\
}

MANY_SUMS(many_sums, __success, 64)
MANY_SUMS(many_sums_bad, BAD_VALUE, 65)

INDEX_TEST(index_in_part, __success, 64, "r8 >= r7")
INDEX_TEST(index_in_part_bad, BAD_VALUE, 65, "r8 >= r7")
INDEX_TEST(index_in_part_gt_bad, BAD_VALUE, 64, "r8 > r7")

/* if (a + b > max) return; use(buf + a + b); The range of the pointer is larger. */
#define FAR_TEST(name, verdict, use)					\
SEC("raw_tp")								\
verdict									\
__naked void name(void)							\
{									\
	asm volatile (							\
	"call %[bpf_ktime_get_ns]; r6 = r0;"				\
	"call %[bpf_ktime_get_ns]; r7 = r0;"				\
	"call %[bpf_ktime_get_ns]; r8 = r0;"				\
	"r1 = %[ringbuf] ll; r2 = 64; r3 = 0;"				\
	"call %[bpf_ringbuf_reserve];"					\
	"if r0 == 0 goto 9f;"						\
	"r9 = r0;"							\
	"r6 &= 127; r7 &= 127; r8 &= 127;"				\
	"r4 = r6; r4 += r7;"						\
	use								\
"8:"	"r1 = r9; r2 = 0;"						\
	"call %[bpf_ringbuf_discard];"					\
"9:"									\
	"r0 = 0;"							\
	"exit;"								\
	:: __imm(bpf_ktime_get_ns), __imm(bpf_probe_read_kernel),	\
	   __imm(bpf_map_lookup_elem), __imm(bpf_map_update_elem),	\
	   __imm(bpf_ringbuf_reserve), __imm(bpf_ringbuf_discard),	\
	   __imm_addr(hash), __imm_addr(ringbuf), __imm_addr(words) : __clobber_all); \
}

__noinline __used int read_u64(__u64 *p)
{
	return p ? *p & 1 : 0;
}

#define FAR(max, buf)	"if r4 > " #max " goto 8f;" buf "r1 += r6; r1 += r7;"
#define READ(size)	"r2 = " size "; r3 = 0; call %[bpf_probe_read_kernel];"
#define READ_1_TO_8	"r2 = r8; r2 &= 7; r2 += 1; r3 = 0; call %[bpf_probe_read_kernel];"
#define KEY		"r2 = r1; r1 = %[hash] ll; call %[bpf_map_lookup_elem];"
#define VALUE								\
	"r3 = r1; r2 = r10; r2 += -8; r4 = 0; *(u64 *)(r2 + 0) = r4;"	\
	"r1 = %[hash] ll; call %[bpf_map_update_elem];"
#define BYTE		"*(u8 *)(r1 + 0) = 0;"

FAR_TEST(far_const_size, __success, FAR(56, WORDS) READ("8"))
FAR_TEST(far_const_size_bad, BAD_VALUE, FAR(57, WORDS) READ("8"))
FAR_TEST(far_size, __success, FAR(56, WORDS) READ_1_TO_8)
FAR_TEST(far_size_bad, BAD_PAIR, FAR(57, WORDS) READ_1_TO_8)
FAR_TEST(far_key, __success, FAR(56, WORDS) KEY)
FAR_TEST(far_key_bad, BAD_VALUE, FAR(57, WORDS) KEY)
FAR_TEST(far_value, __success, FAR(56, WORDS) VALUE)
FAR_TEST(far_value_bad, BAD_VALUE, FAR(57, WORDS) VALUE)
FAR_TEST(far_arg, __success, FAR(56, WORDS) "call read_u64;")
FAR_TEST(far_arg_bad, BAD_VALUE, FAR(57, WORDS) "call read_u64;")
FAR_TEST(far_stack, __success, FAR(63, STACK) BYTE)
FAR_TEST(far_stack_bad, __failure __msg("invalid variable-offset write to stack R1"),
	 FAR(64, STACK) BYTE)
FAR_TEST(far_ringbuf, __success, FAR(63, "r1 = r9;") BYTE)
FAR_TEST(far_ringbuf_bad, __failure __msg("invalid access to memory"), FAR(64, "r1 = r9;") BYTE)

#define ORDERED_RINGBUF(max)						\
	"if r7 > " #max " goto 8f; if r6 > r7 goto 8f;"			\
	"r1 = r9; r1 += r6; r2 = r7; r2 -= r6; r3 = 0; call %[bpf_probe_read_kernel];"
FAR_TEST(ordered_ringbuf, __success, ORDERED_RINGBUF(64))
FAR_TEST(ordered_ringbuf_bad, BAD_PAIR, ORDERED_RINGBUF(65))

/* The range of the pointer is below the end, but it is not 8 bytes below */
#define WIDE(max)							\
	"if r6 > 31 goto 8f; if r7 > 31 goto 8f;"			\
	FAR(max, WORDS) "r5 = 0; *(u64 *)(r1 + 0) = r5;"
FAR_TEST(far_wide, __success, WIDE(56))
FAR_TEST(far_wide_bad, BAD_VALUE, WIDE(57))

/* write(buf + off, size - off); The register behind buf + size is still there. */
#define SPILL(size)							\
	"*(u64 *)(r10 - 72) = r10;"					\
	"r6 &= 31; r1 = r10; r1 += -128; r1 += r6; r2 = " #size "; r2 -= r6; r3 = 0;" \
	"call %[bpf_probe_read_kernel];"				\
	"r1 = *(u64 *)(r10 - 72); r0 = *(u64 *)(r1 - 72);"
FAR_TEST(spill_behind_buf, __success, SPILL(56))
FAR_TEST(spill_behind_buf_bad, __failure __msg("R1 invalid mem access 'scalar'"), SPILL(57))

/* The low bits of a number are not above it: 64 - r6 is 0..64, and r2 gets its low 4 bits */
#define LOW_BITS_OF_REST(max)						\
	"if r6 > " #max " goto 9f; r3 = r6; r2 = 64; r2 -= r3; w2 &= 15;" WORDS "r1 += r6;"
SIZE_TEST(low_bits_of_rest, __success, LOW_BITS_OF_REST(64))
SIZE_TEST(low_bits_of_rest_bad, BAD_PAIR, LOW_BITS_OF_REST(65))

/* The bytes up to the next multiple of 16 */
#define PADDING(max)							\
	"if r6 > " #max " goto 9f; r7 = r6; r7 &= 15; r2 = 16; r2 -= r7;" WORDS "r1 += r6;"
SIZE_TEST(padding, __success, PADDING(63))
SIZE_TEST(padding_bad, BAD_PAIR, PADDING(64))

struct buf_lock {
	char buf[64];
	struct bpf_spin_lock lock;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct buf_lock);
} buf_lock SEC(".maps");

struct buf_lock_more {
	char buf[64];
	struct bpf_spin_lock lock;
	char more[188];
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct buf_lock_more);
} buf_lock_more SEC(".maps");

/*
 * len = min(size - off, max); read(v->buf + off, len);
 * The largest off plus the largest len fits in the map value, but it reaches the lock.
 */
#define LOCK_TEST(name, verdict, map, size, max)			\
SEC("tc")								\
verdict									\
__naked void name(void)							\
{									\
	asm volatile (							\
	"r1 = 0; *(u32 *)(r10 - 4) = r1; r2 = r10; r2 += -4;"		\
	"r1 = %[" #map "] ll; call %[bpf_map_lookup_elem];"		\
	"if r0 == 0 goto 9f; r6 = r0; call %[bpf_get_prandom_u32];"	\
	"r0 &= 63; r2 = " #size "; r2 -= r0;"				\
	"if r2 <= " #max " goto 1f; r2 = " #max ";"			\
"1:"	"r1 = r6; r1 += r0; r3 = 0; call %[bpf_probe_read_kernel];"	\
"9:"	"r0 = 0; exit;"							\
	:: __imm(bpf_map_lookup_elem), __imm(bpf_get_prandom_u32),	\
	   __imm(bpf_probe_read_kernel), __imm_addr(map)		\
	: __clobber_all);						\
}

#define BAD_LOCK __failure __msg("bpf_spin_lock cannot be accessed directly by load/store")

LOCK_TEST(lock_behind_buf, __success, buf_lock, 64, 4)
LOCK_TEST(lock_behind_buf_bad, BAD_LOCK, buf_lock, 65, 4)
LOCK_TEST(lock_in_value, __success, buf_lock_more, 64, 64)
LOCK_TEST(lock_in_value_bad, BAD_LOCK, buf_lock_more, 65, 65)

/* Nothing uses the two numbers after the jump, so their distance is no reason for more passes */
SEC("socket")
__failure __msg("R1 invalid mem access 'scalar'")
__log_level(4) __msg("processed {{[0-9]{2} }}insns")
__naked void unused_after_jump_bad(void)
{
	asm volatile (
	"call %[bpf_get_prandom_u32];"
	"r6 = r0;"
	"call %[bpf_get_prandom_u32];"
	"r7 = r0;"
	"r1 = 0;"
	".rept 24;"
	"r1 += 1;"
	".endr;"
	"if r6 >= r7 goto 1f;"
	"r0 = *(u64 *)(r1 + 0);"
"1:"
	"r0 = 0;"
	"exit;"
	:: __imm(bpf_get_prandom_u32)
	: __clobber_all);
}

char _license[] SEC("license") = "GPL";
