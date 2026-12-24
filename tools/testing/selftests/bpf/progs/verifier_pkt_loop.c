// SPDX-License-Identifier: GPL-2.0
/* Loops that only the end of the packet stops */
#include <linux/bpf.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include "bpf_misc.h"

/*
 * GCC unrolls all loops for BPF, and it can compute the value of a pointer after a loop from
 * data_end. The verifier refuses some of the correct loops then.
 */
#ifdef __clang__
#define CLANG_LOOP __skip_without_far_pkt_ptr
#else
#define CLANG_LOOP __skip("GCC unrolls the loop or computes with data_end")
#endif

#define BAD_PKT __failure __msg("invalid access to packet")
#define DATA(ctx) ((void *)(long)(ctx)->data)
#define DATA_END(ctx) ((void *)(long)(ctx)->data_end)
#define LOAD(type, p) (*(volatile type *)(p))

/* @good and @bad are two versions of a condition, an offset or a size */
#define PKT_LOOP(sec, type, name, good, bad, ...)			\
static __always_inline int __##name(type *ctx, const int x)		\
{									\
	void *data = DATA(ctx), *end = DATA_END(ctx);			\
	__u8 *p = data;							\
	__u32 sum = 0;							\
									\
	__VA_ARGS__							\
	return sum & 1;							\
}									\
									\
SEC(sec) __success CLANG_LOOP						\
int name(type *ctx)							\
{									\
	return __##name(ctx, good);					\
}									\
									\
SEC(sec) BAD_PKT CLANG_LOOP						\
int name##_bad(type *ctx)						\
{									\
	return __##name(ctx, bad);					\
}

#define SKB_LOOP(...) PKT_LOOP("tc", struct __sk_buff, __VA_ARGS__)
#define XDP_LOOP(...) PKT_LOOP("xdp", struct xdp_md, __VA_ARGS__)
/* here data and data_end are 64-bit pointers for the compiler too */
#define MSG_LOOP(...) PKT_LOOP("sk_msg", struct sk_msg_md, __VA_ARGS__)

#define end8 ((__u8 *)end)

/* Without the rules for the cost these loops need ten times the insns, or many more */
#define FEW_INSNS __log_level(4) __msg("processed {{[0-9]{2,3} }}insns")

/* The packet limits the trips, so there is no may_goto */
__log_level(2) __msg("has trip count 67108863")
int words(struct __sk_buff *ctx);
SKB_LOOP(words, 8, 7,
	 for (; p + x <= end8; p += 8)
		sum += LOAD(__u64, p);)
/* the compiler can put the test at the end of the loop */
FEW_INSNS int words_test_last(struct __sk_buff *ctx);
SKB_LOOP(words_test_last, 8, 7,
	 if (p + 8 <= end8)
		do {
			sum += LOAD(__u64, p);
			p += 8;
			barrier_var(p);
		} while (p + x <= end8);)
/*
 * Each bit is a branch, and the verifier comes back to its other side when the loop has settled.
 * If these states do not meet the loop header, they go on trip by trip, and this is refused.
 */
__log_level(4) __msg("processed {{[0-9]{2,4} }}insns")
int crc32(struct xdp_md *ctx);
XDP_LOOP(crc32, 1, 0,
	 __u32 crc = ~0U;

	 if (p + 1 > end8)
		return 0;
	 p += 14 + (*p & 15) * 4;
	 if (p + 1 <= end8)
		do {
			crc ^= *p++;
			for (int i = 0; i < 8; i++)
				crc = (crc >> 1) ^ (crc & 1 ? 0xedb88320 : 0);
		} while (p + x <= end8);
	 sum = crc;)
/* the pointer that loads is a step behind the one that is tested */
SKB_LOOP(words_behind, 4, 3,
	 for (;;) {
		__u8 *word = p;

		p += x;
		barrier_var(p);
		if (p > end8)
			break;
		sum += LOAD(__u32, word);
	 })
/* the same, but the test is a step further than the pointer that moves */
#define TEST_A_STEP_FURTHER						\
	 for (;;) {							\
		__u8 *word = p;						\
									\
		p += 4;							\
		barrier_var(p);						\
		if (p + 4 > end8)					\
			break;						\
		sum += LOAD(__u32, word + x);				\
	 }
SKB_LOOP(words_two_behind, 4, 5, TEST_A_STEP_FURTHER)
/* the load needs less than the test shows */
SKB_LOOP(words_and_gap, 0, 6, TEST_A_STEP_FURTHER)
/* the pointer that loads is a step ahead, it can be behind the longest packet */
SKB_LOOP(bytes_ahead, 4, 3,
	 while (p < end8) {
		p += 4;
		barrier_var(p);
		sum += LOAD(__u8, p - x);
	 })
SKB_LOOP(bytes_step_7, 7, 6,
	 for (; p + x <= end8; p += 7)
		sum += LOAD(__u32, p + 3);)
SKB_LOOP(words_by_diff, 8, 7,
	 for (; end - (void *)p >= x; p += 8)
		sum += LOAD(__u64, p);)
SKB_LOOP(bytes, 0, 1,
	 for (; p < end8; p++)
		sum += LOAD(__u8, p + x);)
MSG_LOOP(msg_bytes, 0, 1,
	 for (; p < end8; p++)
		sum += LOAD(__u8, p + x);)
/* a step of 2 can jump over the end */
MSG_LOOP(bytes_until_end, 1, 2,
	 for (; p != end8; p += x)
		sum += LOAD(__u8, p);)
MSG_LOOP(bytes_by_index, 0, 1,
	 __u32 i;

	 for (i = 0; i < end - data; i++)
		sum += LOAD(__u8, p + i + x);)
/* the rest gets smaller while the pointer moves */
SKB_LOOP(words_and_rest, 4, 5,
	 __u64 rest = end - data;

	 for (; rest >= 4; rest -= 4, p += x)
		sum += LOAD(__u32, p);)

/* The last bytes have a loop of their own. It needs what the first loop shows about the length */
SKB_LOOP(words_then_bytes, 0, 1,
	 for (; p + 4 <= end8; p += 4)
		sum += LOAD(__u32, p);
	 for (; p < end8; p++)
		sum += LOAD(__u8, p + x);)
SKB_LOOP(blocks_words_bytes, 0, 1,
	 for (; p + 64 <= end8; p += 64)
		sum += LOAD(__u64, p) + LOAD(__u64, p + 56);
	 for (; p + 8 <= end8; p += 8)
		sum += LOAD(__u64, p);
	 for (; p < end8; p++)
		sum += LOAD(__u8, p + x);)

/*
 * Copy what is left to a buffer of 8 bytes. The jumps give the length an upper bound, and no
 * register has it when they are done.
 */
#define REST_IN_BUF(name, verdict, ...)					\
SEC("tc") verdict							\
int name(struct __sk_buff *ctx)						\
{									\
	void *data = DATA(ctx), *end = DATA_END(ctx);			\
	__u8 *p = data, buf[8] = {};					\
	__u32 sum = 0;							\
	__u64 rest;							\
									\
	__VA_ARGS__							\
	rest = end8 - p;						\
	barrier_var(rest);						\
	if (rest)							\
		bpf_skb_load_bytes(ctx, (void *)p - data, buf, rest);	\
	return (sum + buf[0]) & 1;					\
}
#define BAD_BUF __failure __msg("memory, len pair leads to invalid memory access")

REST_IN_BUF(rest_in_buf, __success CLANG_LOOP,
	    for (; p + 8 <= end8; p += 8)
		sum += LOAD(__u64, p);)
REST_IN_BUF(rest_in_buf_bad, BAD_BUF CLANG_LOOP,
	    for (; p + 10 <= end8; p += 8)
		sum += LOAD(__u64, p);)
/* one of two upper bounds, the larger one stays */
REST_IN_BUF(two_limits, __success,
	    if (ctx->mark ? p + 4 <= end8 : p + 9 <= end8)
		return 0;)
REST_IN_BUF(two_limits_bad, BAD_BUF,
	    if (ctx->mark ? p + 4 <= end8 : p + 10 <= end8)
		return 0;)
/* no upper bound for the path that skips the jump */
REST_IN_BUF(limit_for_one_path_bad, BAD_BUF,
	    if (ctx->mark ? p + 8 <= end8 : ctx->priority)
		return 0;)

struct rest_ctx {
	__u64 rest;
};

static int drop_byte(__u32 i, struct rest_ctx *c)
{
	if ((__s64)c->rest <= 0)
		return 1;
	c->rest--;
	return 0;
}

/* If the first trip finds no byte, the length of the packet is 0. It still is the rest. */
#define DROP_BYTES(name, verdict, off)					\
SEC("tc") verdict							\
int name(struct __sk_buff *ctx)						\
{									\
	void *data = DATA(ctx), *end = DATA_END(ctx);			\
	struct rest_ctx c = { end - data };				\
	__u8 *p = data;							\
									\
	bpf_loop(ctx->mark & 15, drop_byte, &c, 0);			\
	if (!c.rest || c.rest > 100)					\
		return 0;						\
	return p[c.rest + off] & 1;					\
}
DROP_BYTES(drop_bytes, __success, -1)
DROP_BYTES(drop_bytes_bad, BAD_PKT, 0)

/* The packet has one length, before and after each trip: see join_known_pkt_len() */
#define KNOWN_LEN(name, verdict, mask)					\
SEC("tc") verdict							\
int name(struct __sk_buff *ctx)						\
{									\
	void *data = DATA(ctx), *end = DATA_END(ctx);			\
	__u32 i = ctx->mark & (mask), sum = 0;				\
	__u8 *p = data;							\
									\
	if (p + 64 != end8)						\
		return 0;						\
	while (bpf_get_prandom_u32() & 7)				\
		sum++;							\
	return (sum + p[i]) & 1;					\
}
KNOWN_LEN(known_len, __success, 63)
KNOWN_LEN(known_len_bad, BAD_PKT, 64)

/* The program computed the rest before it knew the length */
#define KNOWN_LEN_REST(name, verdict, cmp)				\
SEC("tc") verdict							\
int name(struct __sk_buff *ctx)						\
{									\
	void *data = DATA(ctx), *end = DATA_END(ctx);			\
	__u32 n = ctx->priority, sum = 0;				\
	__u8 *p = data + (ctx->mark & 31);				\
	__u64 rest = end8 - p;						\
									\
	barrier_var(rest);						\
	if (data + 64 != end)						\
		return 0;						\
	while (bpf_get_prandom_u32() & 7)				\
		sum++;							\
	if (n cmp rest)							\
		return 0;						\
	return (sum + p[n]) & 1;					\
}
KNOWN_LEN_REST(known_len_rest, __success, >=)
KNOWN_LEN_REST(known_len_rest_bad, BAD_PKT, >)

/* p + rest is data_end, so p gets a constant offset */
#define KNOWN_END(name, verdict, off)					\
SEC("tc") verdict							\
int name(struct __sk_buff *ctx)						\
{									\
	void *data = DATA(ctx), *end = DATA_END(ctx);			\
	__u8 *p = data + (ctx->mark & 31);				\
	__u64 rest = end8 - p;						\
									\
	barrier_var(rest);						\
	if (data + 64 != end)						\
		return 0;						\
	p += rest;							\
	return p[off] & 1;						\
}
KNOWN_END(known_end, __success, -1)
KNOWN_END(known_end_bad, BAD_PKT, 0)

/* The low 32 bits of data_end - data, which can only be 64, are 64: see expr_low_bits() */
#define KNOWN_LEN32(name, verdict, off)					\
SEC("tc")								\
verdict									\
__naked void name(void)							\
{									\
	asm volatile (							\
	"r3 = *(u32 *)(r1 + %[data_end]);"				\
	"r2 = *(u32 *)(r1 + %[data]);"					\
	"r4 = r2; r4 += 64; if r4 != r3 goto 1f;"			\
	"w3 -= w2;"							\
	"r2 += r3;"							\
	"r0 = *(u8 *)(r2 " off ");"					\
"1:"	"r0 = 0;"							\
	"exit;"								\
	:: __imm_const(data, offsetof(struct __sk_buff, data)),		\
	   __imm_const(data_end, offsetof(struct __sk_buff, data_end))	\
	: __clobber_all);						\
}
KNOWN_LEN32(known_len32, __success, "- 1")
KNOWN_LEN32(known_len32_bad, BAD_PKT, "+ 0")

/* data - data_end is -64. Without a sign extension the 32 bits are 2^32 - 64. */
#define NEG_LEN32(name, verdict, ext)					\
SEC("tc")								\
verdict									\
__naked void name(void)							\
{									\
	asm volatile (							\
	"r3 = *(u32 *)(r1 + %[data_end]);"				\
	"r2 = *(u32 *)(r1 + %[data]);"					\
	"r4 = r2; r4 += 64; if r4 != r3 goto 1f;"			\
	"r5 = r2; w5 -= w3;"						\
	ext								\
	"r5 += 64;"							\
	"r2 += r5;"							\
	"r0 = *(u8 *)(r2 + 63);"					\
"1:"	"r0 = 0;"							\
	"exit;"								\
	:: __imm_const(data, offsetof(struct __sk_buff, data)),		\
	   __imm_const(data_end, offsetof(struct __sk_buff, data_end))	\
	: __clobber_all);						\
}
NEG_LEN32(neg_len32, __success, "r5 <<= 32; r5 s>>= 32;")
NEG_LEN32(neg_len32_bad, BAD_PKT, "")

/*
 * w3 is -8 and r3 is 2^32 - 8. If expr_low_bits() took r3 for -8, both ways of the jump would look
 * dead, and nothing behind it would be checked.
 */
#define NEG_CONST32(name, verdict, ext)					\
SEC("tc")								\
verdict									\
__naked void name(void)							\
{									\
	asm volatile (							\
	"r2 = *(u32 *)(r1 + %[mark]);"					\
	"r0 = 0;"							\
	"*(u64 *)(r10 - 8) = r0;"					\
	"r3 = r2; r3 += -8; w3 -= w2;"					\
	"if w3 s>= 0 goto 1f;"						\
	ext								\
	"r2 = r10; r2 += r3;"						\
	"r0 = *(u8 *)(r2 + 0);"						\
"1:"	"exit;"								\
	:: __imm_const(mark, offsetof(struct __sk_buff, mark))		\
	: __clobber_all);						\
}
NEG_CONST32(neg_const32, __success, "r3 <<= 32; r3 s>>= 32;")
NEG_CONST32(neg_const32_bad,
	    __failure __msg("invalid unbounded variable-offset read from stack R2"), "")

/*
 * Two pointers with different steps. In the first trip both are constants, and only the ranges show
 * that r5 + 8 is in the packet: see join_pkt_dists().
 */
#define FIRST_TRIP(name, verdict, off)					\
SEC("tc")								\
verdict									\
__naked void name(void)							\
{									\
	asm volatile (							\
	"r3 = *(u32 *)(r1 + %[data_end]);"				\
	"r5 = *(u32 *)(r1 + %[data]);"					\
	"r4 = r5; r4 += 8;"						\
"1:"	"if r3 < r4 goto 3f;"						\
	"r0 = 0;"							\
	"if w3 < w5 goto 2f;"						\
	"r0 = *(u8 *)(r5 + 7);"						\
"2:"	"r0 = *(u64 *)(r5 + " off ");"					\
	"r5 += 2; r4 += 8;"						\
	"if r3 s>= r5 goto 1b;"						\
"3:"	"r0 = 0;"							\
	"exit;"								\
	:: __imm_const(data, offsetof(struct __sk_buff, data)),		\
	   __imm_const(data_end, offsetof(struct __sk_buff, data_end))	\
	: __clobber_all);						\
}
FIRST_TRIP(first_trip, __success __skip_without_far_pkt_ptr, "0")
FIRST_TRIP(first_trip_bad, BAD_PKT, "1")

/* A loop with an index, then a call that reads the whole packet */
FEW_INSNS int len_after_loop(struct __sk_buff *ctx);
SKB_LOOP(len_after_loop, 0, 1,
	 __s64 i, len = end - data;

	 for (i = 0; i < len; i++)
		sum += LOAD(__u8, p + i);
	 sum += bpf_csum_diff(0, 0, data, len + x, 0);)
/* the loop reads nothing and has one trip more */
FEW_INSNS int len_after_count(struct __sk_buff *ctx);
SKB_LOOP(len_after_count, 0, 1,
	 __s64 i, len = end - data;

	 for (i = 0; i <= len; i++) {
		barrier_var(sum);
		sum = sum * 31 + 7;
	 }
	 sum += bpf_csum_diff(0, 0, (__be32 *)p, len + x, 0);)
/* the trips forget no length that shows how far p is from the end */
FEW_INSNS int len_after_ptr_loop(struct __sk_buff *ctx);
SKB_LOOP(len_after_ptr_loop, 0, 1,
	 for (; p + 1 <= end8; p++)
		sum += LOAD(__u8, p);
	 sum += bpf_csum_diff(0, 0, data, end - data + x, 0);)

/* the loop reads nothing, and the packet has one length */
FEW_INSNS int known_len_after_loop(struct __sk_buff *ctx);
SKB_LOOP(known_len_after_loop, 0, 1,
	 if (p + 72 != end8)
		return 0;
	 for (; p + 12 < end8; p += 12)
		barrier_var(sum);
	 sum += bpf_csum_diff(0, 0, (__be32 *)p, end8 - p + x, 0);)

/* The packet has the number of its records. The access is in the loop, so the length stays */
SKB_LOOP(counted_records, 48, 47,
	 __u16 n;
	 int i;

	 p += 42;
	 if (p + 24 > end8)
		return 0;
	 n = bpf_ntohs(*(__u16 *)(p + 2));
	 p += 24;
	 if (n > 30)
		return 0;
	 for (i = 0; i < n; i++) {
		if (p + x > end8)
			return 0;
		sum += *(__u32 *)(p + 44);
		p += 48;
	 })

/*
 * Find a TCP option. Only the end of the header is tested against data_end. The trips keep the
 * length of the packet: the tests are far apart. The default build needs 1150 insns, and 2000
 * without the length. With other flags of the compiler it needs fewer.
 */
__log_level(4) __msg("processed {{([0-9]{2,3}|1[0-5][0-9]{2}) }}insns")
int tcp_option(struct xdp_md *ctx);
XDP_LOOP(tcp_option, 0, 1,
	 __u8 *stop;

	 if (p + 20 > end8)
		return 0;
	 stop = p + (p[12] >> 4) * 4;
	 if (stop > end8)
		return 0;
	 p += 20;
	 while (p + 2 <= stop && *p) {
		if (*p == 1) {
			p++;
			continue;
		}
		if (p[1] < 2 || p + p[1] > stop)
			break;
		if (*p == 253 && p[1] >= 6)
			return LOAD(__u32, p + 2 + x) & 1;
		p += p[1];
	 })

/* The Internet checksum: words, then the odd byte */
FEW_INSNS int checksum(struct xdp_md *ctx);
XDP_LOOP(checksum, 1, 0,
	 for (; p + 2 <= end8; p += 2)
		sum += LOAD(__u16, p);
	 if (p + x <= end8)
		sum += LOAD(__u8, p);)

/* The loop has two exits. After it p can be the end. */
MSG_LOOP(find_newline, 4, 3,
	 while (p < end8 && LOAD(__u8, p) != '\n')
		p++;
	 if (p + x <= end8)
		sum += LOAD(__u32, p);)

/* The packet has the size of each step */
SKB_LOOP(tlv, 2, 1,
	 while (p + 2 <= end8) {
		__u8 len = LOAD(__u8, p + 1);

		if (p + x + len > end8)
			break;
		if (len)
			sum += LOAD(__u8, p + 1 + len);
		p += 2 + len;
	 })

/* The step has a small limit, and a cap stops the loop too */
SKB_LOOP(tlv_with_cap, 4, 3,
	 for (int i = 0; i < 40 && p + x <= end8; i++) {
		sum += LOAD(__u8, p + 3);
		p += LOAD(__u8, p) << 2;
	 })

/* More trips than the packet has words */
SKB_LOOP(words_with_cap, 8, 7,
	 int i;

	 bpf_for(i, 0, 8000) {
		if (p + x > end8)
			break;
		sum += LOAD(__u64, p);
		p += 8;
	 })

/* A loop in a loop: records, and the bytes of each record */
SKB_LOOP(records, 1, 2,
	 while (p + 1 <= end8) {
		__u8 *next = p + 1 + LOAD(__u8, p);

		if (next > end8)
			break;
		for (p++; p + 1 <= next; p++)
			sum += LOAD(__u8, p + x - 1);
	 })

char big[65536 + 8] SEC(".bss.big");

/*
 * data_end is a limit for the offset of a pointer, but not one of 64k. The first load asks. The
 * range of the pointer goes into the index when the pointer moves on.
 */
static __always_inline int offset_as_index(struct __sk_buff *ctx, __u32 mask, int more)
{
	void *data = DATA(ctx), *p = data;

	p += ctx->mark & mask;
	/* or the compiler takes the index from the mark */
	barrier_var(p);
	if (p + more >= DATA_END(ctx) || !LOAD(__u8, p))
		return 0;
	p += ctx->priority & 7;
	barrier_var(p);
	return LOAD(__u8, big + (p - data));
}

SEC("tc") __success
int offset_up_to_64k(struct __sk_buff *ctx)
{
	return offset_as_index(ctx, 0xffff, 0);
}

SEC("tc") __failure __msg("invalid access to map value") __skip_without_far_pkt_ptr
int offset_up_to_128k_bad(struct __sk_buff *ctx)
{
	return offset_as_index(ctx, 0x1ffff, 0);
}

/* the jump tests another register, the limit goes from there to p */
SEC("tc") __success __skip_without_far_pkt_ptr
int offset_before_64k(struct __sk_buff *ctx)
{
	return offset_as_index(ctx, 0xffff, 4);
}

SEC("tc") __failure __msg("invalid access to map value") __skip_without_far_pkt_ptr
int offset_before_128k_bad(struct __sk_buff *ctx)
{
	return offset_as_index(ctx, 0x1ffff, 4);
}

/*
 * The check in the loop leaves bytes after r3, and r6 can take one of them in each trip. The limit
 * of r6 is far away. The verifier must not go there one byte at a time.
 */
#define RANGE_FALLS(name, verdict, off)					\
SEC("tc")								\
verdict									\
__naked void name(void)							\
{									\
	asm volatile (							\
	"r8 = *(u32 *)(r1 + %[mark]);"					\
	"r9 = *(u32 *)(r1 + %[priority]);"				\
	"r7 = *(u32 *)(r1 + %[data_end]);"				\
	"r6 = *(u32 *)(r1 + %[data]);"					\
	"*(u64 *)(r10 - 8) = r6;"					\
	"r5 = 0;"							\
	"if r8 > 255 goto 1f;"						\
	"if r9 <= 200 goto 2f;"						\
"1:"	"r5 = 1;"							\
"2:"	"if r5 != 0 goto 9f;"						\
	"r1 = r6; r1 += 8; if r1 > r7 goto 9f;"				\
	"r0 = *(u8 *)(r6 + 0); r6 += r0;"				\
	"r4 = 0;"							\
"3:"	"if r4 >= 16 goto 5f; r4 += 1;"					\
	"r1 = *(u64 *)(r10 - 8); r2 = r6; r2 -= r1;"			\
	"if r2 > 65000 goto 5f;"					\
	"r1 = %[big] ll; r1 += r2; r0 = *(u8 *)(r1 + 0);"		\
	"if r8 > r9 goto 4f; r6 += 1;"					\
"4:"	"r3 = r6; r3 += r9; r1 = r3; r1 += 1; if r1 > r7 goto 5f;"	\
	"r0 = *(u8 *)(r3 + " #off ");"					\
	"goto 3b;"							\
"5:"	"if r5 != 0 goto 9f;"						\
	"r1 = %[big] ll; r1 += r8; r1 += r9; r0 = *(u8 *)(r1 + 0);"	\
"9:"	"r0 = 0;"							\
	"exit;"								\
	:: __imm_const(mark, offsetof(struct __sk_buff, mark)),		\
	   __imm_const(priority, offsetof(struct __sk_buff, priority)),	\
	   __imm_const(data, offsetof(struct __sk_buff, data)),		\
	   __imm_const(data_end, offsetof(struct __sk_buff, data_end)),	\
	   __imm_addr(big)						\
	: __clobber_all);						\
}

RANGE_FALLS(range_falls, __success FEW_INSNS, 0)
RANGE_FALLS(range_falls_bad, BAD_PKT, 1)

/* Each trip checks another length. Only the index has a relation to the trips. */
#define NEW_LEN(name, verdict, test)					\
SEC("tc")								\
verdict									\
__naked void name(void)							\
{									\
	asm volatile (							\
	"r7 = *(u32 *)(r1 + %[data_end]);"				\
	"r6 = *(u32 *)(r1 + %[data]);"					\
	"r8 = 0;"							\
"1:"	"r9 = *(u32 *)(r1 + %[mark]);"					\
	"r9 &= 255;"							\
	"if " test " goto 2f;"						\
	"r2 = r6; r2 += r9; if r2 > r7 goto 2f;"			\
	"r3 = r6; r3 += r8; r0 = *(u8 *)(r3 + 0);"			\
	"r8 += 1;"							\
	"goto 1b;"							\
"2:"	"r0 = 0;"							\
	"exit;"								\
	:: __imm_const(mark, offsetof(struct __sk_buff, mark)),		\
	   __imm_const(data, offsetof(struct __sk_buff, data)),		\
	   __imm_const(data_end, offsetof(struct __sk_buff, data_end))	\
	: __clobber_all);						\
}

NEW_LEN(new_len, __success FEW_INSNS, "r8 >= r9")
NEW_LEN(new_len_bad, BAD_PKT, "r8 > r9")
NEW_LEN(new_len_swapped, __success FEW_INSNS, "r9 <= r8")
NEW_LEN(new_len_swapped_bad, BAD_PKT, "r9 < r8")

/*
 * The checked range of p gets smaller in the loop. For a packet that must not go on for each byte,
 * and it must not lose a range that one trip lowers late. The metadata has no length in the
 * equations, so there the range stays.
 */
#define RANGE_LOOP(name, verdict, start, end, body)			\
SEC("tc")								\
verdict									\
__naked void name(void)							\
{									\
	asm volatile (							\
	"r9 = *(u32 *)(r1 + %[mark]);"					\
	"r7 = *(u32 *)(r1 + %[" #end "]);"				\
	"r6 = *(u32 *)(r1 + %[" #start "]);"				\
	"r9 &= 7;"							\
	body								\
"9:"									\
	"r0 = 0;"							\
	"exit;"								\
	:: __imm(bpf_get_prandom_u32), __imm_addr(big),			\
	   __imm_const(mark, offsetof(struct __sk_buff, mark)),		\
	   __imm_const(start, offsetof(struct __sk_buff, start)),	\
	   __imm_const(end, offsetof(struct __sk_buff, end))		\
	: __clobber_all);						\
}
#define RANGE_IN_META(name, verdict, body)				\
	RANGE_LOOP(meta_ ## name, verdict, data_meta, data, body)
#define RANGE_IN_PKT(name, verdict, body)				\
	RANGE_LOOP(pkt_ ## name, verdict, data, data_end, body)

/* The first 14 bytes are checked, and p stays in the first 8. After @still trips it can move. */
#define AT_START(off, still, all)					\
	"r2 = r6; r2 += 14; if r2 > r7 goto 9f;"			\
	"r8 = r6; r8 += r9; r2 = r8; r2 += 40; if r2 > r7 goto 9f;"	\
	"r6 = 0;"							\
"1:"	"if r6 >= " #all " goto 9f;"					\
	"r0 = *(u8 *)(r8 + " #off ");"					\
	"if r6 < " #still " goto 2f; if r9 > 6 goto 9f;"		\
	"call %[bpf_get_prandom_u32]; r0 &= 1; r8 += r0; r9 += r0;"	\
"2:"	"r6 += 1; goto 1b;"

RANGE_IN_META(start, __success, AT_START(6, 500000, 1000000))
RANGE_IN_META(start_bad, BAD_PKT, AT_START(33, 500, 1000))
RANGE_IN_PKT(start, __success, AT_START(6, 500000, 1000000))
RANGE_IN_PKT(start_bad, BAD_PKT, AT_START(33, 500, 1000))

/* p moves once, by 15 bytes. Before that the bound of r9 goes from one constant to the next. */
#define LATE(off, still, all)						\
	"r6 += r9; r2 = r6; r2 += 100; if r2 > r7 goto 9f;"		\
	"r8 = r6; r9 = 0;"						\
"1:"	"r0 = *(u8 *)(r8 + " #off ");"					\
	"r1 = %[big] ll; r1 += r9; r1 = *(u8 *)(r1 + 0);"		\
	"if r9 <= " #still " goto 2f; r8 = r6; r8 += 15;"		\
"2:"	"call %[bpf_get_prandom_u32];"					\
	"if r0 == 7 goto 9f; if r0 > 1000 goto 1b;"			\
	"r9 += 1; if r9 >= " #all " goto 9f; goto 1b;"

RANGE_IN_META(late, __success, LATE(84, 60000, 65000))
RANGE_IN_META(late_bad, BAD_PKT, LATE(85, 60, 65))
RANGE_IN_PKT(late, __success, LATE(84, 60000, 65000))
RANGE_IN_PKT(late_bad, BAD_PKT, LATE(85, 60, 65))

/* Each byte is used for @per trips. The first check is for @len bytes, in the loop it is for 1. */
#define RARELY(len, per, all, off)					\
	"r2 = r6; r2 += " #len "; if r2 > r7 goto 9f;"			\
	"r8 = 0; *(u64 *)(r10 - 8) = r8; *(u64 *)(r10 - 16) = r8;"	\
"1:"	"r0 = *(u8 *)(r6 + " #off "); r1 = *(u64 *)(r10 - 8);"		\
	"if r0 > 9 goto 2f; r1 += r0;"					\
"2:"	"if r0 != 77 goto 3f; r1 = 0;"					\
"3:"	"*(u64 *)(r10 - 8) = r1; r1 = *(u64 *)(r10 - 16);"		\
	"r1 += 1; *(u64 *)(r10 - 16) = r1; if r1 < " #per " goto 4f;"	\
	"r1 = 0; *(u64 *)(r10 - 16) = r1; r9 += 1; if r9 > 800 goto 9f;" \
	"r6 += 1; r2 = r6; r2 += 1; if r2 > r7 goto 9f;"		\
"4:"	"r8 += 1; if r8 < " #all " goto 1b;"

RANGE_IN_META(rarely, __success, RARELY(40, 1000, 1000000, 0))
RANGE_IN_META(rarely_bad, BAD_PKT, RARELY(40, 10, 1000, 1))
RANGE_IN_META(rarely_long, __success, RARELY(400, 1000, 1000000, 0))
RANGE_IN_META(rarely_long_bad, BAD_PKT, RARELY(400, 10, 5000, 1))
RANGE_IN_PKT(rarely, __success, RARELY(40, 1000, 1000000, 0))
RANGE_IN_PKT(rarely_bad, BAD_PKT, RARELY(40, 10, 1000, 1))
RANGE_IN_PKT(rarely_long, __success, RARELY(400, 1000, 1000000, 0))
RANGE_IN_PKT(rarely_long_bad, BAD_PKT, RARELY(400, 10, 5000, 1))

/*
 * p has 115 checked bytes and needs 100. It moves once in @per trips. Each trip moves another
 * pointer that has no checked byte. That is no reason to take more than one byte from p. The
 * register is @at bytes behind p, so with 120 all checked bytes are in front of it.
 */
#define OTHER_MOVES(at, per, all, off)					\
	"r1 = r6; r1 += r9; *(u64 *)(r10 - 8) = r1;"			\
	"r8 = 0; r9 = 0; *(u64 *)(r10 - 16) = r8;"			\
	"r2 = r6; r2 += 115; if r2 > r7 goto 9f; r6 += " #at ";"	\
"1:"	"r0 = *(u8 *)(r6 + " #off " - " #at ");"			\
	"r1 = *(u64 *)(r10 - 8); r1 += 1; *(u64 *)(r10 - 8) = r1;"	\
	"r1 = *(u64 *)(r10 - 16); r1 += 1; *(u64 *)(r10 - 16) = r1;"	\
	"if r1 < " #per " goto 2f; r1 = 0; *(u64 *)(r10 - 16) = r1;"	\
	"r9 += 1; if r9 > 400 goto 3f;"					\
	"r6 += 1; r2 = r6; r2 += 100 - " #at "; if r2 > r7 goto 3f;"	\
"2:"	"r8 += 1; if r8 < " #all " goto 1b;"				\
"3:"	"r1 = *(u64 *)(r10 - 8); if r1 > r7 goto 9f;"

RANGE_IN_PKT(other_moves, __success FEW_INSNS, OTHER_MOVES(0, 20000, 1000000, 99))
RANGE_IN_PKT(other_moves_bad, BAD_PKT, OTHER_MOVES(0, 10, 1000, 100))
RANGE_IN_PKT(other_moves_front, __success FEW_INSNS, OTHER_MOVES(120, 20000, 1000000, 99))
RANGE_IN_PKT(other_moves_front_bad, BAD_PKT, OTHER_MOVES(120, 10, 1000, 100))

/* The packet can be another one in each trip */
SEC("xdp") __success
int new_packet_in_loop(struct xdp_md *ctx)
{
	__u32 sum = 0, off;

	for (off = 0; off < 1000; off += 8) {
		void *data = DATA(ctx), *end = DATA_END(ctx);

		if (data + off + 8 > end)
			break;
		sum += LOAD(__u64, data + off);
		bpf_xdp_adjust_tail(ctx, -1);
	}
	return sum & 1 ? XDP_PASS : XDP_DROP;
}

SEC("xdp") BAD_PKT
int old_end_in_loop_bad(struct xdp_md *ctx)
{
	__u64 rest = DATA_END(ctx) - DATA(ctx);
	__u32 sum = 0, off;

	for (off = 0; off + 8 <= rest; off += 8) {
		sum += LOAD(__u64, DATA(ctx) + off);
		if (sum == 7)
			bpf_xdp_adjust_tail(ctx, -1);
	}
	return sum & 1 ? XDP_PASS : XDP_DROP;
}

char _license[] SEC("license") = "GPL";
