// SPDX-License-Identifier: GPL-2.0
/* Consumers of a proof other than helpers, limits of the search, loads without CAP_PERFMON */
#include <linux/bpf.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include "bpf_misc.h"

#define BAD_PKT __failure __msg("invalid access to packet")

/* A kfunc with a __sz argument: the size is one of the numbers in the proof */
struct nf_conn;
struct bpf_ct_opts___local {
	__s32 netns_id;
	__s32 error;
	__u8 l4proto;
	__u8 dir;
	__u8 reserved[2];
} __attribute__((preserve_access_index));

/* weak: conntrack can be a module, and finding its kfuncs needs CAP_SYS_ADMIN */
struct nf_conn *bpf_xdp_ct_lookup(struct xdp_md *, struct bpf_sock_tuple *, __u32,
				  struct bpf_ct_opts___local *, __u32) __weak __ksym;
void bpf_ct_release(struct nf_conn *) __weak __ksym;

#define KFUNC_SIZE(name, verdict, more)					\
SEC("xdp") verdict							\
int name(struct xdp_md *ctx)						\
{									\
	void *data = (void *)(long)ctx->data, *end = (void *)(long)ctx->data_end; \
	struct bpf_ct_opts___local opts = { .netns_id = -1, .l4proto = IPPROTO_TCP }; \
	__u64 len = ctx->rx_queue_index & 63;				\
	struct nf_conn *ct;						\
									\
	barrier_var(len);						\
	if (data + len > end)						\
		return XDP_PASS;					\
	ct = bpf_xdp_ct_lookup(ctx, data, len + more, &opts, sizeof(opts)); \
	if (ct)								\
		bpf_ct_release(ct);					\
	return XDP_PASS;						\
}

KFUNC_SIZE(kfunc_size, __success, 0)
KFUNC_SIZE(kfunc_size_bad, BAD_PKT, 1)

/* A global function: the size is a constant, and only the caller has the check */
__noinline __used int read_u32(__u32 *p)
{
	return p ? *p & 1 : 0;
}

/* r6 = data, r7 = data_end, r8 and r9 = 0..255 */
#define PKT_PROG(sec, name, verdict, body)				\
SEC(sec)								\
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
	"r0 = 1;"							\
	"exit;"								\
	:: __imm(bpf_csum_diff), __imm(bpf_skb_pull_data),		\
	   __imm_const(mark, offsetof(struct __sk_buff, mark)),		\
	   __imm_const(priority, offsetof(struct __sk_buff, priority)),	\
	   __imm_const(data, offsetof(struct __sk_buff, data)),		\
	   __imm_const(data_end, offsetof(struct __sk_buff, data_end))	\
	: __clobber_all);						\
}

/* if (p + len > data_end || i + @size > len) return; r6 = p + i; */
#define AT_INDEX(size, insn)						\
	"r2 = r6; r2 += r8; if r2 > r7 goto 9f;"			\
	"r3 = r9; r3 += " #size "; if r3 > r8 goto 9f; r6 += r9;" insn

PKT_PROG("tc", global_func_arg, __success, AT_INDEX(4, "r1 = r6; call read_u32;"))
PKT_PROG("tc", global_func_arg_bad, BAD_PKT, AT_INDEX(3, "r1 = r6; call read_u32;"))

#if (defined(__TARGET_ARCH_arm64) || defined(__TARGET_ARCH_x86) || \
	(defined(__TARGET_ARCH_riscv) && __riscv_xlen == 64) || \
	defined(__TARGET_ARCH_arm) || defined(__TARGET_ARCH_s390) || \
	defined(__TARGET_ARCH_loongarch)) && \
	(__clang_major__ >= 18 || defined(__BPF_FEATURE_LDSX))
/* A load with a sign overwrites its address like any load */
PKT_PROG("tc", signed_load, __success, AT_INDEX(2, "r6 = *(s16 *)(r6 + 0);"))
PKT_PROG("tc", signed_load_bad, BAD_PKT, AT_INDEX(1, "r6 = *(s16 *)(r6 + 0);"))
#endif

/* The proof is for the bytes. It does not make the packet writable. */
PKT_PROG("cgroup_skb/ingress", cgroup_read, __success, AT_INDEX(2, "r0 = *(u16 *)(r6 + 0);"))
PKT_PROG("cgroup_skb/ingress", cgroup_read_bad, BAD_PKT, AT_INDEX(1, "r0 = *(u16 *)(r6 + 0);"))
PKT_PROG("cgroup_skb/ingress", cgroup_write_bad, __failure __msg("cannot write into packet"),
	 AT_INDEX(2, "*(u16 *)(r6 + 0) = r8;"))

/*
 * A speculative path can skip the jump, so without CAP_PERFMON it proves nothing. Not where the
 * JIT needs no barriers, see bpf_jit_bypass_spec_v1().
 */
#ifdef SPEC_V1
#define BAD_WITHOUT_PERFMON(caps, msg)					\
	__caps_unpriv(caps) __failure_unpriv __msg_unpriv(msg)
#else
#define BAD_WITHOUT_PERFMON(caps, msg)
#endif
PKT_PROG("tc", no_perfmon_no_const,
	 __success BAD_WITHOUT_PERFMON(CAP_BPF | CAP_NET_ADMIN, "invalid access to packet"),
	 AT_INDEX(2, "r0 = *(u16 *)(r6 + 0);"))
PKT_PROG("tc", no_perfmon_const, __success __success_unpriv __caps_unpriv(CAP_BPF | CAP_NET_ADMIN),
	 "r2 = r6; r2 += 4; if r2 > r7 goto 9f; r0 = *(u16 *)(r6 + 2);")
/* A speculative path comes to the 32-bit jump with numbers. The program does not. */
PKT_PROG("tc", no_perfmon_jmp32, __success __success_unpriv __caps_unpriv(CAP_BPF | CAP_NET_ADMIN),
	 "r2 = 0; r3 = 0; if r8 > 7 goto 1f; r2 = r6; r3 = r7;"
	 "1: if r8 > 7 goto 9f; if w2 >= w3 goto 9f; r0 = *(u8 *)(r2 + 0);")

#ifdef SPEC_V1
/* if (r3 != 1) return 4; return w1 > w2 ? 0 : r1; */
static __used __naked int cmp_if_1(void)
{
	asm volatile (
	"if r3 != 1 goto 2f; if w1 > w2 goto 1f; r0 = r1; exit;"
"1:"	"r0 = 0; exit;"
"2:"	"r0 = 4; exit;" ::: __clobber_all);
}

/*
 * Only a speculative path of the first call comes to the jump, and it comes before the second call
 * makes that a 64-bit jump. So it has to be checked again. It needs no barrier if r1 and r2 are
 * packet pointers. It needs one if the result is a size that only the 32-bit jump limits.
 */
#define CMP_IN_2ND_CALL(first)						\
	first								\
	"r1 = r6; r1 += 14; r2 = r7; r3 = 1; call cmp_if_1;"
PKT_PROG("tc", no_perfmon_jmp32_pkt,
	 __success __success_unpriv __caps_unpriv(CAP_BPF | CAP_NET_ADMIN)
	 __xlated_unpriv("if r3 != 0x1 goto") __xlated_unpriv("if r1 > r2 goto"),
	 CMP_IN_2ND_CALL("r1 = r6; r1 += 14; r2 = r7; r3 = 2; call cmp_if_1;"))
PKT_PROG("tc", no_perfmon_jmp32_size,
	 __success __success_unpriv __caps_unpriv(CAP_BPF | CAP_NET_ADMIN)
	 __xlated_unpriv("r5 = 0") __xlated_unpriv("nospec") __xlated_unpriv("call "),
	 CMP_IN_2ND_CALL(
	 "r1 = 0; *(u64 *)(r10 - 16) = r1; *(u64 *)(r10 - 8) = r1;"
	 "r1 = r9; r1 <<= 32; r1 |= r8; r2 = 1; r2 <<= 32; r2 |= 16; r3 = 2; call cmp_if_1;"
	 "w2 = w0; r1 = r10; r1 += -16; r3 = 0; r4 = 0; r5 = 0; call %[bpf_csum_diff];"))
#endif

/* n = data_end - data; if (i >= n) return; p[i], and n is in a stack slot with few bits */
#define LEN_IN_SLOT(type, more)						\
	"r3 = r7; r3 -= r6;"						\
	"*(" #type " *)(r10 - 8) = r3; r3 = *(" #type " *)(r10 - 8);"	\
	"if r8 >= r3 goto 9f; r6 += r8; r0 = *(u8 *)(r6 + " #more ");"
PKT_PROG("tc", len_in_u16, __success, LEN_IN_SLOT(u16, 0))
PKT_PROG("tc", len_in_u16_bad, BAD_PKT, LEN_IN_SLOT(u16, 1))
PKT_PROG("tc", len_in_u8, __success, LEN_IN_SLOT(u8, 0))
PKT_PROG("tc", len_in_u8_bad, BAD_PKT, LEN_IN_SLOT(u8, 1))

/* A loop over blocks of 8 bytes with a loop in it. Then a loop up to the low bits of the length */
#define BLOCKS_THEN_BYTES(more)						\
	"r4 = r6;"							\
"1:"	"r5 = r4; r5 += 8; if r5 > r7 goto 4f; r1 = r4;"		\
"2:"	"if r1 >= r5 goto 3f; r0 = *(u8 *)(r1 + 1); r1 += 2; goto 2b;"	\
"3:"	"r4 += 8; goto 1b;"						\
"4:"	"r1 = r7; r1 -= r6; r1 &= 0xffff; r2 = 0;"			\
"5:"	"if r2 >= r1 goto 9f; r5 = r6; r5 += r2;"			\
	"r0 = *(u8 *)(r5 + " #more "); r2 += 8; goto 5b;"
PKT_PROG("tc", blocks_then_bytes, __success __skip_without_far_pkt_ptr, BLOCKS_THEN_BYTES(0))
PKT_PROG("tc", blocks_then_bytes_bad, BAD_PKT, BLOCKS_THEN_BYTES(1))

/* The loop tests r1 and loads with r4. The jumps give a limit to both, or each trip is peeled. */
#define TEST_ANOTHER_POINTER(off)					\
	"r4 = r6; r4 += 2; r1 = r6; r1 += 14;"				\
"1:"	"if r7 > r1 goto 2f; goto 9f;"					\
"2:"	"r0 = *(u8 *)(r4 + " #off "); r4 += 4; r1 += 4; if r7 != r1 goto 1b;"
PKT_PROG("tc", test_another_pointer, __success __skip_without_far_pkt_ptr,
	 TEST_ANOTHER_POINTER(12))
PKT_PROG("tc", test_another_pointer_bad, BAD_PKT, TEST_ANOTHER_POINTER(13))

/* The order of two known offsets is known, also if no number has an equation */
#define KNOWN_OFFSETS(op)						\
	"r2 = r6; r2 += 8; r3 = r6; r3 += 8;"				\
	"if r2 " #op " r3 goto 9f; r0 = *(u8 *)(r6 + 0);"
PKT_PROG("tc", known_offsets, __success, KNOWN_OFFSETS(>=))
PKT_PROG("tc", known_offsets_bad, BAD_PKT, KNOWN_OFFSETS(>))

/* The largest packet has 2^29 - 1 bytes, see MAX_PKT_LEN. This jump is the only guard. */
#define LARGEST_LEN(max)						\
	"r2 = r7; r2 -= r6; if r2 <= " #max " goto 9f; r0 = *(u8 *)(r6 + 0); r0 = *(u8 *)(r7 + 0);"
PKT_PROG("tc", largest_len, __success, LARGEST_LEN(0x1fffffff))
PKT_PROG("tc", largest_len_bad, __failure __msg("R7 invalid mem access 'pkt_end'"),
	 LARGEST_LEN(0x1ffffffe))

/* data + x - 3 can be before the packet, and there it can wrap. So it says nothing about x. */
#define BEHIND_END(sub, max)						\
	"r2 = r6; r2 += 14; if r2 > r7 goto 9f;"			\
	"r2 = r6; r2 += " #sub "; r2 += r8; if r2 >= r7 goto 1f; goto 9f;" \
"1:"	"if r8 > " #max " goto 9f; r0 = *(u8 *)(r7 + 0);"
PKT_PROG("tc", behind_end, __success, BEHIND_END(0, 13))
PKT_PROG("tc", behind_end_bad, __failure __msg("R7 invalid mem access 'pkt_end'"),
	 BEHIND_END(0, 14))
PKT_PROG("tc", before_packet_wraps_bad, __failure __msg("R7 invalid mem access 'pkt_end'"),
	 BEHIND_END(-3, 2))

/*
 * if (p + x + y + 3 > data_end) return; csum(p + x, y + a + b); a and b are 0..3
 * This sum has more terms than the search can hold. It must not forget one of them.
 */
#define MANY_TERMS(first, second, last)					\
	"r5 = *(u32 *)(r1 + %[mark]); r5 >>= 30;"			\
	"r0 = *(u32 *)(r1 + %[priority]); r0 >>= 30;"			\
	"r3 = r6; r3 += r8; r2 = r3; r2 += r9; r2 += 3; if r2 > r7 goto 9f;" \
	"r4 = " first "; r4 += " second "; r4 += " last ";"		\
	"r1 = 0; r2 = 0; r5 = 0; call %[bpf_csum_diff];"
PKT_PROG("tc", many_terms, __success, MANY_TERMS("r9", "r5", "0"))
PKT_PROG("tc", many_terms_bad, BAD_PKT, MANY_TERMS("r9", "r5", "r0"))
PKT_PROG("tc", many_terms_swapped_bad, BAD_PKT, MANY_TERMS("r5", "r9", "r0"))

/* The packet has 8 checked bytes in the first trip and 4 in the others. The fewer are left. */
#define FEWER_IN_LOOP(off)						\
	"r9 = r1; r8 = 0; r2 = r6; r2 += 8; if r2 > r7 goto 9f;"	\
"1:"	"r0 = *(u8 *)(r6 + " #off "); r8 += 1; if r8 > 1000 goto 9f;"	\
	"r1 = r9; r2 = 0; call %[bpf_skb_pull_data];"			\
	"r7 = *(u32 *)(r9 + %[data_end]); r6 = *(u32 *)(r9 + %[data]);"	\
	"r2 = r6; r2 += 4; if r2 > r7 goto 9f; goto 1b;"
PKT_PROG("tc", fewer_in_loop, __success, FEWER_IN_LOOP(3))
PKT_PROG("tc", fewer_in_loop_bad, BAD_PKT, FEWER_IN_LOOP(4))

/*
 * A loop tests p == data_end, and p can be before the end or behind it. The test says nothing
 * about the length, but the length that was checked before the loop has to stay.
 */
#define EQ_LOOP(in_loop, behind_loop)					\
	"*(u32 *)(r10 - 4) = r8; *(u64 *)(r10 - 24) = r6; if r9 == 0 goto 9f;" \
	"r1 = r6; r1 += r9; if r1 > r7 goto 9f; r8 = 0;"		\
"1:"	"if r8 >= 20 goto 3f; r8 += 1; if r6 == r7 goto 3f;"		\
	"r0 = *(u32 *)(r10 - 4); if r0 == 0 goto 2f; r6 += 4;"		\
"2:"	in_loop "goto 1b;"						\
"3:"	behind_loop
#define SUM_LEN(more)							\
	"*(u64 *)(r10 - 16) = r6; r1 = 0; r2 = 0; r3 = *(u64 *)(r10 - 24);" \
	"r4 = r9; r4 += " #more "; r5 = 0; call %[bpf_csum_diff]; r6 = *(u64 *)(r10 - 16);"
PKT_PROG("tc", len_in_eq_loop, __success, EQ_LOOP(SUM_LEN(0), ""))
PKT_PROG("tc", len_in_eq_loop_bad, BAD_PKT, EQ_LOOP(SUM_LEN(1), ""))
PKT_PROG("tc", len_behind_eq_loop, __success, EQ_LOOP("", SUM_LEN(0)))
PKT_PROG("tc", len_behind_eq_loop_bad, BAD_PKT, EQ_LOOP("", SUM_LEN(1)))

char big[4096] SEC(".bss.big");

/* It is proven only if all trips are peeled. An equation that is not needed costs too much. */
SEC("tc") __success
__naked void many_trips(void)
{
	asm volatile (
	"r8 = *(u32 *)(r1 + %[mark]);"
	"r9 = *(u32 *)(r1 + %[priority]);"
	"r7 = *(u32 *)(r1 + %[data_end]);"
	"r6 = *(u32 *)(r1 + %[data]);"
	"*(u64 *)(r10 - 8) = r6;"
	"*(u64 *)(r10 - 16) = r7;"
	"*(u64 *)(r10 - 32) = r6;"
	"r1 = 0;"
	"*(u64 *)(r10 - 40) = r1;"
	"r5 = 0;"
	"if r8 > 255 goto 21f;"
	"if r9 <= 200 goto 22f;"
	"21:"
	"r5 = 1;"
	"22:"
	"*(u64 *)(r10 - 48) = r5;"
	"r1 = r6;"
	"r1 += 8;"
	"r2 = *(u64 *)(r10 - 16);"
	"if r1 > r2 goto 9f;"
	"r0 = *(u8 *)(r6 + 7);"
	"r6 += 8;"
	"r1 = 0;"
	"*(u64 *)(r10 - 24) = r1;"
	"23:"
	"r1 = *(u64 *)(r10 - 24);"
	"if r1 >= 2100 goto 24f;"
	"r1 += 1;"
	"*(u64 *)(r10 - 24) = r1;"
	"if r6 == r7 goto 24f;"
	"if r8 > r9 goto 25f;"
	"r6 += 4;"
	"25:"
	"goto 23b;"
	"24:"
	"r1 = *(u64 *)(r10 - 32);"
	"if r6 <= r1 goto 26f;"
	"*(u64 *)(r10 - 32) = r6;"
	"26:"
	"r1 = r6;"
	"r1 += 14;"
	"if r1 > r7 goto 9f;"
	"r0 = *(u8 *)(r6 + 13);"
	"r6 += 14;"
	"r1 = r6;"
	"r1 += 4;"
	"if r1 > r7 goto 9f;"
	"r0 = *(u8 *)(r6 + 0);"
	"r0 &= 15;"
	"r0 += 1;"
	"r6 += r0;"
	"r5 = *(u64 *)(r10 - 48);"
	"if r5 != 0 goto 9f;"
	"r1 = %[big] ll;"
	"r1 += r8;"
	"r1 += r9;"
	"r0 = *(u8 *)(r1 + 0);"
"9:"	"r0 = 0;"
	"exit;"
	:: __imm_const(mark, offsetof(struct __sk_buff, mark)),
	   __imm_const(priority, offsetof(struct __sk_buff, priority)),
	   __imm_const(data, offsetof(struct __sk_buff, data)),
	   __imm_const(data_end, offsetof(struct __sk_buff, data_end)),
	   __imm_addr(big)
	: __clobber_all);
}

/* The two paths have checked a different number of bytes */
#define JOIN_CHECKED(off)						\
	"if r8 > 7 goto 1f;"						\
	"r2 = r6; r2 += 4; if r2 > r7 goto 9f; goto 2f;"		\
"1:"	"r2 = r6; r2 += 8; if r2 > r7 goto 9f;"				\
"2:"	"r0 = *(u8 *)(r6 + " #off ");"
PKT_PROG("tc", join_checked, __success, JOIN_CHECKED(3))
PKT_PROG("tc", join_checked_bad, BAD_PKT, JOIN_CHECKED(4))

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4096);
} ringbuf SEC(".maps");

/* if (a + b > max) return; mem[a + b]; Not without CAP_PERFMON: the jump proves nothing. */
#define MEM_SUM(name, verdict, max)					\
SEC("socket")								\
verdict									\
__naked void name(void)							\
{									\
	asm volatile (							\
	"call %[bpf_ktime_get_ns]; r6 = r0;"				\
	"call %[bpf_ktime_get_ns]; r7 = r0;"				\
	"r1 = %[ringbuf] ll; r2 = 64; r3 = 0;"				\
	"call %[bpf_ringbuf_reserve];"					\
	"if r0 == 0 goto 9f;"						\
	"r6 &= 127; r7 &= 127;"						\
	"r4 = r6; r4 += r7; if r4 > " #max " goto 8f;"			\
	"r1 = r0; r1 += r6; r1 += r7; *(u8 *)(r1 + 0) = 0;"		\
"8:"	"r1 = r0; r2 = 0;"						\
	"call %[bpf_ringbuf_discard];"					\
"9:"									\
	"r0 = 0;"							\
	"exit;"								\
	:: __imm(bpf_ktime_get_ns), __imm(bpf_ringbuf_reserve),		\
	   __imm(bpf_ringbuf_discard), __imm_addr(ringbuf) : __clobber_all); \
}

MEM_SUM(mem_sum_no_perfmon,
	__success BAD_WITHOUT_PERFMON(CAP_BPF, "invalid access to memory"), 63)
MEM_SUM(mem_sum_bad, __failure __msg("invalid access to memory"), 64)

char _license[] SEC("license") = "GPL";
