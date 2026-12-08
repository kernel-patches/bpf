// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "bpf_misc.h"

extern int bpf_get_user_simd_reg(void *dst, __u32 dst__sz, __u32 regno) __ksym;

SEC("uprobe")
__description("bpf_get_user_simd_reg: 16-byte read into 16-byte buffer")
__success
int user_simd_ok16(void *ctx)
{
	__u64 v[2] = {};

	bpf_get_user_simd_reg(&v[0], sizeof(v), 0);
	return 0;
}

SEC("uprobe")
__description("bpf_get_user_simd_reg: 8-byte read into the prefix of a 16-byte buffer")
__success
int user_simd_prefix(void *ctx)
{
	__u64 v[2] = {};

	/* dst__sz names only the part of the buffer that is written */
	bpf_get_user_simd_reg(&v[0], 8, 0);
	return 0;
}

SEC("uprobe")
__description("bpf_get_user_simd_reg: destination need not be initialized")
__success
int user_simd_uninit(void *ctx)
{
	__u64 v;

	/* dst is declared __uninit: an output-only buffer */
	bpf_get_user_simd_reg(&v, sizeof(v), 0);
	return 0;
}

SEC("uprobe")
__description("bpf_get_user_simd_reg: dst__sz past the end of the stack is rejected")
__failure __msg("R1 and R2 memory, len pair leads to invalid memory access")
int user_simd_overflow(void *ctx)
{
	__u64 v = 0;

	/* claims 16 bytes from the top 8 bytes of the stack frame */
	bpf_get_user_simd_reg(&v, 16, 0);
	return 0;
}

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} map_8b SEC(".maps");

SEC("uprobe")
__description("bpf_get_user_simd_reg: dst__sz larger than a map value is rejected")
__failure __msg("invalid access to map value, value_size=8 off=0 size=16")
int user_simd_map_overflow(void *ctx)
{
	__u32 key = 0;
	__u64 *v;

	v = bpf_map_lookup_elem(&map_8b, &key);
	if (!v)
		return 0;

	/* the verifier knows the exact size of a map value */
	bpf_get_user_simd_reg(v, 16, 0);
	return 0;
}

SEC("tc")
__description("bpf_get_user_simd_reg: not available to non-kprobe program types")
__failure __msg("calling kernel function bpf_get_user_simd_reg is not allowed")
int user_simd_wrong_prog_type(void *ctx)
{
	__u64 v = 0;

	bpf_get_user_simd_reg(&v, sizeof(v), 0);
	return 0;
}

char _license[] SEC("license") = "GPL";
