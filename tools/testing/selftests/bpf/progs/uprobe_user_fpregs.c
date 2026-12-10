// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "bpf_experimental.h"

char _license[] SEC("license") = "GPL";

/*
 * The size of NT_PRFPREG and where it keeps the 16-byte register of the
 * nth FP argument, for the architectures the uprobe subtest runs on.
 */
#if defined(__TARGET_ARCH_x86)
#define FP_ARG_OFFSET(n) (offsetof(struct fxregs_state, xmm_space) + 16 * (n))
#define FPREGS_SIZE	sizeof(struct fxregs_state)
#elif defined(__TARGET_ARCH_arm64)
#define FP_ARG_OFFSET(n) (offsetof(struct user_fpsimd_state, vregs) + 16 * (n))
#define FPREGS_SIZE	sizeof(struct user_fpsimd_state)
#else
#define FP_ARG_OFFSET(n) 0
#define FPREGS_SIZE	512
#endif

/* 16 bytes longer than the register set, to check the tail is zeroed */
__u8 fpregs[FPREGS_SIZE + 16];
int entry_rc;
__u64 args[16];		/* the 16-byte registers of the first 8 FP arguments */

SEC("uprobe.s//proc/self/exe:user_fpregs_trigger_fp8")
int handle_entry(void *ctx)
{
	entry_rc = bpf_get_user_fpregs(fpregs, sizeof(fpregs));
	__builtin_memcpy(args, fpregs + FP_ARG_OFFSET(0), sizeof(args));
	return 0;
}

__u8 ret_fpregs[FPREGS_SIZE];
int ret_rc;
__u64 ret_val;

SEC("uretprobe.s//proc/self/exe:user_fpregs_trigger_fp8")
int handle_return(void *ctx)
{
	ret_rc = bpf_get_user_fpregs(ret_fpregs, sizeof(ret_fpregs));
	__builtin_memcpy(&ret_val, ret_fpregs + FP_ARG_OFFSET(0), sizeof(ret_val));
	return 0;
}

struct elem {
	struct bpf_wq w;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, int);
	__type(value, struct elem);
} wq_map SEC(".maps");

int wq_init_rc;
int wq_rc;
__u64 wq_val;
int wq_done;

static int wq_cb(void *map, int *key, void *value)
{
	wq_val = 42;
	wq_rc = bpf_get_user_fpregs(&wq_val, sizeof(wq_val));
	wq_done = 1;
	return 0;
}

SEC("uprobe.s//proc/self/exe:user_fpregs_trigger_wq")
int handle_wq(void *ctx)
{
	struct elem *e;
	int key = 0;

	e = bpf_map_lookup_elem(&wq_map, &key);
	if (!e)
		return 0;
	wq_init_rc = bpf_wq_init(&e->w, &wq_map, 0);
	if (wq_init_rc || bpf_wq_set_callback(&e->w, wq_cb, 0))
		return 0;
	bpf_wq_start(&e->w, 0);
	return 0;
}
