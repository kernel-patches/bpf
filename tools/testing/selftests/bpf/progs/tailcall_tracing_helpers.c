// SPDX-License-Identifier: GPL-2.0
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u32));
} prog_array SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, int);
} sk_stg_map SEC(".maps");

pid_t my_pid;
char d_path_buf[64];
int d_path_ret;
int test8_called;

/*
 * filp_close_sync() allows bpf_d_path() only in fentry, while filp_close()
 * allows bpf_d_path() in both fentry and fexit. Both share the same prototype.
 */
SEC("?fexit/filp_close_sync")
int BPF_PROG(fexit_filp_close_sync, struct file *file, void *id, int ret)
{
	bpf_tail_call(ctx, &prog_array, 0);
	return 0;
}

SEC("?fexit/filp_close")
int BPF_PROG(fexit_filp_close, struct file *file, void *id, int ret)
{
	char buf[64] = {};

	bpf_d_path(&file->f_path, buf, sizeof(buf));
	return 0;
}

/*
 * Bridge candidate on filp_close() that does not call bpf_d_path() itself,
 * only forwards via another PROG_ARRAY; must still be rejected to prevent
 * 2-hop bypasses.
 */
SEC("?fexit/filp_close")
int BPF_PROG(fexit_filp_close_bridge, struct file *file, void *id, int ret)
{
	bpf_tail_call(ctx, &prog_array, 0);
	return 0;
}

SEC("?fentry/filp_close_sync")
int BPF_PROG(fentry_filp_close_sync, struct file *file, void *id)
{
	bpf_tail_call(ctx, &prog_array, 0);
	return 0;
}

SEC("?fentry/filp_close")
int BPF_PROG(fentry_filp_close, struct file *file, void *id)
{
	if ((bpf_get_current_pid_tgid() >> 32) != my_pid)
		return 0;

	d_path_ret = bpf_d_path(&file->f_path, d_path_buf, sizeof(d_path_buf));
	return 0;
}

/*
 * bpf_sk_storage_free() forbids bpf_sk_storage_get/delete() to avoid
 * recursion, while sk_free() allows them. Both share the same prototype.
 */
SEC("?fentry/bpf_sk_storage_free")
int BPF_PROG(fentry_bpf_sk_storage_free, struct sock *sk)
{
	bpf_tail_call(ctx, &prog_array, 0);
	return 0;
}

SEC("?fentry/sk_free")
int BPF_PROG(fentry_sk_free, struct sock *sk)
{
	int *val;

	val = bpf_sk_storage_get(&sk_stg_map, sk, NULL,
				 BPF_SK_STORAGE_GET_F_CREATE);
	if (val)
		*val = 1;
	return 0;
}

SEC("?fentry/sk_free")
int BPF_PROG(fentry_sk_free_bridge, struct sock *sk)
{
	bpf_tail_call(ctx, &prog_array, 0);
	return 0;
}

/*
 * Regular tracing targets with identical helper permissions and prototype
 * must still be able to share a PROG_ARRAY.
 */
SEC("?fentry/bpf_fentry_test7")
int BPF_PROG(fentry_test7, struct bpf_fentry_test_t *arg)
{
	bpf_tail_call(ctx, &prog_array, 0);
	return 0;
}

SEC("?fentry/bpf_fentry_test8")
int BPF_PROG(fentry_test8, struct bpf_fentry_test_t *arg)
{
	test8_called = 1;
	return 0;
}

/*
 * BPF-prog-targeted tracing programs must keep an attachment-invariant
 * hook_key after bpf_tracing_prog_attach() clears dst_prog.
 */
SEC("?fentry/subprog_tail")
int BPF_PROG(fentry_dst_caller, struct sk_buff *skb)
{
	bpf_tail_call(ctx, &prog_array, 0);
	return 0;
}

SEC("?fentry/subprog_tail")
int BPF_PROG(fentry_dst_callee, struct sk_buff *skb)
{
	return 0;
}

char _license[] SEC("license") = "GPL";
