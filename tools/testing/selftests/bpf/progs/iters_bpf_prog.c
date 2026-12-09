// SPDX-License-Identifier: GPL-2.0

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "bpf_misc.h"
#include "bpf_experimental.h"
#include "errno.h"

char _license[] SEC("license") = "GPL";

__u32 self_id;
int new_ret;
int nr_progs;
int found_self;
int found_type;
int self_fd = -1;

SEC("syscall")
int walk_progs(void *ctx)
{
	struct bpf_iter_bpf_prog it;
	struct bpf_prog *p;

	new_ret = bpf_iter_bpf_prog_new(&it);
	while ((p = bpf_iter_bpf_prog_next(&it))) {
		nr_progs++;
		if (p->aux->id != self_id)
			continue;

		found_self = 1;
		found_type = p->type;
	}
	bpf_iter_bpf_prog_destroy(&it);
	return 0;
}

/* No lock is held between next() calls, so the walk can call bpf_sys_bpf(). */
SEC("syscall")
int open_while_held(void *ctx)
{
	union bpf_attr attr = {};
	struct bpf_prog *p;

	bpf_for_each(bpf_prog, p) {
		if (p->aux->id != self_id)
			continue;
		attr.prog_id = p->aux->id;
		self_fd = bpf_sys_bpf(BPF_PROG_GET_FD_BY_ID, &attr,
				      offsetofend(union bpf_attr, open_flags));
		break;
	}
	return 0;
}

/*
 * In a bpf_wq callback, current is a kworker, whose capabilities are not
 * those of the task that scheduled it: new() refuses.
 */
struct wq_value {
	struct bpf_wq work;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct wq_value);
} wq_map SEC(".maps");

/*
 * The callback publishes new()'s return value in the low 32 bits and the
 * number of programs walked in the high 32 bits with a single store, so
 * userspace needs no ordering between two variables. A release store is
 * not available with -mcpu=v2. ~0 means the callback has not run yet.
 */
__u64 async_result = ~0ULL;

static int walk_in_wq(void *map, int *key, void *value)
{
	struct bpf_iter_bpf_prog it;
	__u32 nr = 0;
	int ret;

	ret = bpf_iter_bpf_prog_new(&it);
	while (bpf_iter_bpf_prog_next(&it))
		nr++;
	bpf_iter_bpf_prog_destroy(&it);
	async_result = (__u64)nr << 32 | (__u32)ret;
	return 0;
}

SEC("syscall")
int start_wq_walk(void *ctx)
{
	struct wq_value *value;
	__u32 key = 0;
	int err;

	value = bpf_map_lookup_elem(&wq_map, &key);
	if (!value)
		return -ENOENT;
	err = bpf_wq_init(&value->work, &wq_map, 0);
	if (err)
		return err;
	err = bpf_wq_set_callback(&value->work, walk_in_wq, 0);
	if (err)
		return err;
	return bpf_wq_start(&value->work, 0);
}
