// SPDX-License-Identifier: GPL-2.0

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

char _license[] SEC("license") = "GPL";

int global_cnt;
int percpu_cnt SEC(".percpu") = 0;

/* Only egress programs can return 3 (pass and set congestion notification) */
SEC("?cgroup_skb/egress")
int skb_pre_token(struct __sk_buff *skb)
{
	global_cnt++;
	return 3;
}

SEC("?cgroup_skb/egress")
int skb_percpu(struct __sk_buff *skb)
{
	percpu_cnt++;
	return 1;
}
