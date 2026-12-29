// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <stdbool.h>
#include <bpf/bpf_helpers.h>

bool started[2];

/* The test passes the number of the runner as mark. */
SEC("tc")
int mark_started(struct __sk_buff *skb)
{
	__u32 runner = skb->mark;

	if (runner < 2)
		started[runner] = true;
	return 0;
}

char _license[] SEC("license") = "GPL";
