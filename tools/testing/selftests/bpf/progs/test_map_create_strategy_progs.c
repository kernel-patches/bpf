// SPDX-License-Identifier: GPL-2.0

/*
 * A separate file from test_map_create_strategy.c. The test_gen_loader subtest
 * loads the object built from that file with a gen_loader, and a gen_loader
 * can't load a program array with a static slot.
 */

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

int tail_prog(struct __sk_buff *skb);

/* Program array with a static slot */
struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1);
	__uint(key_size, sizeof(__u32));
	__array(values, void (void));
} m_progs SEC(".maps") = {
	.values = {
		[0] = (void *)&tail_prog,
	},
};

SEC("tc")
int tail_prog(struct __sk_buff *skb)
{
	return 1;
}

SEC("tc")
int main_prog(struct __sk_buff *skb)
{
	bpf_tail_call(skb, &m_progs, 0);
	return 0;
}

char _license[] SEC("license") = "GPL";
