// SPDX-License-Identifier: GPL-2.0
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>

char _license[] SEC("license") = "GPL";

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u32));
} prog_array_no_write SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u32));
} prog_array_write SEC(".maps");

SEC("?kprobe")
int kprobe_no_write(struct pt_regs *regs)
{
	bpf_tail_call_static(regs, &prog_array_no_write, 0);
	return 0;
}

SEC("?kprobe")
int kprobe_write(struct pt_regs *regs)
{
	*(__u64 *)regs = 0;
	bpf_tail_call_static(regs, &prog_array_write, 0);
	return 0;
}
