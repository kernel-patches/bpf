// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct inner_map {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, int);
	__type(value, int);
};

/* The static slot of outer_first in linked_map_in_map1.c points to it */
struct inner_map inner_last SEC(".maps");

char _license[] SEC("license") = "GPL";
