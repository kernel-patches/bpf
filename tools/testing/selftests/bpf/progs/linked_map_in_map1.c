// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct inner_map {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, int);
	__type(value, int);
};

/* Defined in linked_map_in_map2.c, which is linked after this file */
extern struct inner_map inner_last SEC(".maps");

/*
 * The linker places .maps of this file first, so the outer map comes before
 * the map its static slot points to, and libbpf creates it first
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, 1);
	__type(key, int);
	__array(values, struct inner_map);
} outer_first SEC(".maps") = {
	.values = { [0] = &inner_last },
};

char _license[] SEC("license") = "GPL";
