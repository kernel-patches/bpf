// SPDX-License-Identifier: GPL-2.0

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#define TEST_MAP(name)					\
	struct {					\
		__uint(type, BPF_MAP_TYPE_ARRAY);	\
		__uint(max_entries, 1);			\
		__type(key, __u32);			\
		__type(value, __u64);			\
	} name SEC(".maps")

#define TOUCH(map)						\
	do {							\
		__u32 key = 0;					\
		__u64 *val = bpf_map_lookup_elem(&(map), &key);	\
								\
		if (val)					\
			*val += 1;				\
	} while (0)

/* Referenced by auto_prog */
TEST_MAP(m_auto);
/* Referenced by auto_prog and manual_prog */
TEST_MAP(m_shared);
/* Referenced by manual_prog only */
TEST_MAP(m_manual);
/* Not referenced by any program */
TEST_MAP(m_unref);
/* Referenced by a subprogram of subprog_tester_prog */
TEST_MAP(m_subprog);
/* Referenced by mix_auto_prog and mix_dis_prog */
TEST_MAP(m_auto_dis);
/* Referenced by mix_manual_prog and mix_dis_prog */
TEST_MAP(m_manual_dis);
/* Referenced by code of dead_prog that never runs */
TEST_MAP(m_dead);
/* Referenced by the same code of dead_prog, but not disabled */
TEST_MAP(m_live);

/* Slot target of m_outer, not referenced by any program */
struct inner_map {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} m_inner SEC(".maps");

/* Map-in-map with a static slot */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, 1);
	__type(key, __u32);
	__array(values, struct inner_map);
} m_outer SEC(".maps") = {
	.values = {
		[0] = &m_inner,
	},
};

/* The only global in .bss, which makes the object have a .bss internal map */
int bss_var;

/* In .rodata, so the verifier sees a constant 0 and the code behind it is dead */
const volatile bool use_dead;

static __noinline void touch_subprog(void)
{
	TOUCH(m_subprog);
}

SEC("raw_tp/sys_enter")
int auto_prog(const void *ctx)
{
	TOUCH(m_auto);
	TOUCH(m_shared);
	bss_var++;
	return 0;
}

SEC("?raw_tp/sys_enter")
int manual_prog(const void *ctx)
{
	TOUCH(m_shared);
	TOUCH(m_manual);
	return 0;
}

/*
 * Same maps as manual_prog, in the other order. With identical bodies GCC
 * emits this program as a call to manual_prog, which libbpf rejects.
 */
SEC("?raw_tp/sys_enter")
int manual_prog2(const void *ctx)
{
	TOUCH(m_manual);
	TOUCH(m_shared);
	return 0;
}

SEC("?raw_tp/sys_enter")
int subprog_tester_prog(const void *ctx)
{
	touch_subprog();
	return 0;
}

SEC("?raw_tp/sys_enter")
int mix_auto_prog(const void *ctx)
{
	TOUCH(m_auto_dis);
	return 0;
}

SEC("?raw_tp/sys_enter")
int mix_manual_prog(const void *ctx)
{
	TOUCH(m_manual_dis);
	return 0;
}

SEC("?raw_tp/sys_enter")
int mix_dis_prog(const void *ctx)
{
	TOUCH(m_auto_dis);
	TOUCH(m_manual_dis);
	return 0;
}

SEC("?raw_tp/sys_enter")
int dead_prog(const void *ctx)
{
	if (use_dead) {
		TOUCH(m_live);
		TOUCH(m_dead);
	}
	return 0;
}

char _license[] SEC("license") = "GPL";
