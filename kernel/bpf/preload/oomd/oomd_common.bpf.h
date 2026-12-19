/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Minimal shared CO-RE kernel struct stubs, kfunc declarations, and cgroup
 * lookup helpers used across built-in BPF OOMd policies.
 *
 * Built-in BPF OOMd policies build standalone (without vmlinux.h) so their
 * light skeletons can be regenerated without a full kernel build.
 * preserve_access_index relocates all field offsets against the target
 * kernel's BTF at load time (works on both Clang and GCC-BPF).
 */
#ifndef __BPF_PRELOAD_OOMD_COMMON_BPF_H
#define __BPF_PRELOAD_OOMD_COMMON_BPF_H

#include <stdbool.h>
#include <asm-generic/errno-base.h>
#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#ifndef CLOCK_MONOTONIC
#define CLOCK_MONOTONIC		1
#endif
#ifndef OOM_SCORE_ADJ_MIN
#define OOM_SCORE_ADJ_MIN	(-1000)
#endif
#ifndef OOM_SCORE_ADJ_MAX
#define OOM_SCORE_ADJ_MAX	1000
#endif

#define CSS_ONLINE		(1U << 1)
#define OOMD_NSEC_PER_MSEC	1000000ULL
#define OOMD_NSEC_PER_SEC	1000000000ULL

typedef struct {
	__u32 val;
} kuid_t;

typedef struct {
	__u32 val;
} kgid_t;

struct kernfs_iattrs {
	kuid_t ia_uid;
	kgid_t ia_gid;
} __attribute__((preserve_access_index));

struct kernfs_node {
	__u64 id;
	__u16 mode;
	struct kernfs_iattrs *iattr;
} __attribute__((preserve_access_index));

struct cgroup_subsys_state {
	struct cgroup *cgroup;
	unsigned int flags;
	int nr_populated_csets;
	int nr_populated_children;
} __attribute__((preserve_access_index));

enum page_size_enum {
	__PAGE_SIZE,
};

struct cgroup {
	struct cgroup_subsys_state self;
	struct kernfs_node *kn;
} __attribute__((preserve_access_index));

struct page_counter {
	unsigned long max;
} __attribute__((preserve_access_index));

struct mem_cgroup {
	struct cgroup_subsys_state css;
	bool oom_group;
	struct page_counter memory;
} __attribute__((preserve_access_index));

struct bpf_iter_css {
	__u64 __opaque[3];
} __attribute__((aligned(8)));

void bpf_rcu_read_lock(void) __ksym;
void bpf_rcu_read_unlock(void) __ksym;
int bpf_iter_css_new(struct bpf_iter_css *it, struct cgroup_subsys_state *start,
		     unsigned int flags) __ksym;
struct cgroup_subsys_state *bpf_iter_css_next(struct bpf_iter_css *it) __ksym;
void bpf_iter_css_destroy(struct bpf_iter_css *it) __ksym;
struct cgroup *bpf_cgroup_from_id(__u64 cgid) __ksym;
void bpf_cgroup_release(struct cgroup *cgrp) __ksym;
struct mem_cgroup *bpf_get_root_mem_cgroup(void) __ksym;
struct mem_cgroup *bpf_get_mem_cgroup(struct cgroup_subsys_state *css) __ksym;
void bpf_put_mem_cgroup(struct mem_cgroup *memcg) __ksym;
unsigned long bpf_mem_cgroup_usage(struct mem_cgroup *memcg) __ksym;
int bpf_wq_init(struct bpf_wq *wq, void *p__const_map, unsigned int flags) __ksym;
int bpf_wq_start(struct bpf_wq *wq, unsigned int flags) __ksym;
int bpf_wq_set_callback(struct bpf_wq *wq,
			int (callback_fn)(void *map, int *key, void *value),
			unsigned int flags) __ksym;

int bpf_out_of_memory(struct mem_cgroup *memcg, int order, __u64 flags) __ksym;

static __always_inline __u64 oomd_page_size(void)
{
	return bpf_core_enum_value(enum page_size_enum, __PAGE_SIZE);
}

static __always_inline __u64 oomd_cgroup_id(struct cgroup *cgrp)
{
	return cgrp ? BPF_CORE_READ(cgrp, kn, id) : 0;
}

static __always_inline struct mem_cgroup *oomd_memcg_from_id(__u64 cgid)
{
	struct cgroup *cgrp = bpf_cgroup_from_id(cgid);
	struct mem_cgroup *memcg;

	if (!cgrp)
		return NULL;
	bpf_rcu_read_lock();
	memcg = bpf_get_mem_cgroup(&cgrp->self);
	bpf_rcu_read_unlock();
	bpf_cgroup_release(cgrp);
	return memcg;
}

#endif /* __BPF_PRELOAD_OOMD_COMMON_BPF_H */
