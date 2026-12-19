// SPDX-License-Identifier: GPL-2.0-only
/*
 * BPF OOMd proactive free memory threshold trigger policy.
 *
 * Polls available memory (free memory plus clean evictable file page cache)
 * every 1 second in a non-sleepable bpf_timer callback. When available memory
 * drops below free_mem_target (in bytes), schedules a sleepable bpf_wq
 * callback to flush memcg stats, re-check headroom, and declare a proactive
 * OOM via bpf_out_of_memory() on the policy's base memcg (or globally when
 * base_cgid is 0). Victim selection and termination are delegated to the
 * attached bpf_oom_ops policy (such as oomd_reactive).
 */
#include <stdint.h>
#include "oomd_common.bpf.h"
#include "oomd_threshold.h"

char _license[] SEC("license") = "GPL";

#define OOM_THRESHOLD_POLL_INTERVAL_NS	(OOM_THRESHOLD_POLL_INTERVAL_MS * OOMD_NSEC_PER_MSEC)

enum zone_stat_item {
	NR_FREE_PAGES,
};

enum node_stat_item {
	NR_INACTIVE_FILE,
	NR_ACTIVE_FILE,
	NR_FILE_DIRTY,
	NR_WRITEBACK,
};

extern const char vm_zone_stat __ksym __weak;
extern const char vm_node_stat __ksym __weak;

unsigned long bpf_mem_cgroup_page_state(struct mem_cgroup *memcg, int idx) __ksym;
void bpf_mem_cgroup_flush_stats(struct mem_cgroup *memcg) __ksym;

/*
 * Atomic trigger configuration: target free memory in bytes (0 disables
 * proactive triggering) and optional base memory cgroup ID (0 targets
 * host-wide memory).
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct oomd_threshold_config);
} config SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, OOM_THRESHOLD_STAT_COUNT);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

struct timer_elem {
	struct bpf_timer timer;
	struct bpf_wq wq;
	__u64 queued_gen;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct timer_elem);
} reclaim_timer SEC(".maps");

static __u64 next_gen;
static __u64 active_gen;

static __always_inline __u64 current_gen(void)
{
	return *(volatile __u64 *)&active_gen;
}

static __always_inline void bump_stat(__u32 index)
{
	__u64 *counter = bpf_map_lookup_elem(&stats, &index);

	if (counter)
		__sync_fetch_and_add(counter, 1);
}

static __always_inline void read_config(__u64 *target, __u64 *base_id)
{
	__u32 key = 0;
	struct oomd_threshold_config *cfg = bpf_map_lookup_elem(&config, &key);

	if (!cfg) {
		*target = 0;
		*base_id = 0;
		return;
	}
	bpf_spin_lock(&cfg->lock);
	*target = cfg->free_mem_target;
	*base_id = cfg->base_cgid;
	bpf_spin_unlock(&cfg->lock);
}

static __always_inline struct mem_cgroup *resolve_base_memcg(__u64 base_id)
{
	if (!base_id)
		return NULL;
	return oomd_memcg_from_id(base_id);
}

/*
 * Match include/linux/page_counter.h PAGE_COUNTER_MAX: LONG_MAX on 32-bit
 * kernels, LONG_MAX / PAGE_SIZE on 64-bit kernels.
 */
static __always_inline __u64 oomd_page_counter_max(__u64 page_size,
						   __u32 long_sz)
{
	if (long_sz == 4)
		return INT32_MAX;
	return (__u64)INT64_MAX / page_size;
}

static __always_inline int oomd_read_memcg_max(struct mem_cgroup *memcg,
					       __u32 long_sz, __u64 *out_max)
{
	int err;

	if (long_sz == 4) {
		__u32 max32 = 0;

		err = bpf_core_read(&max32, sizeof(max32), &memcg->memory.max);
		if (!err)
			*out_max = max32;
	} else {
		__u64 max64 = 0;

		err = bpf_core_read(&max64, sizeof(max64), &memcg->memory.max);
		if (!err)
			*out_max = max64;
	}
	return err;
}

static __always_inline int read_vm_stat_pages(const char *arr, __u32 index,
					      __u32 long_sz, __s64 *out_pages)
{
	int err;

	if (long_sz == 4) {
		__s32 pages32 = 0;

		err = bpf_probe_read_kernel(&pages32, sizeof(pages32),
					    arr + index * sizeof(pages32));
		if (!err)
			*out_pages = pages32;
	} else {
		__s64 pages64 = 0;

		err = bpf_probe_read_kernel(&pages64, sizeof(pages64),
					    arr + index * sizeof(pages64));
		if (!err)
			*out_pages = pages64;
	}
	return err;
}

static __always_inline __u64 host_node_stat_bytes(__u32 index, __u64 page_size,
						  __u32 long_sz)
{
	__s64 pages = 0;

	if (read_vm_stat_pages(&vm_node_stat, index, long_sz, &pages) ||
	    pages <= 0)
		return 0;
	return (__u64)pages * page_size;
}

/*
 * Host-wide clean evictable file page cache in bytes:
 *   max(0, NR_INACTIVE_FILE + NR_ACTIVE_FILE - NR_FILE_DIRTY - NR_WRITEBACK)
 * Summing both active and inactive file LRUs handles MGLRU 2-generation
 * collapse while excluding tmpfs/shmem (anon LRUs) and unevictable pages.
 */
static __always_inline __u64 host_clean_file_bytes(__u64 page_size,
						   __u32 long_sz)
{
	__u64 file_lru = 0, dirty_wb = 0;

	if (!bpf_ksym_exists(&vm_node_stat))
		return 0;

	if (bpf_core_enum_value_exists(enum node_stat_item, NR_INACTIVE_FILE))
		file_lru += host_node_stat_bytes(
			bpf_core_enum_value(enum node_stat_item,
					    NR_INACTIVE_FILE),
			page_size, long_sz);
	if (bpf_core_enum_value_exists(enum node_stat_item, NR_ACTIVE_FILE))
		file_lru += host_node_stat_bytes(
			bpf_core_enum_value(enum node_stat_item,
					    NR_ACTIVE_FILE),
			page_size, long_sz);
	if (bpf_core_enum_value_exists(enum node_stat_item, NR_FILE_DIRTY))
		dirty_wb += host_node_stat_bytes(
			bpf_core_enum_value(enum node_stat_item, NR_FILE_DIRTY),
			page_size, long_sz);
	if (bpf_core_enum_value_exists(enum node_stat_item, NR_WRITEBACK))
		dirty_wb += host_node_stat_bytes(
			bpf_core_enum_value(enum node_stat_item, NR_WRITEBACK),
			page_size, long_sz);

	return file_lru > dirty_wb ? file_lru - dirty_wb : 0;
}

static __always_inline __u64 memcg_stat_bytes(struct mem_cgroup *memcg,
					      __u32 index, __u32 long_sz)
{
	__u64 err_sentinel = long_sz == 4 ? (__u64)UINT32_MAX : ~0ULL;
	__u64 bytes = bpf_mem_cgroup_page_state(memcg, (int)index);

	return bytes == err_sentinel ? 0 : bytes;
}

static __always_inline __u64 memcg_clean_file_bytes(struct mem_cgroup *memcg,
						    __u32 long_sz)
{
	__u64 file_lru = 0, dirty_wb = 0;

	if (bpf_core_enum_value_exists(enum node_stat_item, NR_INACTIVE_FILE))
		file_lru += memcg_stat_bytes(
			memcg,
			bpf_core_enum_value(enum node_stat_item,
					    NR_INACTIVE_FILE),
			long_sz);
	if (bpf_core_enum_value_exists(enum node_stat_item, NR_ACTIVE_FILE))
		file_lru += memcg_stat_bytes(
			memcg,
			bpf_core_enum_value(enum node_stat_item,
					    NR_ACTIVE_FILE),
			long_sz);
	if (bpf_core_enum_value_exists(enum node_stat_item, NR_FILE_DIRTY))
		dirty_wb += memcg_stat_bytes(
			memcg,
			bpf_core_enum_value(enum node_stat_item, NR_FILE_DIRTY),
			long_sz);
	if (bpf_core_enum_value_exists(enum node_stat_item, NR_WRITEBACK))
		dirty_wb += memcg_stat_bytes(
			memcg,
			bpf_core_enum_value(enum node_stat_item, NR_WRITEBACK),
			long_sz);

	return file_lru > dirty_wb ? file_lru - dirty_wb : 0;
}

static __always_inline int base_free_bytes(struct mem_cgroup *memcg,
					   __u64 *out_free)
{
	__u64 page_size = oomd_page_size();
	__u32 long_sz = bpf_core_field_size(memcg->memory.max);
	__u32 index;
	__s64 pages = 0;
	int err;

	*out_free = 0;
	if (!page_size || (long_sz != 4 && long_sz != 8))
		return -EINVAL;

	if (memcg) {
		__u64 pc_max = oomd_page_counter_max(page_size, long_sz);
		struct cgroup_subsys_state *pos;
		bool has_limit = false;
		__u64 min_free = 0;

		bpf_rcu_read_lock();
		bpf_for_each(css, pos, &memcg->css,
			     BPF_CGROUP_ITER_ANCESTORS_UP) {
			struct mem_cgroup *m = bpf_get_mem_cgroup(pos);
			__u64 max = 0;

			if (!m)
				continue;
			if (!oomd_read_memcg_max(m, long_sz, &max) &&
			    max < pc_max) {
				__u64 usage = bpf_mem_cgroup_usage(m);
				__u64 clean = memcg_clean_file_bytes(m, long_sz);
				__u64 non_reclaimable = usage > clean ?
							usage - clean : 0;
				__u64 limit = max * page_size;
				__u64 avail = limit > non_reclaimable ?
					      limit - non_reclaimable : 0;

				if (!has_limit || avail < min_free) {
					min_free = avail;
					has_limit = true;
				}
			}
			bpf_put_mem_cgroup(m);
		}
		bpf_rcu_read_unlock();

		if (has_limit) {
			*out_free = min_free;
			return 0;
		}
	}

	if (!bpf_ksym_exists(&vm_zone_stat))
		return -ENOENT;

	index = bpf_core_enum_value(enum zone_stat_item, NR_FREE_PAGES);
	err = read_vm_stat_pages(&vm_zone_stat, index, long_sz, &pages);
	if (err)
		return err;

	*out_free = (pages > 0 ? (__u64)pages * page_size : 0) +
		    host_clean_file_bytes(page_size, long_sz);
	return 0;
}

static int reclaim_wq_cb(void *map, int *key, void *value)
{
	struct timer_elem *elem = value;
	struct mem_cgroup *base;
	__u64 gen = *(volatile __u64 *)&elem->queued_gen;
	__u64 target, base_id, free_bytes = 0;
	int ret;

	if (!gen || current_gen() != gen)
		return 0;

	read_config(&target, &base_id);
	if (!target)
		goto rearm;

	base = resolve_base_memcg(base_id);
	if (base_id && !base)
		goto rearm;
	if (base) {
		struct mem_cgroup *root = bpf_get_root_mem_cgroup();

		if (root) {
			bpf_mem_cgroup_flush_stats(root);
			bpf_put_mem_cgroup(root);
		}
	}
	if (base_free_bytes(base, &free_bytes) || free_bytes >= target) {
		if (base)
			bpf_put_mem_cgroup(base);
		goto rearm;
	}

	if (current_gen() != gen) {
		if (base)
			bpf_put_mem_cgroup(base);
		return 0;
	}

	bump_stat(OOM_THRESHOLD_STAT_BELOW_THRESHOLD_EVENTS);
	bump_stat(OOM_THRESHOLD_STAT_RECLAIM_RUNS);

	ret = bpf_out_of_memory(base, 0, 0);
	if (base)
		bpf_put_mem_cgroup(base);
	if (ret > 0)
		bump_stat(OOM_THRESHOLD_STAT_OOM_DECLARED);

rearm:
	if (current_gen() == gen)
		bpf_timer_start(&elem->timer, OOM_THRESHOLD_POLL_INTERVAL_NS, 0);
	return 0;
}

static int timer_cb(void *map, int *key, struct timer_elem *elem)
{
	struct mem_cgroup *base;
	__u64 gen = current_gen();
	__u64 target, base_id, free_bytes = 0;
	int err;

	if (!gen)
		return 0;

	bump_stat(OOM_THRESHOLD_STAT_TIMER_TICKS);

	read_config(&target, &base_id);
	if (!target) {
		if (current_gen() == gen)
			bpf_timer_start(&elem->timer, OOM_THRESHOLD_POLL_INTERVAL_NS, 0);
		return 0;
	}

	base = resolve_base_memcg(base_id);
	if (base_id && !base) {
		if (current_gen() == gen)
			bpf_timer_start(&elem->timer, OOM_THRESHOLD_POLL_INTERVAL_NS, 0);
		return 0;
	}
	err = base_free_bytes(base, &free_bytes);
	if (base)
		bpf_put_mem_cgroup(base);
	if (err || free_bytes >= target) {
		if (current_gen() == gen)
			bpf_timer_start(&elem->timer, OOM_THRESHOLD_POLL_INTERVAL_NS, 0);
		return 0;
	}

	__sync_lock_test_and_set(&elem->queued_gen, gen);
	if (current_gen() != gen)
		return 0;

	if (bpf_wq_start(&elem->wq, 0) && current_gen() == gen)
		bpf_timer_start(&elem->timer, OOM_THRESHOLD_POLL_INTERVAL_NS, 0);
	return 0;
}

/*
 * Initialize the periodic bpf_timer and sleepable bpf_wq and arm the first
 * poll. Safe to invoke again after stop() to restart polling.
 */
SEC("syscall")
int start(void *ctx)
{
	struct timer_elem *elem;
	__u32 key = 0;
	__u64 gen;
	int err;

	elem = bpf_map_lookup_elem(&reclaim_timer, &key);
	if (!elem)
		return -EINVAL;

	err = bpf_timer_init(&elem->timer, &reclaim_timer, CLOCK_MONOTONIC);
	if (err && err != -EBUSY)
		return err;
	err = bpf_timer_set_callback(&elem->timer, timer_cb);
	if (err)
		return err;

	err = bpf_wq_init(&elem->wq, &reclaim_timer, 0);
	if (err && err != -EBUSY)
		return err;
	err = bpf_wq_set_callback(&elem->wq, reclaim_wq_cb, 0);
	if (err)
		return err;

	gen = __sync_add_and_fetch(&next_gen, 1);
	if (!gen)
		gen = __sync_add_and_fetch(&next_gen, 1);
	__sync_lock_test_and_set(&active_gen, gen);
	err = bpf_timer_start(&elem->timer, OOM_THRESHOLD_POLL_INTERVAL_NS, 0);
	if (err) {
		__sync_bool_compare_and_swap(&active_gen, gen, 0);
		return err;
	}
	return 0;
}

/* Cancel the periodic polling timer and prevent pending callbacks from rearming. */
SEC("syscall")
int stop(void *ctx)
{
	struct timer_elem *elem;
	__u32 key = 0;

	__sync_lock_test_and_set(&active_gen, 0);
	elem = bpf_map_lookup_elem(&reclaim_timer, &key);
	if (!elem)
		return 0;
	bpf_timer_cancel(&elem->timer);
	return 0;
}
