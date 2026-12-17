// SPDX-License-Identifier: GPL-2.0-only
/*
 * BPF OOMd proactive PSI trigger policy.
 *
 * Triggers from tp_btf/psi_avgs_work_tp when a cgroup's 10-second full
 * memory pressure average (avg10) reaches pressure_threshold_pct (0
 * disables, safe default at boot), then schedules a sleepable bpf_wq
 * callback (rate-limited per cgroup by cooldown_ms) to declare a proactive
 * OOM via bpf_out_of_memory() on the pressured cgroup (or globally for
 * root). Victim selection and termination are delegated to the attached
 * bpf_oom_ops policy (such as oomd_reactive).
 */
#include "oomd_common.bpf.h"
#include "oomd_psi.h"

char _license[] SEC("license") = "GPL";

#define PSI_FSHIFT	11

enum psi_states {
	PSI_MEM_FULL = 3,
};

/*
 * Pahole flattens C multi-dimensional arrays into a 1D BTF array on older
 * builds and preserves nested 2D arrays on newer ones. Model both flavors so
 * CO-RE matches across pahole versions and CONFIG_IRQ_TIME_ACCOUNTING builds.
 */
struct psi_group {
	__u64 cgroup_id;
	unsigned long avg[1];
} __attribute__((preserve_access_index));

struct psi_group___2d {
	unsigned long avg[1][3];
} __attribute__((preserve_access_index));

/*
 * 10-second full memory pressure threshold in integer percent [1..100]
 * (0 disables proactive PSI triggering).
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} pressure_threshold_pct SEC(".maps");

/* Optional cgroup ID to scope monitoring (0 monitors all cgroups). */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} monitored_cgid SEC(".maps");

/* Optional per-cgroup cooldown in ms (0 uses OOMD_PSI_DEFAULT_COOLDOWN_MS). */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} cooldown_ms SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, OOMD_PSI_STAT_COUNT);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

/* Per-pressured-cgroup last trigger timestamp to prevent cross-cgroup starvation. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, __u64);
} cooldown_state SEC(".maps");

struct psi_wq_elem {
	struct bpf_wq wq;
	__u64 pending_cgid;
	__u64 pending;
	__u8 pending_is_root;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct psi_wq_elem);
} wq_map SEC(".maps");

static __always_inline void bump_stat(__u32 index)
{
	__u64 *counter = bpf_map_lookup_elem(&stats, &index);

	if (counter)
		__sync_fetch_and_add(counter, 1);
}

static __always_inline void set_stat(__u32 index, __u64 val)
{
	__u64 *slot = bpf_map_lookup_elem(&stats, &index);

	if (slot)
		*slot = val;
}

static __always_inline __u64 configured_threshold_pct(void)
{
	__u32 key = 0;
	__u64 *val = bpf_map_lookup_elem(&pressure_threshold_pct, &key);

	return val ? *val : 0;
}

static __always_inline __u64 configured_monitored_cgid(void)
{
	__u32 key = 0;
	__u64 *val = bpf_map_lookup_elem(&monitored_cgid, &key);

	return val ? *val : 0;
}

static __always_inline __u64 configured_cooldown_ns(void)
{
	__u32 key = 0;
	__u64 *ms = bpf_map_lookup_elem(&cooldown_ms, &key);
	__u64 interval = (ms && *ms) ? *ms : OOMD_PSI_DEFAULT_COOLDOWN_MS;

	if (interval > 60000)
		interval = 60000;
	return interval * OOMD_NSEC_PER_MSEC;
}

static __always_inline bool in_cooldown(__u64 cgid)
{
	__u64 *last_ns = bpf_map_lookup_elem(&cooldown_state, &cgid);
	__u64 last_ts, now;

	if (!last_ns)
		return false;

	last_ts = *(volatile __u64 *)last_ns;
	if (!last_ts)
		return false;

	now = bpf_ktime_get_ns();
	return now < last_ts || now - last_ts < configured_cooldown_ns();
}

static __always_inline void arm_cooldown(__u64 cgid)
{
	__u64 now_ns = bpf_ktime_get_ns();
	__u64 *last_ns = bpf_map_lookup_elem(&cooldown_state, &cgid);

	if (last_ns)
		*(volatile __u64 *)last_ns = now_ns;
	else
		bpf_map_update_elem(&cooldown_state, &cgid, &now_ns, BPF_ANY);
}

static int psi_oom_wq_cb(void *map, int *key, void *value)
{
	struct psi_wq_elem *elem = value;
	struct mem_cgroup *base_memcg = NULL;
	__u64 pressured_cgid;
	bool is_root;
	int ret;

	if (!configured_threshold_pct())
		goto out_clear;

	pressured_cgid = elem->pending_cgid;
	is_root = elem->pending_is_root;

	if (in_cooldown(pressured_cgid))
		goto out_clear;

	if (!is_root) {
		base_memcg = oomd_memcg_from_id(pressured_cgid);
		if (!base_memcg) {
			arm_cooldown(pressured_cgid);
			goto out_clear;
		}
	}

	bump_stat(OOMD_PSI_STAT_RECLAIM_RUNS);
	ret = bpf_out_of_memory(base_memcg, 0, 0);
	if (base_memcg)
		bpf_put_mem_cgroup(base_memcg);
	if (ret != -EBUSY)
		arm_cooldown(pressured_cgid);

	if (ret > 0) {
		set_stat(OOMD_PSI_STAT_LAST_PRESSURED_CGROUP, pressured_cgid);
		bump_stat(OOMD_PSI_STAT_OOM_DECLARED);
	}

out_clear:
	__sync_lock_test_and_set(&elem->pending, 0);
	return 0;
}

SEC("tp_btf/psi_avgs_work_tp")
int BPF_PROG(oomd_psi_avgs, struct psi_group *group)
{
	struct page_counter *pc = NULL;
	__u64 threshold = configured_threshold_pct();
	__u32 long_sz = bpf_core_field_size(pc->max);
	__u64 scope, cgid, avg10 = 0;
	__u32 state, avg_off, key = 0;
	bool is_root = false;
	struct psi_wq_elem *elem;
	int err;

	if (!threshold || (long_sz != 4 && long_sz != 8))
		return 0;

	if (bpf_core_field_exists(((struct psi_group___2d *)group)->avg))
		avg_off = bpf_core_field_offset(((struct psi_group___2d *)group)->avg);
	else if (bpf_core_field_exists(group->avg))
		avg_off = bpf_core_field_offset(group->avg);
	else
		return 0;

	cgid = BPF_CORE_READ(group, cgroup_id);
	if (!cgid) {
		struct mem_cgroup *root = bpf_get_root_mem_cgroup();

		if (!root)
			return 0;
		cgid = oomd_cgroup_id(BPF_CORE_READ(root, css.cgroup));
		bpf_put_mem_cgroup(root);
		if (!cgid)
			return 0;
		is_root = true;
	}
	scope = configured_monitored_cgid();
	if (scope && cgid != scope)
		return 0;

	state = bpf_core_enum_value(enum psi_states, PSI_MEM_FULL);
	if (long_sz == 4) {
		__u32 avg32 = 0;

		if (bpf_probe_read_kernel(&avg32, sizeof(avg32),
					  (const char *)group + avg_off +
					  (state * 3) * sizeof(avg32)))
			return 0;
		avg10 = avg32;
	} else {
		if (bpf_probe_read_kernel(&avg10, sizeof(avg10),
					  (const char *)group + avg_off +
					  (state * 3) * sizeof(avg10)))
			return 0;
	}
	if ((avg10 >> PSI_FSHIFT) < threshold)
		return 0;

	bump_stat(OOMD_PSI_STAT_PRESSURE_EVENTS);

	elem = bpf_map_lookup_elem(&wq_map, &key);
	if (!elem)
		return 0;

	if (in_cooldown(cgid))
		return 0;

	if (!__sync_bool_compare_and_swap(&elem->pending, 0, 1))
		return 0;

	elem->pending_cgid = cgid;
	elem->pending_is_root = is_root;
	err = bpf_wq_init(&elem->wq, &wq_map, 0);
	if (err && err != -EBUSY) {
		__sync_lock_test_and_set(&elem->pending, 0);
		return 0;
	}
	err = bpf_wq_set_callback(&elem->wq, psi_oom_wq_cb, 0);
	if (err) {
		__sync_lock_test_and_set(&elem->pending, 0);
		return 0;
	}
	if (bpf_wq_start(&elem->wq, 0))
		__sync_lock_test_and_set(&elem->pending, 0);

	return 0;
}
