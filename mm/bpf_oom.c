// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * BPF-driven OOM killer customization
 *
 * Author: Roman Gushchin <roman.gushchin@linux.dev>
 */

#include <linux/bpf-cgroup.h>
#include <linux/bpf.h>
#include <linux/bpf_oom.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/cgroup.h>
#include <linux/lockdep.h>
#include <linux/memcontrol.h>
#include <linux/oom.h>
#include <linux/uaccess.h>

static int bpf_ops_handle_oom(struct bpf_oom_ops *bpf_oom_ops,
			      struct cgroup *cgrp,
			      struct oom_control *oc)
{
	int ret;

	oc->bpf_handler_name = &bpf_oom_ops->name[0];
	pagefault_disable();
	ret = bpf_oom_ops->handle_out_of_memory(oc, cgrp);
	pagefault_enable();
	oc->bpf_handler_name = NULL;

	return ret;
}

static struct cgroup *bpf_oom_cgroup(struct mem_cgroup *memcg)
{
	if (!memcg || mem_cgroup_is_root(memcg))
		return &cgrp_dfl_root.cgrp;

	if (cgroup_subsys_on_dfl(memory_cgrp_subsys) && !mem_cgroup_disabled()) {
		struct cgroup *cgrp = READ_ONCE(memcg->css.cgroup);

		if (cgrp->root == &cgrp_dfl_root)
			return cgrp;
	}

	/*
	 * Fall back to the cgroup v2 root when memory cgroups are disabled or
	 * mounted on cgroup v1 (cgroup BPF only attaches to the v2 hierarchy).
	 */
	return &cgrp_dfl_root.cgrp;
}

/**
 * bpf_handle_oom() - Invoke attached cgroup BPF OOM policies
 * @oc: OOM control structure describing the OOM event
 *
 * Return: true if a BPF policy handled the OOM, false to fall back to the
 * in-kernel OOM handler.
 */
bool bpf_handle_oom(struct oom_control *oc)
{
	const struct bpf_prog_array_item *item;
	struct bpf_oom_ops *bpf_oom_ops;
	struct cgroup *cgrp;
	int ret = 0;

	lockdep_assert_held(&oom_lock);

	if (!cgroup_bpf_enabled(CGROUP_OOM_OPS))
		return false;

	cgrp = bpf_oom_cgroup(oc->memcg);

	bpf_cgroup_struct_ops_lock_sleepable();
	while (cgrp && !(READ_ONCE(cgrp->self.flags) & CSS_ONLINE))
		cgrp = cgroup_parent(cgrp);
	if (!cgrp)
		goto out_unlock;

	bpf_cgroup_struct_ops_foreach(bpf_oom_ops, item, cgrp, CGROUP_OOM_OPS) {
		ret = bpf_ops_handle_oom(bpf_oom_ops, item->cgroup, oc);
		if (ret > 0)
			break;
	}

out_unlock:
	bpf_cgroup_struct_ops_unlock_sleepable();

	return ret > 0;
}

static int __handle_out_of_memory(struct oom_control *oc,
				  struct cgroup *cgrp)
{
	return 0;
}

static struct bpf_oom_ops __bpf_oom_ops = {
	.handle_out_of_memory = __handle_out_of_memory,
};

static const struct bpf_func_proto *
bpf_oom_func_proto(enum bpf_func_id func_id, const struct bpf_prog *prog)
{
	switch (func_id) {
	case BPF_FUNC_copy_from_user:
	case BPF_FUNC_copy_from_user_task:
	case BPF_FUNC_get_task_stack:
		return NULL;
	default:
		return bpf_base_func_proto(func_id, prog);
	}
}

static bool bpf_oom_ops_is_valid_access(int off, int size,
					enum bpf_access_type type,
					const struct bpf_prog *prog,
					struct bpf_insn_access_aux *info)
{
	return bpf_tracing_btf_ctx_access(off, size, type, prog, info);
}

/*
 * Sleepable kfuncs audited to be safe while holding oom_lock. All other
 * KF_SLEEPABLE kfuncs (such as bpf_copy_from_user_* which take mmap_lock
 * and fault pages via GUP, or kfuncs that perform blocking allocations or
 * acquire locks that can invert with oom_lock) are rejected.
 */
BTF_SET_START(bpf_oom_sleepable_kfuncs)
BTF_ID(func, bpf_mem_cgroup_flush_stats)
BTF_ID(func, bpf_oom_kill_process)
BTF_ID(func, bpf_mem_cgroup_raise_max)
BTF_SET_END(bpf_oom_sleepable_kfuncs)

static bool bpf_oom_is_kfunc_allowed(const struct bpf_prog *prog,
				     const struct btf *btf, u32 kfunc_id,
				     u32 kfunc_flags)
{
	if (!(kfunc_flags & KF_SLEEPABLE))
		return true;

	if (btf_is_module(btf))
		return false;

	return btf_id_set_contains(&bpf_oom_sleepable_kfuncs, kfunc_id);
}

static const struct bpf_verifier_ops bpf_oom_verifier_ops = {
	.get_func_proto = bpf_oom_func_proto,
	.is_valid_access = bpf_oom_ops_is_valid_access,
	.is_kfunc_allowed = bpf_oom_is_kfunc_allowed,
};

static int bpf_oom_ops_check_member(const struct btf_type *t,
				    const struct btf_member *member,
				    const struct bpf_prog *prog)
{
	return 0;
}

static int bpf_oom_ops_init_member(const struct btf_type *t,
				   const struct btf_member *member,
				   void *kdata, const void *udata)
{
	const struct bpf_oom_ops *uops = udata;
	struct bpf_oom_ops *ops = kdata;
	u32 moff = __btf_member_bit_offset(t, member) / 8;

	switch (moff) {
	case offsetof(struct bpf_oom_ops, name):
		if (uops->name[0]) {
			if (bpf_obj_name_cpy(ops->name, uops->name,
					     sizeof(ops->name)) <= 0)
				return -EINVAL;
		} else {
			strscpy_pad(ops->name, "bpf_defined_policy",
				    sizeof(ops->name));
		}
		return 1;
	}
	return 0;
}

static int bpf_oom_ops_validate(void *kdata)
{
	struct bpf_oom_ops *ops = kdata;

	if (!ops->handle_out_of_memory)
		return -EINVAL;

	return 0;
}

static int bpf_oom_ops_init(struct btf *btf)
{
	return 0;
}

static struct bpf_struct_ops bpf_oom_bpf_ops = {
	.verifier_ops = &bpf_oom_verifier_ops,
	.check_member = bpf_oom_ops_check_member,
	.init_member = bpf_oom_ops_init_member,
	.validate = bpf_oom_ops_validate,
	.init = bpf_oom_ops_init,
	.name = "bpf_oom_ops",
	.cgroup_atype = CGROUP_OOM_OPS,
	.owner = THIS_MODULE,
	.cfi_stubs = &__bpf_oom_ops,
	.free_after_mult_rcu_gp = true,
};

static int __init bpf_oom_struct_ops_init(void)
{
	return register_bpf_struct_ops(&bpf_oom_bpf_ops, bpf_oom_ops);
}
late_initcall(bpf_oom_struct_ops_init);
