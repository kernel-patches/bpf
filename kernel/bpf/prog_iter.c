// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (c) 2020 Facebook */
#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/capability.h>
#include <linux/fs.h>
#include <linux/filter.h>
#include <linux/kernel.h>
#include <linux/btf_ids.h>

struct bpf_iter_seq_prog_info {
	u32 prog_id;
};

static void *bpf_prog_seq_start(struct seq_file *seq, loff_t *pos)
{
	struct bpf_iter_seq_prog_info *info = seq->private;
	struct bpf_prog *prog;

	prog = bpf_prog_get_curr_or_next(&info->prog_id);
	if (!prog)
		return NULL;

	if (*pos == 0)
		++*pos;
	return prog;
}

static void *bpf_prog_seq_next(struct seq_file *seq, void *v, loff_t *pos)
{
	struct bpf_iter_seq_prog_info *info = seq->private;

	++*pos;
	++info->prog_id;
	bpf_prog_put((struct bpf_prog *)v);
	return bpf_prog_get_curr_or_next(&info->prog_id);
}

struct bpf_iter__bpf_prog {
	__bpf_md_ptr(struct bpf_iter_meta *, meta);
	__bpf_md_ptr(struct bpf_prog *, prog);
};

DEFINE_BPF_ITER_FUNC(bpf_prog, struct bpf_iter_meta *meta, struct bpf_prog *prog)

static int __bpf_prog_seq_show(struct seq_file *seq, void *v, bool in_stop)
{
	struct bpf_iter__bpf_prog ctx;
	struct bpf_iter_meta meta;
	struct bpf_prog *prog;
	int ret = 0;

	ctx.meta = &meta;
	ctx.prog = v;
	meta.seq = seq;
	prog = bpf_iter_get_info(&meta, in_stop);
	if (prog)
		ret = bpf_iter_run_prog(prog, &ctx);

	return ret;
}

static int bpf_prog_seq_show(struct seq_file *seq, void *v)
{
	return __bpf_prog_seq_show(seq, v, false);
}

static void bpf_prog_seq_stop(struct seq_file *seq, void *v)
{
	if (!v)
		(void)__bpf_prog_seq_show(seq, v, true);
	else
		bpf_prog_put((struct bpf_prog *)v);
}

static const struct seq_operations bpf_prog_seq_ops = {
	.start	= bpf_prog_seq_start,
	.next	= bpf_prog_seq_next,
	.stop	= bpf_prog_seq_stop,
	.show	= bpf_prog_seq_show,
};

BTF_ID_LIST_SINGLE(btf_bpf_prog_id, struct, bpf_prog)

static const struct bpf_iter_seq_info bpf_prog_seq_info = {
	.seq_ops		= &bpf_prog_seq_ops,
	.init_seq_private	= NULL,
	.fini_seq_private	= NULL,
	.seq_priv_size		= sizeof(struct bpf_iter_seq_prog_info),
};

static struct bpf_iter_reg bpf_prog_reg_info = {
	.target			= "bpf_prog",
	.ctx_arg_info_size	= 1,
	.ctx_arg_info		= {
		{ offsetof(struct bpf_iter__bpf_prog, prog),
		  PTR_TO_BTF_ID_OR_NULL },
	},
	.seq_info		= &bpf_prog_seq_info,
};

struct bpf_iter_bpf_prog {
	__u64 __opaque[2];
} __aligned(8);

struct bpf_iter_bpf_prog_kern {
	struct bpf_prog *prog;
	u32 id;
	bool done;
} __aligned(8);

__bpf_kfunc_start_defs();

/**
 * bpf_iter_bpf_prog_new() - Initialize an iterator over all loaded BPF programs
 * @it: The new bpf_iter_bpf_prog to be created
 *
 * Programs are returned in ID order. Each one is held by a reference until
 * the next call or bpf_iter_bpf_prog_destroy(), so the caller can sleep,
 * for example in bpf_sys_bpf(), while it looks at one.
 *
 * Return: 0 on success, -EPERM if the caller lacks CAP_SYS_ADMIN or runs in
 * an async callback. On failure, the walk is empty.
 */
__bpf_kfunc int bpf_iter_bpf_prog_new(struct bpf_iter_bpf_prog *it)
{
	struct bpf_iter_bpf_prog_kern *kit = (void *)it;

	BUILD_BUG_ON(sizeof(*kit) > sizeof(*it));
	BUILD_BUG_ON(__alignof__(*kit) != __alignof__(*it));

	kit->prog = NULL;
	kit->id = 0;
	kit->done = bpf_in_async_cb() || !capable(CAP_SYS_ADMIN);
	return kit->done ? -EPERM : 0;
}

__bpf_kfunc struct bpf_prog *bpf_iter_bpf_prog_next(struct bpf_iter_bpf_prog *it)
{
	struct bpf_iter_bpf_prog_kern *kit = (void *)it;

	if (kit->prog) {
		bpf_prog_put(kit->prog);
		kit->prog = NULL;
	}
	if (kit->done)
		return NULL;

	kit->prog = bpf_prog_get_curr_or_next(&kit->id);
	if (!kit->prog) {
		kit->done = true;
		return NULL;
	}
	kit->id++;
	return kit->prog;
}

__bpf_kfunc void bpf_iter_bpf_prog_destroy(struct bpf_iter_bpf_prog *it)
{
	struct bpf_iter_bpf_prog_kern *kit = (void *)it;

	if (kit->prog)
		bpf_prog_put(kit->prog);
	kit->prog = NULL;
	kit->done = true;
}

__bpf_kfunc_end_defs();

/*
 * The IDR walk takes a BH-disabling spinlock, so these are for syscall
 * programs only, which run in process context. KF_SLEEPABLE keeps them out
 * of IRQ-, preempt- or BH-disabled regions and bpf_timer callbacks.
 * bpf_iter_bpf_prog_new() refuses all async callbacks, since current there
 * is not the task that scheduled them.
 */
BTF_KFUNCS_START(bpf_prog_iter_kfunc_ids)
BTF_ID_FLAGS(func, bpf_iter_bpf_prog_new, KF_ITER_NEW | KF_SLEEPABLE)
BTF_ID_FLAGS(func, bpf_iter_bpf_prog_next, KF_ITER_NEXT | KF_RET_NULL | KF_SLEEPABLE)
BTF_ID_FLAGS(func, bpf_iter_bpf_prog_destroy, KF_ITER_DESTROY | KF_SLEEPABLE)
BTF_KFUNCS_END(bpf_prog_iter_kfunc_ids)

static const struct btf_kfunc_id_set bpf_prog_iter_kfunc_set = {
	.owner	= THIS_MODULE,
	.set	= &bpf_prog_iter_kfunc_ids,
};

static int __init bpf_prog_iter_init(void)
{
	int err;

	bpf_prog_reg_info.ctx_arg_info[0].btf_id = *btf_bpf_prog_id;
	err = bpf_iter_reg_target(&bpf_prog_reg_info);
	return err ?: register_btf_kfunc_id_set(BPF_PROG_TYPE_SYSCALL,
						&bpf_prog_iter_kfunc_set);
}

late_initcall(bpf_prog_iter_init);
