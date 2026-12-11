// SPDX-License-Identifier: GPL-2.0-or-later

#include <linux/bpf.h>
#include <linux/bpf_mprog.h>
#include <linux/filter.h>
#include <linux/netdevice.h>
#include <linux/rtnetlink.h>
#include <net/net_namespace.h>

#include "xdp_mprog.h"

struct xdp_mprog_snapshot {
	struct bpf_prog *progs[BPF_MPROG_MAX];
	struct bpf_prog *image;
	u32 count;
	u32 end;
};

struct xdp_mprog {
	struct xdp_mprog_snapshot snapshots[2];
	const struct xdp_mprog_snapshot __rcu *active;
	struct bpf_mprog_bundle bundle;
	struct bpf_mprog_entry *entry;
	struct bpf_prog *wrapper;
};

static const struct xdp_mprog_snapshot xdp_mprog_empty = {
	.end = XDP_PASS,
};

static unsigned int xdp_mprog_offset(void)
{
	return ALIGN(bpf_prog_size(0), __alignof__(struct xdp_mprog));
}

static const struct xdp_mprog *
xdp_mprog_from_insns(const struct bpf_insn *insns)
{
	const struct bpf_prog *wrapper;

	wrapper = container_of(insns, struct bpf_prog, insnsi[0]);
	return (const void *)wrapper + xdp_mprog_offset();
}

static unsigned int xdp_mprog_run(const void *ctx, const struct bpf_insn *insns)
{
	const struct xdp_mprog *chain = xdp_mprog_from_insns(insns);
	const struct xdp_mprog_snapshot *snapshot;
	u32 act, i;

	snapshot = rcu_dereference_check(chain->active,
					 rcu_read_lock_bh_held());
	if (snapshot->image && !static_branch_unlikely(&bpf_stats_enabled_key))
		return __bpf_prog_run(snapshot->image, ctx,
				      BPF_DISPATCHER_FUNC(xdp));
	for (i = 0; i < snapshot->count; i++) {
		act = __bpf_prog_run(snapshot->progs[i], ctx,
				     BPF_DISPATCHER_FUNC(xdp));
		if (act != XDP_NEXT)
			return act;
		xdp_clear_redirect();
	}
	return snapshot->end;
}

struct bpf_prog *xdp_mprog_wrapper(const struct xdp_mprog *chain)
{
	return chain->wrapper;
}

static struct xdp_mprog *xdp_mprog_alloc(void)
{
	unsigned int size = xdp_mprog_offset() + sizeof(struct xdp_mprog);
	struct bpf_prog *wrapper;
	struct xdp_mprog *chain;

	/* A driver can hold the wrapper after unregister. Its last program
	 * reference also keeps the chain alive
	 */
	wrapper = bpf_prog_alloc_no_stats(size, 0);
	if (!wrapper)
		return NULL;
	chain = (void *)wrapper + xdp_mprog_offset();
	atomic64_set(&wrapper->aux->refcnt, 1);
	wrapper->type = BPF_PROG_TYPE_XDP;
	wrapper->bpf_func = xdp_mprog_run;

	bpf_mprog_bundle_init(&chain->bundle);
	chain->entry = &chain->bundle.a;
	chain->wrapper = wrapper;
	RCU_INIT_POINTER(chain->active, &xdp_mprog_empty);
	return chain;
}

static struct xdp_mprog_snapshot *
xdp_mprog_snapshot_build(struct xdp_mprog *chain, struct bpf_mprog_entry *entry,
			 struct bpf_prog *legacy)
{
	const struct xdp_mprog_snapshot *old = rtnl_dereference(chain->active);
	struct bpf_mprog_jit_opts opts = {
		.on_next = xdp_clear_redirect,
		.next = XDP_NEXT,
	};
	struct xdp_mprog_snapshot *next;
	const struct bpf_mprog_fp *fp;
	struct bpf_prog *prog;

	next = &chain->snapshots[old == &chain->snapshots[0]];
	next->count = 0;
	bpf_mprog_foreach_prog(entry, fp, prog)
		next->progs[next->count++] = prog;
	if (legacy)
		next->progs[next->count++] = legacy;
	/* Preserve legacy verdicts, including an invalid return value that
	 * happens to equal XDP_NEXT
	 */
	next->end = legacy ? XDP_NEXT : XDP_PASS;
	opts.end = next->end;
	next->image = bpf_mprog_compile(next->progs, next->count, &opts);
	return next;
}

static void xdp_mprog_publish(struct xdp_mprog *chain,
			      const struct xdp_mprog_snapshot *next)
{
	const struct xdp_mprog_snapshot *old;

	old = rcu_replace_pointer_rtnl(chain->active, next);
	if (old != &xdp_mprog_empty)
		synchronize_net();
	bpf_prog_change_xdp(old->image, next->image);
	if (old->image)
		bpf_mprog_image_free(old->image);
}

static int xdp_mprog_install(struct net_device *dev, enum bpf_xdp_mode mode,
			     struct xdp_mprog *chain,
			     const struct xdp_mprog_snapshot *next,
			     struct netlink_ext_ack *extack)
{
	u32 flags = mode == XDP_MODE_SKB ? XDP_FLAGS_SKB_MODE :
					   XDP_FLAGS_DRV_MODE;
	int err;

	chain->wrapper->aux->xdp_has_frags = mode == XDP_MODE_DRV &&
					    next->progs[0]->aux->xdp_has_frags;
	/* RX can enter the wrapper before XDP_SETUP_PROG returns */
	rcu_assign_pointer(chain->active, next);
	err = dev_xdp_install(dev, mode, dev_xdp_bpf_op(dev, mode), extack,
			      flags, chain->wrapper);
	if (err) {
		xdp_mprog_publish(chain, &xdp_mprog_empty);
		return err;
	}
	bpf_prog_change_xdp(NULL, next->image);
	dev->xdp_state[mode].mprog = chain;
	return 0;
}

static void xdp_mprog_free(struct net_device *dev, enum bpf_xdp_mode mode,
			   struct xdp_mprog *chain)
{
	xdp_mprog_publish(chain, &xdp_mprog_empty);
	dev->xdp_state[mode].mprog = NULL;
	bpf_prog_put(chain->wrapper);
}

static int xdp_mprog_uninstall(struct net_device *dev, enum bpf_xdp_mode mode,
			       struct netlink_ext_ack *extack)
{
	int err;

	err = dev_xdp_install(dev, mode, dev_xdp_bpf_op(dev, mode), extack, 0,
			      NULL);
	if (err)
		netdev_warn(dev, "Failed to remove XDP multi wrapper: %d\n",
			    err);
	return err;
}

static void xdp_mprog_remove(struct net_device *dev, enum bpf_xdp_mode mode,
			     struct xdp_mprog *chain)
{
	if (xdp_mprog_uninstall(dev, mode, NULL)) {
		xdp_mprog_publish(chain, &xdp_mprog_empty);
		return;
	}
	xdp_mprog_free(dev, mode, chain);
}

static int xdp_mprog_validate(struct net_device *dev, enum bpf_xdp_mode mode,
			      struct bpf_prog *prog,
			      struct netlink_ext_ack *extack)
{
	struct xdp_mprog *chain = dev_xdp_mprog(dev, mode);
	struct bpf_prog *peer;
	int err;

	err = dev_xdp_validate(dev, mode, extack, prog);
	if (err)
		return err;

	/* The installed wrapper fixes the driver's fragment capability even
	 * when replacing the only member
	 */
	peer = chain ? chain->wrapper : dev_xdp_prog(dev, mode);
	if (mode == XDP_MODE_DRV && peer &&
	    peer->aux->xdp_has_frags != prog->aux->xdp_has_frags) {
		NL_SET_ERR_MSG(extack,
			       "Native XDP chain requires matching fragment support");
		return -EINVAL;
	}
	return 0;
}

int xdp_mprog_attach_link(struct net_device *dev, struct bpf_xdp_link *link,
			  const union bpf_attr *attr,
			  struct netlink_ext_ack *extack)
{
	enum bpf_xdp_mode mode = dev_xdp_mode(dev, link->flags);
	struct bpf_prog *prog = link->link.prog;
	u32 flags = attr->link_create.flags;
	struct xdp_mprog_snapshot *next;
	struct bpf_mprog_entry *entry;
	struct bpf_prog *legacy;
	struct xdp_mprog *chain;
	bool new_chain;
	int err;

	if (link->flags != XDP_FLAGS_SKB_MODE &&
	    link->flags != XDP_FLAGS_DRV_MODE) {
		NL_SET_ERR_MSG(extack,
			       "XDP multi links require SKB or native mode");
		return -EINVAL;
	}
	if (!ns_capable(dev_net(dev)->user_ns, CAP_NET_ADMIN))
		return -EPERM;
	if (!dev_xdp_bpf_op(dev, mode)) {
		NL_SET_ERR_MSG(extack,
			       "Underlying driver does not support XDP in native mode");
		return -EOPNOTSUPP;
	}
	if (flags & ~(BPF_F_BEFORE | BPF_F_AFTER | BPF_F_ID | BPF_F_LINK)) {
		NL_SET_ERR_MSG(extack, "Invalid flags for XDP multi link");
		return -EINVAL;
	}

	legacy = dev_xdp_prog(dev, mode);
	if (prog == legacy) {
		NL_SET_ERR_MSG(extack,
			       "Program is already attached as the legacy XDP program");
		return -EEXIST;
	}
	err = xdp_mprog_validate(dev, mode, prog, extack);
	if (err)
		return err;
	err = dev_xdp_check_upper(dev, extack);
	if (err)
		return err;

	chain = dev_xdp_mprog(dev, mode);
	new_chain = !chain;
	if (new_chain) {
		chain = xdp_mprog_alloc();
		if (!chain)
			return -ENOMEM;
	}

	err = bpf_mprog_attach(chain->entry, &entry, prog, &link->link, NULL,
			       flags, attr->link_create.xdp.relative_fd,
			       attr->link_create.xdp.expected_revision);
	if (err)
		goto out_free;

	next = xdp_mprog_snapshot_build(chain, entry, legacy);
	if (new_chain) {
		err = xdp_mprog_install(dev, mode, chain, next, extack);
		if (err)
			goto out_free;
	} else {
		xdp_mprog_publish(chain, next);
	}
	chain->entry = entry;
	bpf_mprog_commit(entry);
	return 0;

out_free:
	if (new_chain)
		bpf_prog_put(chain->wrapper);
	return err;
}

void xdp_mprog_detach_link(struct net_device *dev, struct bpf_xdp_link *link)
{
	enum bpf_xdp_mode mode = dev_xdp_mode(dev, link->flags);
	struct xdp_mprog *chain = dev_xdp_mprog(dev, mode);
	struct xdp_mprog_snapshot *next;
	struct bpf_mprog_entry *entry;
	struct bpf_prog *legacy;
	bool empty;

	if (WARN_ON_ONCE(!chain) ||
	    WARN_ON_ONCE(bpf_mprog_detach(chain->entry, &entry, link->link.prog,
					  &link->link, 0, 0, 0)))
		return;

	legacy = dev_xdp_prog(dev, mode);
	empty = !bpf_mprog_total(entry) && !legacy;
	if (!empty) {
		next = xdp_mprog_snapshot_build(chain, entry, legacy);
		xdp_mprog_publish(chain, next);
	}
	chain->entry = entry;
	bpf_mprog_commit(entry);
	if (empty)
		xdp_mprog_remove(dev, mode, chain);
}

int xdp_mprog_update_link(struct net_device *dev, struct bpf_xdp_link *link,
			  struct bpf_prog *prog)
{
	enum bpf_xdp_mode mode = dev_xdp_mode(dev, link->flags);
	struct xdp_mprog *chain = dev_xdp_mprog(dev, mode);
	struct xdp_mprog_snapshot *next;
	struct bpf_mprog_entry *entry;
	struct bpf_prog *legacy;
	int err;

	legacy = dev_xdp_prog(dev, mode);
	if (prog == legacy)
		return -EEXIST;
	err = xdp_mprog_validate(dev, mode, prog, NULL);
	if (err)
		return err;

	err = bpf_mprog_attach(chain->entry, &entry, prog, &link->link,
			       link->link.prog, BPF_F_REPLACE, 0, 0);
	if (err)
		return err;
	next = xdp_mprog_snapshot_build(chain, entry, legacy);
	xdp_mprog_publish(chain, next);
	chain->entry = entry;
	bpf_mprog_commit(entry);
	return 0;
}

int xdp_mprog_set_legacy(struct net_device *dev, enum bpf_xdp_mode mode,
			 struct bpf_prog *prog, struct netlink_ext_ack *extack)
{
	struct xdp_mprog *chain = dev_xdp_mprog(dev, mode);
	int err;

	if (prog) {
		if (bpf_mprog_exists(chain->entry, prog)) {
			NL_SET_ERR_MSG(extack,
				       "Program is already attached as an XDP multi link");
			return -EEXIST;
		}
		err = xdp_mprog_validate(dev, mode, prog, extack);
		if (err)
			return err;
	} else if (!bpf_mprog_total(chain->entry)) {
		err = xdp_mprog_uninstall(dev, mode, extack);
		if (!err)
			xdp_mprog_free(dev, mode, chain);
		return err;
	}
	xdp_mprog_publish(chain,
			  xdp_mprog_snapshot_build(chain, chain->entry, prog));
	return 0;
}

void xdp_mprog_release_legacy(struct net_device *dev, enum bpf_xdp_mode mode)
{
	struct xdp_mprog *chain = dev_xdp_mprog(dev, mode);
	struct xdp_mprog_snapshot *next;

	if (!bpf_mprog_total(chain->entry)) {
		xdp_mprog_remove(dev, mode, chain);
		return;
	}
	next = xdp_mprog_snapshot_build(chain, chain->entry, NULL);
	xdp_mprog_publish(chain, next);
}

bool xdp_mprog_destroy(struct net_device *dev, enum bpf_xdp_mode mode)
{
	struct xdp_mprog *chain = dev_xdp_mprog(dev, mode);
	const struct bpf_mprog_fp *fp;
	struct bpf_xdp_link *link;
	struct bpf_mprog_cp *cp;
	struct bpf_tuple tuple;

	if (!chain)
		return false;

	bpf_mprog_foreach_tuple(chain->entry, fp, cp, tuple) {
		link = container_of(tuple.link, struct bpf_xdp_link, link);
		link->dev = NULL;
	}
	if (xdp_mprog_uninstall(dev, mode, NULL))
		bpf_prog_change_xdp(chain->wrapper, NULL);
	xdp_mprog_free(dev, mode, chain);
	return true;
}

static int xdp_mprog_query_legacy(const union bpf_attr *attr, u32 index,
				  struct net_device *dev,
				  enum bpf_xdp_mode mode)
{
	struct bpf_xdp_link *link = dev_xdp_link(dev, mode);

	return bpf_mprog_query_member(attr, index, dev_xdp_prog(dev, mode),
				      link ? &link->link : NULL,
				      BPF_XDP_LEGACY_PROG);
}

int bpf_xdp_prog_query(const union bpf_attr *attr,
		       union bpf_attr __user *uattr)
{
	struct net *net = current->nsproxy->net_ns;
	u32 i = 0, count = 0, max_count;
	const struct bpf_mprog_fp *fp;
	struct bpf_mprog_cp *cp;
	struct xdp_mprog *chain;
	struct net_device *dev;
	struct bpf_tuple tuple;
	enum bpf_xdp_mode mode;
	u64 revision = 1;
	int err = 0;

	if (attr->query.query_flags == XDP_FLAGS_SKB_MODE)
		mode = XDP_MODE_SKB;
	else if (attr->query.query_flags == XDP_FLAGS_DRV_MODE)
		mode = XDP_MODE_DRV;
	else
		return -EINVAL;
	if (attr->query.attach_flags)
		return -EINVAL;

	rtnl_lock();
	dev = __dev_get_by_index(net, attr->query.target_ifindex);
	if (!dev) {
		err = -ENODEV;
		goto out;
	}

	chain = dev_xdp_mprog(dev, mode);
	if (chain) {
		revision = bpf_mprog_revision(chain->entry);
		count = bpf_mprog_total(chain->entry);
	}
	if (dev_xdp_prog(dev, mode))
		count++;
	if (put_user(0, &uattr->query.attach_flags) ||
	    put_user(revision, &uattr->query.revision) ||
	    put_user(count, &uattr->query.count)) {
		err = -EFAULT;
		goto out;
	}
	max_count = attr->query.count;
	if (!max_count || !u64_to_user_ptr(attr->query.prog_ids) || !count)
		goto out;

	if (chain) {
		bpf_mprog_foreach_tuple(chain->entry, fp, cp, tuple) {
			if (i == max_count)
				break;
			err = bpf_mprog_query_member(attr, i++, tuple.prog,
						     tuple.link, 0);
			if (err)
				goto out;
		}
	}
	if (i < count && i < max_count)
		err = xdp_mprog_query_legacy(attr, i++, dev, mode);
	if (!err && i < count)
		err = -ENOSPC;
out:
	rtnl_unlock();
	return err;
}
