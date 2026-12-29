// SPDX-License-Identifier: GPL-2.0-or-later

#include <linux/bpf.h>
#include <linux/bpf_mprog.h>
#include <linux/filter.h>
#include <linux/if_arp.h>
#include <linux/netdevice.h>
#include <linux/rtnetlink.h>
#include <net/net_namespace.h>

#include "xdp_mprog.h"

struct xdp_mprog {
	struct bpf_mprog_entry __rcu *entry;
	struct bpf_prog __rcu *legacy;
	struct bpf_mprog_bundle bundle;
	struct bpf_prog *wrapper;
};

static struct bpf_mprog_entry xdp_mprog_empty;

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
	const struct bpf_mprog_entry *entry;
	const struct bpf_mprog_fp *fp;
	const struct bpf_prog *prog;
	u32 act;

	entry = rcu_dereference_check(chain->entry, rcu_read_lock_bh_held());
	bpf_mprog_foreach_prog(entry, fp, prog) {
		act = __bpf_prog_run(prog, ctx, BPF_DISPATCHER_FUNC(xdp));
		if (act != XDP_NEXT)
			return act;
	}
	prog = rcu_dereference_check(chain->legacy, rcu_read_lock_bh_held());
	if (prog)
		return __bpf_prog_run(prog, ctx, BPF_DISPATCHER_FUNC(xdp));
	return XDP_PASS;
}

static struct bpf_prog_aux xdp_mprog_anchor_aux = {
	.refcnt = ATOMIC64_INIT(1),
};

static struct bpf_prog xdp_mprog_anchor = {
	.type = BPF_PROG_TYPE_XDP,
	.aux = &xdp_mprog_anchor_aux,
	.bpf_func = xdp_mprog_run,
};

struct bpf_prog *xdp_mprog_wrapper(const struct xdp_mprog *chain)
{
	return chain->wrapper;
}

struct bpf_prog *xdp_mprog_dispatcher_prog(struct bpf_prog *prog)
{
	if (prog && prog->bpf_func == xdp_mprog_run)
		return &xdp_mprog_anchor;
	return prog;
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
	RCU_INIT_POINTER(chain->entry, &chain->bundle.a);
	chain->wrapper = wrapper;
	return chain;
}

static void xdp_mprog_commit(struct xdp_mprog *chain,
			     struct bpf_mprog_entry *entry,
			     struct bpf_mprog_entry *entry_new)
{
	if (entry != entry_new)
		rcu_assign_pointer(chain->entry, entry_new);
	bpf_mprog_defer_sync(entry);
	bpf_mprog_commit(entry);
}

static void xdp_mprog_set_tail(struct net_device *dev, enum bpf_xdp_mode mode,
			       struct xdp_mprog *chain, struct bpf_prog *legacy)
{
	struct bpf_prog *old;

	if (legacy)
		bpf_prog_inc(legacy);
	old = rcu_replace_pointer_rtnl(chain->legacy, legacy);
	bpf_prog_change_xdp(old ? dev_xdp_prog(dev, mode) : NULL, legacy);
	if (old)
		bpf_prog_put(old);
}

static int xdp_mprog_install(struct net_device *dev, enum bpf_xdp_mode mode,
			     struct xdp_mprog *chain, struct bpf_prog *prog,
			     struct bpf_prog *legacy,
			     struct netlink_ext_ack *extack)
{
	u32 flags = dev_xdp_mode_flags(mode);
	int err;

	chain->wrapper->aux->xdp_has_frags = mode == XDP_MODE_DRV &&
					    prog->aux->xdp_has_frags;
	xdp_mprog_set_tail(dev, mode, chain, legacy);
	/* Some drivers publish the wrapper with WRITE_ONCE(). */
	smp_wmb();
	err = dev_xdp_setup(dev, mode, dev_xdp_bpf_op(dev, mode), extack,
			    flags, chain->wrapper);
	if (err)
		return err;
	dev->xdp_state[mode].mprog = chain;
	return 0;
}

static void xdp_mprog_free(struct net_device *dev, enum bpf_xdp_mode mode,
			   struct xdp_mprog *chain)
{
	struct bpf_mprog_entry *entry = rtnl_dereference(chain->entry);
	const struct bpf_mprog_fp *fp;
	struct bpf_prog *prog;

	if (rcu_access_pointer(chain->legacy)) {
		/* Packets in flight must not skip the legacy prog. */
		synchronize_net();
		xdp_mprog_set_tail(dev, mode, chain, NULL);
	}
	rcu_assign_pointer(chain->entry, &xdp_mprog_empty);
	bpf_mprog_foreach_prog(entry, fp, prog)
		bpf_prog_change_xdp(prog, NULL);
	dev->xdp_state[mode].mprog = NULL;
	bpf_prog_put(chain->wrapper);
}

static int xdp_mprog_uninstall(struct net_device *dev, enum bpf_xdp_mode mode,
			       struct netlink_ext_ack *extack)
{
	int err;

	err = dev_xdp_setup(dev, mode, dev_xdp_bpf_op(dev, mode), extack, 0,
			    NULL);
	if (err)
		netdev_warn(dev, "Failed to remove XDP multi wrapper: %d\n",
			    err);
	return err;
}

static void xdp_mprog_remove(struct net_device *dev, enum bpf_xdp_mode mode,
			     struct xdp_mprog *chain)
{
	if (xdp_mprog_uninstall(dev, mode, NULL))
		bpf_prog_change_xdp(chain->wrapper, NULL);
	xdp_mprog_set_tail(dev, mode, chain, NULL);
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
	 * when replacing the only member. Without a chain the first member
	 * must match the legacy program, which is reinstalled in the
	 * wrapper's place when the last member goes away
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
	struct bpf_mprog_entry *entry, *entry_new;
	struct bpf_prog *prog = link->link.prog;
	u32 flags = attr->link_create.flags;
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
	if (mode == XDP_MODE_SKB && dev->type != ARPHRD_ETHER &&
	    dev->type != ARPHRD_LOOPBACK) {
		NL_SET_ERR_MSG(extack,
			       "Generic XDP only supports Ethernet devices");
		return -EOPNOTSUPP;
	}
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

	entry = rtnl_dereference(chain->entry);
	err = bpf_mprog_attach(entry, &entry_new, prog, &link->link, NULL,
			       flags, attr->link_create.xdp.relative_fd,
			       attr->link_create.xdp.expected_revision);
	if (err)
		goto out_free;
	xdp_mprog_commit(chain, entry, entry_new);
	bpf_prog_change_xdp(NULL, prog);
	if (new_chain) {
		err = xdp_mprog_install(dev, mode, chain, prog, legacy, extack);
		if (err)
			goto out_free;
	}
	return 0;

out_free:
	if (new_chain)
		xdp_mprog_free(dev, mode, chain);
	return err;
}

static int xdp_mprog_reinstall(struct net_device *dev, enum bpf_xdp_mode mode,
			       struct xdp_mprog *chain, struct bpf_prog *prog,
			       struct netlink_ext_ack *extack)
{
	u32 flags = dev_xdp_mode_flags(mode);
	int err;

	err = dev_xdp_setup(dev, mode, dev_xdp_bpf_op(dev, mode), extack, flags,
			    prog);
	if (err)
		return err;
	xdp_mprog_free(dev, mode, chain);
	return 0;
}

void xdp_mprog_detach_link(struct net_device *dev, struct bpf_xdp_link *link)
{
	enum bpf_xdp_mode mode = dev_xdp_mode(dev, link->flags);
	struct xdp_mprog *chain = dev_xdp_mprog(dev, mode);
	struct bpf_mprog_entry *entry, *entry_new;
	struct bpf_prog *legacy;
	int err;

	if (WARN_ON_ONCE(!chain))
		return;
	entry = rtnl_dereference(chain->entry);
	if (WARN_ON_ONCE(bpf_mprog_detach(entry, &entry_new, link->link.prog,
					  &link->link, 0, 0, 0)))
		return;

	xdp_mprog_commit(chain, entry, entry_new);
	bpf_prog_change_xdp(link->link.prog, NULL);
	if (bpf_mprog_total(entry_new))
		return;
	legacy = dev_xdp_prog(dev, mode);
	if (!legacy) {
		xdp_mprog_remove(dev, mode, chain);
		return;
	}
	err = xdp_mprog_reinstall(dev, mode, chain, legacy, NULL);
	if (err)
		netdev_warn(dev,
			    "Failed to reinstall the legacy XDP program: %d\n",
			    err);
}

int xdp_mprog_update_link(struct net_device *dev, struct bpf_xdp_link *link,
			  struct bpf_prog *prog)
{
	enum bpf_xdp_mode mode = dev_xdp_mode(dev, link->flags);
	struct xdp_mprog *chain = dev_xdp_mprog(dev, mode);
	struct bpf_mprog_entry *entry, *entry_new;
	struct bpf_prog *legacy;
	int err;

	legacy = dev_xdp_prog(dev, mode);
	if (prog == legacy)
		return -EEXIST;
	err = xdp_mprog_validate(dev, mode, prog, NULL);
	if (err)
		return err;

	entry = rtnl_dereference(chain->entry);
	err = bpf_mprog_attach(entry, &entry_new, prog, &link->link,
			       link->link.prog, BPF_F_REPLACE, 0, 0);
	if (err)
		return err;
	xdp_mprog_commit(chain, entry, entry_new);
	bpf_prog_change_xdp(link->link.prog, prog);
	return 0;
}

int xdp_mprog_set_legacy(struct net_device *dev, enum bpf_xdp_mode mode,
			 struct bpf_prog *prog, struct netlink_ext_ack *extack)
{
	struct xdp_mprog *chain = dev_xdp_mprog(dev, mode);
	struct bpf_mprog_entry *entry;
	int err;

	entry = rtnl_dereference(chain->entry);
	if (!bpf_mprog_total(entry)) {
		if (prog)
			return xdp_mprog_reinstall(dev, mode, chain, prog,
						   extack);
		err = xdp_mprog_uninstall(dev, mode, extack);
		if (!err) {
			xdp_mprog_set_tail(dev, mode, chain, NULL);
			xdp_mprog_free(dev, mode, chain);
		}
		return err;
	}
	if (prog) {
		if (bpf_mprog_exists(entry, prog)) {
			NL_SET_ERR_MSG(extack,
				       "Program is already attached as an XDP multi link");
			return -EEXIST;
		}
		err = xdp_mprog_validate(dev, mode, prog, extack);
		if (err)
			return err;
		cond_synchronize_rcu_expedited(entry->parent->rcu_state);
	}
	xdp_mprog_set_tail(dev, mode, chain, prog);
	return 0;
}

void xdp_mprog_release_legacy(struct net_device *dev, enum bpf_xdp_mode mode)
{
	struct xdp_mprog *chain = dev_xdp_mprog(dev, mode);

	if (!bpf_mprog_total(rtnl_dereference(chain->entry))) {
		xdp_mprog_remove(dev, mode, chain);
		return;
	}
	xdp_mprog_set_tail(dev, mode, chain, NULL);
}

bool xdp_mprog_destroy(struct net_device *dev, enum bpf_xdp_mode mode)
{
	struct xdp_mprog *chain = dev_xdp_mprog(dev, mode);
	struct bpf_mprog_entry *entry;
	const struct bpf_mprog_fp *fp;
	struct bpf_xdp_link *link;
	struct bpf_mprog_cp *cp;
	struct bpf_tuple tuple;

	if (!chain)
		return false;

	entry = rtnl_dereference(chain->entry);
	bpf_mprog_foreach_tuple(entry, fp, cp, tuple) {
		link = container_of(tuple.link, struct bpf_xdp_link, link);
		link->dev = NULL;
	}
	xdp_mprog_remove(dev, mode, chain);
	return true;
}

int bpf_xdp_prog_query(const union bpf_attr *attr,
		       union bpf_attr __user *uattr)
{
	struct net *net = current->nsproxy->net_ns;
	struct bpf_mprog_entry *entry = NULL;
	struct xdp_mprog *chain;
	struct net_device *dev;
	int err = -ENODEV;

	rtnl_lock();
	dev = __dev_get_by_index(net, attr->query.target_ifindex);
	if (dev) {
		chain = dev_xdp_mprog(dev, XDP_MODE_DRV) ?:
			dev_xdp_mprog(dev, XDP_MODE_SKB);
		if (chain)
			entry = rtnl_dereference(chain->entry);
		err = bpf_mprog_query(attr, uattr, entry);
	}
	rtnl_unlock();
	return err;
}
