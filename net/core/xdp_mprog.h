/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef _NET_CORE_XDP_MPROG_H
#define _NET_CORE_XDP_MPROG_H

#include <linux/bpf.h>
#include <linux/netdevice.h>
#include <linux/rtnetlink.h>

#include "dev.h"

struct bpf_xdp_link {
	struct bpf_link link;
	struct net_device *dev; /* protected by rtnl_lock, no refcnt held */
	int flags;
};

static inline struct xdp_mprog *dev_xdp_mprog(struct net_device *dev,
					      enum bpf_xdp_mode mode)
{
	return dev->xdp_state[mode].mprog;
}

static inline bool bpf_xdp_link_is_multi(const struct bpf_link *link)
{
	return link->attach_type == BPF_XDP_INGRESS;
}

#ifdef CONFIG_BPF_SYSCALL
struct bpf_prog *xdp_mprog_wrapper(const struct xdp_mprog *chain);
struct bpf_prog *xdp_mprog_dispatcher_prog(struct bpf_prog *prog);
int xdp_mprog_attach_link(struct net_device *dev, struct bpf_xdp_link *link,
			  const union bpf_attr *attr,
			  struct netlink_ext_ack *extack);
void xdp_mprog_detach_link(struct net_device *dev, struct bpf_xdp_link *link);
int xdp_mprog_update_link(struct net_device *dev, struct bpf_xdp_link *link,
			  struct bpf_prog *prog);
void xdp_mprog_destroy(struct net_device *dev, enum bpf_xdp_mode mode);
#else
static inline struct bpf_prog *xdp_mprog_wrapper(const struct xdp_mprog *chain)
{
	return NULL;
}

static inline struct bpf_prog *xdp_mprog_dispatcher_prog(struct bpf_prog *prog)
{
	return prog;
}

static inline int xdp_mprog_attach_link(struct net_device *dev,
					struct bpf_xdp_link *link,
					const union bpf_attr *attr,
					struct netlink_ext_ack *extack)
{
	return -EOPNOTSUPP;
}

static inline void xdp_mprog_detach_link(struct net_device *dev,
					 struct bpf_xdp_link *link)
{
}

static inline int xdp_mprog_update_link(struct net_device *dev,
					struct bpf_xdp_link *link,
					struct bpf_prog *prog)
{
	return -EOPNOTSUPP;
}

static inline void xdp_mprog_destroy(struct net_device *dev,
				     enum bpf_xdp_mode mode)
{
}
#endif

#endif
