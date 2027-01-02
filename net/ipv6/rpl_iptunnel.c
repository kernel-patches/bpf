// SPDX-License-Identifier: GPL-2.0-only
/*
 * Authors:
 * (C) 2020 Alexander Aring <alex.aring@gmail.com>
 */

#include <linux/rpl_iptunnel.h>

#include <net/dst_cache.h>
#include <net/ip6_route.h>
#include <net/lwtunnel.h>
#include <net/ipv6.h>
#include <net/rpl.h>

struct rpl_iptunnel_encap {
	DECLARE_FLEX_ARRAY(struct ipv6_rpl_sr_hdr, srh);
};

struct rpl_flow_key {
	struct in6_addr saddr;
	__be32 flowlabel;
	__u32 mark;
	int iif;
};

struct rpl_dst_cache {
	struct dst_cache dst;
	struct rpl_flow_key __percpu *flow;
};

struct rpl_lwt {
	struct rpl_dst_cache cache_input;
	struct rpl_dst_cache cache_output;
	struct rpl_iptunnel_encap tuninfo;
};

static inline struct rpl_lwt *rpl_lwt_lwtunnel(struct lwtunnel_state *lwt)
{
	return (struct rpl_lwt *)lwt->data;
}

static inline struct rpl_iptunnel_encap *
rpl_encap_lwtunnel(struct lwtunnel_state *lwt)
{
	return &rpl_lwt_lwtunnel(lwt)->tuninfo;
}

static int rpl_cache_init(struct rpl_dst_cache *rc, gfp_t gfp)
{
	int err;

	rc->flow = alloc_percpu_gfp(struct rpl_flow_key, gfp | __GFP_ZERO);
	if (!rc->flow)
		return -ENOMEM;

	err = dst_cache_init(&rc->dst, gfp);
	if (err) {
		free_percpu(rc->flow);
		rc->flow = NULL;
		return err;
	}

	return 0;
}

static void rpl_cache_destroy(struct rpl_dst_cache *rc)
{
	dst_cache_destroy(&rc->dst);
	free_percpu(rc->flow);
}

static void rpl_init_flow_key(struct rpl_flow_key *key,
			      const struct sk_buff *skb, int iif)
{
	const struct ipv6hdr *hdr = ipv6_hdr(skb);

	key->saddr = hdr->saddr;
	key->flowlabel = ip6_flowinfo(hdr);
	key->mark = skb->mark;
	key->iif = iif;
}

static bool rpl_flow_key_equal(const struct rpl_flow_key *a,
			       const struct rpl_flow_key *b)
{
	return a->iif == b->iif &&
	       a->mark == b->mark &&
	       a->flowlabel == b->flowlabel &&
	       ipv6_addr_equal(&a->saddr, &b->saddr);
}

static struct dst_entry *rpl_cache_get(struct rpl_dst_cache *rc,
				       const struct rpl_flow_key *key)
{
	struct dst_entry *dst = NULL;

	local_bh_disable();
	if (rpl_flow_key_equal(this_cpu_ptr(rc->flow), key))
		dst = dst_cache_get(&rc->dst);
	local_bh_enable();

	return dst;
}

static void rpl_cache_set(struct rpl_dst_cache *rc, struct dst_entry *dst,
			  const struct rpl_flow_key *key)
{
	local_bh_disable();
	*this_cpu_ptr(rc->flow) = *key;
	dst_cache_set_ip6(&rc->dst, dst, &key->saddr);
	local_bh_enable();
}

static bool rpl_can_use_cache(const struct net *net,
			      const struct rpl_lwt *rlwt, bool is_input)
{
	if (fib6_has_custom_rules(net) || fib6_routes_require_src(net))
		return false;

	if (is_input && rt6_need_strict(&rlwt->tuninfo.srh->rpl_segaddr[0]))
		return false;

	return true;
}

static bool rpl_dst_is_cacheable(const struct lwtunnel_state *lwtst,
				 const struct dst_entry *dst)
{
	const struct rt6_info *rt = dst_rt6_info(dst);
	const struct fib6_info *from;
	bool multipath = false;

	if (dst->error || lwtst == dst->lwtstate)
		return false;

	if (rt->rt6i_flags & RTF_CACHE)
		return false;

	rcu_read_lock();
	from = rcu_dereference(rt->from);
	if (from && (from->fib6_nsiblings ||
		     (from->nh && nexthop_is_multipath(from->nh))))
		multipath = true;
	rcu_read_unlock();

	return !multipath;
}

static const struct nla_policy rpl_iptunnel_policy[RPL_IPTUNNEL_MAX + 1] = {
	[RPL_IPTUNNEL_SRH]	= { .type = NLA_BINARY },
};

static bool rpl_validate_srh(struct net *net, struct ipv6_rpl_sr_hdr *srh,
			     size_t seglen)
{
	int err;

	if ((srh->hdrlen << 3) != seglen)
		return false;

	/* check at least one segment and seglen fit with segments_left */
	if (!srh->segments_left ||
	    (srh->segments_left * sizeof(struct in6_addr)) != seglen)
		return false;

	if (srh->cmpri || srh->cmpre)
		return false;

	err = ipv6_chk_rpl_srh_loop(net, srh->rpl_segaddr,
				    srh->segments_left);
	if (err)
		return false;

	if (ipv6_addr_type(&srh->rpl_segaddr[srh->segments_left - 1]) &
	    IPV6_ADDR_MULTICAST)
		return false;

	return true;
}

static int rpl_build_state(struct net *net, struct nlattr *nla,
			   unsigned int family, const void *cfg,
			   struct lwtunnel_state **ts,
			   struct netlink_ext_ack *extack)
{
	struct nlattr *tb[RPL_IPTUNNEL_MAX + 1];
	struct lwtunnel_state *newts;
	struct ipv6_rpl_sr_hdr *srh;
	struct rpl_lwt *rlwt;
	int err, srh_len;

	if (family != AF_INET6)
		return -EINVAL;

	err = nla_parse_nested(tb, RPL_IPTUNNEL_MAX, nla,
			       rpl_iptunnel_policy, extack);
	if (err < 0)
		return err;

	if (!tb[RPL_IPTUNNEL_SRH])
		return -EINVAL;

	srh = nla_data(tb[RPL_IPTUNNEL_SRH]);
	srh_len = nla_len(tb[RPL_IPTUNNEL_SRH]);

	if (srh_len < sizeof(*srh))
		return -EINVAL;

	/* verify that SRH is consistent */
	if (!rpl_validate_srh(net, srh, srh_len - sizeof(*srh)))
		return -EINVAL;

	newts = lwtunnel_state_alloc(srh_len + sizeof(*rlwt));
	if (!newts)
		return -ENOMEM;

	rlwt = rpl_lwt_lwtunnel(newts);

	err = rpl_cache_init(&rlwt->cache_input, GFP_KERNEL);
	if (err)
		goto err_free_newts;

	err = rpl_cache_init(&rlwt->cache_output, GFP_KERNEL);
	if (err)
		goto err_destroy_input;

	memcpy(&rlwt->tuninfo.srh, srh, srh_len);

	newts->type = LWTUNNEL_ENCAP_RPL;
	newts->flags |= LWTUNNEL_STATE_INPUT_REDIRECT;
	newts->flags |= LWTUNNEL_STATE_OUTPUT_REDIRECT;

	*ts = newts;

	return 0;

err_destroy_input:
	rpl_cache_destroy(&rlwt->cache_input);
err_free_newts:
	kfree(newts);
	return err;
}

static void rpl_destroy_state(struct lwtunnel_state *lwt)
{
	struct rpl_lwt *rlwt = rpl_lwt_lwtunnel(lwt);

	rpl_cache_destroy(&rlwt->cache_input);
	rpl_cache_destroy(&rlwt->cache_output);
}

static int rpl_do_srh_inline(struct sk_buff *skb, const struct rpl_lwt *rlwt,
			     const struct ipv6_rpl_sr_hdr *srh,
			     struct dst_entry *cache_dst)
{
	struct ipv6_rpl_sr_hdr *isrh, *csrh;
	struct ipv6hdr oldhdr;
	struct ipv6hdr *hdr;
	unsigned char *buf;
	size_t hdrlen;
	int err;

	memcpy(&oldhdr, ipv6_hdr(skb), sizeof(oldhdr));

	buf = kcalloc(struct_size(srh, segments.addr, srh->segments_left), 2, GFP_ATOMIC);
	if (!buf)
		return -ENOMEM;

	isrh = (struct ipv6_rpl_sr_hdr *)buf;
	csrh = (struct ipv6_rpl_sr_hdr *)(buf + ((srh->hdrlen + 1) << 3));

	memcpy(isrh, srh, sizeof(*isrh));
	memcpy(isrh->rpl_segaddr, &srh->rpl_segaddr[1],
	       (srh->segments_left - 1) * 16);
	isrh->rpl_segaddr[srh->segments_left - 1] = oldhdr.daddr;

	ipv6_rpl_srh_compress(csrh, isrh, &srh->rpl_segaddr[0],
			      isrh->segments_left - 1);

	hdrlen = ((csrh->hdrlen + 1) << 3);

	err = skb_cow_head(skb, hdrlen + dst_dev_overhead(cache_dst, skb));
	if (unlikely(err)) {
		kfree(buf);
		return err;
	}

	skb_pull(skb, sizeof(struct ipv6hdr));
	skb_postpull_rcsum(skb, skb_network_header(skb),
			   sizeof(struct ipv6hdr));

	skb_push(skb, sizeof(struct ipv6hdr) + hdrlen);
	skb_reset_network_header(skb);
	skb_mac_header_rebuild(skb);

	hdr = ipv6_hdr(skb);
	memmove(hdr, &oldhdr, sizeof(*hdr));
	isrh = (void *)hdr + sizeof(*hdr);
	memcpy(isrh, csrh, hdrlen);

	isrh->nexthdr = hdr->nexthdr;
	hdr->nexthdr = NEXTHDR_ROUTING;
	hdr->daddr = srh->rpl_segaddr[0];

	ipv6_hdr(skb)->payload_len = htons(skb->len - sizeof(struct ipv6hdr));
	skb_set_transport_header(skb, sizeof(struct ipv6hdr));

	skb_postpush_rcsum(skb, hdr, sizeof(struct ipv6hdr) + hdrlen);

	kfree(buf);

	return 0;
}

static int rpl_do_srh(struct sk_buff *skb, const struct rpl_lwt *rlwt,
		      struct dst_entry *cache_dst)
{
	struct dst_entry *dst = skb_dst(skb);
	struct rpl_iptunnel_encap *tinfo;

	if (skb->protocol != htons(ETH_P_IPV6))
		return -EINVAL;

	tinfo = rpl_encap_lwtunnel(dst->lwtstate);

	return rpl_do_srh_inline(skb, rlwt, tinfo->srh, cache_dst);
}

static int rpl_output(struct net *net, struct sock *sk, struct sk_buff *skb)
{
	struct dst_entry *orig_dst = skb_dst(skb);
	struct dst_entry *dst = NULL;
	struct rpl_flow_key key;
	struct rpl_lwt *rlwt;
	bool use_cache;
	int err;

	if (unlikely(skb->protocol != htons(ETH_P_IPV6))) {
		err = -EINVAL;
		goto drop;
	}

	rlwt = rpl_lwt_lwtunnel(orig_dst->lwtstate);
	rpl_init_flow_key(&key, skb, LOOPBACK_IFINDEX);
	use_cache = rpl_can_use_cache(net, rlwt, false);

	if (use_cache)
		dst = rpl_cache_get(&rlwt->cache_output, &key);

	err = rpl_do_srh(skb, rlwt, dst);
	if (unlikely(err))
		goto drop;

	if (unlikely(!dst)) {
		struct ipv6hdr *hdr = ipv6_hdr(skb);
		struct flowi6 fl6;

		memset(&fl6, 0, sizeof(fl6));
		fl6.daddr = hdr->daddr;
		fl6.saddr = hdr->saddr;
		fl6.flowlabel = ip6_flowinfo(hdr);
		fl6.flowi6_mark = skb->mark;
		fl6.flowi6_proto = hdr->nexthdr;

		dst = ip6_route_output(net, NULL, &fl6);
		if (dst->error) {
			err = dst->error;
			goto drop;
		}

		/* cache only if safe and we don't create a dst reference loop */
		if (use_cache && rpl_dst_is_cacheable(orig_dst->lwtstate, dst))
			rpl_cache_set(&rlwt->cache_output, dst, &key);

		err = skb_cow_head(skb, LL_RESERVED_SPACE(dst_dev(dst)));
		if (unlikely(err))
			goto drop;
	}

	skb_dst_drop(skb);
	skb_dst_set(skb, dst);

	return dst_output(net, sk, skb);

drop:
	dst_release(dst);
	kfree_skb(skb);
	return err;
}

static int rpl_input(struct sk_buff *skb)
{
	struct dst_entry *orig_dst = skb_dst(skb);
	struct net *net = dev_net(skb->dev);
	struct dst_entry *dst = NULL;
	struct lwtunnel_state *lwtst;
	struct rpl_flow_key key;
	struct rpl_lwt *rlwt;
	bool use_cache;
	int err;

	if (unlikely(skb->protocol != htons(ETH_P_IPV6))) {
		err = -EINVAL;
		goto drop;
	}

	/* We cannot dereference "orig_dst" once ip6_route_input() or
	 * skb_dst_drop() is called. However, in order to detect a dst loop, we
	 * need the address of its lwtstate. So, save the address of lwtstate
	 * now and use it later as a comparison.
	 */
	lwtst = orig_dst->lwtstate;

	rlwt = rpl_lwt_lwtunnel(lwtst);
	rpl_init_flow_key(&key, skb, skb->dev->ifindex);
	use_cache = rpl_can_use_cache(net, rlwt, true);

	if (use_cache)
		dst = rpl_cache_get(&rlwt->cache_input, &key);

	err = rpl_do_srh(skb, rlwt, dst);
	if (unlikely(err)) {
		dst_release(dst);
		goto drop;
	}

	if (!dst) {
		ip6_route_input(skb);

		/* ip6_route_input() sets a NOREF dst; force a refcount on it
		 * before caching or further use.
		 */
		skb_dst_force(skb);
		dst = skb_dst(skb);
		if (unlikely(!dst)) {
			err = -ENETUNREACH;
			goto drop;
		}

		/* cache only if safe and we don't create a dst reference loop */
		if (use_cache && rpl_dst_is_cacheable(lwtst, dst))
			rpl_cache_set(&rlwt->cache_input, dst, &key);

		err = skb_cow_head(skb, LL_RESERVED_SPACE(dst_dev(dst)));
		if (unlikely(err))
			goto drop;
	} else {
		skb_dst_drop(skb);
		skb_dst_set(skb, dst);
	}

	return dst_input(skb);

drop:
	kfree_skb(skb);
	return err;
}

static int nla_put_rpl_srh(struct sk_buff *skb, int attrtype,
			   struct rpl_iptunnel_encap *tuninfo)
{
	struct rpl_iptunnel_encap *data;
	struct nlattr *nla;
	int len;

	len = RPL_IPTUNNEL_SRH_SIZE(tuninfo->srh);

	nla = nla_reserve(skb, attrtype, len);
	if (!nla)
		return -EMSGSIZE;

	data = nla_data(nla);
	memcpy(data, tuninfo->srh, len);

	return 0;
}

static int rpl_fill_encap_info(struct sk_buff *skb,
			       struct lwtunnel_state *lwtstate)
{
	struct rpl_iptunnel_encap *tuninfo = rpl_encap_lwtunnel(lwtstate);

	if (nla_put_rpl_srh(skb, RPL_IPTUNNEL_SRH, tuninfo))
		return -EMSGSIZE;

	return 0;
}

static int rpl_encap_nlsize(struct lwtunnel_state *lwtstate)
{
	struct rpl_iptunnel_encap *tuninfo = rpl_encap_lwtunnel(lwtstate);

	return nla_total_size(RPL_IPTUNNEL_SRH_SIZE(tuninfo->srh));
}

static int rpl_encap_cmp(struct lwtunnel_state *a, struct lwtunnel_state *b)
{
	struct rpl_iptunnel_encap *a_hdr = rpl_encap_lwtunnel(a);
	struct rpl_iptunnel_encap *b_hdr = rpl_encap_lwtunnel(b);
	int len = RPL_IPTUNNEL_SRH_SIZE(a_hdr->srh);

	if (len != RPL_IPTUNNEL_SRH_SIZE(b_hdr->srh))
		return 1;

	return memcmp(a_hdr, b_hdr, len);
}

static const struct lwtunnel_encap_ops rpl_ops = {
	.build_state	= rpl_build_state,
	.destroy_state	= rpl_destroy_state,
	.output		= rpl_output,
	.input		= rpl_input,
	.fill_encap	= rpl_fill_encap_info,
	.get_encap_size	= rpl_encap_nlsize,
	.cmp_encap	= rpl_encap_cmp,
	.owner		= THIS_MODULE,
};

int __init rpl_init(void)
{
	int err;

	err = lwtunnel_encap_add_ops(&rpl_ops, LWTUNNEL_ENCAP_RPL);
	if (err)
		goto out;

	pr_info("RPL Segment Routing with IPv6\n");

	return 0;

out:
	return err;
}

void rpl_exit(void)
{
	lwtunnel_encap_del_ops(&rpl_ops, LWTUNNEL_ENCAP_RPL);
}
