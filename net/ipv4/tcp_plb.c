// SPDX-License-Identifier: GPL-2.0
/* Protective Load Balancing (PLB)
 *
 * PLB was designed to reduce link load imbalance across datacenter
 * switches. PLB is a host-based optimization; it leverages congestion
 * signals from the transport layer to randomly change the path of the
 * connection experiencing sustained congestion. PLB prefers to repath
 * after idle periods to minimize packet reordering. It repaths by
 * changing the IPv6 Flow Label on the packets of a connection, which
 * datacenter switches include as part of ECMP/WCMP hashing.
 *
 * PLB is described in detail in:
 *
 *	Mubashir Adnan Qureshi, Yuchung Cheng, Qianwen Yin, Qiaobin Fu,
 *	Gautam Kumar, Masoud Moshref, Junhua Yan, Van Jacobson,
 *	David Wetherall,Abdul Kabbani:
 *	"PLB: Congestion Signals are Simple and Effective for
 *	 Network Load Balancing"
 *	In ACM SIGCOMM 2022, Amsterdam Netherlands.
 *
 */

#include <net/tcp.h>

/* Called once per round-trip to update PLB state for a connection. */
void tcp_plb_update_state(struct sock *sk, const int cong_ratio)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct net *net = sock_net(sk);

	if (!READ_ONCE(net->ipv4.sysctl_tcp_plb_enabled))
		return;

	if (cong_ratio >= 0) {
		if (cong_ratio < READ_ONCE(net->ipv4.sysctl_tcp_plb_cong_thresh))
			tp->plb_consec_cong_rounds = 0;
		else if (tp->plb_consec_cong_rounds <
			 READ_ONCE(net->ipv4.sysctl_tcp_plb_rehash_rounds))
			tp->plb_consec_cong_rounds++;
	}
}
EXPORT_SYMBOL_GPL(tcp_plb_update_state);

static bool tcp_plb_rehash(struct sock *sk)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct net *net = sock_net(sk);
	u32 max_suspend;

	/* Note that tcp_jiffies32 can wrap; we detect wraps by checking for
	 * cases where the max suspension end is before the actual suspension
	 * end. We clear pause_until to 0 to indicate there is no recent
	 * RTO event that constrains PLB rehashing.
	 */
	max_suspend = 2 * READ_ONCE(net->ipv4.sysctl_tcp_plb_suspend_rto_sec) * HZ;
	if (tp->plb_pause_until &&
	    (!before(tcp_jiffies32, tp->plb_pause_until) ||
	     before(tcp_jiffies32 + max_suspend, tp->plb_pause_until)))
		tp->plb_pause_until = 0;

	if (tp->plb_pause_until)
		return false;

	if (!__sk_rethink_txhash_reset_dst(sk))
		return false;

	tp->plb_consec_cong_rounds = 0;
	tp->plb_loss_recoveries = 0;
	WRITE_ONCE(tp->plb_rehash, tp->plb_rehash + 1);
	NET_INC_STATS(sock_net(sk), LINUX_MIB_TCPPLBREHASH);
	return true;
}

/* Check whether recent congestion has been persistent enough to warrant
 * a load balancing decision that switches the connection to another path.
 */
void tcp_plb_check_rehash_ecn(struct sock *sk)
{
	bool forced_rehash = false, idle_rehash = false;
	struct tcp_sock *tp = tcp_sk(sk);
	struct net *net = sock_net(sk);

	if (!READ_ONCE(net->ipv4.sysctl_tcp_plb_enabled))
		return;

	forced_rehash = tp->plb_consec_cong_rounds >=
			READ_ONCE(net->ipv4.sysctl_tcp_plb_rehash_rounds);
	/* If sender goes idle then we check whether to rehash. */
	idle_rehash = READ_ONCE(net->ipv4.sysctl_tcp_plb_idle_rehash_rounds) &&
		      !tcp_sk(sk)->packets_out &&
		      tp->plb_consec_cong_rounds >=
		      READ_ONCE(net->ipv4.sysctl_tcp_plb_idle_rehash_rounds);

	if (!forced_rehash && !idle_rehash)
		return;

	tcp_plb_rehash(sk);
}
EXPORT_SYMBOL_GPL(tcp_plb_check_rehash_ecn);

void tcp_plb_check_rehash_loss(struct sock *sk)
{
	u32 base_prob, rate_prob, floor, prob;
	struct tcp_sock *tp = tcp_sk(sk);
	struct net *net = sock_net(sk);
	u64 cur_rate, max_rate;

	base_prob = READ_ONCE(net->ipv4.sysctl_tcp_plb_loss_rehash_prob);
	if (!base_prob)
		return;

	if (++tp->plb_loss_recoveries < 5)
		return;

	tp->plb_loss_recoveries = 0;

	/* self-normalise MSS-per-sec rate, using the highest
	 * observed rate.  More regression, more rehash.
	 */
	rate_prob = 0;
	cur_rate = (u64)tp->rate_delivered << 20;
	max_rate = tp->plb_max_rate * tp->rate_interval_us;
	if (max_rate > cur_rate) {
		u64 deficit;

		deficit = mul_u64_u64_div_u64(max_rate - cur_rate,
					      1 << 8, max_rate);
		rate_prob = (4 * base_prob * deficit * deficit) >> 16;
		rate_prob = min_t(u32, rate_prob, 255);

		/* Don't decay plb_max_rate if the regression is
		 * under 15% (38/256).
		 */
		if (deficit < 38)
			tp->plb_stale_hops = 0;
	} else {
		tp->plb_stale_hops = 0;
	}

	if (tp->plb_rehash < 2)
		floor = base_prob >> 1;
	else
		floor = base_prob >> 3;

	prob = max(rate_prob, floor);
	if (get_random_u32_below(255) >= prob)
		return;

	if (!tcp_plb_rehash(sk))
		return;

	if (tp->plb_stale_hops < 3)
		tp->plb_stale_hops++;
	if (tp->plb_stale_hops == 3)
		tp->plb_max_rate -= tp->plb_max_rate >> 3;
}

/* Upon RTO, disallow load balancing for a while, to avoid having load
 * balancing decisions switch traffic to a black-holed path that was
 * previously avoided with a sk_rethink_txhash() call at RTO time.
 */
void tcp_plb_update_state_upon_rto(struct sock *sk)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct net *net = sock_net(sk);
	u32 pause;

	if (!READ_ONCE(net->ipv4.sysctl_tcp_plb_enabled) &&
	    !READ_ONCE(net->ipv4.sysctl_tcp_plb_loss_rehash_prob))
		return;

	pause = READ_ONCE(net->ipv4.sysctl_tcp_plb_suspend_rto_sec) * HZ;
	if (pause) {
		pause += get_random_u32_below(pause);
		tp->plb_pause_until = tcp_jiffies32 + pause;
	}

	/* Reset PLB state upon RTO, since an RTO causes a sk_rethink_txhash() call
	 * that may switch this connection to a path with completely different
	 * congestion characteristics.
	 */
	tp->plb_consec_cong_rounds = 0;
	tp->plb_loss_recoveries = 0;
}
