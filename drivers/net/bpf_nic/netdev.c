// SPDX-License-Identifier: GPL-2.0
/*
 * The netdev. This file starts and halts the driver and calls the ops that can
 * sleep. The data path in txrx.c calls the other ops.
 */
#include <linux/ethtool.h>

#include "nic.h"

/*
 * The time limits of ops that sleep. probe() gets the most, since firmware can
 * take a minute to boot. The other ops may run under RTNL, so they get less.
 *
 * A restart calls close(), remove(), probe(), open() and configure(). The sum
 * of their limits is below the 120 seconds of the hung task detector.
 */
#define BPF_NIC_PROBE_TIMEOUT	(70 * HZ)
#define BPF_NIC_OP_TIMEOUT	(10 * HZ)

#define BPF_NIC_FEATURES	(NETIF_F_SG | NETIF_F_IP_CSUM | \
				 NETIF_F_IPV6_CSUM | NETIF_F_TSO | \
				 NETIF_F_TSO6 | NETIF_F_RXCSUM | NETIF_F_RXHASH)

/*
 * Check the result of an op. If it is not 0, log it and ask for a reset. A
 * buggy driver can return any number, so callers get only 0 or -EIO.
 */
int bpf_nic_result(struct bpf_nic *nic, const char *op, int ret)
{
	if (likely(!ret))
		return 0;

	dev_err_ratelimited(&nic->pdev->dev, "%s failed: %d\n", op, ret);
	WRITE_ONCE(nic->failed, true);
	netif_carrier_off(nic->dev);
	return -EIO;
}

static int bpf_nic_configure(struct bpf_nic *nic, const u8 *addr, u32 mtu)
{
	struct bpf_nic_config *cfg = &nic->config;
	struct net_device *dev = nic->dev;
	struct netdev_hw_addr *ha;

	if (!nic->opened)
		return 0;

	cfg->addr = ether_addr_to_u64(addr);
	cfg->mtu = mtu;
	cfg->promisc = dev->flags & IFF_PROMISC;
	cfg->allmulti = dev->flags & IFF_ALLMULTI;
	cfg->mc_count = 0;

	netif_addr_lock_bh(dev);
	netdev_for_each_mc_addr(ha, dev) {
		if (cfg->mc_count < BPF_NIC_MAX_MC)
			cfg->mc[cfg->mc_count++] = ether_addr_to_u64(ha->addr);
		else
			cfg->allmulti = true;
	}
	netif_addr_unlock_bh(dev);

	nic->deadline = jiffies + BPF_NIC_OP_TIMEOUT;
	return bpf_nic_result(nic, "configure", nic->ops->configure(nic, cfg));
}

static int bpf_nic_close(struct net_device *dev)
{
	struct bpf_nic *nic = netdev_priv(dev);
	u32 i;

	if (!nic->opened)
		return 0;
	nic->opened = false;

	netif_carrier_off(dev);
	for (i = 0; i < nic->nr_queues; i++)
		napi_disable_locked(&nic->queues[i].napi);
	netif_tx_disable(dev);
	/* Wait for irq_enable(), which runs after NAPI is complete */
	synchronize_net();
	for (i = 0; i < nic->nr_queues; i++)
		bpf_nic_tx_purge(&nic->queues[i]);

	nic->deadline = jiffies + BPF_NIC_OP_TIMEOUT;
	bpf_nic_result(nic, "close", nic->ops->close(nic));
	return 0;
}

static int bpf_nic_open(struct net_device *dev)
{
	struct bpf_nic *nic = netdev_priv(dev);
	int err;
	u32 i;

	if (READ_ONCE(nic->failed))
		return -EIO;

	nic->deadline = jiffies + BPF_NIC_OP_TIMEOUT;
	err = bpf_nic_result(nic, "open", nic->ops->open(nic));
	if (err)
		return err;
	nic->opened = true;

	for (i = 0; i < nic->nr_queues; i++) {
		napi_enable_locked(&nic->queues[i].napi);
		/* Run NAPI, which calls irq_enable() when it is complete */
		local_bh_disable();
		napi_schedule(&nic->queues[i].napi);
		local_bh_enable();
	}

	err = bpf_nic_configure(nic, dev->dev_addr, dev->mtu);
	if (err) {
		bpf_nic_close(dev);
		return err;
	}
	netif_tx_wake_all_queues(dev);
	/* service() reports the link */
	mod_delayed_work(system_dfl_long_wq, &nic->work, 0);
	return 0;
}

static int bpf_nic_set_rx_mode(struct net_device *dev,
			       struct netdev_hw_addr_list *uc,
			       struct netdev_hw_addr_list *mc)
{
	return bpf_nic_configure(netdev_priv(dev), dev->dev_addr, dev->mtu);
}

static int bpf_nic_set_mac_address(struct net_device *dev, void *p)
{
	struct sockaddr *addr = p;
	int err;

	err = eth_prepare_mac_addr_change(dev, addr);
	if (err)
		return err;
	err = bpf_nic_configure(netdev_priv(dev), addr->sa_data, dev->mtu);
	if (err)
		return err;
	eth_commit_mac_addr_change(dev, addr);
	return 0;
}

static int bpf_nic_change_mtu(struct net_device *dev, int mtu)
{
	int err;

	err = bpf_nic_configure(netdev_priv(dev), dev->dev_addr, mtu);
	if (err)
		return err;
	WRITE_ONCE(dev->mtu, mtu);
	return 0;
}

static void bpf_nic_tx_timeout(struct net_device *dev, unsigned int queue)
{
	bpf_nic_result(netdev_priv(dev), "xmit", -ETIMEDOUT);
}

static const struct net_device_ops bpf_nic_netdev_ops = {
	.ndo_open		= bpf_nic_open,
	.ndo_stop		= bpf_nic_close,
	.ndo_start_xmit		= bpf_nic_xmit,
	.ndo_tx_timeout		= bpf_nic_tx_timeout,
	.ndo_features_check	= bpf_nic_features_check,
	.ndo_set_rx_mode_async	= bpf_nic_set_rx_mode,
	.ndo_set_mac_address	= bpf_nic_set_mac_address,
	.ndo_change_mtu		= bpf_nic_change_mtu,
};

static int bpf_nic_get_link_ksettings(struct net_device *dev,
				      struct ethtool_link_ksettings *cmd)
{
	struct bpf_nic *nic = netdev_priv(dev);
	bool known;

	known = netif_carrier_ok(dev) && nic->speed;
	cmd->base.speed = known ? nic->speed : SPEED_UNKNOWN;
	cmd->base.duplex = known ? DUPLEX_FULL : DUPLEX_UNKNOWN;
	cmd->base.port = PORT_OTHER;
	return 0;
}

static const struct ethtool_ops bpf_nic_ethtool_ops = {
	.op_needs_rtnl		= ETHTOOL_OP_NEEDS_RTNL_GLINK,
	.get_link		= ethtool_op_get_link,
	.get_link_ksettings	= bpf_nic_get_link_ksettings,
	.get_ts_info		= ethtool_op_get_ts_info,
};

/* Start the driver on a device that was just reset */
void bpf_nic_start(struct bpf_nic *nic)
{
	struct net_device *dev = nic->dev;
	struct bpf_nic_hw hw = {
		.dma_base = nic->iova.addr,
		.max_queues = dev->real_num_tx_queues,
		.node = dev_to_node(&nic->pdev->dev),
		.vendor = nic->pdev->vendor,
		.device = nic->pdev->device,
	};

	/*
	 * probe() can take a minute, and tasks that hold RTNL can wait for the
	 * instance lock. So probe() runs without this lock. @failed is true
	 * here and keeps the other ops out.
	 */
	nic->probed = true;
	nic->deadline = jiffies + BPF_NIC_PROBE_TIMEOUT;
	if (bpf_nic_result(nic, "probe", nic->ops->probe(nic, &hw)) ||
	    !nic->nr_queues)
		return;

	netdev_lock(dev);
	WRITE_ONCE(nic->failed, false);
	if (netif_running(dev))
		bpf_nic_open(dev);
	netdev_unlock(dev);
}

void bpf_nic_service(struct bpf_nic *nic)
{
	netdev_lock(nic->dev);
	if (!READ_ONCE(nic->failed)) {
		nic->deadline = jiffies + BPF_NIC_OP_TIMEOUT;
		bpf_nic_result(nic, "service", nic->ops->service(nic));
	}
	netdev_unlock(nic->dev);
}

/* After this no op runs until bpf_nic_start() */
void bpf_nic_halt(struct bpf_nic *nic)
{
	/*
	 * Set this before taking the lock. The task that has the lock may wait
	 * for the data path, and @failed stops a data path that is never idle.
	 */
	WRITE_ONCE(nic->failed, true);
	netdev_lock(nic->dev);
	bpf_nic_close(nic->dev);
	netdev_unlock(nic->dev);

	if (!nic->probed)
		return;
	nic->probed = false;
	nic->deadline = jiffies + BPF_NIC_OP_TIMEOUT;
	bpf_nic_result(nic, "remove", nic->ops->remove(nic));
}

struct bpf_nic *bpf_nic_alloc(struct pci_dev *pdev, u32 max_queues)
{
	struct bpf_nic_queue *q;
	struct net_device *dev;
	struct bpf_nic *nic;
	u32 i;

	dev = alloc_etherdev_mq(struct_size(nic, queues, max_queues),
				max_queues);
	if (!dev)
		return NULL;

	SET_NETDEV_DEV(dev, &pdev->dev);
	dev->netdev_ops = &bpf_nic_netdev_ops;
	dev->ethtool_ops = &bpf_nic_ethtool_ops;
	dev->request_ops_lock = true;
	dev->pcpu_stat_type = NETDEV_PCPU_STAT_DSTATS;
	dev->priv_flags |= IFF_LIVE_ADDR_CHANGE | IFF_DISABLE_NETPOLL;
	dev->hw_features = BPF_NIC_FEATURES;
	dev->features = BPF_NIC_FEATURES | NETIF_F_HIGHDMA;
	dev->vlan_features = dev->features;
	netif_set_affinity_auto(dev);
	netif_carrier_off(dev);

	nic = netdev_priv(dev);
	nic->dev = dev;
	nic->pdev = pdev;
	nic->failed = true;
	xa_init(&nic->dma_pages);

	for (i = 0; i < max_queues; i++) {
		q = &nic->queues[i];
		q->nic = nic;
		q->index = i;
		netif_napi_add_config(dev, &q->napi, bpf_nic_napi_poll, i);
		netif_napi_set_irq(&q->napi, pci_irq_vector(pdev, i + 1));
	}
	return nic;
}

__bpf_kfunc_start_defs();

/**
 * bpf_nic_set_info - describe the device, from probe()
 * @nic: the device
 * @addr: its permanent address. The kernel replaces one that is not valid.
 * @queues: the pairs of queues that the driver runs
 * @max_mtu: the largest MTU
 *
 * The netdev outlives a restart and an update of the driver. It keeps the
 * values of the first call, and each later call must pass the same @queues.
 *
 * Return: 0, or -EINVAL if the numbers do not fit the netdev.
 */
__bpf_kfunc int bpf_nic_set_info(struct bpf_nic *nic, u64 addr, u32 queues,
				 u32 max_mtu)
{
	struct net_device *dev = nic->dev;
	u8 mac[ETH_ALEN] __aligned(2);

	if (nic->nr_queues)
		return queues == nic->nr_queues ? 0 : -EINVAL;
	if (!queues || queues > dev->num_tx_queues || max_mtu < ETH_DATA_LEN)
		return -EINVAL;

	nic->nr_queues = queues;
	dev->max_mtu = min(max_mtu, BPF_NIC_MAX_MTU);
	u64_to_ether_addr(addr, mac);
	if (is_valid_ether_addr(mac))
		eth_hw_addr_set(dev, mac);
	else
		eth_hw_addr_random(dev);
	return 0;
}

/**
 * bpf_nic_set_link - report the state of the link, from service()
 * @nic: the device
 * @up: there is a carrier
 * @speed: in Mb/s, 0 if it is not known
 */
__bpf_kfunc void bpf_nic_set_link(struct bpf_nic *nic, bool up, u32 speed)
{
	nic->speed = speed <= SPEED_1600000 ? speed : 0;
	if (up && !READ_ONCE(nic->failed) && nic->opened)
		netif_carrier_on(nic->dev);
	else
		netif_carrier_off(nic->dev);
}

/**
 * bpf_nic_rx_missed - count frames that the device has dropped for lack of room
 * @nic: the device
 * @frames: how many since the last call
 */
__bpf_kfunc void bpf_nic_rx_missed(struct bpf_nic *nic, u32 frames)
{
	DEV_STATS_ADD(nic->dev, rx_missed_errors, frames);
}

__bpf_kfunc_end_defs();
