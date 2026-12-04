/*
 * Copyright 2008-2010 Cisco Systems, Inc.  All rights reserved.
 * Copyright 2007 Nuova Systems, Inc.  All rights reserved.
 *
 * This program is free software; you may redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; version 2 of the License.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
 * NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
 * BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
 * ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
 * CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 *
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/errno.h>
#include <linux/types.h>
#include <linux/init.h>
#include <linux/interrupt.h>
#include <linux/workqueue.h>
#include <linux/pci.h>
#include <linux/netdevice.h>
#include <linux/etherdevice.h>
#include <linux/if.h>
#include <linux/if_ether.h>
#include <linux/if_vlan.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/rtnetlink.h>
#include <linux/prefetch.h>
#include <net/ip6_checksum.h>
#include <linux/ktime.h>
#include <linux/numa.h>
#ifdef CONFIG_RFS_ACCEL
#include <linux/cpu_rmap.h>
#endif
#include <linux/crash_dump.h>
#include <net/busy_poll.h>
#include <net/vxlan.h>
#include <net/netdev_queues.h>

#include "cq_enet_desc.h"
#include "vnic_dev.h"
#include "vnic_intr.h"
#include "vnic_stats.h"
#include "vnic_vic.h"
#include "enic_res.h"
#include "enic.h"
#include "enic_dev.h"
#include "enic_pp.h"
#include "enic_clsf.h"
#include "enic_rq.h"
#include "enic_wq.h"
#include "enic_admin.h"
#include "enic_mbox.h"

#define ENIC_NOTIFY_TIMER_PERIOD	(2 * HZ)

#define PCI_DEVICE_ID_CISCO_VIC_ENET         0x0043  /* ethernet vnic */
#define PCI_DEVICE_ID_CISCO_VIC_ENET_DYN     0x0044  /* enet dynamic vnic */
#define PCI_DEVICE_ID_CISCO_VIC_ENET_VF      0x0071  /* enet SRIOV VF */
#define PCI_DEVICE_ID_CISCO_VIC_ENET_VF_V2   0x02b7  /* enet SRIOV V2 VF */
#define PCI_DEVICE_ID_CISCO_VIC_ENET_VF_USNIC 0x00cf /* enet USNIC VF */

/* Supported devices */
static const struct pci_device_id enic_id_table[] = {
	{ PCI_VDEVICE(CISCO, PCI_DEVICE_ID_CISCO_VIC_ENET) },
	{ PCI_VDEVICE(CISCO, PCI_DEVICE_ID_CISCO_VIC_ENET_DYN) },
	{ PCI_VDEVICE(CISCO, PCI_DEVICE_ID_CISCO_VIC_ENET_VF) },
	{ PCI_VDEVICE(CISCO, PCI_DEVICE_ID_CISCO_VIC_ENET_VF_V2) },
	{ 0, }	/* end of table */
};

MODULE_DESCRIPTION(DRV_DESCRIPTION);
MODULE_AUTHOR("Scott Feldman <scofeldm@cisco.com>");
MODULE_LICENSE("GPL");
MODULE_DEVICE_TABLE(pci, enic_id_table);

#define ENIC_LARGE_PKT_THRESHOLD		1000
#define ENIC_MAX_COALESCE_TIMERS		10
#define ENIC_VF_ADMIN_MAC_MAX_RETRIES		4
#define ENIC_VF_ADMIN_MAC_RETRY_MS		100
#define ENIC_VF_ADMIN_MAC_REFRESH_RETRIES	3
/*  Interrupt moderation table, which will be used to decide the
 *  coalescing timer values
 *  {rx_rate in Mbps, mapping percentage of the range}
 */
static struct enic_intr_mod_table mod_table[ENIC_MAX_COALESCE_TIMERS + 1] = {
	{4000,  0},
	{4400, 10},
	{5060, 20},
	{5230, 30},
	{5540, 40},
	{5820, 50},
	{6120, 60},
	{6435, 70},
	{6745, 80},
	{7000, 90},
	{0xFFFFFFFF, 100}
};

/* This table helps the driver to pick different ranges for rx coalescing
 * timer depending on the link speed.
 */
static struct enic_intr_mod_range mod_range[ENIC_MAX_LINK_SPEEDS] = {
	{0,  0}, /* 0  - 4  Gbps */
	{0,  3}, /* 4  - 10 Gbps */
	{3,  6}, /* 10+ Gbps */
};

static void enic_init_affinity_hint(struct enic *enic)
{
	int numa_node = dev_to_node(&enic->pdev->dev);
	int i;

	for (i = 0; i < enic->intr_count; i++) {
		if (enic_is_err_intr(enic, i) || enic_is_notify_intr(enic, i) ||
		    (cpumask_available(enic->msix[i].affinity_mask) &&
		     !cpumask_empty(enic->msix[i].affinity_mask)))
			continue;
		if (zalloc_cpumask_var(&enic->msix[i].affinity_mask,
				       GFP_KERNEL))
			cpumask_set_cpu(cpumask_local_spread(i, numa_node),
					enic->msix[i].affinity_mask);
	}
}

static void enic_free_affinity_hint(struct enic *enic)
{
	int i;

	for (i = 0; i < enic->intr_count; i++) {
		if (enic_is_err_intr(enic, i) || enic_is_notify_intr(enic, i))
			continue;
		free_cpumask_var(enic->msix[i].affinity_mask);
	}
}

static void enic_set_affinity_hint(struct enic *enic)
{
	int i;
	int err;

	for (i = 0; i < enic->intr_count; i++) {
		if (enic_is_err_intr(enic, i)		||
		    enic_is_notify_intr(enic, i)	||
		    !cpumask_available(enic->msix[i].affinity_mask) ||
		    cpumask_empty(enic->msix[i].affinity_mask))
			continue;
		err = irq_update_affinity_hint(enic->msix_entry[i].vector,
					       enic->msix[i].affinity_mask);
		if (err)
			netdev_warn(enic->netdev, "irq_update_affinity_hint failed, err %d\n",
				    err);
	}

	for (i = 0; i < enic->wq_count; i++) {
		int wq_intr = enic_msix_wq_intr(enic, i);

		if (cpumask_available(enic->msix[wq_intr].affinity_mask) &&
		    !cpumask_empty(enic->msix[wq_intr].affinity_mask))
			netif_set_xps_queue(enic->netdev,
					    enic->msix[wq_intr].affinity_mask,
					    i);
	}
}

static void enic_unset_affinity_hint(struct enic *enic)
{
	int i;

	for (i = 0; i < enic->intr_count; i++)
		irq_update_affinity_hint(enic->msix_entry[i].vector, NULL);
}

static int enic_udp_tunnel_set_port(struct net_device *netdev,
				    unsigned int table, unsigned int entry,
				    struct udp_tunnel_info *ti)
{
	struct enic *enic = netdev_priv(netdev);
	int err;

	spin_lock_bh(&enic->devcmd_lock);

	err = vnic_dev_overlay_offload_cfg(enic->vdev,
					   OVERLAY_CFG_VXLAN_PORT_UPDATE,
					   ntohs(ti->port));
	if (err)
		goto error;

	err = vnic_dev_overlay_offload_ctrl(enic->vdev, OVERLAY_FEATURE_VXLAN,
					    enic->vxlan.patch_level);
	if (err)
		goto error;

	enic->vxlan.vxlan_udp_port_number = ntohs(ti->port);
error:
	spin_unlock_bh(&enic->devcmd_lock);

	return err;
}

static int enic_udp_tunnel_unset_port(struct net_device *netdev,
				      unsigned int table, unsigned int entry,
				      struct udp_tunnel_info *ti)
{
	struct enic *enic = netdev_priv(netdev);
	int err;

	spin_lock_bh(&enic->devcmd_lock);

	err = vnic_dev_overlay_offload_ctrl(enic->vdev, OVERLAY_FEATURE_VXLAN,
					    OVERLAY_OFFLOAD_DISABLE);
	if (err)
		goto unlock;

	enic->vxlan.vxlan_udp_port_number = 0;

unlock:
	spin_unlock_bh(&enic->devcmd_lock);

	return err;
}

static const struct udp_tunnel_nic_info enic_udp_tunnels = {
	.set_port	= enic_udp_tunnel_set_port,
	.unset_port	= enic_udp_tunnel_unset_port,
	.tables		= {
		{ .n_entries = 1, .tunnel_types = UDP_TUNNEL_TYPE_VXLAN, },
	},
}, enic_udp_tunnels_v4 = {
	.set_port	= enic_udp_tunnel_set_port,
	.unset_port	= enic_udp_tunnel_unset_port,
	.flags		= UDP_TUNNEL_NIC_INFO_IPV4_ONLY,
	.tables		= {
		{ .n_entries = 1, .tunnel_types = UDP_TUNNEL_TYPE_VXLAN, },
	},
};

static netdev_features_t enic_features_check(struct sk_buff *skb,
					     struct net_device *dev,
					     netdev_features_t features)
{
	const struct ethhdr *eth = (struct ethhdr *)skb_inner_mac_header(skb);
	struct enic *enic = netdev_priv(dev);
	struct udphdr *udph;
	u16 port = 0;
	u8 proto;

	if (!skb->encapsulation)
		return features;

	features = vxlan_features_check(skb, features);

	switch (vlan_get_protocol(skb)) {
	case htons(ETH_P_IPV6):
		if (!(enic->vxlan.flags & ENIC_VXLAN_OUTER_IPV6))
			goto out;
		proto = ipv6_hdr(skb)->nexthdr;
		break;
	case htons(ETH_P_IP):
		proto = ip_hdr(skb)->protocol;
		break;
	default:
		goto out;
	}

	switch (eth->h_proto) {
	case ntohs(ETH_P_IPV6):
		if (!(enic->vxlan.flags & ENIC_VXLAN_INNER_IPV6))
			goto out;
		fallthrough;
	case ntohs(ETH_P_IP):
		break;
	default:
		goto out;
	}


	if (proto == IPPROTO_UDP) {
		udph = udp_hdr(skb);
		port = be16_to_cpu(udph->dest);
	}

	/* HW supports offload of only one UDP port. Remove CSUM and GSO MASK
	 * for other UDP port tunnels
	 */
	if (port  != enic->vxlan.vxlan_udp_port_number)
		goto out;

	return features;

out:
	return features & ~(NETIF_F_CSUM_MASK | NETIF_F_GSO_MASK);
}

int enic_is_dynamic(struct enic *enic)
{
	return enic->pdev->device == PCI_DEVICE_ID_CISCO_VIC_ENET_DYN;
}

int enic_sriov_enabled(struct enic *enic)
{
	return (enic->priv_flags & ENIC_SRIOV_ENABLED) ? 1 : 0;
}

static int enic_is_sriov_vf(struct enic *enic)
{
	return enic->pdev->device == PCI_DEVICE_ID_CISCO_VIC_ENET_VF ||
	       enic->pdev->device == PCI_DEVICE_ID_CISCO_VIC_ENET_VF_V2;
}

int enic_is_sriov_vf_v2(struct enic *enic)
{
	return enic->pdev->device == PCI_DEVICE_ID_CISCO_VIC_ENET_VF_V2;
}

int enic_is_valid_vf(struct enic *enic, int vf)
{
#ifdef CONFIG_PCI_IOV
	return vf >= 0 && vf < enic->num_vfs;
#else
	return 0;
#endif
}

static bool enic_log_q_error(struct enic *enic)
{
	unsigned int i;
	u32 error_status;
	bool err = false;

	for (i = 0; i < enic->wq_count; i++) {
		error_status = vnic_wq_error_status(&enic->wq[i].vwq);
		err |= error_status;
		if (error_status)
			netdev_err(enic->netdev, "WQ[%d] error_status %d\n",
				i, error_status);
	}

	for (i = 0; i < enic->rq_count; i++) {
		error_status = vnic_rq_error_status(&enic->rq[i].vrq);
		err |= error_status;
		if (error_status)
			netdev_err(enic->netdev, "RQ[%d] error_status %d\n",
				i, error_status);
	}

	return err;
}

static void enic_msglvl_check(struct enic *enic)
{
	u32 msg_enable = vnic_dev_msg_lvl(enic->vdev);

	if (msg_enable != enic->msg_enable) {
		netdev_info(enic->netdev, "msg lvl changed from 0x%x to 0x%x\n",
			enic->msg_enable, msg_enable);
		enic->msg_enable = msg_enable;
	}
}

static void enic_mtu_check(struct enic *enic)
{
	u32 mtu = vnic_dev_mtu(enic->vdev);
	struct net_device *netdev = enic->netdev;

	if (mtu && mtu != enic->port_mtu) {
		enic->port_mtu = mtu;
		if (enic_is_dynamic(enic) || enic_is_sriov_vf(enic)) {
			mtu = max_t(int, ENIC_MIN_MTU,
				min_t(int, ENIC_MAX_MTU, mtu));
			if (mtu != netdev->mtu)
				schedule_work(&enic->change_mtu_work);
		} else {
			if (mtu < netdev->mtu)
				netdev_warn(netdev,
					"interface MTU (%d) set higher "
					"than switch port MTU (%d)\n",
					netdev->mtu, mtu);
		}
	}
}

static void enic_set_rx_coal_setting(struct enic *enic)
{
	unsigned int speed;
	int index = -1;
	struct enic_rx_coal *rx_coal = &enic->rx_coalesce_setting;

	/* 1. Read the link speed from fw
	 * 2. Pick the default range for the speed
	 * 3. Update it in enic->rx_coalesce_setting
	 */
	speed = vnic_dev_port_speed(enic->vdev);
	if (speed > ENIC_LINK_SPEED_10G)
		index = ENIC_LINK_40G_INDEX;
	else if (speed > ENIC_LINK_SPEED_4G)
		index = ENIC_LINK_10G_INDEX;
	else
		index = ENIC_LINK_4G_INDEX;

	rx_coal->small_pkt_range_start = mod_range[index].small_pkt_range_start;
	rx_coal->large_pkt_range_start = mod_range[index].large_pkt_range_start;
	rx_coal->range_end = ENIC_RX_COALESCE_RANGE_END;

	/* Start with the value provided by UCSM */
	for (index = 0; index < enic->rq_count; index++)
		enic->cq[index].cur_rx_coal_timeval =
				enic->config.intr_timer_usec;

	rx_coal->use_adaptive_rx_coalesce = 1;
}

static void enic_link_notify_work_handler(struct work_struct *work)
{
	struct enic *enic = container_of(work, struct enic,
					 link_notify_work);
	u32 state;
	u16 i;

	if (!enic_sriov_enabled(enic) || !enic->vf_state)
		return;

	state = netif_carrier_ok(enic->netdev) ?
		ENIC_MBOX_LINK_STATE_ENABLE :
		ENIC_MBOX_LINK_STATE_DISABLE;

	for (i = 0; i < enic->num_vfs; i++)
		enic_mbox_send_link_state(enic, i, state);
}

static void enic_link_check(struct enic *enic)
{
	int link_status;
	int carrier_ok;

	/* A V2 SR-IOV VF's carrier is driven by PF link-state MBOX
	 * notifications, not by its own vnic link status; skip the
	 * autonomous check so it cannot flap the VF carrier.
	 */
	if (enic_is_sriov_vf_v2(enic))
		return;

	link_status = vnic_dev_link_status(enic->vdev);
	carrier_ok = netif_carrier_ok(enic->netdev);

	if (link_status && !carrier_ok) {
		netdev_info(enic->netdev, "Link UP\n");
		netif_carrier_on(enic->netdev);
		enic_set_rx_coal_setting(enic);
		if (enic_sriov_enabled(enic) && enic->vf_state)
			schedule_work(&enic->link_notify_work);
	} else if (!link_status && carrier_ok) {
		netdev_info(enic->netdev, "Link DOWN\n");
		netif_carrier_off(enic->netdev);
		if (enic_sriov_enabled(enic) && enic->vf_state)
			schedule_work(&enic->link_notify_work);
	}
}

static void enic_notify_check(struct enic *enic)
{
	enic_msglvl_check(enic);
	enic_mtu_check(enic);
	enic_link_check(enic);
}

#define ENIC_TEST_INTR(pba, i) (pba & (1 << i))

static irqreturn_t enic_isr_legacy(int irq, void *data)
{
	struct net_device *netdev = data;
	struct enic *enic = netdev_priv(netdev);
	unsigned int io_intr = ENIC_LEGACY_IO_INTR;
	unsigned int err_intr = ENIC_LEGACY_ERR_INTR;
	unsigned int notify_intr = ENIC_LEGACY_NOTIFY_INTR;
	u32 pba;

	vnic_intr_mask(&enic->intr[io_intr]);

	pba = vnic_intr_legacy_pba(enic->legacy_pba);
	if (!pba) {
		vnic_intr_unmask(&enic->intr[io_intr]);
		return IRQ_NONE;	/* not our interrupt */
	}

	if (ENIC_TEST_INTR(pba, notify_intr)) {
		enic_notify_check(enic);
		vnic_intr_return_all_credits(&enic->intr[notify_intr]);
	}

	if (ENIC_TEST_INTR(pba, err_intr)) {
		vnic_intr_return_all_credits(&enic->intr[err_intr]);
		enic_log_q_error(enic);
		/* schedule recovery from WQ/RQ error */
		schedule_work(&enic->reset);
		return IRQ_HANDLED;
	}

	if (ENIC_TEST_INTR(pba, io_intr))
		napi_schedule_irqoff(&enic->napi[0]);
	else
		vnic_intr_unmask(&enic->intr[io_intr]);

	return IRQ_HANDLED;
}

static irqreturn_t enic_isr_msi(int irq, void *data)
{
	struct enic *enic = data;

	/* With MSI, there is no sharing of interrupts, so this is
	 * our interrupt and there is no need to ack it.  The device
	 * is not providing per-vector masking, so the OS will not
	 * write to PCI config space to mask/unmask the interrupt.
	 * We're using mask_on_assertion for MSI, so the device
	 * automatically masks the interrupt when the interrupt is
	 * generated.  Later, when exiting polling, the interrupt
	 * will be unmasked (see enic_poll).
	 *
	 * Also, the device uses the same PCIe Traffic Class (TC)
	 * for Memory Write data and MSI, so there are no ordering
	 * issues; the MSI will always arrive at the Root Complex
	 * _after_ corresponding Memory Writes (i.e. descriptor
	 * writes).
	 */

	napi_schedule_irqoff(&enic->napi[0]);

	return IRQ_HANDLED;
}

static irqreturn_t enic_isr_msix(int irq, void *data)
{
	struct napi_struct *napi = data;

	napi_schedule_irqoff(napi);

	return IRQ_HANDLED;
}

static irqreturn_t enic_isr_msix_err(int irq, void *data)
{
	struct enic *enic = data;
	unsigned int intr = enic_msix_err_intr(enic);

	vnic_intr_return_all_credits(&enic->intr[intr]);

	if (enic_log_q_error(enic))
		/* schedule recovery from WQ/RQ error */
		schedule_work(&enic->reset);

	return IRQ_HANDLED;
}

static irqreturn_t enic_isr_msix_notify(int irq, void *data)
{
	struct enic *enic = data;
	unsigned int intr = enic_msix_notify_intr(enic);

	enic_notify_check(enic);
	vnic_intr_return_all_credits(&enic->intr[intr]);

	return IRQ_HANDLED;
}

static int enic_queue_wq_skb_cont(struct enic *enic, struct vnic_wq *wq,
				  struct sk_buff *skb, unsigned int len_left,
				  int loopback)
{
	const skb_frag_t *frag;
	dma_addr_t dma_addr;

	/* Queue additional data fragments */
	for (frag = skb_shinfo(skb)->frags; len_left; frag++) {
		len_left -= skb_frag_size(frag);
		dma_addr = skb_frag_dma_map(&enic->pdev->dev, frag, 0,
					    skb_frag_size(frag),
					    DMA_TO_DEVICE);
		if (unlikely(enic_dma_map_check(enic, dma_addr)))
			return -ENOMEM;
		enic_queue_wq_desc_cont(wq, skb, dma_addr, skb_frag_size(frag),
					(len_left == 0),	/* EOP? */
					loopback);
	}

	return 0;
}

static int enic_queue_wq_skb_vlan(struct enic *enic, struct vnic_wq *wq,
				  struct sk_buff *skb, int vlan_tag_insert,
				  unsigned int vlan_tag, int loopback)
{
	unsigned int head_len = skb_headlen(skb);
	unsigned int len_left = skb->len - head_len;
	int eop = (len_left == 0);
	dma_addr_t dma_addr;
	int err = 0;

	dma_addr = dma_map_single(&enic->pdev->dev, skb->data, head_len,
				  DMA_TO_DEVICE);
	if (unlikely(enic_dma_map_check(enic, dma_addr)))
		return -ENOMEM;

	/* Queue the main skb fragment. The fragments are no larger
	 * than max MTU(9000)+ETH_HDR_LEN(14) bytes, which is less
	 * than WQ_ENET_MAX_DESC_LEN length. So only one descriptor
	 * per fragment is queued.
	 */
	enic_queue_wq_desc(wq, skb, dma_addr, head_len,	vlan_tag_insert,
			   vlan_tag, eop, loopback);

	if (!eop)
		err = enic_queue_wq_skb_cont(enic, wq, skb, len_left, loopback);

	/* The enic_queue_wq_desc() above does not do HW checksum */
	enic->wq[wq->index].stats.csum_none++;
	enic->wq[wq->index].stats.packets++;
	enic->wq[wq->index].stats.bytes += skb->len;

	return err;
}

static int enic_queue_wq_skb_csum_l4(struct enic *enic, struct vnic_wq *wq,
				     struct sk_buff *skb, int vlan_tag_insert,
				     unsigned int vlan_tag, int loopback)
{
	unsigned int head_len = skb_headlen(skb);
	unsigned int len_left = skb->len - head_len;
	unsigned int hdr_len = skb_checksum_start_offset(skb);
	unsigned int csum_offset = hdr_len + skb->csum_offset;
	int eop = (len_left == 0);
	dma_addr_t dma_addr;
	int err = 0;

	dma_addr = dma_map_single(&enic->pdev->dev, skb->data, head_len,
				  DMA_TO_DEVICE);
	if (unlikely(enic_dma_map_check(enic, dma_addr)))
		return -ENOMEM;

	/* Queue the main skb fragment. The fragments are no larger
	 * than max MTU(9000)+ETH_HDR_LEN(14) bytes, which is less
	 * than WQ_ENET_MAX_DESC_LEN length. So only one descriptor
	 * per fragment is queued.
	 */
	enic_queue_wq_desc_csum_l4(wq, skb, dma_addr, head_len,	csum_offset,
				   hdr_len, vlan_tag_insert, vlan_tag, eop,
				   loopback);

	if (!eop)
		err = enic_queue_wq_skb_cont(enic, wq, skb, len_left, loopback);

	enic->wq[wq->index].stats.csum_partial++;
	enic->wq[wq->index].stats.packets++;
	enic->wq[wq->index].stats.bytes += skb->len;

	return err;
}

static void enic_preload_tcp_csum_encap(struct sk_buff *skb)
{
	const struct ethhdr *eth = (struct ethhdr *)skb_inner_mac_header(skb);

	switch (eth->h_proto) {
	case ntohs(ETH_P_IP):
		inner_ip_hdr(skb)->check = 0;
		inner_tcp_hdr(skb)->check =
			~csum_tcpudp_magic(inner_ip_hdr(skb)->saddr,
					   inner_ip_hdr(skb)->daddr, 0,
					   IPPROTO_TCP, 0);
		break;
	case ntohs(ETH_P_IPV6):
		inner_tcp_hdr(skb)->check =
			~csum_ipv6_magic(&inner_ipv6_hdr(skb)->saddr,
					 &inner_ipv6_hdr(skb)->daddr, 0,
					 IPPROTO_TCP, 0);
		break;
	default:
		WARN_ONCE(1, "Non ipv4/ipv6 inner pkt for encap offload");
		break;
	}
}

static void enic_preload_tcp_csum(struct sk_buff *skb)
{
	/* Preload TCP csum field with IP pseudo hdr calculated
	 * with IP length set to zero.  HW will later add in length
	 * to each TCP segment resulting from the TSO.
	 */

	if (skb->protocol == cpu_to_be16(ETH_P_IP)) {
		ip_hdr(skb)->check = 0;
		tcp_hdr(skb)->check = ~csum_tcpudp_magic(ip_hdr(skb)->saddr,
			ip_hdr(skb)->daddr, 0, IPPROTO_TCP, 0);
	} else if (skb->protocol == cpu_to_be16(ETH_P_IPV6)) {
		tcp_v6_gso_csum_prep(skb);
	}
}

static int enic_queue_wq_skb_tso(struct enic *enic, struct vnic_wq *wq,
				 struct sk_buff *skb, unsigned int mss,
				 int vlan_tag_insert, unsigned int vlan_tag,
				 int loopback)
{
	unsigned int frag_len_left = skb_headlen(skb);
	unsigned int len_left = skb->len - frag_len_left;
	int eop = (len_left == 0);
	unsigned int offset = 0;
	unsigned int hdr_len;
	dma_addr_t dma_addr;
	unsigned int pkts;
	unsigned int len;
	skb_frag_t *frag;

	if (skb->encapsulation) {
		hdr_len = skb_inner_tcp_all_headers(skb);
		enic_preload_tcp_csum_encap(skb);
		enic->wq[wq->index].stats.encap_tso++;
	} else {
		hdr_len = skb_tcp_all_headers(skb);
		enic_preload_tcp_csum(skb);
		enic->wq[wq->index].stats.tso++;
	}

	/* Queue WQ_ENET_MAX_DESC_LEN length descriptors
	 * for the main skb fragment
	 */
	while (frag_len_left) {
		len = min(frag_len_left, (unsigned int)WQ_ENET_MAX_DESC_LEN);
		dma_addr = dma_map_single(&enic->pdev->dev,
					  skb->data + offset, len,
					  DMA_TO_DEVICE);
		if (unlikely(enic_dma_map_check(enic, dma_addr)))
			return -ENOMEM;
		enic_queue_wq_desc_tso(wq, skb, dma_addr, len, mss, hdr_len,
				       vlan_tag_insert, vlan_tag,
				       eop && (len == frag_len_left), loopback);
		frag_len_left -= len;
		offset += len;
	}

	if (eop)
		goto tso_out_stats;

	/* Queue WQ_ENET_MAX_DESC_LEN length descriptors
	 * for additional data fragments
	 */
	for (frag = skb_shinfo(skb)->frags; len_left; frag++) {
		len_left -= skb_frag_size(frag);
		frag_len_left = skb_frag_size(frag);
		offset = 0;

		while (frag_len_left) {
			len = min(frag_len_left,
				(unsigned int)WQ_ENET_MAX_DESC_LEN);
			dma_addr = skb_frag_dma_map(&enic->pdev->dev, frag,
						    offset, len,
						    DMA_TO_DEVICE);
			if (unlikely(enic_dma_map_check(enic, dma_addr)))
				return -ENOMEM;
			enic_queue_wq_desc_cont(wq, skb, dma_addr, len,
						(len_left == 0) &&
						 (len == frag_len_left),/*EOP*/
						loopback);
			frag_len_left -= len;
			offset += len;
		}
	}

tso_out_stats:
	/* calculate how many packets tso sent */
	len = skb->len - hdr_len;
	pkts = len / mss;
	if ((len % mss) > 0)
		pkts++;
	enic->wq[wq->index].stats.packets += pkts;
	enic->wq[wq->index].stats.bytes += (len + (pkts * hdr_len));

	return 0;
}

static inline int enic_queue_wq_skb_encap(struct enic *enic, struct vnic_wq *wq,
					  struct sk_buff *skb,
					  int vlan_tag_insert,
					  unsigned int vlan_tag, int loopback)
{
	unsigned int head_len = skb_headlen(skb);
	unsigned int len_left = skb->len - head_len;
	/* Hardware will overwrite the checksum fields, calculating from
	 * scratch and ignoring the value placed by software.
	 * Offload mode = 00
	 * mss[2], mss[1], mss[0] bits are set
	 */
	unsigned int mss_or_csum = 7;
	int eop = (len_left == 0);
	dma_addr_t dma_addr;
	int err = 0;

	dma_addr = dma_map_single(&enic->pdev->dev, skb->data, head_len,
				  DMA_TO_DEVICE);
	if (unlikely(enic_dma_map_check(enic, dma_addr)))
		return -ENOMEM;

	enic_queue_wq_desc_ex(wq, skb, dma_addr, head_len, mss_or_csum, 0,
			      vlan_tag_insert, vlan_tag,
			      WQ_ENET_OFFLOAD_MODE_CSUM, eop, 1 /* SOP */, eop,
			      loopback);
	if (!eop)
		err = enic_queue_wq_skb_cont(enic, wq, skb, len_left, loopback);

	enic->wq[wq->index].stats.encap_csum++;
	enic->wq[wq->index].stats.packets++;
	enic->wq[wq->index].stats.bytes += skb->len;

	return err;
}

static inline int enic_queue_wq_skb(struct enic *enic,
	struct vnic_wq *wq, struct sk_buff *skb)
{
	unsigned int mss = skb_shinfo(skb)->gso_size;
	unsigned int vlan_tag = 0;
	int vlan_tag_insert = 0;
	int loopback = 0;
	int err;

	if (skb_vlan_tag_present(skb)) {
		/* VLAN tag from trunking driver */
		vlan_tag_insert = 1;
		vlan_tag = skb_vlan_tag_get(skb);
		enic->wq[wq->index].stats.add_vlan++;
	} else if (enic->loop_enable) {
		vlan_tag = enic->loop_tag;
		loopback = 1;
	}

	if (mss)
		err = enic_queue_wq_skb_tso(enic, wq, skb, mss,
					    vlan_tag_insert, vlan_tag,
					    loopback);
	else if (skb->encapsulation)
		err = enic_queue_wq_skb_encap(enic, wq, skb, vlan_tag_insert,
					      vlan_tag, loopback);
	else if (skb->ip_summed == CHECKSUM_PARTIAL)
		err = enic_queue_wq_skb_csum_l4(enic, wq, skb, vlan_tag_insert,
						vlan_tag, loopback);
	else
		err = enic_queue_wq_skb_vlan(enic, wq, skb, vlan_tag_insert,
					     vlan_tag, loopback);
	if (unlikely(err)) {
		struct vnic_wq_buf *buf;

		buf = wq->to_use->prev;
		/* while not EOP of previous pkt && queue not empty.
		 * For all non EOP bufs, os_buf is NULL.
		 */
		while (!buf->os_buf && (buf->next != wq->to_clean)) {
			enic_free_wq_buf(wq, buf);
			wq->ring.desc_avail++;
			buf = buf->prev;
		}
		wq->to_use = buf->next;
		dev_kfree_skb(skb);
	}
	return err;
}

/* netif_tx_lock held, process context with BHs disabled, or BH */
static netdev_tx_t enic_hard_start_xmit(struct sk_buff *skb,
	struct net_device *netdev)
{
	struct enic *enic = netdev_priv(netdev);
	struct vnic_wq *wq;
	unsigned int txq_map;
	struct netdev_queue *txq;

	txq_map = skb_get_queue_mapping(skb) % enic->wq_count;
	wq = &enic->wq[txq_map].vwq;

	if (skb->len <= 0) {
		dev_kfree_skb_any(skb);
		enic->wq[wq->index].stats.null_pkt++;
		return NETDEV_TX_OK;
	}

	txq = netdev_get_tx_queue(netdev, txq_map);

	/* Non-TSO sends must fit within ENIC_NON_TSO_MAX_DESC descs,
	 * which is very likely.  In the off chance it's going to take
	 * more than * ENIC_NON_TSO_MAX_DESC, linearize the skb.
	 */

	if (skb_shinfo(skb)->gso_size == 0 &&
	    skb_shinfo(skb)->nr_frags + 1 > ENIC_NON_TSO_MAX_DESC &&
	    skb_linearize(skb)) {
		dev_kfree_skb_any(skb);
		enic->wq[wq->index].stats.skb_linear_fail++;
		return NETDEV_TX_OK;
	}

	spin_lock(&enic->wq[txq_map].lock);

	if (vnic_wq_desc_avail(wq) <
	    skb_shinfo(skb)->nr_frags + ENIC_DESC_MAX_SPLITS) {
		netif_tx_stop_queue(txq);
		/* This is a hard error, log it */
		netdev_err(netdev, "BUG! Tx ring full when queue awake!\n");
		spin_unlock(&enic->wq[txq_map].lock);
		enic->wq[wq->index].stats.desc_full_awake++;
		return NETDEV_TX_BUSY;
	}

	if (enic_queue_wq_skb(enic, wq, skb))
		goto error;

	if (vnic_wq_desc_avail(wq) < MAX_SKB_FRAGS + ENIC_DESC_MAX_SPLITS) {
		netif_tx_stop_queue(txq);
		enic->wq[wq->index].stats.stopped++;
	}
	skb_tx_timestamp(skb);
	if (!netdev_xmit_more() || netif_xmit_stopped(txq))
		vnic_wq_doorbell(wq);

error:
	spin_unlock(&enic->wq[txq_map].lock);

	return NETDEV_TX_OK;
}

/* rcu_read_lock potentially held, nominally process context */
static void enic_get_stats(struct net_device *netdev,
			   struct rtnl_link_stats64 *net_stats)
{
	struct enic *enic = netdev_priv(netdev);
	struct vnic_stats *stats;
	u64 pkt_truncated = 0;
	u64 bad_fcs = 0;
	int err;
	int i;

	err = enic_dev_stats_dump(enic, &stats);
	/* return only when dma_alloc_coherent fails in vnic_dev_stats_dump
	 * For other failures, like devcmd failure, we return previously
	 * recorded stats.
	 */
	if (err == -ENOMEM)
		return;

	net_stats->tx_packets = stats->tx.tx_frames_ok;
	net_stats->tx_bytes = stats->tx.tx_bytes_ok;
	net_stats->tx_errors = stats->tx.tx_errors;
	net_stats->tx_dropped = stats->tx.tx_drops;

	net_stats->rx_packets = stats->rx.rx_frames_ok;
	net_stats->rx_bytes = stats->rx.rx_bytes_ok;
	net_stats->rx_errors = stats->rx.rx_errors;
	net_stats->multicast = stats->rx.rx_multicast_frames_ok;

	for (i = 0; i < enic->rq_count; i++) {
		struct enic_rq_stats *rqs = &enic->rq[i].stats;

		if (!enic->rq[i].vrq.ctrl)
			break;
		pkt_truncated += rqs->pkt_truncated;
		bad_fcs += rqs->bad_fcs;
	}
	net_stats->rx_over_errors = pkt_truncated;
	net_stats->rx_crc_errors = bad_fcs;
	net_stats->rx_dropped = stats->rx.rx_no_bufs + stats->rx.rx_drop;
}

static int enic_mc_sync(struct net_device *netdev, const u8 *mc_addr)
{
	struct enic *enic = netdev_priv(netdev);

	if (enic->mc_count == ENIC_MULTICAST_PERFECT_FILTERS) {
		unsigned int mc_count = netdev_mc_count(netdev);

		netdev_warn(netdev, "Registering only %d out of %d multicast addresses\n",
			    ENIC_MULTICAST_PERFECT_FILTERS, mc_count);

		return -ENOSPC;
	}

	enic_dev_add_addr(enic, mc_addr);
	enic->mc_count++;

	return 0;
}

static int enic_mc_unsync(struct net_device *netdev, const u8 *mc_addr)
{
	struct enic *enic = netdev_priv(netdev);

	enic_dev_del_addr(enic, mc_addr);
	enic->mc_count--;

	return 0;
}

static int enic_uc_sync(struct net_device *netdev, const u8 *uc_addr)
{
	struct enic *enic = netdev_priv(netdev);

	if (enic->uc_count == ENIC_UNICAST_PERFECT_FILTERS) {
		unsigned int uc_count = netdev_uc_count(netdev);

		netdev_warn(netdev, "Registering only %d out of %d unicast addresses\n",
			    ENIC_UNICAST_PERFECT_FILTERS, uc_count);

		return -ENOSPC;
	}

	enic_dev_add_addr(enic, uc_addr);
	enic->uc_count++;

	return 0;
}

static int enic_uc_unsync(struct net_device *netdev, const u8 *uc_addr)
{
	struct enic *enic = netdev_priv(netdev);

	enic_dev_del_addr(enic, uc_addr);
	enic->uc_count--;

	return 0;
}

void enic_reset_addr_lists(struct enic *enic)
{
	struct net_device *netdev = enic->netdev;

	netif_addr_lock_bh(netdev);
	__dev_uc_unsync(netdev, NULL);
	__dev_mc_unsync(netdev, NULL);
	enic->mc_count = 0;
	enic->uc_count = 0;
	enic->flags = 0;
	netif_addr_unlock_bh(netdev);

	enic->vf_pkt_filter_valid = false;
}

static int enic_set_mac_addr(struct net_device *netdev, char *addr)
{
	struct enic *enic = netdev_priv(netdev);

	if (enic_is_dynamic(enic) || enic_is_sriov_vf(enic)) {
		if (!is_valid_ether_addr(addr) && !is_zero_ether_addr(addr))
			return -EADDRNOTAVAIL;
	} else {
		if (!is_valid_ether_addr(addr))
			return -EADDRNOTAVAIL;
	}

	eth_hw_addr_set(netdev, addr);

	return 0;
}

static void enic_vf_station_recovery_required(struct enic *enic)
{
	enic_mbox_vf_require_reconnect(enic);
}

static void enic_vf_station_addr_set(struct enic *enic, const u8 *addr)
{
	ether_addr_copy(enic->vf_station_addr, addr);
	enic->vf_station_addr_valid = true;
}

static int enic_vf_keep_nonstation_sync(struct net_device *netdev,
					const u8 *addr)
{
	struct enic *enic = netdev_priv(netdev);

	if (!ether_addr_equal(addr, enic->vf_station_addr))
		return -ENOENT;
	if (WARN_ON_ONCE(!enic->uc_count))
		return 0;
	enic->uc_count--;

	return 0;
}

static void enic_vf_station_sync_reset(struct enic *enic)
{
	if (!enic->vf_station_addr_valid)
		return;

	/* The PF keys its MAC ledger by address. A station entry is also the
	 * receive filter for that address and must not retain a second core
	 * synchronization reference which could later delete the station.
	 */
	netif_addr_lock_bh(enic->netdev);
	__dev_uc_unsync(enic->netdev, enic_vf_keep_nonstation_sync);
	netif_addr_unlock_bh(enic->netdev);
}

static int enic_vf_station_addr_del(struct enic *enic)
{
	int err;

	if (!enic->vf_station_addr_valid)
		return 0;

	err = enic_mbox_vf_add_del_mac(enic, enic->vf_station_addr,
				       false, true);
	if (!err) {
		enic->vf_station_addr_valid = false;
	} else if (READ_ONCE(enic->mbox_tx_poisoned)) {
		enic_mbox_vf_link_state_set_running(enic, false);
	} else if (err == -EACCES) {
		/* A definitive rejected DELETE leaves an unrequested station
		 * filter installed. Fresh registration is the cleanup boundary.
		 */
		enic_vf_station_recovery_required(enic);
	}

	return err;
}

/* End every replacement with an equal-address DEL+ADD pair. A bare ADD could
 * report DUPLICATE for a secondary exact filter without applying the current
 * station-address policy. If another station is tracked, delete it first in
 * the same compound request.
 */
static int enic_vf_station_addr_replace(struct enic *enic, const u8 *addr,
					bool *policy_rejected)
{
	struct enic_mac_addr macs[3] = {};
	bool all_deletes_skipped = true;
	bool deletes_converged = true;
	u16 num_macs = 0;
	unsigned int i;
	u16 result;
	int err;

	if (policy_rejected)
		*policy_rejected = false;

	if (enic->vf_station_addr_valid &&
	    !ether_addr_equal(enic->vf_station_addr, addr)) {
		ether_addr_copy(macs[num_macs].addr, enic->vf_station_addr);
		macs[num_macs++].flags =
			cpu_to_le16(ENIC_MAC_ADDR_FLAG_STATION);
	}
	ether_addr_copy(macs[num_macs].addr, addr);
	macs[num_macs++].flags = cpu_to_le16(ENIC_MAC_ADDR_FLAG_STATION);
	ether_addr_copy(macs[num_macs].addr, addr);
	macs[num_macs++].flags = cpu_to_le16(ENIC_MAC_ADDR_FLAG_ADD |
					    ENIC_MAC_ADDR_FLAG_STATION);

	err = enic_mbox_vf_add_del_macs(enic, macs, num_macs);
	if (err) {
		if (READ_ONCE(enic->mbox_tx_poisoned))
			enic_mbox_vf_link_state_set_running(enic, false);
		return err;
	}

	for (i = 0; i < num_macs - 1; i++) {
		result = le16_to_cpu(macs[i].flags) &
			 ENIC_MAC_ADDR_FLAG_REPLY_MASK;
		if (result != ENIC_MAC_ADDR_FLAG_SKIPPED)
			all_deletes_skipped = false;
		if (result && result != ENIC_MAC_ADDR_FLAG_NOT_FOUND)
			deletes_converged = false;
	}
	result = le16_to_cpu(macs[num_macs - 1].flags) &
		 ENIC_MAC_ADDR_FLAG_REPLY_MASK;
	if (deletes_converged && !result)
		return 0;

	/* A policy-rejected ADD can be reported with all preceding DELETEs
	 * skipped. No operation changed state in that coherent result tuple.
	 */
	if (all_deletes_skipped && result) {
		if (policy_rejected)
			*policy_rejected =
				result == ENIC_MAC_ADDR_FLAG_NOT_PERMITTED;
		if (result & (ENIC_MAC_ADDR_FLAG_DUPLICATE |
			      ENIC_MAC_ADDR_FLAG_PERMANENT_MASK))
			return -EACCES;
		return -EIO;
	}

	/* After any other partial or contradictory result, the VF does not know
	 * which station address the PF kept. Re-register before accepting traffic.
	 */
	enic_vf_station_recovery_required(enic);
	for (i = 0; i < num_macs; i++)
		if (le16_to_cpu(macs[i].flags) &
		    ENIC_MAC_ADDR_FLAG_PERMANENT_MASK)
			return -EACCES;

	return -EIO;
}

static void enic_vf_admin_mac_cache_selected(struct enic *enic,
					     const u8 *addr)
{
	/* A zero administrative policy delegates the operational address to
	 * the VF. Preserve a successful user selection across reconnects.
	 */
	spin_lock_bh(&enic->vf_admin_mac_lock);
	if (is_zero_ether_addr(enic->vf_admin_mac)) {
		ether_addr_copy(enic->vf_admin_mac_random_addr, addr);
		enic->vf_admin_mac_random_valid = true;
	}
	spin_unlock_bh(&enic->vf_admin_mac_lock);
}

static void enic_vf_admin_mac_work(struct work_struct *work)
{
	struct enic *enic = container_of(to_delayed_work(work), struct enic,
					 vf_admin_mac_work);
	u8 policy[ETH_ALEN] __aligned(2);
	u8 selected[ETH_ALEN] __aligned(2);
	unsigned long delay = 0;
	u32 generation = 0;
	bool changed;
	bool mutated = false;
	bool reschedule = false;
	bool station_installed = false;
	bool stale = false;
	bool zero_policy;
	bool pending;
	int err = 0;

	spin_lock_bh(&enic->vf_admin_mac_lock);
	pending = enic->vf_admin_mac_pending &&
		enic->vf_admin_mac_work_enabled;
	spin_unlock_bh(&enic->vf_admin_mac_lock);
	if (!pending)
		return;

	/* Teardown owns RTNL while synchronously cancelling this work. Do not
	 * block that owner.
	 */
	if (!rtnl_trylock()) {
		spin_lock_bh(&enic->vf_admin_mac_lock);
		if (enic->vf_admin_mac_pending &&
		    enic->vf_admin_mac_work_enabled)
			mod_delayed_work(system_percpu_wq,
					 &enic->vf_admin_mac_work,
					 msecs_to_jiffies(10));
		spin_unlock_bh(&enic->vf_admin_mac_lock);
		return;
	}

	spin_lock_bh(&enic->vf_admin_mac_lock);
	pending = enic->vf_admin_mac_pending &&
		enic->vf_admin_mac_work_enabled;
	if (pending) {
		ether_addr_copy(policy, enic->vf_admin_mac);
		generation = enic->vf_admin_mac_generation;
		zero_policy = is_zero_ether_addr(policy);
		if (zero_policy && enic->vf_admin_mac_random_valid)
			ether_addr_copy(selected,
					enic->vf_admin_mac_random_addr);
	}
	spin_unlock_bh(&enic->vf_admin_mac_lock);
	if (!pending)
		goto unlock;

	if (zero_policy && !READ_ONCE(enic->vf_admin_mac_random_valid)) {
		eth_random_addr(selected);
		spin_lock_bh(&enic->vf_admin_mac_lock);
		if (!enic->vf_admin_mac_pending ||
		    !enic->vf_admin_mac_work_enabled ||
		    enic->vf_admin_mac_generation != generation ||
		    !is_zero_ether_addr(enic->vf_admin_mac)) {
			stale = true;
		} else if (enic->vf_admin_mac_random_valid) {
			ether_addr_copy(selected,
					enic->vf_admin_mac_random_addr);
		} else {
			ether_addr_copy(enic->vf_admin_mac_random_addr, selected);
			enic->vf_admin_mac_random_valid = true;
		}
		spin_unlock_bh(&enic->vf_admin_mac_lock);
		if (stale)
			goto unlock;
	} else if (!zero_policy) {
		ether_addr_copy(selected, policy);
	}

	if (!netif_device_present(enic->netdev) ||
	    !READ_ONCE(enic->vf_registered)) {
		err = -EAGAIN;
		goto unlock;
	}

	/* A nonzero notification describes a station address the PF has already
	 * installed. Zero delegates selection to the VF, which registers the
	 * selected random address through the policy-safe replacement request.
	 */
	if (!READ_ONCE(enic->datapath_open)) {
		station_installed = !zero_policy &&
			(!enic->vf_station_addr_valid ||
			 ether_addr_equal(enic->vf_station_addr, selected));
	} else if (zero_policy) {
		mutated = true;
		err = enic_vf_station_addr_replace(enic, selected, NULL);
		station_installed = !err;
	} else if (enic->vf_station_addr_valid &&
		   !ether_addr_equal(enic->vf_station_addr, selected)) {
		mutated = true;
		err = enic_vf_station_addr_del(enic);
		station_installed = !err;
	} else {
		station_installed = true;
	}
	if (err)
		goto unlock;

	spin_lock_bh(&enic->vf_admin_mac_lock);
	if (!enic->vf_admin_mac_pending ||
	    !enic->vf_admin_mac_work_enabled ||
	    enic->vf_admin_mac_generation != generation) {
		stale = true;
		/* If policy changed while the request was running, the completed
		 * station change may no longer match it. Record recovery while holding
		 * vf_admin_mac_lock, which also protects VF worker shutdown. Teardown
		 * therefore either suppresses the update or sees it first, and already
		 * uses unregister/register to clear old state.
		 */
		if (mutated && enic->vf_admin_mac_work_enabled)
			enic_vf_station_recovery_required(enic);
	} else {
		enic->vf_admin_mac_pending = false;
		enic->vf_admin_mac_retries = 0;
		enic->vf_admin_mac_recovery_attempted = false;
		if (!zero_policy)
			enic->vf_admin_mac_random_valid = false;
	}
	spin_unlock_bh(&enic->vf_admin_mac_lock);
	if (stale)
		goto unlock;

	changed = !ether_addr_equal(enic->netdev->dev_addr, selected);
	enic_vf_station_sync_reset(enic);
	if (changed)
		dev_addr_set_sync(enic->netdev, selected);
	if (changed || (!zero_policy &&
			enic->netdev->addr_assign_type == NET_ADDR_RANDOM))
		enic->netdev->addr_assign_type = zero_policy ?
			NET_ADDR_RANDOM : NET_ADDR_SET;
	ether_addr_copy(enic->mac_addr, selected);
	if (station_installed)
		enic_vf_station_addr_set(enic, selected);
	enic_vf_station_sync_reset(enic);
	if (enic->netdev->reg_state == NETREG_REGISTERED) {
		if (changed)
			call_netdevice_notifiers(NETDEV_CHANGEADDR,
						 enic->netdev);
		netif_rx_mode_schedule_update(enic->netdev);
	}
	netdev_info(enic->netdev, "MBOX: admin MAC set to %pM\n", selected);

unlock:
	rtnl_unlock();

	spin_lock_bh(&enic->vf_admin_mac_lock);
	if (err && enic->vf_admin_mac_pending &&
	    enic->vf_admin_mac_work_enabled &&
	    generation == enic->vf_admin_mac_generation &&
	    !READ_ONCE(enic->mbox_send_disabled)) {
		if (enic->vf_admin_mac_retries <
		    ENIC_VF_ADMIN_MAC_MAX_RETRIES) {
			enic->vf_admin_mac_retries++;
			reschedule = true;
			delay = msecs_to_jiffies(ENIC_VF_ADMIN_MAC_RETRY_MS);
		} else if (!enic->vf_admin_mac_recovery_attempted) {
			enic->vf_admin_mac_recovery_attempted = true;
			/* vf_admin_mac_lock also protects VF worker shutdown. */
			enic_vf_station_recovery_required(enic);
		}
	}
	if (enic->vf_admin_mac_pending &&
	    enic->vf_admin_mac_work_enabled &&
	    generation != enic->vf_admin_mac_generation) {
		reschedule = true;
		delay = 0;
	}
	if (enic->vf_admin_mac_pending && reschedule)
		mod_delayed_work(system_percpu_wq,
				 &enic->vf_admin_mac_work, delay);
	spin_unlock_bh(&enic->vf_admin_mac_lock);
}

void enic_vf_admin_mac_notify(struct enic *enic, const u8 *addr)
{
	bool new_policy;

	spin_lock_bh(&enic->vf_admin_mac_lock);
	new_policy = !enic->vf_admin_mac_pending ||
		!ether_addr_equal(enic->vf_admin_mac, addr);
	if (new_policy) {
		ether_addr_copy(enic->vf_admin_mac, addr);
		if (!is_zero_ether_addr(addr))
			enic->vf_admin_mac_random_valid = false;
		enic->vf_admin_mac_pending = true;
		enic->vf_admin_mac_generation++;
		enic->vf_admin_mac_retries = 0;
		enic->vf_admin_mac_recovery_attempted = false;
	}
	if (new_policy && enic->vf_admin_mac_work_enabled)
		mod_delayed_work(system_percpu_wq,
				 &enic->vf_admin_mac_work, 0);
	spin_unlock_bh(&enic->vf_admin_mac_lock);
}

void enic_vf_admin_mac_quiesce(struct enic *enic)
{
	spin_lock_bh(&enic->vf_admin_mac_lock);
	enic->vf_admin_mac_work_enabled = false;
	enic->vf_admin_mac_generation++;
	spin_unlock_bh(&enic->vf_admin_mac_lock);
	cancel_delayed_work_sync(&enic->vf_admin_mac_work);
}

void enic_vf_admin_mac_rearm(struct enic *enic)
{
	spin_lock_bh(&enic->vf_admin_mac_lock);
	enic->vf_admin_mac_work_enabled = true;
	if (enic->vf_admin_mac_pending)
		mod_delayed_work(system_percpu_wq,
				 &enic->vf_admin_mac_work, 0);
	spin_unlock_bh(&enic->vf_admin_mac_lock);
}

void enic_vf_admin_mac_purge(struct enic *enic)
{
	enic_vf_admin_mac_quiesce(enic);
	spin_lock_bh(&enic->vf_admin_mac_lock);
	enic->vf_admin_mac_pending = false;
	enic->vf_admin_mac_random_valid = false;
	enic->vf_admin_mac_recovery_attempted = false;
	enic->vf_admin_mac_retries = 0;
	enic->vf_admin_mac_generation++;
	spin_unlock_bh(&enic->vf_admin_mac_lock);
}

/* CMD_GET_MAC_ADDR is the PF-owned policy store. Re-read it after REGISTER so
 * a lost notification cannot leave the VF using stale administrative policy.
 */
static int enic_vf_admin_mac_refresh(struct enic *enic)
{
	u8 previous_policy[ETH_ALEN] __aligned(2);
	u8 random_addr[ETH_ALEN] __aligned(2);
	u8 selected[ETH_ALEN] __aligned(2);
	u8 policy[ETH_ALEN] __aligned(2);
	u32 generation;
	bool apply_policy;
	bool changed;
	bool pending;
	bool policy_changed;
	bool zero_policy;
	unsigned int attempt;
	int err;

	for (attempt = 0; attempt < ENIC_VF_ADMIN_MAC_REFRESH_RETRIES;
	     attempt++) {
		spin_lock_bh(&enic->vf_admin_mac_lock);
		generation = enic->vf_admin_mac_generation;
		pending = enic->vf_admin_mac_pending;
		ether_addr_copy(previous_policy, enic->vf_admin_mac);
		spin_unlock_bh(&enic->vf_admin_mac_lock);

		err = enic_dev_get_mac_addr(enic, policy);
		if (err)
			return err;
		if (is_multicast_ether_addr(policy))
			return -EADDRNOTAVAIL;

		zero_policy = is_zero_ether_addr(policy);
		if (zero_policy)
			eth_random_addr(random_addr);

		spin_lock_bh(&enic->vf_admin_mac_lock);
		if (enic->vf_admin_mac_generation != generation) {
			spin_unlock_bh(&enic->vf_admin_mac_lock);
			continue;
		}

		policy_changed = !ether_addr_equal(previous_policy, policy);
		apply_policy = pending || policy_changed ||
			!is_valid_ether_addr(enic->netdev->dev_addr) ||
			(!zero_policy &&
			 !ether_addr_equal(enic->netdev->dev_addr, policy));
		if (!apply_policy) {
			ether_addr_copy(selected, enic->netdev->dev_addr);
			if (zero_policy) {
				ether_addr_copy(enic->vf_admin_mac_random_addr,
						selected);
				enic->vf_admin_mac_random_valid = true;
			}
		} else if (zero_policy && enic->vf_admin_mac_random_valid) {
			ether_addr_copy(selected,
					enic->vf_admin_mac_random_addr);
		} else if (zero_policy) {
			ether_addr_copy(selected, random_addr);
			ether_addr_copy(enic->vf_admin_mac_random_addr, selected);
			enic->vf_admin_mac_random_valid = true;
		} else {
			ether_addr_copy(selected, policy);
			enic->vf_admin_mac_random_valid = false;
		}
		ether_addr_copy(enic->vf_admin_mac, policy);
		enic->vf_admin_mac_pending = false;
		enic->vf_admin_mac_recovery_attempted = false;
		enic->vf_admin_mac_retries = 0;
		enic->vf_admin_mac_generation++;
		spin_unlock_bh(&enic->vf_admin_mac_lock);

		changed = !ether_addr_equal(enic->netdev->dev_addr, selected);
		if (changed) {
			if (enic->netdev->reg_state == NETREG_REGISTERED)
				dev_addr_set_sync(enic->netdev, selected);
			else
				eth_hw_addr_set(enic->netdev, selected);
		}
		if (zero_policy && changed)
			enic->netdev->addr_assign_type = NET_ADDR_RANDOM;
		else if (!zero_policy &&
			 enic->netdev->reg_state == NETREG_REGISTERED &&
			 (changed ||
			  enic->netdev->addr_assign_type == NET_ADDR_RANDOM))
			enic->netdev->addr_assign_type = NET_ADDR_SET;
		ether_addr_copy(enic->mac_addr, selected);
		if (changed && enic->netdev->reg_state == NETREG_REGISTERED)
			call_netdevice_notifiers(NETDEV_CHANGEADDR,
						 enic->netdev);

		return 0;
	}

	return -EAGAIN;
}

static int enic_vf_station_addr_open(struct enic *enic)
{
	struct net_device *netdev = enic->netdev;
	u8 requested[ETH_ALEN] __aligned(2);
	bool policy_rejected;
	int err;

	ether_addr_copy(requested, netdev->dev_addr);
	err = enic_vf_station_addr_replace(enic, requested, &policy_rejected);
	if (!policy_rejected || !READ_ONCE(enic->vf_registered) ||
	    READ_ONCE(enic->mbox_send_disabled))
		return err;

	/* PF policy can change after the last refresh, with its notification
	 * still in flight. A clean rejection permits one attempt at the new MAC.
	 */
	err = enic_vf_admin_mac_refresh(enic);
	if (err)
		return err;
	if (ether_addr_equal(requested, netdev->dev_addr))
		return -EACCES;

	return enic_vf_station_addr_replace(enic, netdev->dev_addr, NULL);
}

static int enic_set_mac_address_dynamic(struct net_device *netdev, void *p)
{
	struct enic *enic = netdev_priv(netdev);
	struct sockaddr *saddr = p;
	char *addr = saddr->sa_data;
	int err;

	if (enic_is_sriov_vf_v2(enic)) {
		if (!is_valid_ether_addr(addr))
			return -EADDRNOTAVAIL;

		spin_lock_bh(&enic->vf_admin_mac_lock);
		err = is_valid_ether_addr(enic->vf_admin_mac) &&
		      !ether_addr_equal(enic->vf_admin_mac, addr);
		spin_unlock_bh(&enic->vf_admin_mac_lock);
		if (err)
			return -EPERM;
		if (ether_addr_equal(addr, netdev->dev_addr))
			return 0;

		if (READ_ONCE(enic->datapath_open) &&
		    !READ_ONCE(enic->vf_registered))
			return -ENODEV;

		/* An internal reset keeps IFF_UP set while its failed reopen leaves
		 * the datapath closed. Cache the requested address in that state; the
		 * next successful open installs it together with the datapath.
		 */
		if (!READ_ONCE(enic->datapath_open)) {
			err = enic_set_mac_addr(netdev, addr);
			if (!err)
				enic_vf_admin_mac_cache_selected(enic, addr);
			return err;
		}

		/* Keep the old software address visible until the complete station
		 * replacement proves convergence.
		 */
		err = enic_vf_station_addr_replace(enic, addr, NULL);
		if (err)
			return err;

		enic_vf_station_sync_reset(enic);
		err = enic_set_mac_addr(netdev, addr);
		if (!err) {
			enic_vf_station_addr_set(enic, addr);
			enic_vf_station_sync_reset(enic);
			enic_vf_admin_mac_cache_selected(enic, addr);
			netif_rx_mode_schedule_update(netdev);
		}

		return err;
	}

	if (netif_running(enic->netdev)) {
		err = enic_dev_del_station_addr(enic);
		if (err)
			return err;
	}

	err = enic_set_mac_addr(netdev, addr);
	if (err)
		return err;

	if (netif_running(enic->netdev)) {
		err = enic_dev_add_station_addr(enic);
		if (err)
			return err;
	}

	return err;
}

static int enic_set_mac_address(struct net_device *netdev, void *p)
{
	struct sockaddr *saddr = p;
	char *addr = saddr->sa_data;
	struct enic *enic = netdev_priv(netdev);
	int err;

	err = enic_dev_del_station_addr(enic);
	if (err)
		return err;

	err = enic_set_mac_addr(netdev, addr);
	if (err)
		return err;

	return enic_dev_add_station_addr(enic);
}

static u16 enic_rx_mode_to_pkt_filter(struct net_device *netdev,
				      unsigned int uc_count,
				      unsigned int mc_count)
{
	u16 flags = CMD_PFILTER_DIRECTED;

	if (netdev->flags & IFF_MULTICAST)
		flags |= CMD_PFILTER_MULTICAST;
	if (netdev->flags & IFF_BROADCAST)
		flags |= CMD_PFILTER_BROADCAST;
	if ((netdev->flags & IFF_PROMISC) ||
	    uc_count > ENIC_UNICAST_PERFECT_FILTERS)
		flags |= CMD_PFILTER_PROMISCUOUS;
	if ((netdev->flags & IFF_ALLMULTI) ||
	    mc_count > ENIC_MULTICAST_PERFECT_FILTERS)
		flags |= CMD_PFILTER_ALL_MULTICAST;

	return flags;
}

/* Deployed async PFs count the station MAC in the 32-entry UC table. */
static bool enic_vf_uc_needs_promisc(unsigned int uc_count)
{
	return uc_count > ENIC_UNICAST_PERFECT_FILTERS - 1;
}

static int enic_vf_set_pkt_filter(struct enic *enic, u16 flags,
				  u16 *applied_flags)
{
	u16 applied;
	int err;

	/* The PF can change trust policy independently and thereby withdraw
	 * broad modes. Always refresh those requests so the returned applied
	 * flags remain authoritative. The other modes are not trust-gated and
	 * can be reused for ordinary address-list churn.
	 */
	if (!(flags & (CMD_PFILTER_PROMISCUOUS |
		       CMD_PFILTER_ALL_MULTICAST)) &&
	    enic->vf_pkt_filter_valid &&
	    enic->vf_pkt_filter_requested == flags) {
		if (applied_flags)
			*applied_flags = enic->vf_pkt_filter_applied;
		return 0;
	}

	err = enic_mbox_vf_set_pkt_filter(enic,
					  !!(flags & CMD_PFILTER_DIRECTED),
					  !!(flags & CMD_PFILTER_MULTICAST),
					  !!(flags & CMD_PFILTER_BROADCAST),
					  !!(flags & CMD_PFILTER_PROMISCUOUS),
					  !!(flags & CMD_PFILTER_ALL_MULTICAST),
					  &applied);
	if (err)
		return err;

	enic->vf_pkt_filter_requested = flags;
	enic->vf_pkt_filter_applied = applied;
	enic->vf_pkt_filter_valid = true;
	if (applied_flags)
		*applied_flags = applied;

	return 0;
}

static void enic_vf_report_pkt_filter_denial(struct net_device *netdev,
					     u16 requested, u16 applied)
{
	if ((requested & CMD_PFILTER_PROMISCUOUS) &&
	    !(applied & CMD_PFILTER_PROMISCUOUS))
		netdev_dbg(netdev, "PF policy denied promiscuous receive mode\n");
	if ((requested & CMD_PFILTER_ALL_MULTICAST) &&
	    !(applied & CMD_PFILTER_ALL_MULTICAST))
		netdev_dbg(netdev,
			   "PF policy denied all-multicast receive mode\n");
}

struct enic_vf_mac_op {
	struct netdev_hw_addr *ha;
	unsigned int *filter_count;
};

static bool
enic_vf_secondary_addr_valid(const struct enic *enic,
			     const struct netdev_hw_addr *ha)
{
	u8 type = is_multicast_ether_addr(ha->addr) ?
		  NETDEV_HW_ADDR_T_MULTICAST : NETDEV_HW_ADDR_T_UNICAST;

	/* The PF stores one exact filter per MAC. Admit it from the list
	 * matching its Ethernet address class, and leave the station separate.
	 */
	return ha->type == type && !is_zero_ether_addr(ha->addr) &&
	       !(enic->vf_station_addr_valid &&
		 ether_addr_equal(ha->addr, enic->vf_station_addr));
}

static unsigned int
enic_vf_addr_list_count(const struct enic *enic,
			const struct netdev_hw_addr_list *list)
{
	const struct netdev_hw_addr *ha;
	unsigned int count = 0;

	netdev_hw_addr_list_for_each(ha, list)
		if (ha->refcount > ha->sync_cnt &&
		    enic_vf_secondary_addr_valid(enic, ha))
			count++;

	return count;
}

static int enic_vf_collect_mac_ops(struct enic *enic,
				   struct netdev_hw_addr_list *list,
				   bool add,
				   unsigned int *filter_count,
				   unsigned int *projected_count,
				   unsigned int max_filters,
				   struct enic_mac_addr *macs,
				   struct enic_vf_mac_op *ops,
				   u16 *num_ops)
{
	struct netdev_hw_addr *ha;
	u16 pos = *num_ops;

	netdev_hw_addr_list_for_each(ha, list) {
		if (!enic_vf_secondary_addr_valid(enic, ha))
			continue;
		if (add) {
			if (ha->sync_cnt || *projected_count >= max_filters)
				continue;
		} else {
			if (!ha->sync_cnt || ha->refcount != ha->sync_cnt)
				continue;
			WARN_ON_ONCE(!*projected_count);
		}
		if (pos == ENIC_MBOX_MAX_MAC_OPS)
			return -E2BIG;

		ether_addr_copy(macs[pos].addr, ha->addr);
		macs[pos].flags = add ?
			cpu_to_le16(ENIC_MAC_ADDR_FLAG_ADD) : 0;
		ops[pos].ha = ha;
		ops[pos].filter_count = filter_count;
		pos++;
		if (add)
			(*projected_count)++;
		else if (*projected_count)
			(*projected_count)--;
	}

	*num_ops = pos;
	return 0;
}

static int enic_vf_sync_mac_filters(struct enic *enic,
				    struct netdev_hw_addr_list *uc,
				    struct netdev_hw_addr_list *mc)
{
	unsigned int projected_mc = enic->mc_count;
	unsigned int projected_uc = enic->uc_count;
	struct enic_vf_mac_op *ops;
	struct enic_mac_addr *macs;
	bool permanent_add = false;
	bool retryable_add = false;
	bool has_delete = false;
	bool reconnect = false;
	u16 num_ops = 0;
	unsigned int i;
	int err = 0;

	/* A class can contribute at most its installed perfect filters as
	 * deletes and its finite perfect-filter limit as adds. Keep the wire
	 * batch large enough for both classes so an update always fits in one
	 * transaction and -E2BIG remains only a defensive state-corruption
	 * check.
	 */
	BUILD_BUG_ON(ENIC_MBOX_MAX_MAC_OPS <
		     2 * (ENIC_UNICAST_PERFECT_FILTERS - 1 +
			  ENIC_MULTICAST_PERFECT_FILTERS));

	macs = kcalloc(ENIC_MBOX_MAX_MAC_OPS, sizeof(*macs), GFP_KERNEL);
	if (!macs)
		return -ENOMEM;
	ops = kcalloc(ENIC_MBOX_MAX_MAC_OPS, sizeof(*ops), GFP_KERNEL);
	if (!ops) {
		err = -ENOMEM;
		goto free_macs;
	}

	/* Collect all stale deletes before any add. Projected occupancy reserves
	 * only replies which could fit after those deletes; actual counts change
	 * below only for successful per-operation results.
	 */
	err = enic_vf_collect_mac_ops(enic, uc, false, &enic->uc_count,
				      &projected_uc, 0,
				      macs, ops, &num_ops);
	if (err)
		goto free_ops;
	err = enic_vf_collect_mac_ops(enic, mc, false, &enic->mc_count,
				      &projected_mc, 0,
				      macs, ops, &num_ops);
	if (err)
		goto free_ops;
	has_delete = num_ops != 0;

	err = enic_vf_collect_mac_ops(enic, uc, true, &enic->uc_count,
				      &projected_uc,
				      ENIC_UNICAST_PERFECT_FILTERS - 1,
				      macs, ops, &num_ops);
	if (err)
		goto free_ops;
	err = enic_vf_collect_mac_ops(enic, mc, true, &enic->mc_count,
				      &projected_mc,
				      ENIC_MULTICAST_PERFECT_FILTERS,
				      macs, ops, &num_ops);
	if (err || !num_ops)
		goto free_ops;

	/* Keep exact-filter operations in one MAC request. Packet-filter mode
	 * transitions may issue separate requests in the same callback.
	 */
	err = enic_mbox_vf_add_del_macs(enic, macs, num_ops);
	if (err) {
		/* Supported PFs reject a whole request before applying operations.
		 * A rejected DELETE batch leaves stale acceptance from the previous
		 * snapshot. Fresh registration retires it; ADD-only rejections retry.
		 */
		if (err == -EIO && has_delete &&
		    !READ_ONCE(enic->mbox_tx_poisoned) &&
		    !READ_ONCE(enic->vf_mbox_reconnect_required))
			enic_mbox_vf_require_reconnect(enic);
		goto free_ops;
	}

	for (i = 0; i < num_ops; i++) {
		u16 flags = le16_to_cpu(macs[i].flags);
		bool add = flags & ENIC_MAC_ADDR_FLAG_ADD;

		if (flags & ENIC_MAC_ADDR_FLAG_SKIPPED) {
			if (add)
				retryable_add = true;
			else
				reconnect = true;
			continue;
		}
		if (flags & ENIC_MAC_ADDR_FLAG_PERMANENT_MASK) {
			if (add)
				permanent_add = true;
			else
				reconnect = true;
			continue;
		}

		if (add) {
			ops[i].ha->sync_cnt++;
			ops[i].ha->refcount++;
			(*ops[i].filter_count)++;
		} else {
			ops[i].ha->sync_cnt--;
			ops[i].ha->refcount--;
			if (WARN_ON_ONCE(!*ops[i].filter_count))
				err = -EIO;
			else
				(*ops[i].filter_count)--;
		}
	}

	/* A failed DELETE can leave hardware accepting an address no longer in
	 * the requested list.  Registration is the fail-closed cleanup boundary.
	 * A skipped ADD changes no acceptance state and can use the bounded core
	 * retry path.  Permanent ADD denials remain stable policy results.
	 */
	if (reconnect) {
		enic_mbox_vf_require_reconnect(enic);
		err = -EIO;
	} else if (err != -EIO) {
		/* Do not let a retryable or permanently-denied ADD overwrite an
		 * installed-filter counter inconsistency (-EIO) detected above.
		 */
		if (retryable_add)
			err = -EAGAIN;
		else if (permanent_add)
			err = -EACCES;
	}

free_ops:
	kfree(ops);
free_macs:
	kfree(macs);
	return err;
}

static int enic_set_vf_rx_mode(struct net_device *netdev,
			       struct netdev_hw_addr_list *uc,
			       struct netdev_hw_addr_list *mc)
{
	struct enic *enic = netdev_priv(netdev);
	unsigned int uc_count = enic_vf_addr_list_count(enic, uc);
	unsigned int mc_count = enic_vf_addr_list_count(enic, mc);
	u16 flags = enic_rx_mode_to_pkt_filter(netdev, uc_count, mc_count);
	bool uc_overflow = enic_vf_uc_needs_promisc(uc_count);
	u16 broad_modes = CMD_PFILTER_PROMISCUOUS |
			  CMD_PFILTER_ALL_MULTICAST;
	bool target_filter_updated = false;
	bool broad_enable_needed;
	bool broad_withdrawal;
	u16 prefilter_flags;
	bool filter_needed;
	u16 applied_broad;
	u16 applied_flags;
	int err;

	/* IFF_UP can survive a failed internal reopen. The next successful
	 * open will replay receive mode after the datapath is ready.
	 */
	if (!READ_ONCE(enic->datapath_open))
		return 0;

	if (uc_overflow)
		flags |= CMD_PFILTER_PROMISCUOUS;

	if (!READ_ONCE(enic->vf_registered))
		return -ENODEV;

	filter_needed = !enic->vf_pkt_filter_valid ||
			 enic->vf_pkt_filter_requested != flags ||
			 (flags & broad_modes);
	applied_broad = enic->vf_pkt_filter_valid ?
		enic->vf_pkt_filter_applied & broad_modes : 0;
	broad_enable_needed = flags & broad_modes & ~applied_broad;
	broad_withdrawal = applied_broad & ~flags;
	if (broad_enable_needed) {
		/* Establish newly required broad coverage before an independent
		 * exact-address rejection can block it. Retain currently applied
		 * broad modes while establishing the newly required modes.
		 */
		prefilter_flags = flags;
		prefilter_flags |= applied_broad;
		err = enic_vf_set_pkt_filter(enic, prefilter_flags,
					     &applied_flags);
		if (err) {
			/* A combined transition retains the old applied broad mode
			 * until the new one is established. If that request fails, the
			 * stale mode may remain active outside the requested policy.
			 */
			if (broad_withdrawal &&
			    !READ_ONCE(enic->mbox_tx_poisoned) &&
			    !READ_ONCE(enic->vf_mbox_reconnect_required))
				enic_mbox_vf_require_reconnect(enic);
			return err;
		}
		target_filter_updated = prefilter_flags == flags;
		enic_vf_report_pkt_filter_denial(netdev, flags, applied_flags);
	}

	if (broad_withdrawal) {
		/* Withdraw stale broad acceptance before installing its finite
		 * replacement. Complete both phases in this callback so a synchronous
		 * receive-mode operation cannot return between them.
		 */
		err = enic_vf_set_pkt_filter(enic, flags, &applied_flags);
		if (err) {
			/* The previously applied broad mode may still be active.  Do
			 * not rely on the core's bounded retry budget to narrow it.
			 * Fresh registration is the fail-closed policy boundary.  A
			 * local send timeout is already terminal and cannot use ordinary
			 * reconnect recovery.
			 */
			if (!READ_ONCE(enic->mbox_tx_poisoned) &&
			    !READ_ONCE(enic->vf_mbox_reconnect_required))
				enic_mbox_vf_require_reconnect(enic);
			return err;
		}
		target_filter_updated = true;
		enic_vf_report_pkt_filter_denial(netdev, flags, applied_flags);
	}

	/* Install and retain the finite exact-filter subset even for an
	 * overflowing class. Broad mode covers the remaining addresses when PF
	 * policy permits it. Deletes are applied first so later updates can fill
	 * newly available exact-filter slots.
	 */
	err = enic_vf_sync_mac_filters(enic, uc, mc);
	if (err == -EACCES) {
		/* Do not spend the core retry budget repeating an exact operation
		 * that the PF rejected permanently. Finish any independent packet
		 * policy change below before returning success.
		 */
		err = 0;
	}
	if (err)
		return err;

	if (!target_filter_updated && filter_needed) {
		err = enic_vf_set_pkt_filter(enic, flags, &applied_flags);
		if (err)
			return err;
	} else if (!target_filter_updated) {
		applied_flags = enic->vf_pkt_filter_applied;
	}

	enic_vf_report_pkt_filter_denial(netdev, flags, applied_flags);

	return 0;
}

/* netif_tx_lock held, BHs disabled */
static void enic_set_rx_mode(struct net_device *netdev)
{
	struct enic *enic = netdev_priv(netdev);
	u16 filter_flags = enic_rx_mode_to_pkt_filter(netdev,
					       netdev_uc_count(netdev),
					       netdev_mc_count(netdev));
	int directed = !!(filter_flags & CMD_PFILTER_DIRECTED);
	int multicast = !!(filter_flags & CMD_PFILTER_MULTICAST);
	int broadcast = !!(filter_flags & CMD_PFILTER_BROADCAST);
	int promisc = !!(filter_flags & CMD_PFILTER_PROMISCUOUS);
	int allmulti = !!(filter_flags & CMD_PFILTER_ALL_MULTICAST);
	unsigned int flags = netdev->flags |
		(allmulti ? IFF_ALLMULTI : 0) |
		(promisc ? IFF_PROMISC : 0);

	if (enic->flags != flags) {
		enic->flags = flags;
		enic_dev_packet_filter(enic, directed,
			multicast, broadcast, promisc, allmulti);
	}

	if (!promisc) {
		__dev_uc_sync(netdev, enic_uc_sync, enic_uc_unsync);
		if (!allmulti)
			__dev_mc_sync(netdev, enic_mc_sync, enic_mc_unsync);
	}
}

/* netif_tx_lock held, BHs disabled */
static void enic_tx_timeout(struct net_device *netdev, unsigned int txqueue)
{
	struct enic *enic = netdev_priv(netdev);
	schedule_work(&enic->tx_hang_reset);
}

static int enic_set_vf_mac(struct net_device *netdev, int vf, u8 *mac)
{
	struct enic *enic = netdev_priv(netdev);
	struct enic_port_profile *pp;
	int err;

	ENIC_PP_BY_INDEX(enic, vf, pp, &err);
	if (err)
		return err;

	if (is_valid_ether_addr(mac) || is_zero_ether_addr(mac)) {
		if (vf == PORT_SELF_VF) {
			memcpy(pp->vf_mac, mac, ETH_ALEN);
			return 0;
		} else {
			/*
			 * For sriov vf's set the mac in hw
			 */
			ENIC_DEVCMD_PROXY_BY_INDEX(vf, err, enic,
				vnic_dev_set_mac_addr, mac);
			return enic_dev_status_to_errno(err);
		}
	} else
		return -EINVAL;
}

static int enic_set_vf_port(struct net_device *netdev, int vf,
	struct nlattr *port[])
{
	static const u8 zero_addr[ETH_ALEN] = {};
	struct enic *enic = netdev_priv(netdev);
	struct enic_port_profile prev_pp;
	struct enic_port_profile *pp;
	int err = 0, restore_pp = 1;

	ENIC_PP_BY_INDEX(enic, vf, pp, &err);
	if (err)
		return err;

	if (!port[IFLA_PORT_REQUEST])
		return -EOPNOTSUPP;

	memcpy(&prev_pp, pp, sizeof(*enic->pp));
	memset(pp, 0, sizeof(*enic->pp));

	pp->set |= ENIC_SET_REQUEST;
	pp->request = nla_get_u8(port[IFLA_PORT_REQUEST]);

	if (port[IFLA_PORT_PROFILE]) {
		if (nla_len(port[IFLA_PORT_PROFILE]) != PORT_PROFILE_MAX) {
			memcpy(pp, &prev_pp, sizeof(*pp));
			return -EINVAL;
		}
		pp->set |= ENIC_SET_NAME;
		memcpy(pp->name, nla_data(port[IFLA_PORT_PROFILE]),
			PORT_PROFILE_MAX);
	}

	if (port[IFLA_PORT_INSTANCE_UUID]) {
		if (nla_len(port[IFLA_PORT_INSTANCE_UUID]) != PORT_UUID_MAX) {
			memcpy(pp, &prev_pp, sizeof(*pp));
			return -EINVAL;
		}
		pp->set |= ENIC_SET_INSTANCE;
		memcpy(pp->instance_uuid,
			nla_data(port[IFLA_PORT_INSTANCE_UUID]), PORT_UUID_MAX);
	}

	if (port[IFLA_PORT_HOST_UUID]) {
		if (nla_len(port[IFLA_PORT_HOST_UUID]) != PORT_UUID_MAX) {
			memcpy(pp, &prev_pp, sizeof(*pp));
			return -EINVAL;
		}
		pp->set |= ENIC_SET_HOST;
		memcpy(pp->host_uuid,
			nla_data(port[IFLA_PORT_HOST_UUID]), PORT_UUID_MAX);
	}

	if (vf == PORT_SELF_VF) {
		/* Special case handling: mac came from IFLA_VF_MAC */
		if (!is_zero_ether_addr(prev_pp.vf_mac))
			memcpy(pp->mac_addr, prev_pp.vf_mac, ETH_ALEN);

		if (is_zero_ether_addr(netdev->dev_addr))
			eth_hw_addr_random(netdev);
	} else {
		/* SR-IOV VF: get mac from adapter */
		ENIC_DEVCMD_PROXY_BY_INDEX(vf, err, enic,
			vnic_dev_get_mac_addr, pp->mac_addr);
		if (err) {
			netdev_err(netdev, "Error getting mac for vf %d\n", vf);
			memcpy(pp, &prev_pp, sizeof(*pp));
			return enic_dev_status_to_errno(err);
		}
	}

	err = enic_process_set_pp_request(enic, vf, &prev_pp, &restore_pp);
	if (err) {
		if (restore_pp) {
			/* Things are still the way they were: Implicit
			 * DISASSOCIATE failed
			 */
			memcpy(pp, &prev_pp, sizeof(*pp));
		} else {
			memset(pp, 0, sizeof(*pp));
			if (vf == PORT_SELF_VF)
				eth_hw_addr_set(netdev, zero_addr);
		}
	} else {
		/* Set flag to indicate that the port assoc/disassoc
		 * request has been sent out to fw
		 */
		pp->set |= ENIC_PORT_REQUEST_APPLIED;

		/* If DISASSOCIATE, clean up all assigned/saved macaddresses */
		if (pp->request == PORT_REQUEST_DISASSOCIATE) {
			eth_zero_addr(pp->mac_addr);
			if (vf == PORT_SELF_VF)
				eth_hw_addr_set(netdev, zero_addr);
		}
	}

	if (vf == PORT_SELF_VF)
		eth_zero_addr(pp->vf_mac);

	return err;
}

static int enic_get_vf_port(struct net_device *netdev, int vf,
	struct sk_buff *skb)
{
	struct enic *enic = netdev_priv(netdev);
	u16 response = PORT_PROFILE_RESPONSE_SUCCESS;
	struct enic_port_profile *pp;
	int err;

	ENIC_PP_BY_INDEX(enic, vf, pp, &err);
	if (err)
		return err;

	if (!(pp->set & ENIC_PORT_REQUEST_APPLIED))
		return -ENODATA;

	err = enic_process_get_pp_request(enic, vf, pp->request, &response);
	if (err)
		return err;

	if (nla_put_u16(skb, IFLA_PORT_REQUEST, pp->request) ||
	    nla_put_u16(skb, IFLA_PORT_RESPONSE, response) ||
	    ((pp->set & ENIC_SET_NAME) &&
	     nla_put(skb, IFLA_PORT_PROFILE, PORT_PROFILE_MAX, pp->name)) ||
	    ((pp->set & ENIC_SET_INSTANCE) &&
	     nla_put(skb, IFLA_PORT_INSTANCE_UUID, PORT_UUID_MAX,
		     pp->instance_uuid)) ||
	    ((pp->set & ENIC_SET_HOST) &&
	     nla_put(skb, IFLA_PORT_HOST_UUID, PORT_UUID_MAX, pp->host_uuid)))
		goto nla_put_failure;
	return 0;

nla_put_failure:
	return -EMSGSIZE;
}

static void enic_set_int_moderation(struct enic *enic, struct vnic_rq *rq)
{
	unsigned int intr = enic_msix_rq_intr(enic, rq->index);
	struct vnic_cq *cq = &enic->cq[enic_cq_rq(enic, rq->index)];
	u32 timer = cq->tobe_rx_coal_timeval;

	if (cq->tobe_rx_coal_timeval != cq->cur_rx_coal_timeval) {
		vnic_intr_coalescing_timer_set(&enic->intr[intr], timer);
		cq->cur_rx_coal_timeval = cq->tobe_rx_coal_timeval;
	}
}

static void enic_calc_int_moderation(struct enic *enic, struct vnic_rq *rq)
{
	struct enic_rx_coal *rx_coal = &enic->rx_coalesce_setting;
	struct vnic_cq *cq = &enic->cq[enic_cq_rq(enic, rq->index)];
	struct vnic_rx_bytes_counter *pkt_size_counter = &cq->pkt_size_counter;
	int index;
	u32 timer;
	u32 range_start;
	u32 traffic;
	u64 delta;
	ktime_t now = ktime_get();

	delta = ktime_us_delta(now, cq->prev_ts);
	if (delta < ENIC_AIC_TS_BREAK)
		return;
	cq->prev_ts = now;

	traffic = pkt_size_counter->large_pkt_bytes_cnt +
		  pkt_size_counter->small_pkt_bytes_cnt;
	/* The table takes Mbps
	 * traffic *= 8    => bits
	 * traffic *= (10^6 / delta)    => bps
	 * traffic /= 10^6     => Mbps
	 *
	 * Combining, traffic *= (8 / delta)
	 */

	traffic <<= 3;
	traffic = delta > UINT_MAX ? 0 : traffic / (u32)delta;

	for (index = 0; index < ENIC_MAX_COALESCE_TIMERS; index++)
		if (traffic < mod_table[index].rx_rate)
			break;
	range_start = (pkt_size_counter->small_pkt_bytes_cnt >
		       pkt_size_counter->large_pkt_bytes_cnt << 1) ?
		      rx_coal->small_pkt_range_start :
		      rx_coal->large_pkt_range_start;
	timer = range_start + ((rx_coal->range_end - range_start) *
			       mod_table[index].range_percent / 100);
	/* Damping */
	cq->tobe_rx_coal_timeval = (timer + cq->tobe_rx_coal_timeval) >> 1;

	pkt_size_counter->large_pkt_bytes_cnt = 0;
	pkt_size_counter->small_pkt_bytes_cnt = 0;
}

static int enic_poll(struct napi_struct *napi, int budget)
{
	struct net_device *netdev = napi->dev;
	struct enic *enic = netdev_priv(netdev);
	unsigned int cq_rq = enic_cq_rq(enic, 0);
	unsigned int cq_wq = enic_cq_wq(enic, 0);
	unsigned int intr = ENIC_LEGACY_IO_INTR;
	unsigned int rq_work_to_do = budget;
	unsigned int wq_work_to_do = ENIC_WQ_NAPI_BUDGET;
	unsigned int  work_done, rq_work_done = 0, wq_work_done;
	int err;

	wq_work_done = enic_wq_cq_service(enic, cq_wq, wq_work_to_do);

	if (budget > 0)
		rq_work_done = enic_rq_cq_service(enic, cq_rq, rq_work_to_do);

	/* Accumulate intr event credits for this polling
	 * cycle.  An intr event is the completion of a
	 * a WQ or RQ packet.
	 */

	work_done = rq_work_done + wq_work_done;

	if (work_done > 0)
		vnic_intr_return_credits(&enic->intr[intr],
			work_done,
			0 /* don't unmask intr */,
			0 /* don't reset intr timer */);

	err = vnic_rq_fill(&enic->rq[0].vrq, enic_rq_alloc_buf);

	/* Buffer allocation failed. Stay in polling
	 * mode so we can try to fill the ring again.
	 */

	if (err)
		rq_work_done = rq_work_to_do;
	if (enic->rx_coalesce_setting.use_adaptive_rx_coalesce)
		/* Call the function which refreshes the intr coalescing timer
		 * value based on the traffic.
		 */
		enic_calc_int_moderation(enic, &enic->rq[0].vrq);

	if ((rq_work_done < budget) && napi_complete_done(napi, rq_work_done)) {

		/* Some work done, but not enough to stay in polling,
		 * exit polling
		 */

		if (enic->rx_coalesce_setting.use_adaptive_rx_coalesce)
			enic_set_int_moderation(enic, &enic->rq[0].vrq);
		vnic_intr_unmask(&enic->intr[intr]);
		enic->rq[0].stats.napi_complete++;
	} else {
		enic->rq[0].stats.napi_repoll++;
	}

	return rq_work_done;
}

#ifdef CONFIG_RFS_ACCEL
static void enic_free_rx_cpu_rmap(struct enic *enic)
{
	free_irq_cpu_rmap(enic->netdev->rx_cpu_rmap);
	enic->netdev->rx_cpu_rmap = NULL;
}

static void enic_set_rx_cpu_rmap(struct enic *enic)
{
	int i, res;

	if (vnic_dev_get_intr_mode(enic->vdev) == VNIC_DEV_INTR_MODE_MSIX) {
		enic->netdev->rx_cpu_rmap = alloc_irq_cpu_rmap(enic->rq_count);
		if (unlikely(!enic->netdev->rx_cpu_rmap))
			return;
		for (i = 0; i < enic->rq_count; i++) {
			res = irq_cpu_rmap_add(enic->netdev->rx_cpu_rmap,
					       enic->msix_entry[i].vector);
			if (unlikely(res)) {
				enic_free_rx_cpu_rmap(enic);
				return;
			}
		}
	}
}

#else

static void enic_free_rx_cpu_rmap(struct enic *enic)
{
}

static void enic_set_rx_cpu_rmap(struct enic *enic)
{
}

#endif /* CONFIG_RFS_ACCEL */

static int enic_poll_msix_wq(struct napi_struct *napi, int budget)
{
	struct net_device *netdev = napi->dev;
	struct enic *enic = netdev_priv(netdev);
	unsigned int wq_index = (napi - &enic->napi[0]) - enic->rq_count;
	struct vnic_wq *wq = &enic->wq[wq_index].vwq;
	unsigned int cq;
	unsigned int intr;
	unsigned int wq_work_to_do = ENIC_WQ_NAPI_BUDGET;
	unsigned int wq_work_done;
	unsigned int wq_irq;

	wq_irq = wq->index;
	cq = enic_cq_wq(enic, wq_irq);
	intr = enic_msix_wq_intr(enic, wq_irq);

	wq_work_done = enic_wq_cq_service(enic, cq, wq_work_to_do);

	vnic_intr_return_credits(&enic->intr[intr], wq_work_done,
				 0 /* don't unmask intr */,
				 1 /* reset intr timer */);
	if (!wq_work_done) {
		napi_complete(napi);
		vnic_intr_unmask(&enic->intr[intr]);
		return 0;
	}

	return budget;
}

static int enic_poll_msix_rq(struct napi_struct *napi, int budget)
{
	struct net_device *netdev = napi->dev;
	struct enic *enic = netdev_priv(netdev);
	unsigned int rq = (napi - &enic->napi[0]);
	unsigned int cq = enic_cq_rq(enic, rq);
	unsigned int intr = enic_msix_rq_intr(enic, rq);
	unsigned int work_to_do = budget;
	unsigned int work_done = 0;
	int err;

	/* Service RQ
	 */

	if (budget > 0)
		work_done = enic_rq_cq_service(enic, cq, work_to_do);

	/* Return intr event credits for this polling
	 * cycle.  An intr event is the completion of a
	 * RQ packet.
	 */

	if (work_done > 0)
		vnic_intr_return_credits(&enic->intr[intr],
			work_done,
			0 /* don't unmask intr */,
			0 /* don't reset intr timer */);

	err = vnic_rq_fill(&enic->rq[rq].vrq, enic_rq_alloc_buf);

	/* Buffer allocation failed. Stay in polling mode
	 * so we can try to fill the ring again.
	 */

	if (err)
		work_done = work_to_do;
	if (enic->rx_coalesce_setting.use_adaptive_rx_coalesce)
		/* Call the function which refreshes the intr coalescing timer
		 * value based on the traffic.
		 */
		enic_calc_int_moderation(enic, &enic->rq[rq].vrq);

	if ((work_done < budget) && napi_complete_done(napi, work_done)) {

		/* Some work done, but not enough to stay in polling,
		 * exit polling
		 */

		if (enic->rx_coalesce_setting.use_adaptive_rx_coalesce)
			enic_set_int_moderation(enic, &enic->rq[rq].vrq);
		vnic_intr_unmask(&enic->intr[intr]);
		enic->rq[rq].stats.napi_complete++;
	} else {
		enic->rq[rq].stats.napi_repoll++;
	}

	return work_done;
}

static void enic_notify_timer(struct timer_list *t)
{
	struct enic *enic = timer_container_of(enic, t, notify_timer);

	enic_notify_check(enic);

	mod_timer(&enic->notify_timer,
		round_jiffies(jiffies + ENIC_NOTIFY_TIMER_PERIOD));
}

static void enic_free_intr(struct enic *enic)
{
	struct net_device *netdev = enic->netdev;
	unsigned int i;

	enic_free_rx_cpu_rmap(enic);
	switch (vnic_dev_get_intr_mode(enic->vdev)) {
	case VNIC_DEV_INTR_MODE_INTX:
		free_irq(enic->pdev->irq, netdev);
		break;
	case VNIC_DEV_INTR_MODE_MSI:
		free_irq(enic->pdev->irq, enic);
		break;
	case VNIC_DEV_INTR_MODE_MSIX:
		for (i = 0; i < enic->intr_count; i++)
			if (enic->msix[i].requested)
				free_irq(enic->msix_entry[i].vector,
					enic->msix[i].devid);
		break;
	default:
		break;
	}
}

static int enic_request_intr(struct enic *enic)
{
	struct net_device *netdev = enic->netdev;
	unsigned int i, intr;
	int err = 0;

	enic_set_rx_cpu_rmap(enic);
	switch (vnic_dev_get_intr_mode(enic->vdev)) {

	case VNIC_DEV_INTR_MODE_INTX:

		err = request_irq(enic->pdev->irq, enic_isr_legacy,
			IRQF_SHARED, netdev->name, netdev);
		break;

	case VNIC_DEV_INTR_MODE_MSI:

		err = request_irq(enic->pdev->irq, enic_isr_msi,
			0, netdev->name, enic);
		break;

	case VNIC_DEV_INTR_MODE_MSIX:

		for (i = 0; i < enic->rq_count; i++) {
			intr = enic_msix_rq_intr(enic, i);
			snprintf(enic->msix[intr].devname,
				sizeof(enic->msix[intr].devname),
				"%s-rx-%u", netdev->name, i);
			enic->msix[intr].isr = enic_isr_msix;
			enic->msix[intr].devid = &enic->napi[i];
		}

		for (i = 0; i < enic->wq_count; i++) {
			int wq = enic_cq_wq(enic, i);

			intr = enic_msix_wq_intr(enic, i);
			snprintf(enic->msix[intr].devname,
				sizeof(enic->msix[intr].devname),
				"%s-tx-%u", netdev->name, i);
			enic->msix[intr].isr = enic_isr_msix;
			enic->msix[intr].devid = &enic->napi[wq];
		}

		intr = enic_msix_err_intr(enic);
		snprintf(enic->msix[intr].devname,
			sizeof(enic->msix[intr].devname),
			"%s-err", netdev->name);
		enic->msix[intr].isr = enic_isr_msix_err;
		enic->msix[intr].devid = enic;

		intr = enic_msix_notify_intr(enic);
		snprintf(enic->msix[intr].devname,
			sizeof(enic->msix[intr].devname),
			"%s-notify", netdev->name);
		enic->msix[intr].isr = enic_isr_msix_notify;
		enic->msix[intr].devid = enic;

		for (i = 0; i < enic->intr_count; i++)
			enic->msix[i].requested = 0;

		for (i = 0; i < enic->intr_count; i++) {
			err = request_irq(enic->msix_entry[i].vector,
				enic->msix[i].isr, 0,
				enic->msix[i].devname,
				enic->msix[i].devid);
			if (err) {
				enic_free_intr(enic);
				break;
			}
			enic->msix[i].requested = 1;
		}

		break;

	default:
		break;
	}

	return err;
}

static void enic_synchronize_irqs(struct enic *enic)
{
	unsigned int i;

	switch (vnic_dev_get_intr_mode(enic->vdev)) {
	case VNIC_DEV_INTR_MODE_INTX:
	case VNIC_DEV_INTR_MODE_MSI:
		synchronize_irq(enic->pdev->irq);
		break;
	case VNIC_DEV_INTR_MODE_MSIX:
		for (i = 0; i < enic->intr_count; i++)
			synchronize_irq(enic->msix_entry[i].vector);
		break;
	default:
		break;
	}
}

static int enic_dev_notify_set(struct enic *enic)
{
	int err;

	spin_lock_bh(&enic->devcmd_lock);
	switch (vnic_dev_get_intr_mode(enic->vdev)) {
	case VNIC_DEV_INTR_MODE_INTX:
		err = vnic_dev_notify_set(enic->vdev, ENIC_LEGACY_NOTIFY_INTR);
		break;
	case VNIC_DEV_INTR_MODE_MSIX:
		err = vnic_dev_notify_set(enic->vdev,
			enic_msix_notify_intr(enic));
		break;
	default:
		err = vnic_dev_notify_set(enic->vdev, -1 /* no intr */);
		break;
	}
	spin_unlock_bh(&enic->devcmd_lock);

	return err;
}

static void enic_notify_timer_start(struct enic *enic)
{
	switch (vnic_dev_get_intr_mode(enic->vdev)) {
	case VNIC_DEV_INTR_MODE_MSI:
		mod_timer(&enic->notify_timer, jiffies);
		break;
	default:
		/* Using intr for notification for INTx/MSI-X */
		break;
	}
}

static int enic_admin_chan_reopen(struct enic *enic);

static void enic_detach_after_recovery_failure(struct enic *enic)
{
	netif_device_detach(enic->netdev);
	netif_carrier_off(enic->netdev);
}

static int enic_open(struct net_device *netdev)
{
	struct enic *enic = netdev_priv(netdev);
	bool vf_mac_added = false;
	unsigned int vf_mc_count;
	unsigned int vf_uc_count;
	bool clear_cqs = false;
	u16 vf_filter_applied;
	u16 vf_filter_flags;
	int stop_err = 0;
	unsigned int i;
	int err, ret;
	unsigned int max_pkt_len = netdev->mtu + VLAN_ETH_HLEN;
	struct page_pool_params pp_params = {
		.order = get_order(max_pkt_len),
		.pool_size = enic->config.rq_desc_count,
		.nid = dev_to_node(&enic->pdev->dev),
		.dev = &enic->pdev->dev,
		.dma_dir = DMA_FROM_DEVICE,
		.max_len = (max_pkt_len > PAGE_SIZE) ? max_pkt_len : PAGE_SIZE,
		.netdev = netdev,
		.flags = PP_FLAG_DMA_MAP | PP_FLAG_DMA_SYNC_DEV,
	};

	/* Internal reopen paths also bypass the networking core's presence check. */
	if (!netif_device_present(netdev))
		return -ENODEV;
	if (enic_is_sriov_vf_v2(enic)) {
		WRITE_ONCE(enic->vf_rx_quarantined, true);
		if (enic_admin_channel_is_quarantined(enic))
			return -EBUSY;
	}

	/* A reply timeout invalidates the current request generation. Rebuild and
	 * re-register before allocating datapath resources. A send timeout also
	 * enters this path. Close releases it only after both queues stop;
	 * otherwise it is retained for the final remove-time recheck.
	 */
	if (enic_is_sriov_vf_v2(enic) &&
	    (READ_ONCE(enic->admin_chan_state) != ENIC_ADMIN_CHAN_LIVE ||
	     READ_ONCE(enic->mbox_tx_poisoned) ||
	     !READ_ONCE(enic->vf_registered) ||
	     READ_ONCE(enic->vf_mbox_reconnect_required))) {
		/* Re-registration makes the PF discard the old VF-requested
		 * filters.  Clear the netdev-core synchronization state so the
		 * receive-mode callback replays the current address lists.
		 */
		enic_reset_addr_lists(enic);
		err = 0;
		if (READ_ONCE(enic->admin_chan_state) != ENIC_ADMIN_CHAN_DOWN)
			err = enic_admin_channel_close(enic);

		/* Close has drained replies and link notifications from the
		 * old channel. Discard their state even on a stop failure.
		 */
		WRITE_ONCE(enic->vf_registered, false);
		enic_mbox_vf_link_state_reset(enic);
		if (READ_ONCE(enic->admin_chan_state) != ENIC_ADMIN_CHAN_DOWN)
			return err ?: -EBUSY;

		err = enic_admin_chan_reopen(enic);
		if (err)
			return err;
	}

	err = enic_request_intr(enic);
	if (err) {
		netdev_err(netdev, "Unable to request irq.\n");
		return err;
	}
	enic_init_affinity_hint(enic);
	enic_set_affinity_hint(enic);

	err = enic_dev_notify_set(enic);
	if (err) {
		netdev_err(netdev,
			"Failed to alloc notify buffer, aborting.\n");
		goto err_out_free_intr;
	}

	for (i = 0; i < enic->rq_count; i++) {
		/* create a page pool for each RQ */
		pp_params.napi = &enic->napi[i];
		pp_params.queue_idx = i;
		enic->rq[i].pool = page_pool_create(&pp_params);
		if (IS_ERR(enic->rq[i].pool)) {
			err = PTR_ERR(enic->rq[i].pool);
			enic->rq[i].pool = NULL;
			goto err_out_free_rq;
		}

		/* enable rq before updating rq desc */
		vnic_rq_enable(&enic->rq[i].vrq);
		vnic_rq_fill(&enic->rq[i].vrq, enic_rq_alloc_buf);
		/* Need at least one buffer on ring to get going */
		if (vnic_rq_desc_used(&enic->rq[i].vrq) == 0) {
			netdev_err(netdev, "Unable to alloc receive buffers\n");
			err = -ENOMEM;
			goto err_out_free_rq;
		}
	}

	for (i = 0; i < enic->wq_count; i++)
		vnic_wq_enable(&enic->wq[i].vwq);

	if (!enic_is_dynamic(enic) && !enic_is_sriov_vf(enic))
		enic_dev_add_station_addr(enic);
	if (enic_is_sriov_vf_v2(enic)) {
		if (!READ_ONCE(enic->vf_registered)) {
			netdev_err(netdev, "VF is not registered with its PF\n");
			err = -ENODEV;
			goto err_out_disable_wq;
		}

		/* A pending administrative-MAC change may not have reached
		 * dev_addr yet because the refresh worker backs off while RTNL is
		 * held.  Apply the current PF policy now so a stale station
		 * address is not registered (the PF would reject it with -EACCES).
		 */
		if (READ_ONCE(enic->vf_admin_mac_pending)) {
			err = enic_vf_admin_mac_refresh(enic);
			if (err) {
				netdev_err(netdev,
					   "Failed to apply pending admin MAC before open: %d\n",
					   err);
				goto err_out_disable_wq;
			}
		}

		err = enic_vf_station_addr_open(enic);
		if (err) {
			netdev_err(netdev,
				   "Failed to register VF station address: %d\n",
				   err);
			goto err_out_disable_wq;
		}
		enic_vf_station_addr_set(enic, netdev->dev_addr);
		enic_vf_station_sync_reset(enic);
		vf_mac_added = true;

		netif_addr_lock_bh(netdev);
		vf_uc_count = enic_vf_addr_list_count(enic, &netdev->uc);
		vf_mc_count = enic_vf_addr_list_count(enic, &netdev->mc);
		netif_addr_unlock_bh(netdev);

		vf_filter_flags = enic_rx_mode_to_pkt_filter(netdev,
							     vf_uc_count,
							     vf_mc_count);
		if (enic_vf_uc_needs_promisc(vf_uc_count))
			vf_filter_flags |= CMD_PFILTER_PROMISCUOUS;
		err = enic_vf_set_pkt_filter(enic, vf_filter_flags,
					     &vf_filter_applied);
		if (err) {
			netdev_err(netdev,
				   "Failed to configure VF packet filter: %d\n",
				   err);
			goto err_out_disable_wq;
		}
		enic_vf_report_pkt_filter_denial(netdev, vf_filter_flags,
						 vf_filter_applied);
	}

	if (!enic_is_sriov_vf_v2(enic))
		enic_set_rx_mode(netdev);

	netif_tx_wake_all_queues(netdev);

	for (i = 0; i < enic->rq_count; i++)
		napi_enable(&enic->napi[i]);

	if (vnic_dev_get_intr_mode(enic->vdev) == VNIC_DEV_INTR_MODE_MSIX)
		for (i = 0; i < enic->wq_count; i++)
			napi_enable(&enic->napi[enic_cq_wq(enic, i)]);
	err = enic_dev_enable(enic);
	if (err) {
		netdev_err(netdev, "Failed to enable device: %d\n", err);
		goto err_out_dev_enable;
	}
	if (enic_is_sriov_vf_v2(enic)) {
		/* Keep RX gated until the final mailbox check. Hold the state
		 * lock through the carrier transition so a later fault wins.
		 */
		spin_lock_bh(&enic->mbox_state_lock);
		if (!READ_ONCE(enic->vf_registered) ||
		    READ_ONCE(enic->mbox_send_disabled) ||
		    READ_ONCE(enic->mbox_tx_poisoned) ||
		    READ_ONCE(enic->vf_mbox_reconnect_required)) {
			err = -EIO;
		} else {
			WRITE_ONCE(enic->vf_rx_quarantined, false);
			enic_mbox_vf_link_state_set_running(enic, true);
		}
		spin_unlock_bh(&enic->mbox_state_lock);
		if (err) {
			netdev_err(netdev,
				   "MBOX state changed during VF datapath open\n");
			goto err_out_dev_disable;
		}
	}

	for (i = 0; i < enic->intr_count; i++)
		vnic_intr_unmask(&enic->intr[i]);
	enic_notify_timer_start(enic);
	enic_rfs_timer_start(enic);
	WRITE_ONCE(enic->datapath_open, true);

	return 0;

err_out_dev_disable:
	/* The only caller reached this label after CMD_ENABLE succeeded. */
	for (i = 0; i < enic->intr_count; i++) {
		vnic_intr_mask(&enic->intr[i]);
		(void)vnic_intr_masked(&enic->intr[i]);
	}
	enic_synchronize_irqs(enic);
	clear_cqs = true;
	enic_dev_disable(enic);
err_out_dev_enable:
	for (i = 0; i < enic->rq_count; i++)
		napi_disable(&enic->napi[i]);
	if (vnic_dev_get_intr_mode(enic->vdev) == VNIC_DEV_INTR_MODE_MSIX)
		for (i = 0; i < enic->wq_count; i++)
			napi_disable(&enic->napi[enic_cq_wq(enic, i)]);
	netif_tx_disable(netdev);
err_out_disable_wq:
	if (vf_mac_added) {
		ret = enic_vf_station_addr_del(enic);
		if (ret) {
			netdev_warn(netdev,
				    "Failed to remove VF station address during open rollback: %d\n",
				    ret);
		}
	}
	if (!enic_is_dynamic(enic) && !enic_is_sriov_vf(enic))
		enic_dev_del_station_addr(enic);
	for (i = 0; i < enic->wq_count; i++) {
		ret = vnic_wq_disable(&enic->wq[i].vwq);
		if (ret)
			stop_err = ret;
	}
err_out_free_rq:
	for (i = 0; i < enic->rq_count; i++) {
		ret = vnic_rq_disable(&enic->rq[i].vrq);
		if (!ret) {
			vnic_rq_clean(&enic->rq[i].vrq, enic_free_rq_buf);
			page_pool_destroy(enic->rq[i].pool);
			enic->rq[i].pool = NULL;
		} else {
			stop_err = ret;
		}
	}
	if (stop_err) {
		enic_detach_after_recovery_failure(enic);
	} else if (clear_cqs) {
		/* Every generic WQ/RQ stopped; old completions cannot be reused. */
		for (i = 0; i < enic->wq_count; i++)
			vnic_wq_clean(&enic->wq[i].vwq, enic_free_wq_buf);
		for (i = 0; i < enic->cq_count; i++)
			vnic_cq_clean(&enic->cq[i]);
		for (i = 0; i < enic->intr_count; i++)
			vnic_intr_clean(&enic->intr[i]);
	}
	enic_dev_notify_unset(enic);
err_out_free_intr:
	enic_unset_affinity_hint(enic);
	enic_free_intr(enic);

	return err;
}

/* rtnl lock is held, process context */
static int __enic_stop(struct net_device *netdev, bool remove_vf_station)
{
	struct enic *enic = netdev_priv(netdev);
	unsigned int i;
	int err;

	/* IFF_UP can outlive a failed internal recovery. Stop software once. */
	if (!READ_ONCE(enic->datapath_open))
		return 0;
	WRITE_ONCE(enic->datapath_open, false);

	for (i = 0; i < enic->intr_count; i++) {
		vnic_intr_mask(&enic->intr[i]);
		(void)vnic_intr_masked(&enic->intr[i]); /* flush write */
	}

	enic_synchronize_irqs(enic);

	timer_delete_sync(&enic->notify_timer);
	enic_rfs_flw_tbl_free(enic);

	enic_dev_disable(enic);

	for (i = 0; i < enic->rq_count; i++)
		napi_disable(&enic->napi[i]);

	if (enic_is_sriov_vf_v2(enic))
		enic_mbox_vf_link_state_set_running(enic, false);
	else
		netif_carrier_off(netdev);
	if (vnic_dev_get_intr_mode(enic->vdev) == VNIC_DEV_INTR_MODE_MSIX)
		for (i = 0; i < enic->wq_count; i++)
			napi_disable(&enic->napi[enic_cq_wq(enic, i)]);
	netif_tx_disable(netdev);
	if (remove_vf_station && enic_is_sriov_vf_v2(enic) &&
	    netif_device_present(netdev) && READ_ONCE(enic->vf_registered)) {
		err = enic_vf_station_addr_del(enic);
		if (err) {
			netdev_warn(netdev,
				    "Failed to remove VF station address: %d\n",
				    err);
		}
	}

	/* Detach IRQ callbacks even if a later queue disable fails. */
	enic_unset_affinity_hint(enic);
	enic_free_intr(enic);

	if (!enic_is_dynamic(enic) && !enic_is_sriov_vf(enic))
		enic_dev_del_station_addr(enic);

	for (i = 0; i < enic->wq_count; i++) {
		err = vnic_wq_disable(&enic->wq[i].vwq);
		if (err)
			goto stop_failed;
	}
	for (i = 0; i < enic->rq_count; i++) {
		err = vnic_rq_disable(&enic->rq[i].vrq);
		if (err)
			goto stop_failed;
	}

	enic_dev_notify_unset(enic);

	for (i = 0; i < enic->wq_count; i++)
		vnic_wq_clean(&enic->wq[i].vwq, enic_free_wq_buf);
	for (i = 0; i < enic->rq_count; i++) {
		vnic_rq_clean(&enic->rq[i].vrq, enic_free_rq_buf);
		page_pool_destroy(enic->rq[i].pool);
		enic->rq[i].pool = NULL;
	}
	for (i = 0; i < enic->cq_count; i++)
		vnic_cq_clean(&enic->cq[i]);
	for (i = 0; i < enic->intr_count; i++)
		vnic_intr_clean(&enic->intr[i]);

	return 0;

stop_failed:
	/* Prevent another open from treating this partial stop as a clean one.
	 * Generic queue DMA lifetime after a stop failure is separate work.
	 */
	enic_detach_after_recovery_failure(enic);
	return err;
}

static int enic_stop(struct net_device *netdev)
{
	return __enic_stop(netdev, true);
}

static int _enic_change_mtu(struct net_device *netdev, int new_mtu)
{
	struct enic *enic = netdev_priv(netdev);
	bool running = netif_running(netdev);
	int err = 0;

	ASSERT_RTNL();
	if (running) {
		err = enic_stop(netdev);
		if (err)
			return err;
	}

	WRITE_ONCE(netdev->mtu, new_mtu);

	if (running) {
		err = enic_open(netdev);
		if (err)
			return err;
		if (enic_is_sriov_vf_v2(enic))
			netif_rx_mode_schedule_update(netdev);
	}

	return 0;
}

static int enic_change_mtu(struct net_device *netdev, int new_mtu)
{
	struct enic *enic = netdev_priv(netdev);

	if (enic_is_dynamic(enic) || enic_is_sriov_vf(enic))
		return -EOPNOTSUPP;

	if (new_mtu > enic->port_mtu)
		netdev_warn(netdev,
			    "interface MTU (%d) set higher than port MTU (%d)\n",
			    new_mtu, enic->port_mtu);

	return _enic_change_mtu(netdev, new_mtu);
}

static void enic_change_mtu_work(struct work_struct *work)
{
	struct enic *enic = container_of(work, struct enic, change_mtu_work);
	struct net_device *netdev = enic->netdev;
	int new_mtu = vnic_dev_mtu(enic->vdev);

	rtnl_lock();
	(void)_enic_change_mtu(netdev, new_mtu);
	rtnl_unlock();

	netdev_info(netdev, "interface MTU set as %d\n", netdev->mtu);
}

#ifdef CONFIG_NET_POLL_CONTROLLER
static void enic_poll_controller(struct net_device *netdev)
{
	struct enic *enic = netdev_priv(netdev);
	struct vnic_dev *vdev = enic->vdev;
	unsigned int i, intr;

	switch (vnic_dev_get_intr_mode(vdev)) {
	case VNIC_DEV_INTR_MODE_MSIX:
		for (i = 0; i < enic->rq_count; i++) {
			intr = enic_msix_rq_intr(enic, i);
			enic_isr_msix(enic->msix_entry[intr].vector,
				      &enic->napi[i]);
		}

		for (i = 0; i < enic->wq_count; i++) {
			intr = enic_msix_wq_intr(enic, i);
			enic_isr_msix(enic->msix_entry[intr].vector,
				      &enic->napi[enic_cq_wq(enic, i)]);
		}

		break;
	case VNIC_DEV_INTR_MODE_MSI:
		enic_isr_msi(enic->pdev->irq, enic);
		break;
	case VNIC_DEV_INTR_MODE_INTX:
		enic_isr_legacy(enic->pdev->irq, netdev);
		break;
	default:
		break;
	}
}
#endif

static int enic_dev_wait(struct vnic_dev *vdev,
	int (*start)(struct vnic_dev *, int),
	int (*finished)(struct vnic_dev *, int *),
	int arg)
{
	unsigned long time;
	int done;
	int err;

	err = start(vdev, arg);
	if (err)
		return err;

	/* Wait for func to complete...2 seconds max
	 */

	time = jiffies + (HZ * 2);
	do {

		err = finished(vdev, &done);
		if (err)
			return err;

		if (done)
			return 0;

		schedule_timeout_uninterruptible(HZ / 10);

	} while (time_after(time, jiffies));

	return -ETIMEDOUT;
}

static int enic_dev_open(struct enic *enic)
{
	int err;
	u32 flags = CMD_OPENF_IG_DESCCACHE;

	err = enic_dev_wait(enic->vdev, vnic_dev_open,
		vnic_dev_open_done, flags);
	if (err)
		dev_err(enic_get_dev(enic), "vNIC device open failed, err %d\n",
			err);

	return err;
}

static int enic_dev_hang_reset_start(struct vnic_dev *vdev, int arg)
{
	struct enic *enic = vnic_dev_priv(vdev);
	u64 a0 = (u32)arg, a1 = 0;
	int err;

	/* A V2 VF recovers with the hang-reset pair; issue CMD_HANG_RESET
	 * directly to skip the generic helper's CMD_CAPABILITY round-trip on
	 * the VF command path.
	 */
	spin_lock_bh(&enic->devcmd_lock);
	if (enic_is_sriov_vf_v2(enic))
		err = vnic_dev_cmd(vdev, CMD_HANG_RESET, &a0, &a1, 1000);
	else
		err = vnic_dev_hang_reset(vdev, arg);
	spin_unlock_bh(&enic->devcmd_lock);

	return err;
}

static int enic_dev_hang_reset_done(struct vnic_dev *vdev, int *done)
{
	struct enic *enic = vnic_dev_priv(vdev);
	u64 a0 = 0, a1 = 0;
	int err;

	*done = 0;
	spin_lock_bh(&enic->devcmd_lock);
	if (enic_is_sriov_vf_v2(enic)) {
		err = vnic_dev_cmd(vdev, CMD_HANG_RESET_STATUS, &a0, &a1, 1000);
		if (!err)
			*done = a0 == 0;
	} else {
		err = vnic_dev_hang_reset_done(vdev, done);
	}
	spin_unlock_bh(&enic->devcmd_lock);

	return err;
}

/* The soft-reset poll shares the device-command registers with statistics and
 * other netdev operations; serialize each step under devcmd_lock, matching the
 * hang-reset and runtime-init paths.  Otherwise a concurrent CMD_STATS_DUMP can
 * collide on the shared registers and make a reset spuriously report failure.
 */
static int enic_dev_soft_reset_start(struct vnic_dev *vdev, int arg)
{
	struct enic *enic = vnic_dev_priv(vdev);
	int err;

	spin_lock_bh(&enic->devcmd_lock);
	err = vnic_dev_soft_reset(vdev, arg);
	spin_unlock_bh(&enic->devcmd_lock);

	return err;
}

static int enic_dev_soft_reset_done(struct vnic_dev *vdev, int *done)
{
	struct enic *enic = vnic_dev_priv(vdev);
	int err;

	spin_lock_bh(&enic->devcmd_lock);
	err = vnic_dev_soft_reset_done(vdev, done);
	spin_unlock_bh(&enic->devcmd_lock);

	return err;
}

static int enic_dev_soft_reset(struct enic *enic)
{
	int err;

	err = enic_dev_wait(enic->vdev, enic_dev_soft_reset_start,
			    enic_dev_soft_reset_done, 0);
	if (err)
		netdev_err(enic->netdev, "vNIC soft reset failed, err %d\n",
			   err);

	return err;
}

static int enic_dev_hang_reset(struct enic *enic, bool *needs_init)
{
	int err;

	*needs_init = false;
	err = enic_dev_wait(enic->vdev, enic_dev_hang_reset_start,
			    enic_dev_hang_reset_done, 0);
	if (!err && !enic_is_sriov_vf_v2(enic)) {
		*needs_init =
			vnic_dev_hang_reset_uses_soft_reset(enic->vdev);
	}
	if (err)
		netdev_err(enic->netdev, "vNIC hang reset failed, err %d\n",
			err);

	return err;
}

static int enic_vnic_dev_init(struct enic *enic)
{
	int err;

	/* Runtime init shares the device-command registers with statistics and
	 * other netdev operations. Probe-time init has no concurrent callers and
	 * intentionally remains direct.
	 */
	spin_lock_bh(&enic->devcmd_lock);
	err = vnic_dev_init(enic->vdev, 0);
	spin_unlock_bh(&enic->devcmd_lock);

	return err;
}

int __enic_set_rsskey(struct enic *enic)
{
	union vnic_rss_key *rss_key_buf_va;
	dma_addr_t rss_key_buf_pa;
	int i, kidx, bidx, err;

	rss_key_buf_va = dma_alloc_coherent(&enic->pdev->dev,
					    sizeof(union vnic_rss_key),
					    &rss_key_buf_pa, GFP_ATOMIC);
	if (!rss_key_buf_va)
		return -ENOMEM;

	for (i = 0; i < ENIC_RSS_LEN; i++) {
		kidx = i / ENIC_RSS_BYTES_PER_KEY;
		bidx = i % ENIC_RSS_BYTES_PER_KEY;
		rss_key_buf_va->key[kidx].b[bidx] = enic->rss_key[i];
	}
	spin_lock_bh(&enic->devcmd_lock);
	err = enic_set_rss_key(enic,
		rss_key_buf_pa,
		sizeof(union vnic_rss_key));
	spin_unlock_bh(&enic->devcmd_lock);

	dma_free_coherent(&enic->pdev->dev, sizeof(union vnic_rss_key),
			  rss_key_buf_va, rss_key_buf_pa);

	return err;
}

static int enic_set_rsskey(struct enic *enic)
{
	netdev_rss_key_fill(enic->rss_key, ENIC_RSS_LEN);

	return __enic_set_rsskey(enic);
}

static int enic_set_rsscpu(struct enic *enic, u8 rss_hash_bits)
{
	dma_addr_t rss_cpu_buf_pa;
	union vnic_rss_cpu *rss_cpu_buf_va = NULL;
	unsigned int i;
	int err;

	rss_cpu_buf_va = dma_alloc_coherent(&enic->pdev->dev,
					    sizeof(union vnic_rss_cpu),
					    &rss_cpu_buf_pa, GFP_ATOMIC);
	if (!rss_cpu_buf_va)
		return -ENOMEM;

	for (i = 0; i < (1 << rss_hash_bits); i++)
		(*rss_cpu_buf_va).cpu[i/4].b[i%4] = i % enic->rq_count;

	spin_lock_bh(&enic->devcmd_lock);
	err = enic_set_rss_cpu(enic,
		rss_cpu_buf_pa,
		sizeof(union vnic_rss_cpu));
	spin_unlock_bh(&enic->devcmd_lock);

	dma_free_coherent(&enic->pdev->dev, sizeof(union vnic_rss_cpu),
			  rss_cpu_buf_va, rss_cpu_buf_pa);

	return err;
}

static int enic_set_niccfg(struct enic *enic, u8 rss_default_cpu,
	u8 rss_hash_type, u8 rss_hash_bits, u8 rss_base_cpu, u8 rss_enable)
{
	const u8 tso_ipid_split_en = 0;
	const u8 ig_vlan_strip_en = 1;
	int err;

	/* Enable VLAN tag stripping.
	*/

	spin_lock_bh(&enic->devcmd_lock);
	err = enic_set_nic_cfg(enic,
		rss_default_cpu, rss_hash_type,
		rss_hash_bits, rss_base_cpu,
		rss_enable, tso_ipid_split_en,
		ig_vlan_strip_en);
	spin_unlock_bh(&enic->devcmd_lock);

	return err;
}

static int enic_set_rss_nic_cfg(struct enic *enic)
{
	struct device *dev = enic_get_dev(enic);
	const u8 rss_default_cpu = 0;
	const u8 rss_hash_bits = 7;
	const u8 rss_base_cpu = 0;
	u8 rss_hash_type;
	int res;
	u8 rss_enable = ENIC_SETTING(enic, RSS) && (enic->rq_count > 1);

	spin_lock_bh(&enic->devcmd_lock);
	res = vnic_dev_capable_rss_hash_type(enic->vdev, &rss_hash_type);
	spin_unlock_bh(&enic->devcmd_lock);
	if (res) {
		/* defaults for old adapters
		 */
		rss_hash_type = NIC_CFG_RSS_HASH_TYPE_IPV4	|
				NIC_CFG_RSS_HASH_TYPE_TCP_IPV4	|
				NIC_CFG_RSS_HASH_TYPE_IPV6	|
				NIC_CFG_RSS_HASH_TYPE_TCP_IPV6;
	}

	if (rss_enable) {
		if (!enic_set_rsskey(enic)) {
			if (enic_set_rsscpu(enic, rss_hash_bits)) {
				rss_enable = 0;
				dev_warn(dev, "RSS disabled, "
					"Failed to set RSS cpu indirection table.");
			}
		} else {
			rss_enable = 0;
			dev_warn(dev, "RSS disabled, Failed to set RSS key.\n");
		}
	}

	return enic_set_niccfg(enic, rss_default_cpu, rss_hash_type,
		rss_hash_bits, rss_base_cpu, rss_enable);
}

static void enic_set_api_busy(struct enic *enic, bool busy)
{
	spin_lock(&enic->enic_api_lock);
	enic->enic_api_busy = busy;
	spin_unlock(&enic->enic_api_lock);
}

/* The admin/MBOX channel exists on a V2 PF while SR-IOV is enabled and on
 * every V2 VF.  A reset wipes the admin WQ/RQ/CQ, so such devices must tear
 * the channel down before the reset and re-establish it afterwards.
 */
static bool enic_has_admin_chan(struct enic *enic)
{
	return enic_is_sriov_vf_v2(enic) ||
	       (enic_sriov_enabled(enic) && enic->vf_type == ENIC_VF_TYPE_V2);
}

static bool enic_control_dma_unresolved(struct enic *enic)
{
	return enic_admin_channel_is_quarantined(enic) ||
	       READ_ONCE(enic->sriov_stats_dma_unresolved);
}

/* Rebuild the admin channel and VF registration before VF datapath open.
 * The PF calls this after datapath open to replay its current link state.
 * Return an error if the channel or the VF handshake fails.
 */
static int enic_admin_chan_reopen(struct enic *enic)
{
	u32 recovery_generation = 0;
	int err;

	if (enic_control_dma_unresolved(enic))
		return -EBUSY;

	/* Install the MBOX receive handler and clear pending reply state before
	 * opening the channel, so the handler is in place before the admin
	 * interrupt is unmasked and no early completion is dropped.  Keep the
	 * sequence number monotonic across channel generations.
	 */
	enic_mbox_init(enic);

	/* A reset destroys the VF's local admin QP, so the VF can no longer
	 * rely on its previous registration.  The PF may retain stale software
	 * registration state until the VF successfully registers again.
	 * Clear the local flag before reopening so a failed reopen or
	 * re-handshake cannot leave the VF believing it has a usable PF
	 * registration over a dead channel.
	 */
	if (enic_is_sriov_vf_v2(enic))
		WRITE_ONCE(enic->vf_registered, false);
	if (enic_is_sriov_vf_v2(enic)) {
		spin_lock_bh(&enic->mbox_state_lock);
		recovery_generation = enic->vf_mbox_fault_generation;
		spin_unlock_bh(&enic->mbox_state_lock);
	}

	err = enic_admin_channel_open(enic);
	if (err) {
		netdev_err(enic->netdev,
			   "admin channel reopen after reset failed: %d\n", err);
		return err;
	}

	if (enic_is_sriov_vf_v2(enic)) {
		err = enic_mbox_vf_capability_check(enic);
		if (err) {
			int close_err;

			netdev_err(enic->netdev,
				   "MBOX capability check after reset failed: %d\n",
				   err);
			close_err = enic_admin_channel_close(enic);
			WRITE_ONCE(enic->vf_registered, false);
			return close_err ?: err;
		}
		err = enic_mbox_vf_register(enic);
		if (err) {
			int close_err;

			netdev_err(enic->netdev,
				   "MBOX VF re-registration after reset failed: %d\n",
				   err);
			close_err = enic_admin_channel_close(enic);
			WRITE_ONCE(enic->vf_registered, false);
			return close_err ?: err;
		}
		enic_reset_addr_lists(enic);
		enic->vf_station_addr_valid = false;
		err = enic_vf_admin_mac_refresh(enic);
		if (err) {
			int close_err;

			netdev_err(enic->netdev,
				   "Failed to refresh VF admin MAC after reset: %d\n",
				   err);
			close_err = enic_admin_channel_close(enic);
			WRITE_ONCE(enic->vf_registered, false);
			return close_err ?: err;
		}
		/* Establish a new protocol generation after refreshing the MAC
		 * policy. RX stays gated until the final open check.
		 */
		spin_lock_bh(&enic->mbox_state_lock);
		if (enic->vf_mbox_fault_generation != recovery_generation ||
		    READ_ONCE(enic->mbox_tx_poisoned)) {
			err = -EAGAIN;
		} else {
			WRITE_ONCE(enic->vf_mbox_reconnect_required, false);
		}
		spin_unlock_bh(&enic->mbox_state_lock);
		if (err) {
			int close_err;

			netdev_warn(enic->netdev,
				    "MBOX state changed during VF re-registration\n");
			close_err = enic_admin_channel_close(enic);
			WRITE_ONCE(enic->vf_registered, false);
			return close_err ?: err;
		}
		enic_vf_admin_mac_rearm(enic);
	} else {
		/* The link came back up during enic_open() above while MBOX
		 * sends were still disabled (channel not yet reopened), so that
		 * link-notify was dropped.  Re-push current link state now.
		 */
		schedule_work(&enic->link_notify_work);
	}

	return 0;
}

static bool enic_vf_mbox_recovery_begin(struct enic *enic,
					bool mailbox_recovery)
{
	bool claimed = false;

	/* Reset workers claim ownership only after taking RTNL. This state
	 * lock still makes the handoff atomic with mailbox fault producers.
	 */
	spin_lock_bh(&enic->mbox_state_lock);
	/* Open may have consumed a queued mailbox fault while holding RTNL. */
	if (!enic->vf_mbox_recovery_active &&
	    (!mailbox_recovery ||
	     READ_ONCE(enic->vf_mbox_reconnect_required) ||
	     READ_ONCE(enic->mbox_tx_poisoned))) {
		enic->vf_mbox_recovery_active = true;
		WRITE_ONCE(enic->vf_rx_quarantined, true);
		claimed = true;
	}
	spin_unlock_bh(&enic->mbox_state_lock);

	return claimed;
}

static bool enic_vf_mbox_recovery_finish(struct enic *enic, bool succeeded)
{
	bool restart;

	spin_lock_bh(&enic->mbox_state_lock);
	/* Restart only for a fault still outstanding after recovery. Fresh
	 * registration may already have consumed a fault from the old channel.
	 * A failed handshake remains quarantined for an external recovery event.
	 */
	restart = succeeded &&
		  (READ_ONCE(enic->vf_mbox_reconnect_required) ||
		   READ_ONCE(enic->mbox_tx_poisoned));
	enic->vf_mbox_recovery_active = false;
	spin_unlock_bh(&enic->mbox_state_lock);

	return restart;
}

static void enic_reset(struct work_struct *work)
{
	struct enic *enic = container_of(work, struct enic, reset);
	bool recovery_owned = false;
	bool restart = false;
	bool reopen;
	int stop_err = 0;
	int err = 0;

	if (!netif_running(enic->netdev))
		return;
	rtnl_lock();
	reopen = netif_running(enic->netdev);
	if (!reopen || !netif_device_present(enic->netdev))
		goto unlock;

	/* Serialize a live V2 VF protocol recovery and preserve its one bounded
	 * late-fault follow-up.
	 */
	if (reopen && enic_is_sriov_vf_v2(enic)) {
		recovery_owned = enic_vf_mbox_recovery_begin(enic, false);
		if (!recovery_owned)
			goto unlock;
	}

	/* Stop any activity from infiniband. */
	enic_set_api_busy(enic, true);

	/* Close the admin channel before reset without sending DEL_MAC; reset and
	 * fresh registration discard the old VF-requested state. Release its DMA
	 * resources only after both queues report stopped. Otherwise quarantine
	 * the channel and abandon the reset.
	 */
	if (enic_has_admin_chan(enic)) {
		int close_err = enic_admin_channel_close(enic);

		if (close_err && enic_admin_channel_is_quarantined(enic))
			netdev_err(enic->netdev,
				   "Admin queue did not stop: %d\n", close_err);
		else if (close_err)
			netdev_warn(enic->netdev,
				    "Admin QP disable returned: %d\n",
				    close_err);
		/* Channel close has drained registration replies. */
		if (enic_is_sriov_vf_v2(enic))
			WRITE_ONCE(enic->vf_registered, false);
	}
	if (READ_ONCE(enic->datapath_open))
		stop_err = __enic_stop(enic->netdev, false);

	if (enic_is_sriov_vf_v2(enic))
		enic_mbox_vf_link_state_reset(enic);
	if (stop_err || enic_control_dma_unresolved(enic)) {
		err = stop_err ?: -EBUSY;
		netdev_err(enic->netdev,
			   "Recovery blocked after close (datapath stop %d)\n",
			   stop_err);
		goto reset_out;
	}

	err = enic_dev_soft_reset(enic);
	if (err) {
		enic_detach_after_recovery_failure(enic);
		goto reset_out;
	}
	/* Firmware completes SOFT_RESET in OPEN state.  Non-dynamic vNICs need
	 * CMD_INIT to recreate and enable their LIF before resource restore.
	 */
	if (!enic_is_dynamic(enic)) {
		err = enic_vnic_dev_init(enic);
		if (err) {
			netdev_err(enic->netdev,
				   "vNIC init after soft reset failed: %d\n",
				   err);
			enic_detach_after_recovery_failure(enic);
			goto reset_out;
		}
	}

	enic_reset_addr_lists(enic);
	enic_init_vnic_resources(enic);
	enic_set_rss_nic_cfg(enic);
	enic_dev_set_ig_vlan_rewrite_mode(enic);
	enic_ext_cq(enic);

	/* A V2 VF registers with the PF before reopening its datapath.
	 * A V2 PF rebuilds its admin channel after datapath open.
	 */
	if (enic_is_sriov_vf_v2(enic)) {
		err = enic_admin_chan_reopen(enic);
		if (err)
			goto reset_out;
	}

	if (reopen)
		err = enic_open(enic->netdev);
	if (reopen && err) {
		if (enic_is_sriov_vf_v2(enic) && enic_has_admin_chan(enic)) {
			int close_err = enic_admin_channel_close(enic);

			WRITE_ONCE(enic->vf_registered, false);
			if (close_err)
				netdev_warn(enic->netdev,
					    "Admin close after datapath reopen failure returned: %d\n",
					    close_err);
		}
		netdev_err(enic->netdev,
			   "Failed to reopen datapath after reset: %d\n", err);
		goto reset_out;
	} else if (reopen && enic_is_sriov_vf_v2(enic)) {
		/* Internal reset bypasses __dev_open(), which normally schedules the
		 * asynchronous receive-mode upload after ndo_open. Schedule an update
		 * after enic_reset_addr_lists() marked the lists unsynchronized.
		 */
		netif_rx_mode_schedule_update(enic->netdev);
	}

	/* A PF reopens its admin channel after the datapath and re-pushes link
	 * state.  The VF handshake, which open depends on, completed above.
	 */
	if (enic_has_admin_chan(enic) && !enic_is_sriov_vf_v2(enic)) {
		int admin_err = enic_admin_chan_reopen(enic);

		if (admin_err)
			netdev_err(enic->netdev,
				   "Failed to reopen PF admin channel after reset: %d\n",
				   admin_err);
		if (!err)
			err = admin_err;
	}

reset_out:
	/* Allow infiniband to fiddle with the device again */
	enic_set_api_busy(enic, false);

	if (reopen)
		call_netdevice_notifiers(NETDEV_REBOOT, enic->netdev);

unlock:
	if (recovery_owned)
		restart = enic_vf_mbox_recovery_finish(enic,
						       !err &&
						       !enic_control_dma_unresolved(enic));
	rtnl_unlock();
	if (restart)
		schedule_work(&enic->vf_mbox_recovery_work);
}

static void enic_hang_reset(struct enic *enic, bool mailbox_recovery)
{
	bool recovery_owned = false;
	bool restart = false;
	bool needs_init;
	bool reopen;
	int stop_err = 0;
	int err = 0;

	rtnl_lock();
	reopen = netif_running(enic->netdev);
	if (!reopen || !netif_device_present(enic->netdev))
		goto unlock;
	if (reopen && enic_is_sriov_vf_v2(enic)) {
		recovery_owned = enic_vf_mbox_recovery_begin(enic,
							     mailbox_recovery);
		if (!recovery_owned)
			goto unlock;
	}

	/* Stop any activity from infiniband. */
	enic_set_api_busy(enic, true);

	/* Report an actual Tx hang before stopping and cleaning its queue. Mailbox
	 * recovery reuses the VF-allowed hang-reset pair but must not report a
	 * spurious Tx hang. As in the soft-reset path, skip DEL_MAC because reset
	 * and fresh registration are the cleanup boundary. Release admin DMA only
	 * after both queues report stopped; otherwise quarantine the channel and
	 * abandon the reset.
	 */
	if (!mailbox_recovery)
		enic_dev_hang_notify(enic);
	if (enic_has_admin_chan(enic)) {
		int close_err = enic_admin_channel_close(enic);

		if (close_err && enic_admin_channel_is_quarantined(enic))
			netdev_err(enic->netdev,
				   "Admin queue did not stop: %d\n", close_err);
		else if (close_err)
			netdev_warn(enic->netdev,
				    "Admin QP disable returned: %d\n",
				    close_err);
		/* Channel close has drained registration replies. */
		if (enic_is_sriov_vf_v2(enic))
			WRITE_ONCE(enic->vf_registered, false);
	}
	if (READ_ONCE(enic->datapath_open))
		stop_err = __enic_stop(enic->netdev, false);
	if (enic_is_sriov_vf_v2(enic))
		enic_mbox_vf_link_state_reset(enic);
	if (stop_err || enic_control_dma_unresolved(enic)) {
		err = stop_err ?: -EBUSY;
		netdev_err(enic->netdev,
			   "Recovery blocked after close (datapath stop %d)\n",
			   stop_err);
		goto hang_reset_out;
	}

	err = enic_dev_hang_reset(enic, &needs_init);
	if (err) {
		enic_detach_after_recovery_failure(enic);
		goto hang_reset_out;
	}
	/* Native HANG_RESET preserves firmware's desired admin state and the
	 * firmware reinitializes it.  Only the legacy SOFT_RESET fallback sets
	 * needs_init and requires the deferred CMD_INIT below.
	 */
	if (needs_init && !enic_is_dynamic(enic)) {
		err = enic_vnic_dev_init(enic);
		if (err) {
			netdev_err(enic->netdev,
				   "vNIC init after hang reset failed: %d\n",
				   err);
			enic_detach_after_recovery_failure(enic);
			goto hang_reset_out;
		}
	}
	enic_reset_addr_lists(enic);
	enic_init_vnic_resources(enic);
	enic_set_rss_nic_cfg(enic);
	enic_dev_set_ig_vlan_rewrite_mode(enic);
	enic_ext_cq(enic);

	if (enic_is_sriov_vf_v2(enic)) {
		err = enic_admin_chan_reopen(enic);
		if (err)
			goto hang_reset_out;
	}

	if (reopen)
		err = enic_open(enic->netdev);
	if (reopen && err) {
		if (enic_is_sriov_vf_v2(enic) && enic_has_admin_chan(enic)) {
			int close_err = enic_admin_channel_close(enic);

			WRITE_ONCE(enic->vf_registered, false);
			if (close_err)
				netdev_warn(enic->netdev,
					    "Admin close after datapath reopen failure returned: %d\n",
					    close_err);
		}
		netdev_err(enic->netdev,
			   "Failed to reopen datapath after hang reset: %d\n", err);
		goto hang_reset_out;
	} else if (reopen && enic_is_sriov_vf_v2(enic)) {
		netif_rx_mode_schedule_update(enic->netdev);
	}

	/* A PF reopens its admin channel after the datapath and re-pushes link
	 * state.  The VF handshake, which open depends on, completed above.
	 */
	if (enic_has_admin_chan(enic) && !enic_is_sriov_vf_v2(enic)) {
		int admin_err = enic_admin_chan_reopen(enic);

		if (admin_err)
			netdev_err(enic->netdev,
				   "Failed to reopen PF admin channel after hang reset: %d\n",
				   admin_err);
		if (!err)
			err = admin_err;
	}

hang_reset_out:
	/* Allow infiniband to fiddle with the device again */
	enic_set_api_busy(enic, false);

	if (reopen)
		call_netdevice_notifiers(NETDEV_REBOOT, enic->netdev);

unlock:
	if (recovery_owned)
		restart = enic_vf_mbox_recovery_finish(enic,
						       !err &&
						       !enic_control_dma_unresolved(enic));
	rtnl_unlock();
	if (restart)
		schedule_work(&enic->vf_mbox_recovery_work);
}

static void enic_tx_hang_reset(struct work_struct *work)
{
	struct enic *enic = container_of(work, struct enic, tx_hang_reset);

	enic_hang_reset(enic, false);
}

static void enic_vf_mbox_recovery_work(struct work_struct *work)
{
	struct enic *enic = container_of(work, struct enic,
					vf_mbox_recovery_work);

	enic_hang_reset(enic, true);
}

static int enic_set_intr_mode(struct enic *enic)
{
	unsigned int admin_reserve = enic->has_admin_channel ? 1 : 0;
	unsigned int min_intr = ENIC_MSIX_MIN_INTR + admin_reserve;
	unsigned int i;
	int num_intr;

	/* Set interrupt mode (INTx, MSI, MSI-X) depending
	 * on system capabilities.
	 *
	 * Try MSI-X first
	 */

	if (enic->config.intr_mode < 1 &&
	    enic->intr_avail >= min_intr) {
		for (i = 0; i < enic->intr_avail; i++)
			enic->msix_entry[i].entry = i;

		num_intr = pci_enable_msix_range(enic->pdev, enic->msix_entry,
						 min_intr,
						 enic->intr_avail);
		if (num_intr > 0) {
			vnic_dev_set_intr_mode(enic->vdev,
					       VNIC_DEV_INTR_MODE_MSIX);
			enic->intr_avail = num_intr;
			return 0;
		}
	}

	/* Next try MSI
	 *
	 * We need 1 INTR
	 */

	if (enic->config.intr_mode < 2 &&
	    enic->intr_avail >= 1 &&
	    !pci_enable_msi(enic->pdev)) {
		enic->intr_avail = 1;
		vnic_dev_set_intr_mode(enic->vdev, VNIC_DEV_INTR_MODE_MSI);
		return 0;
	}

	/* Next try INTx
	 *
	 * We need 3 INTRs
	 * (the first INTR is used for WQ/RQ)
	 * (the second INTR is used for WQ/RQ errors)
	 * (the last INTR is used for notifications)
	 */

	if (enic->config.intr_mode < 3 &&
	    enic->intr_avail >= 3) {
		enic->intr_avail = 3;
		vnic_dev_set_intr_mode(enic->vdev, VNIC_DEV_INTR_MODE_INTX);
		return 0;
	}

	vnic_dev_set_intr_mode(enic->vdev, VNIC_DEV_INTR_MODE_UNKNOWN);

	return -EINVAL;
}

static void enic_clear_intr_mode(struct enic *enic)
{
	switch (vnic_dev_get_intr_mode(enic->vdev)) {
	case VNIC_DEV_INTR_MODE_MSIX:
		pci_disable_msix(enic->pdev);
		break;
	case VNIC_DEV_INTR_MODE_MSI:
		pci_disable_msi(enic->pdev);
		break;
	default:
		break;
	}

	vnic_dev_set_intr_mode(enic->vdev, VNIC_DEV_INTR_MODE_UNKNOWN);
}

static int enic_adjust_resources(struct enic *enic)
{
	unsigned int max_queues;
	unsigned int rq_default;
	unsigned int rq_avail;
	unsigned int wq_avail;

	if (enic->rq_avail < 1 || enic->wq_avail < 1 || enic->cq_avail < 2) {
		dev_err(enic_get_dev(enic),
			"Not enough resources available rq: %d wq: %d cq: %d\n",
			enic->rq_avail, enic->wq_avail,
			enic->cq_avail);
		return -ENOSPC;
	}

	if (is_kdump_kernel()) {
		dev_info(enic_get_dev(enic), "Running from within kdump kernel. Using minimal resources\n");
		enic->rq_avail = 1;
		enic->wq_avail = 1;
		enic->config.rq_desc_count = ENIC_MIN_RQ_DESCS;
		enic->config.wq_desc_count = ENIC_MIN_WQ_DESCS;
		enic->config.mtu = min_t(u16, 1500, enic->config.mtu);
	}

	/* if RSS isn't set, then we can only use one RQ */
	if (!ENIC_SETTING(enic, RSS))
		enic->rq_avail = 1;

	switch (vnic_dev_get_intr_mode(enic->vdev)) {
	case VNIC_DEV_INTR_MODE_INTX:
	case VNIC_DEV_INTR_MODE_MSI:
		enic->rq_count = 1;
		enic->wq_count = 1;
		enic->cq_count = 2;
		enic->intr_count = enic->intr_avail;
		break;
	case VNIC_DEV_INTR_MODE_MSIX: {
		/* Adjust the number of wqs/rqs/cqs/interrupts that will be
		 * used based on which resource is the most constrained.
		 * Reserve one extra MSI-X slot for the admin channel INTR
		 * when has_admin_channel is set so that
		 * enic_admin_setup_intr() can allocate at intr_count
		 * within the intr_avail bounds even when the data queue
		 * count is maxed out.  intr_count counts only the data-path
		 * IRQs (registered by enic_request_intr()); the admin INTR
		 * lives at msix index intr_count and is set up later by
		 * enic_admin_setup_intr().
		 */
		unsigned int admin_reserve = enic->has_admin_channel ? 1 : 0;

		wq_avail = min(enic->wq_avail, ENIC_WQ_MAX);
		rq_default = max(netif_get_num_default_rss_queues(),
				 ENIC_RQ_MIN_DEFAULT);
		rq_avail = min3(enic->rq_avail, ENIC_RQ_MAX, rq_default);
		max_queues = min(enic->cq_avail,
				 enic->intr_avail - ENIC_MSIX_RESERVED_INTR -
				 admin_reserve);
		if (wq_avail + rq_avail <= max_queues) {
			enic->rq_count = rq_avail;
			enic->wq_count = wq_avail;
		} else {
			/* recalculate wq/rq count */
			if (rq_avail < wq_avail) {
				enic->rq_count = min(rq_avail, max_queues / 2);
				enic->wq_count = max_queues - enic->rq_count;
			} else {
				enic->wq_count = min(wq_avail, max_queues / 2);
				enic->rq_count = max_queues - enic->wq_count;
			}
		}
		enic->cq_count = enic->rq_count + enic->wq_count;
		enic->intr_count = enic->cq_count + ENIC_MSIX_RESERVED_INTR;

		break;
	}
	default:
		dev_err(enic_get_dev(enic), "Unknown interrupt mode\n");
		return -EINVAL;
	}

	return 0;
}

static void enic_get_queue_stats_rx(struct net_device *dev, int idx,
				    struct netdev_queue_stats_rx *rxs)
{
	struct enic *enic = netdev_priv(dev);
	struct enic_rq_stats *rqstats = &enic->rq[idx].stats;

	rxs->bytes = rqstats->bytes;
	rxs->packets = rqstats->packets;
	rxs->hw_drops = rqstats->bad_fcs + rqstats->pkt_truncated;
	rxs->hw_drop_overruns = rqstats->pkt_truncated;
	rxs->csum_unnecessary = rqstats->csum_unnecessary +
				rqstats->csum_unnecessary_encap;
	rxs->alloc_fail = rqstats->pp_alloc_fail;
}

static void enic_get_queue_stats_tx(struct net_device *dev, int idx,
				    struct netdev_queue_stats_tx *txs)
{
	struct enic *enic = netdev_priv(dev);
	struct enic_wq_stats *wqstats = &enic->wq[idx].stats;

	txs->bytes = wqstats->bytes;
	txs->packets = wqstats->packets;
	txs->csum_none = wqstats->csum_none;
	txs->needs_csum = wqstats->csum_partial + wqstats->encap_csum +
			  wqstats->tso;
	txs->hw_gso_packets = wqstats->tso;
	txs->stop = wqstats->stopped;
	txs->wake = wqstats->wake;
}

static void enic_get_base_stats(struct net_device *dev,
				struct netdev_queue_stats_rx *rxs,
				struct netdev_queue_stats_tx *txs)
{
	rxs->bytes = 0;
	rxs->packets = 0;
	rxs->hw_drops = 0;
	rxs->hw_drop_overruns = 0;
	rxs->csum_unnecessary = 0;
	rxs->alloc_fail = 0;
	txs->bytes = 0;
	txs->packets = 0;
	txs->csum_none = 0;
	txs->needs_csum = 0;
	txs->hw_gso_packets = 0;
	txs->stop = 0;
	txs->wake = 0;
}

static const struct net_device_ops enic_netdev_dynamic_ops = {
	.ndo_open		= enic_open,
	.ndo_stop		= enic_stop,
	.ndo_start_xmit		= enic_hard_start_xmit,
	.ndo_get_stats64	= enic_get_stats,
	.ndo_validate_addr	= eth_validate_addr,
	.ndo_set_rx_mode	= enic_set_rx_mode,
	.ndo_set_mac_address	= enic_set_mac_address_dynamic,
	.ndo_change_mtu		= enic_change_mtu,
	.ndo_vlan_rx_add_vid	= enic_vlan_rx_add_vid,
	.ndo_vlan_rx_kill_vid	= enic_vlan_rx_kill_vid,
	.ndo_tx_timeout		= enic_tx_timeout,
	.ndo_set_vf_port	= enic_set_vf_port,
	.ndo_get_vf_port	= enic_get_vf_port,
	.ndo_set_vf_mac		= enic_set_vf_mac,
#ifdef CONFIG_NET_POLL_CONTROLLER
	.ndo_poll_controller	= enic_poll_controller,
#endif
#ifdef CONFIG_RFS_ACCEL
	.ndo_rx_flow_steer	= enic_rx_flow_steer,
#endif
	.ndo_features_check	= enic_features_check,
};

static const struct net_device_ops enic_netdev_vf_v2_ops = {
	.ndo_open		= enic_open,
	.ndo_stop		= enic_stop,
	.ndo_start_xmit		= enic_hard_start_xmit,
	.ndo_get_stats64	= enic_get_stats,
	.ndo_validate_addr	= eth_validate_addr,
	.ndo_set_rx_mode_async	= enic_set_vf_rx_mode,
	.ndo_set_mac_address	= enic_set_mac_address_dynamic,
	.ndo_change_mtu		= enic_change_mtu,
	.ndo_vlan_rx_add_vid	= enic_vlan_rx_add_vid,
	.ndo_vlan_rx_kill_vid	= enic_vlan_rx_kill_vid,
	.ndo_tx_timeout		= enic_tx_timeout,
	.ndo_set_vf_port	= enic_set_vf_port,
	.ndo_get_vf_port	= enic_get_vf_port,
	.ndo_set_vf_mac		= enic_set_vf_mac,
#ifdef CONFIG_NET_POLL_CONTROLLER
	.ndo_poll_controller	= enic_poll_controller,
#endif
#ifdef CONFIG_RFS_ACCEL
	.ndo_rx_flow_steer	= enic_rx_flow_steer,
#endif
	.ndo_features_check	= enic_features_check,
};

static const struct net_device_ops enic_netdev_ops = {
	.ndo_open		= enic_open,
	.ndo_stop		= enic_stop,
	.ndo_start_xmit		= enic_hard_start_xmit,
	.ndo_get_stats64	= enic_get_stats,
	.ndo_validate_addr	= eth_validate_addr,
	.ndo_set_mac_address	= enic_set_mac_address,
	.ndo_set_rx_mode	= enic_set_rx_mode,
	.ndo_change_mtu		= enic_change_mtu,
	.ndo_vlan_rx_add_vid	= enic_vlan_rx_add_vid,
	.ndo_vlan_rx_kill_vid	= enic_vlan_rx_kill_vid,
	.ndo_tx_timeout		= enic_tx_timeout,
	.ndo_set_vf_port	= enic_set_vf_port,
	.ndo_get_vf_port	= enic_get_vf_port,
	.ndo_set_vf_mac		= enic_set_vf_mac,
#ifdef CONFIG_NET_POLL_CONTROLLER
	.ndo_poll_controller	= enic_poll_controller,
#endif
#ifdef CONFIG_RFS_ACCEL
	.ndo_rx_flow_steer	= enic_rx_flow_steer,
#endif
	.ndo_features_check	= enic_features_check,
};

static const struct netdev_stat_ops enic_netdev_stat_ops = {
	.get_queue_stats_rx	= enic_get_queue_stats_rx,
	.get_queue_stats_tx	= enic_get_queue_stats_tx,
	.get_base_stats		= enic_get_base_stats,
};

static void enic_free_enic_resources(struct enic *enic)
{
	kfree(enic->wq);
	enic->wq = NULL;

	kfree(enic->rq);
	enic->rq = NULL;

	kfree(enic->cq);
	enic->cq = NULL;

	kfree(enic->napi);
	enic->napi = NULL;

	kfree(enic->msix_entry);
	enic->msix_entry = NULL;

	kfree(enic->msix);
	enic->msix = NULL;

	kfree(enic->intr);
	enic->intr = NULL;
}

static int enic_alloc_enic_resources(struct enic *enic)
{
	enic->wq = kzalloc_objs(struct enic_wq, enic->wq_avail);
	if (!enic->wq)
		goto free_queues;

	enic->rq = kzalloc_objs(struct enic_rq, enic->rq_avail);
	if (!enic->rq)
		goto free_queues;

	enic->cq = kzalloc_objs(struct vnic_cq, enic->cq_avail);
	if (!enic->cq)
		goto free_queues;

	enic->napi = kzalloc_objs(struct napi_struct,
				  enic->wq_avail + enic->rq_avail);
	if (!enic->napi)
		goto free_queues;

	enic->msix_entry = kzalloc_objs(struct msix_entry, enic->intr_avail);
	if (!enic->msix_entry)
		goto free_queues;

	enic->msix = kzalloc_objs(struct enic_msix_entry, enic->intr_avail);
	if (!enic->msix)
		goto free_queues;

	enic->intr = kzalloc_objs(struct vnic_intr, enic->intr_avail);
	if (!enic->intr)
		goto free_queues;

	return 0;

free_queues:
	enic_free_enic_resources(enic);
	return -ENOMEM;
}

static void enic_dev_deinit(struct enic *enic)
{
	unsigned int i;

	for (i = 0; i < enic->rq_count; i++)
		__netif_napi_del(&enic->napi[i]);

	if (vnic_dev_get_intr_mode(enic->vdev) == VNIC_DEV_INTR_MODE_MSIX)
		for (i = 0; i < enic->wq_count; i++)
			__netif_napi_del(&enic->napi[enic_cq_wq(enic, i)]);

	/* observe RCU grace period after __netif_napi_del() calls */
	synchronize_net();

	enic_free_vnic_resources(enic);
	enic_clear_intr_mode(enic);
	enic_free_affinity_hint(enic);
	enic_free_enic_resources(enic);
}

static int enic_dev_init(struct enic *enic)
{
	struct device *dev = enic_get_dev(enic);
	struct net_device *netdev = enic->netdev;
	unsigned int i;
	int err;

	/* Get interrupt coalesce timer info */
	err = enic_dev_intr_coal_timer_info(enic);
	if (err) {
		dev_warn(dev, "Using default conversion factor for "
			"interrupt coalesce timer\n");
		vnic_dev_intr_coal_timer_info_default(enic->vdev);
	}

	/* Get vNIC configuration
	 */

	err = enic_get_vnic_config(enic);
	if (err) {
		dev_err(dev, "Get vNIC configuration failed, aborting\n");
		return err;
	}

	/* Get available resource counts
	 */

	enic_get_res_counts(enic);

	enic_ext_cq(enic);

	err = enic_alloc_enic_resources(enic);
	if (err) {
		dev_err(dev, "Failed to allocate enic resources\n");
		return err;
	}

	/* Set interrupt mode based on system capabilities */

	err = enic_set_intr_mode(enic);
	if (err) {
		dev_err(dev, "Failed to set intr mode based on resource "
			"counts and system capabilities, aborting\n");
		goto err_out_free_vnic_resources;
	}

	/* Adjust resource counts based on most constrained resources */
	err = enic_adjust_resources(enic);
	if (err) {
		dev_err(dev, "Failed to adjust resources\n");
		goto err_out_free_vnic_resources;
	}

	/* Allocate and configure vNIC resources
	 */

	err = enic_alloc_vnic_resources(enic);
	if (err) {
		dev_err(dev, "Failed to alloc vNIC resources, aborting\n");
		goto err_out_free_vnic_resources;
	}

	enic_init_vnic_resources(enic);

	err = enic_set_rss_nic_cfg(enic);
	if (err) {
		dev_err(dev, "Failed to config nic, aborting\n");
		goto err_out_free_vnic_resources;
	}

	switch (vnic_dev_get_intr_mode(enic->vdev)) {
	default:
		netif_napi_add(netdev, &enic->napi[0], enic_poll);
		break;
	case VNIC_DEV_INTR_MODE_MSIX:
		for (i = 0; i < enic->rq_count; i++) {
			netif_napi_add(netdev, &enic->napi[i],
				       enic_poll_msix_rq);
		}
		for (i = 0; i < enic->wq_count; i++)
			netif_napi_add(netdev,
				       &enic->napi[enic_cq_wq(enic, i)],
				       enic_poll_msix_wq);
		break;
	}

	return 0;

err_out_free_vnic_resources:
	enic_free_affinity_hint(enic);
	enic_clear_intr_mode(enic);
	enic_free_vnic_resources(enic);
	enic_free_enic_resources(enic);

	return err;
}

static void enic_iounmap(struct enic *enic)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(enic->bar); i++)
		if (enic->bar[i].vaddr)
			iounmap(enic->bar[i].vaddr);
}

#ifdef CONFIG_PCI_IOV
static void enic_sriov_detect_vf_type(struct enic *enic)
{
	struct pci_dev *pdev = enic->pdev;
	u64 supported_versions, a1 = 0;
	u16 vf_dev_id;
	int pos;
	int err;

	if (enic_is_sriov_vf(enic) || enic_is_dynamic(enic))
		return;

	pos = pci_find_ext_capability(pdev, PCI_EXT_CAP_ID_SRIOV);
	if (!pos) {
		enic->vf_type = ENIC_VF_TYPE_NONE;
		return;
	}

	pci_read_config_word(pdev, pos + PCI_SRIOV_VF_DID, &vf_dev_id);

	switch (vf_dev_id) {
	case PCI_DEVICE_ID_CISCO_VIC_ENET_VF:
		enic->vf_type = ENIC_VF_TYPE_V1;
		break;
	case PCI_DEVICE_ID_CISCO_VIC_ENET_VF_USNIC:
		enic->vf_type = ENIC_VF_TYPE_USNIC;
		break;
	case PCI_DEVICE_ID_CISCO_VIC_ENET_VF_V2:
		enic->vf_type = ENIC_VF_TYPE_V2;
		break;
	default:
		enic->vf_type = ENIC_VF_TYPE_NONE;
		break;
	}

	if (enic->vf_type != ENIC_VF_TYPE_V2)
		return;
	if (!vnic_dev_uses_devcmd2(enic->vdev)) {
		dev_warn(&pdev->dev,
			 "SR-IOV V2 requires DEVCMD2; disabling V2 support\n");
		enic->vf_type = ENIC_VF_TYPE_NONE;
		return;
	}

	/* A successful command means firmware recognizes
	 * VIC_FEATURE_SRIOV; supported_versions is available
	 * for sub-feature versioning in the future.
	 */
	err = vnic_dev_get_supported_feature_ver(enic->vdev,
						 VIC_FEATURE_SRIOV,
						 &supported_versions,
						 &a1);
	if (err) {
		dev_warn(&pdev->dev,
			 "SR-IOV V2 not supported by current firmware. Upgrade to VIC FW 5.3(4.72) or higher.\n");
		enic->vf_type = ENIC_VF_TYPE_NONE;
	}
}

static int __maybe_unused
enic_sriov_v2_enable(struct enic *enic, int num_vfs)
{
	int err;

	if (!enic->has_admin_channel) {
		netdev_err(enic->netdev,
			   "V2 SR-IOV requires admin channel resources\n");
		return -EOPNOTSUPP;
	}

	enic->vf_state = kzalloc_objs(*enic->vf_state, num_vfs);
	if (!enic->vf_state)
		return -ENOMEM;

	/* Install the MBOX receive handler before the admin interrupt is
	 * unmasked in enic_admin_channel_open(), so no early completion is
	 * dropped.
	 */
	enic_mbox_init(enic);

	err = enic_admin_channel_open(enic);
	if (err) {
		netdev_err(enic->netdev,
			   "Failed to open admin channel: %d\n", err);
		goto free_vf_state;
	}

	enic->num_vfs = num_vfs;

	err = pci_enable_sriov(enic->pdev, num_vfs);
	if (err) {
		netdev_err(enic->netdev,
			   "pci_enable_sriov failed: %d\n", err);
		goto close_admin;
	}

	enic->priv_flags |= ENIC_SRIOV_ENABLED;
	return num_vfs;

close_admin:
	enic->num_vfs = 0;
	enic_admin_channel_close(enic);
free_vf_state:
	kfree(enic->vf_state);
	enic->vf_state = NULL;
	return err;
}

static void enic_sriov_v2_disable(struct enic *enic)
{
	/* Stop new VF link-state broadcasts before tearing down vf_state.
	 * Clearing ENIC_SRIOV_ENABLED makes enic_link_check() (called from
	 * the notify timer/ISR) skip the VF notify path, and cancelling
	 * link_notify_work ensures any already-queued broadcast has finished
	 * before vf_state is freed, closing a use-after-free window.
	 */
	enic->priv_flags &= ~ENIC_SRIOV_ENABLED;
	cancel_work_sync(&enic->link_notify_work);

	pci_disable_sriov(enic->pdev);
	enic_admin_channel_close(enic);
	kfree(enic->vf_state);
	enic->vf_state = NULL;
	enic->num_vfs = 0;
}

/*
 * enic_sriov_configure() and its V2 helpers are defined but not yet wired
 * into enic_driver via .sriov_configure (see the __maybe_unused annotations);
 * V2 enable/disable is activated in a follow-up series.  Because the callback
 * is not registered, it cannot run concurrently with the rtnl-protected reset
 * paths (enic_reset(), enic_tx_hang_reset()) yet.  Serialization against those
 * paths is added together with the .sriov_configure wiring in that series.
 */
static int __maybe_unused
enic_sriov_configure(struct pci_dev *pdev, int num_vfs)
{
	struct net_device *netdev = pci_get_drvdata(pdev);
	struct enic *enic = netdev_priv(netdev);
	struct enic_port_profile *pp;
	int err;

	if (num_vfs > 0) {
		if (enic->config.mq_subvnic_count) {
			netdev_err(netdev,
				   "SR-IOV not supported with multi-queue sub-vnics\n");
			return -EOPNOTSUPP;
		}

		if (enic->vf_type == ENIC_VF_TYPE_NONE) {
			netdev_err(netdev,
				   "SR-IOV not supported on this firmware version\n");
			return -EOPNOTSUPP;
		}

		if (enic->vf_type == ENIC_VF_TYPE_V2)
			return enic_sriov_v2_enable(enic, num_vfs);

		pp = kzalloc_objs(*pp, num_vfs);
		if (!pp)
			return -ENOMEM;

		err = pci_enable_sriov(pdev, num_vfs);
		if (err) {
			kfree(pp);
			return err;
		}

		kfree(enic->pp);
		enic->pp = pp;
		enic->num_vfs = num_vfs;
		enic->priv_flags |= ENIC_SRIOV_ENABLED;
		return num_vfs;
	}

	if (!enic_sriov_enabled(enic))
		return 0;

	if (enic->vf_type == ENIC_VF_TYPE_V2) {
		enic_sriov_v2_disable(enic);
		return 0;
	}

	pp = kzalloc_obj(*enic->pp);
	if (!pp)
		return -ENOMEM;

	pci_disable_sriov(pdev);
	enic->num_vfs = 0;
	enic->priv_flags &= ~ENIC_SRIOV_ENABLED;

	kfree(enic->pp);
	enic->pp = pp;

	return 0;
}
#endif

static int enic_probe(struct pci_dev *pdev, const struct pci_device_id *ent)
{
	struct device *dev = &pdev->dev;
	struct net_device *netdev;
	struct enic *enic;
	unsigned int i;
	int err;
#ifdef CONFIG_PCI_IOV
	int pos = 0;
#endif
	int num_pps = 1;

	/* Allocate net device structure and initialize.  Private
	 * instance data is initialized to zero.
	 */

	netdev = alloc_etherdev_mqs(sizeof(struct enic),
				    ENIC_RQ_MAX, ENIC_WQ_MAX);
	if (!netdev)
		return -ENOMEM;

	pci_set_drvdata(pdev, netdev);

	SET_NETDEV_DEV(netdev, &pdev->dev);

	enic = netdev_priv(netdev);
	enic->netdev = netdev;
	enic->pdev = pdev;
	WRITE_ONCE(enic->vf_id, ENIC_MBOX_DST_PF);
	spin_lock_init(&enic->vf_link_state_lock);

	/* Setup PCI resources
	 */

	err = pci_enable_device_mem(pdev);
	if (err) {
		dev_err(dev, "Cannot enable PCI device, aborting\n");
		goto err_out_free_netdev;
	}

	/* A terminal admin allocation keeps the reservation after module unload. */
	err = pci_request_regions(pdev, dev_name(dev));
	if (err) {
		dev_err(dev, "Cannot request PCI regions, aborting\n");
		goto err_out_disable_device;
	}

	pci_set_master(pdev);

	/* The device supports DMA addresses up to 47 bits. */
	err = dma_set_mask_and_coherent(&pdev->dev, DMA_BIT_MASK(47));
	if (err) {
		dev_err(dev, "No usable DMA configuration, aborting\n");
		goto err_out_release_regions;
	}

	/* Map vNIC resources from BAR0-5
	 */

	for (i = 0; i < ARRAY_SIZE(enic->bar); i++) {
		if (!(pci_resource_flags(pdev, i) & IORESOURCE_MEM))
			continue;
		enic->bar[i].len = pci_resource_len(pdev, i);
		enic->bar[i].vaddr = pci_iomap(pdev, i, enic->bar[i].len);
		if (!enic->bar[i].vaddr) {
			dev_err(dev, "Cannot memory-map BAR %d, aborting\n", i);
			err = -ENODEV;
			goto err_out_iounmap;
		}
		enic->bar[i].bus_addr = pci_resource_start(pdev, i);
	}

	/* Register vNIC device
	 */

	enic->vdev = vnic_dev_register(NULL, enic, pdev, enic->bar,
		ARRAY_SIZE(enic->bar));
	if (!enic->vdev) {
		dev_err(dev, "vNIC registration failed, aborting\n");
		err = -ENODEV;
		goto err_out_iounmap;
	}

	err = vnic_devcmd_init(enic->vdev);

	if (err)
		goto err_out_vnic_unregister;
	if (enic_is_sriov_vf_v2(enic) &&
	    !vnic_dev_uses_devcmd2(enic->vdev)) {
		dev_err(dev, "SR-IOV V2 VF requires DEVCMD2\n");
		err = -EOPNOTSUPP;
		goto err_out_vnic_unregister;
	}

#ifdef CONFIG_PCI_IOV
	enic_sriov_detect_vf_type(enic);

	/* Auto-enable SR-IOV only for the legacy VF types.  V2 VFs require
	 * the admin channel, which is not yet set up at probe time (V2 SR-IOV
	 * will be enabled through the sysfs .sriov_configure callback once a
	 * follow-up series wires it up); and a V2-capable device whose
	 * firmware lacks V2 support is downgraded to ENIC_VF_TYPE_NONE by
	 * enic_sriov_detect_vf_type() and must not be brought up through the
	 * legacy pci_enable_sriov() path either.
	 */
	pos = pci_find_ext_capability(pdev, PCI_EXT_CAP_ID_SRIOV);
	if (pos) {
		pci_read_config_word(pdev, pos + PCI_SRIOV_TOTAL_VF,
			&enic->num_vfs);
		if (enic->num_vfs &&
		    (enic->vf_type == ENIC_VF_TYPE_V1 ||
		     enic->vf_type == ENIC_VF_TYPE_USNIC)) {
			err = pci_enable_sriov(pdev, enic->num_vfs);
			if (err) {
				dev_err(dev, "SRIOV enable failed, aborting."
					" pci_enable_sriov() returned %d\n",
					err);
				goto err_out_vnic_unregister;
			}
			enic->priv_flags |= ENIC_SRIOV_ENABLED;
			num_pps = enic->num_vfs;
		}
	}
#endif

	/* Allocate structure for port profiles */
	enic->pp = kzalloc_objs(*enic->pp, num_pps);
	if (!enic->pp) {
		err = -ENOMEM;
		goto err_out_disable_sriov_pp;
	}

	/* Issue device open to get device in known state
	 */

	err = enic_dev_open(enic);
	if (err) {
		dev_err(dev, "vNIC dev open failed, aborting\n");
		goto err_out_disable_sriov;
	}

	/* Setup devcmd lock
	 */

	spin_lock_init(&enic->devcmd_lock);
	spin_lock_init(&enic->enic_api_lock);

	/*
	 * Set ingress vlan rewrite mode before vnic initialization
	 */

	err = enic_dev_set_ig_vlan_rewrite_mode(enic);
	if (err) {
		dev_err(dev,
			"Failed to set ingress vlan rewrite mode, aborting.\n");
		goto err_out_dev_close;
	}

	/* Issue device init to initialize the vnic-to-switch link.
	 * We'll start with carrier off and wait for link UP
	 * notification later to turn on carrier.  We don't need
	 * to wait here for the vnic-to-switch link initialization
	 * to complete; link UP notification is the indication that
	 * the process is complete.
	 */

	netif_carrier_off(netdev);

	/* Do not call dev_init for a dynamic vnic.
	 * For a dynamic vnic, init_prov_info will be
	 * called later by an upper layer.
	 */

	if (!enic_is_dynamic(enic)) {
		err = vnic_dev_init(enic->vdev, 0);
		if (err) {
			dev_err(dev, "vNIC dev init failed, aborting\n");
			goto err_out_dev_close;
		}
	}

	err = enic_dev_init(enic);
	if (err) {
		dev_err(dev, "Device initialization failed, aborting\n");
		goto err_out_dev_close;
	}

	/* Initialise link_notify_work before the V2-VF admin-open block below:
	 * its error path (err_out_admin_close -> enic_admin_channel_close() ->
	 * cancel_work_sync()) would otherwise act on an uninitialised work.
	 */
	INIT_WORK(&enic->link_notify_work, enic_link_notify_work_handler);
	spin_lock_init(&enic->vf_admin_mac_lock);
	INIT_DELAYED_WORK(&enic->vf_admin_mac_work,
			  enic_vf_admin_mac_work);

	/* V2 VF: open admin channel and register with PF.
	 * Must happen before register_netdev so the VF is fully
	 * initialized before the interface is visible to userspace.
	 *
	 * enic_mbox_init() installs the receive handler and resets the
	 * sequence number; it must run before enic_admin_channel_open()
	 * unmasks the admin interrupt so an early completion is not dropped.
	 */
	if (enic_is_sriov_vf_v2(enic)) {
		enic_mbox_init(enic);
		err = enic_admin_channel_open(enic);
		if (err) {
			dev_err(dev,
				"Failed to open admin channel: %d\n", err);
			goto err_out_dev_deinit;
		}
		err = enic_mbox_vf_capability_check(enic);
		if (err) {
			dev_err(dev,
				"MBOX capability check failed: %d\n", err);
			goto err_out_admin_close;
		}
		err = enic_mbox_vf_register(enic);
		if (err) {
			dev_err(dev,
				"MBOX VF registration failed: %d\n", err);
			goto err_out_admin_close;
		}
		dev_info(dev, "V2 VF registered, VF index %u\n",
			 READ_ONCE(enic->vf_id));
		err = enic_vf_admin_mac_refresh(enic);
		if (err) {
			dev_err(dev,
				"MBOX VF admin MAC refresh failed: %d\n", err);
			goto err_out_admin_close;
		}
	}

	netif_set_real_num_tx_queues(netdev, enic->wq_count);
	netif_set_real_num_rx_queues(netdev, enic->rq_count);

	/* Setup notification timer, HW reset task, and wq locks
	 */

	timer_setup(&enic->notify_timer, enic_notify_timer, 0);

	enic_rfs_flw_tbl_init(enic);
	INIT_WORK(&enic->reset, enic_reset);
	INIT_WORK(&enic->tx_hang_reset, enic_tx_hang_reset);
	INIT_WORK(&enic->vf_mbox_recovery_work, enic_vf_mbox_recovery_work);
	INIT_WORK(&enic->change_mtu_work, enic_change_mtu_work);

	for (i = 0; i < enic->wq_count; i++)
		spin_lock_init(&enic->wq[i].lock);

	/* Register net device
	 */

	enic->port_mtu = enic->config.mtu;

	err = enic_set_mac_addr(netdev, enic->mac_addr);
	if (err) {
		dev_err(dev, "Invalid MAC address, aborting\n");
		goto err_out_admin_close;
	}

	enic->tx_coalesce_usecs = enic->config.intr_timer_usec;
	/* rx coalesce time already got initialized. This gets used
	 * if adaptive coal is turned off
	 */
	enic->rx_coalesce_usecs = enic->tx_coalesce_usecs;

	if (enic_is_sriov_vf_v2(enic))
		netdev->netdev_ops = &enic_netdev_vf_v2_ops;
	else if (enic_is_dynamic(enic) || enic_is_sriov_vf(enic))
		netdev->netdev_ops = &enic_netdev_dynamic_ops;
	else
		netdev->netdev_ops = &enic_netdev_ops;
	netdev->stat_ops = &enic_netdev_stat_ops;

	netdev->watchdog_timeo = 2 * HZ;
	enic_set_ethtool_ops(netdev);

	netdev->features |= NETIF_F_HW_VLAN_CTAG_TX | NETIF_F_HW_VLAN_CTAG_RX;
	if (ENIC_SETTING(enic, LOOP)) {
		netdev->features &= ~NETIF_F_HW_VLAN_CTAG_TX;
		enic->loop_enable = 1;
		enic->loop_tag = enic->config.loop_tag;
		dev_info(dev, "loopback tag=0x%04x\n", enic->loop_tag);
	}
	if (ENIC_SETTING(enic, TXCSUM))
		netdev->hw_features |= NETIF_F_SG | NETIF_F_HW_CSUM;
	if (ENIC_SETTING(enic, TSO))
		netdev->hw_features |= NETIF_F_TSO |
			NETIF_F_TSO6 | NETIF_F_TSO_ECN;
	if (ENIC_SETTING(enic, RSS))
		netdev->hw_features |= NETIF_F_RXHASH;
	if (ENIC_SETTING(enic, RXCSUM))
		netdev->hw_features |= NETIF_F_RXCSUM;
	if (ENIC_SETTING(enic, VXLAN)) {
		u64 patch_level;
		u64 a1 = 0;

		netdev->hw_enc_features |= NETIF_F_RXCSUM		|
					   NETIF_F_TSO			|
					   NETIF_F_TSO6			|
					   NETIF_F_TSO_ECN		|
					   NETIF_F_GSO_UDP_TUNNEL	|
					   NETIF_F_HW_CSUM		|
					   NETIF_F_GSO_UDP_TUNNEL_CSUM;
		netdev->hw_features |= netdev->hw_enc_features;
		/* get bit mask from hw about supported offload bit level
		 * BIT(0) = fw supports patch_level 0
		 *	    fcoe bit = encap
		 *	    fcoe_fc_crc_ok = outer csum ok
		 * BIT(1) = always set by fw
		 * BIT(2) = fw supports patch_level 2
		 *	    BIT(0) in rss_hash = encap
		 *	    BIT(1,2) in rss_hash = outer_ip_csum_ok/
		 *				   outer_tcp_csum_ok
		 * used in enic_rq_indicate_buf
		 */
		err = vnic_dev_get_supported_feature_ver(enic->vdev,
							 VIC_FEATURE_VXLAN,
							 &patch_level, &a1);
		if (err)
			patch_level = 0;
		enic->vxlan.flags = (u8)a1;
		/* mask bits that are supported by driver
		 */
		patch_level &= BIT_ULL(0) | BIT_ULL(2);
		patch_level = fls(patch_level);
		patch_level = patch_level ? patch_level - 1 : 0;
		enic->vxlan.patch_level = patch_level;

		if (vnic_dev_get_res_count(enic->vdev, RES_TYPE_WQ) == 1 ||
		    enic->vxlan.flags & ENIC_VXLAN_MULTI_WQ) {
			netdev->udp_tunnel_nic_info = &enic_udp_tunnels_v4;
			if (enic->vxlan.flags & ENIC_VXLAN_OUTER_IPV6)
				netdev->udp_tunnel_nic_info = &enic_udp_tunnels;
		}
	}

	netdev->features |= netdev->hw_features;
	netdev->vlan_features |= netdev->features;

#ifdef CONFIG_RFS_ACCEL
	netdev->hw_features |= NETIF_F_NTUPLE;
#endif

	netdev->features |= NETIF_F_HIGHDMA;

	netdev->priv_flags |= IFF_UNICAST_FLT;

	/* MTU range: 68 - 9000 */
	netdev->min_mtu = ENIC_MIN_MTU;
	netdev->max_mtu = ENIC_MAX_MTU;
	netdev->mtu	= enic->port_mtu;

	err = register_netdev(netdev);
	if (err) {
		dev_err(dev, "Cannot register net device, aborting\n");
		goto err_out_admin_close;
	}
	if (enic_is_sriov_vf_v2(enic))
		enic_vf_admin_mac_rearm(enic);

	return 0;

err_out_admin_close:
	if (enic_is_sriov_vf_v2(enic)) {
		if (READ_ONCE(enic->vf_registered)) {
			int unreg_err = enic_mbox_vf_unregister(enic);

			if (unreg_err)
				netdev_warn(netdev,
					    "Failed to unregister from PF: %d\n",
					    unreg_err);
		}
		enic_admin_channel_close(enic);
	}
err_out_dev_deinit:
	enic_dev_deinit(enic);
err_out_dev_close:
	enic_dev_close(enic);
	if (enic_admin_channel_is_quarantined(enic))
		enic_admin_channel_final_recheck(enic);
err_out_disable_sriov:
	kfree(enic->pp);
err_out_disable_sriov_pp:
#ifdef CONFIG_PCI_IOV
	if (enic_sriov_enabled(enic)) {
		pci_disable_sriov(pdev);
		enic->priv_flags &= ~ENIC_SRIOV_ENABLED;
	}
#endif
err_out_vnic_unregister:
	if (enic_control_dma_unresolved(enic)) {
		/* Normal generic cleanup and CMD_CLOSE have already run. Retain
		 * only the inert admin/control owners and their PCI reservation.
		 */
		pci_dev_get(pdev);
		pci_clear_master(pdev);
		pci_disable_device(pdev);
		pci_set_drvdata(pdev, NULL);
		dev_err(dev, "Control DMA unresolved; retaining resources until reboot\n");
		return err;
	}
	vnic_dev_unregister(enic->vdev);
err_out_iounmap:
	enic_iounmap(enic);
err_out_release_regions:
	pci_release_regions(pdev);
err_out_disable_device:
	pci_disable_device(pdev);
err_out_free_netdev:
	free_netdev(netdev);

	return err;
}

static void enic_remove(struct pci_dev *pdev)
{
	struct net_device *netdev = pci_get_drvdata(pdev);

	if (netdev) {
		struct enic *enic = netdev_priv(netdev);

		disable_work_sync(&enic->reset);
		disable_work_sync(&enic->tx_hang_reset);
		disable_work_sync(&enic->vf_mbox_recovery_work);
		disable_work_sync(&enic->change_mtu_work);
		rtnl_lock();
		netif_device_detach(netdev);
		rtnl_unlock();

		/* Close the admin channel and unregister from the PF before
		 * unregister_netdev() to prevent a late PF notification from
		 * touching a netdev that is being torn down.  VF_UNREGISTER is the
		 * protocol teardown operation: the PF removes all VF-requested
		 * configuration, including the station address, before replying.
		 * Detach first while holding RTNL so any running asynchronous
		 * receive-mode update has completed and queued updates cannot enter
		 * the mailbox callback.
		 */
		if (enic_is_sriov_vf_v2(enic)) {
			enic_vf_admin_mac_quiesce(enic);
			if (READ_ONCE(enic->vf_registered)) {
				int unreg_err = enic_mbox_vf_unregister(enic);

				if (unreg_err)
					netdev_warn(netdev,
						    "Failed to unregister from PF: %d\n",
						    unreg_err);
			}
			enic_admin_channel_close(enic);
		}

		unregister_netdev(netdev);
		/* unregister_netdev() -> enic_stop() stops the notify timer, so
		 * no new link_notify_work can be queued past this point.  Cancel
		 * unconditionally to cover the narrow window where
		 * enic_link_check() scheduled it just as SR-IOV was disabled.
		 */
		cancel_work_sync(&enic->link_notify_work);
		if (enic_is_sriov_vf_v2(enic))
			enic_vf_admin_mac_purge(enic);
#ifdef CONFIG_PCI_IOV
		if (enic_sriov_enabled(enic)) {
			if (enic->vf_type == ENIC_VF_TYPE_V2)
				enic_sriov_v2_disable(enic);
			else
				pci_disable_sriov(pdev);
		}
#endif
		enic_dev_deinit(enic);
		enic_dev_close(enic);
		if (enic_admin_channel_is_quarantined(enic))
			enic_admin_channel_final_recheck(enic);
		kfree(enic->pp);
		if (enic_control_dma_unresolved(enic)) {
			/* All generic queues and CPU entry points followed ordinary
			 * teardown. No admin buffer can return from the network stack.
			 * Pin the PCI object for the reservation's owner-name pointer;
			 * this reference does not fence DMA or preserve IOMMU state.
			 */
			pci_dev_get(pdev);
			pci_clear_master(pdev);
			pci_disable_device(pdev);
			pci_set_drvdata(pdev, NULL);
			dev_err(&pdev->dev,
				"Control DMA unresolved; retaining resources until reboot\n");
			return;
		}
		vnic_dev_unregister(enic->vdev);
		enic_iounmap(enic);
		pci_release_regions(pdev);
		pci_disable_device(pdev);
		free_netdev(netdev);
	}
}

static struct pci_driver enic_driver = {
	.name = DRV_NAME,
	.id_table = enic_id_table,
	.probe = enic_probe,
	.remove = enic_remove,
};

module_pci_driver(enic_driver);
