// SPDX-License-Identifier: GPL-2.0-only
/* rtl8169soc.c: the embedded Realtek STB SoC 8169soc Ethernet driver.
 *
 * Copyright (c) 2002 Realtek Semiconductor Corp.
 * Copyright (c) 2002 ShuChen <shuchen@realtek.com.tw>
 * Copyright (c) 2003-2007 Francois Romieu <romieu@fr.zoreil.com>
 * Copyright (c) 2014 YuKuen Wu <yukuen@realtek.com>
 * Copyright (c) 2015-2026 Eric Wang <ericwang@realtek.com>
 */

#include <linux/clk.h>
#include <linux/delay.h>
#include <linux/dma-mapping.h>
#include <linux/etherdevice.h>
#include <linux/ethtool.h>
#include <linux/if_vlan.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/ip.h>
#include <linux/mfd/syscon.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/of.h>
#include <linux/phy.h>
#include <linux/platform_device.h>
#include <linux/prefetch.h>
#include <linux/regmap.h>
#include <linux/reset.h>
#include <linux/unaligned.h>
#include <net/netdev_queues.h>

#include "rtl8169soc.h"

MODULE_AUTHOR("Eric Wang <ericwang@realtek.com>");
MODULE_DESCRIPTION("RealTek STB SoC r8169soc Ethernet driver");
MODULE_SOFTDEP("pre: realtek");
MODULE_LICENSE("GPL");

static void rtl_lock_work(struct rtl8169_private *tp)
{
	mutex_lock(&tp->wk.mutex);
}

static void rtl_unlock_work(struct rtl8169_private *tp)
{
	mutex_unlock(&tp->wk.mutex);
}

static bool rtl_loop_wait(struct rtl8169_private *tp, const struct rtl_cond *c,
			  unsigned long usecs, int n, bool high)
{
	int i;

	for (i = 0; i < n; i++) {
		if (c->check(tp) == high)
			return true;
		fsleep(usecs);
	}

	if (net_ratelimit())
		netdev_err(tp->dev, "%s == %d (loop: %d, delay: %lu).\n",
			   c->msg, !high, n, usecs);
	return false;
}

static bool rtl_loop_wait_high(struct rtl8169_private *tp,
			       const struct rtl_cond *c,
			       unsigned long d, int n)
{
	return rtl_loop_wait(tp, c, d, n, true);
}

static bool rtl_loop_wait_low(struct rtl8169_private *tp,
			      const struct rtl_cond *c,
			      unsigned long d, int n)
{
	return rtl_loop_wait(tp, c, d, n, false);
}

DECLARE_RTL_COND(rtl_eriar_cond)
{
	return RTL_R32(tp, ERIAR) & ERIAR_FLAG;
}

DECLARE_RTL_COND(rtl_link_list_ready_cond)
{
	return RTL_R8(tp, MCU) & LINK_LIST_RDY;
}

static bool rtl_ocp_reg_failure(struct rtl8169_private *tp, u32 reg)
{
	if (reg & 0xffff0001) {
		if (net_ratelimit())
			netdev_err(tp->dev, "Invalid ocp reg %x!\n", reg);
		return true;
	}
	return false;
}

static void rtl_ocp_write(struct rtl8169_private *tp, u32 reg, u32 value)
{
	unsigned long flags;
	unsigned int wdata;

	if (rtl_ocp_reg_failure(tp, reg))
		return;

	wdata = OCPDR_WRITE_CMD |
		(((reg >> 1) & OCPDR_REG_MASK) << OCPDR_REG_SHIFT) |
		(value & OCPDR_DATA_MASK);

	raw_spin_lock_irqsave(&tp->mac_ocp_lock, flags);
	RTL_W32(tp, OCPDR, wdata);
	raw_spin_unlock_irqrestore(&tp->mac_ocp_lock, flags);
}

static u32 rtl_ocp_read(struct rtl8169_private *tp, u32 reg)
{
	unsigned long flags;
	unsigned int wdata;
	unsigned int rdata;

	if (rtl_ocp_reg_failure(tp, reg))
		return 0;

	wdata = OCPDR_READ_CMD |
		(((reg >> 1) & OCPDR_REG_MASK) << OCPDR_REG_SHIFT);

	raw_spin_lock_irqsave(&tp->mac_ocp_lock, flags);
	RTL_W32(tp, OCPDR, wdata);
	rdata = RTL_R32(tp, OCPDR);
	raw_spin_unlock_irqrestore(&tp->mac_ocp_lock, flags);

	return rdata & OCPDR_DATA_MASK;
}

DECLARE_RTL_COND(rtl_int_phyar_cond)
{
	return rtl_ocp_read(tp, OCP_SW_GPHY_MDCMDIO_CMD) & SW_GPHY_MDCMDIO_BUSY;
}

DECLARE_RTL_COND(rtl_phyar_cond)
{
	return RTL_R32(tp, PHYAR) & PHYAR_FLAG;
}

static int __int_mdio_read(struct rtl8169_private *tp, int reg)
{
	int value;

	RTL_W32(tp, PHYAR,
		PHYAR_READ_CMD | ((reg & PHYAR_REG_MASK) << PHYAR_REG_SHIFT));

	value = rtl_loop_wait_high(tp, &rtl_phyar_cond, 25, 20) ?
		RTL_R32(tp, PHYAR) & PHY_DATA_MASK : -ETIMEDOUT;

	/* According to hardware specs a 20us delay is required after read
	 * complete indication, but before sending next command.
	 */
	fsleep(20);

	return value;
}

static int __int_mdio_write(struct rtl8169_private *tp, int reg, int value)
{
	int ret;

	RTL_W32(tp, PHYAR, PHYAR_WRITE_CMD |
		((reg & PHYAR_REG_MASK) << PHYAR_REG_SHIFT) |
		(value & PHY_DATA_MASK));

	ret = rtl_loop_wait_low(tp, &rtl_phyar_cond, 25, 20) ? 0 : -ETIMEDOUT;
	/* According to hardware specs a 20us delay is required after write
	 * complete indication, but before sending next command.
	 */
	fsleep(20);

	return ret;
}

static int int_mdio_read(struct rtl8169_private *tp, int page, int reg)
{
	int value;

	tp->chip->mdio_lock(tp);

	if (page != CURRENT_MDIO_PAGE) {
		value = __int_mdio_write(tp, PHY_PAGSR_REG, page);
		if (value)
			goto out_unlock;
	}

	value = __int_mdio_read(tp, reg);

out_unlock:
	tp->chip->mdio_unlock(tp);
	return value;
}

static int int_mdio_write(struct rtl8169_private *tp, int page, int reg,
			  int value)
{
	int ret;

	tp->chip->mdio_lock(tp);

	if (page != CURRENT_MDIO_PAGE) {
		ret = __int_mdio_write(tp, PHY_PAGSR_REG, page);
		if (ret)
			goto out_unlock;
	}

	ret = __int_mdio_write(tp, reg, value);

out_unlock:
	tp->chip->mdio_unlock(tp);
	return ret;
}

static int int_ocp_mdio_read(struct rtl8169_private *tp, int page, int reg)
{
	if (page != CURRENT_MDIO_PAGE)
		rtl_ocp_write(tp, OCP_SW_GPHY_MDCMDIO_PAGE, page);
	rtl_ocp_write(tp, OCP_SW_GPHY_MDCMDIO_CMD, reg & PHYAR_REG_MASK);

	return rtl_loop_wait_low(tp, &rtl_int_phyar_cond, 25, 20) ?
		rtl_ocp_read(tp, OCP_SW_GPHY_MDCMDIO_DATA) & PHY_DATA_MASK :
		-ETIMEDOUT;
}

static int int_ocp_mdio_write(struct rtl8169_private *tp, int page, int reg,
			      int value)
{
	if (page != CURRENT_MDIO_PAGE)
		rtl_ocp_write(tp, OCP_SW_GPHY_MDCMDIO_PAGE, page);
	rtl_ocp_write(tp, OCP_SW_GPHY_MDCMDIO_DATA, value);
	rtl_ocp_write(tp, OCP_SW_GPHY_MDCMDIO_CMD,
		      SW_GPHY_MDCMDIO_WRITE_CMD | (reg & PHYAR_REG_MASK));

	return rtl_loop_wait_low(tp, &rtl_int_phyar_cond, 25, 20) ?
		0 : -ETIMEDOUT;
}

static void dummy_mdio_lock(struct rtl8169_private *tp)
{
}

static void dummy_mdio_unlock(struct rtl8169_private *tp)
{
}

/* Chips with RTL_FEATURE_OCP_MDIO access PHY registers via dedicated OCP
 * registers (0xde08..0xde0c) that do not conflict with hardware MAC polling,
 * while chip->mdio_lock is used by int_mdio_read/write (PHYAR) during init.
 */
static void rtl_init_mdio_ops(struct rtl8169_private *tp)
{
	if (tp->chip->features & RTL_FEATURE_OCP_MDIO) {
		tp->chip->mdio_write = int_ocp_mdio_write;
		tp->chip->mdio_read = int_ocp_mdio_read;
	} else {
		tp->chip->mdio_write = int_mdio_write;
		tp->chip->mdio_read = int_mdio_read;
	}
}

static void __rtl_eri_write(struct rtl8169_private *tp, int addr, u32 mask,
			    u32 val, int type)
{
	WARN_ON((addr & 3) || (mask == 0));
	RTL_W32(tp, ERIDR, val);
	RTL_W32(tp, ERIAR, ERIAR_WRITE_CMD | type | mask | addr);

	rtl_loop_wait_low(tp, &rtl_eriar_cond, 100, 100);
}

static void rtl_eri_write(struct rtl8169_private *tp, int addr, u32 mask,
			  u32 val)
{
	__rtl_eri_write(tp, addr, mask, val, ERIAR_EXGMAC);
}

static u32 __rtl_eri_read(struct rtl8169_private *tp, int addr, int type)
{
	RTL_W32(tp, ERIAR, ERIAR_READ_CMD | type | ERIAR_MASK_1111 | addr);

	return rtl_loop_wait_high(tp, &rtl_eriar_cond, 100, 100) ?
		RTL_R32(tp, ERIDR) : ~0;
}

static u32 rtl_eri_read(struct rtl8169_private *tp, int addr)
{
	return __rtl_eri_read(tp, addr, ERIAR_EXGMAC);
}

static void rtl_w0w1_eri(struct rtl8169_private *tp, int addr, u32 p, u32 m)
{
	u32 val = rtl_eri_read(tp, addr);

	if (val == ~0U) {
		dev_dbg(tp_to_dev(tp), "failed to read ERI addr 0x%x\n", addr);
		return;
	}

	rtl_eri_write(tp, addr, ERIAR_MASK_1111, (val & ~m) | p);
}

static void rtl_eri_set_bits(struct rtl8169_private *tp, int addr, u32 p)
{
	rtl_w0w1_eri(tp, addr, p, 0);
}

static void rtl_eri_clear_bits(struct rtl8169_private *tp, int addr, u32 m)
{
	rtl_w0w1_eri(tp, addr, 0, m);
}

static void rtl_reset_packet_filter(struct rtl8169_private *tp)
{
	rtl_eri_clear_bits(tp, ERI_FTR_MCU_CTRL, ERI_FTR_MCU_EN);
	rtl_eri_set_bits(tp, ERI_FTR_MCU_CTRL, ERI_FTR_MCU_EN);
}

static u16 rtl_get_events(struct rtl8169_private *tp)
{
	return RTL_R16(tp, INTR_STATUS);
}

static void rtl_ack_events(struct rtl8169_private *tp, u16 bits)
{
	RTL_W16(tp, INTR_STATUS, bits);
}

static void rtl_irq_disable(struct rtl8169_private *tp)
{
	RTL_W16(tp, INTR_MASK, 0);
}

static void rtl_irq_enable(struct rtl8169_private *tp)
{
	RTL_W16(tp, INTR_MASK, tp->irq_mask);
}

static void rtl8169_irq_mask_and_ack(struct rtl8169_private *tp)
{
	rtl_irq_disable(tp);
	rtl_ack_events(tp, 0xffff);
	RTL_R8(tp, CHIP_CMD);
}

static netdev_features_t rtl8169_fix_features(struct net_device *dev,
					      netdev_features_t features)
{
	struct rtl8169_private *tp = netdev_priv(dev);

	if (dev->mtu > TD_MSS_MAX)
		features &= ~NETIF_F_ALL_TSO;

	if (dev->mtu > JUMBO_1K && !tp->chip->jumbo_tx_csum)
		features &= ~NETIF_F_IP_CSUM;

	return features;
}

static void rtl_set_rx_config_features(struct rtl8169_private *tp,
				       netdev_features_t features)
{
	u32 rx_config = RTL_R32(tp, RX_CONFIG);

	if (features & NETIF_F_RXALL)
		rx_config |= RX_CONFIG_ACCEPT_ERR_MASK;
	else
		rx_config &= ~RX_CONFIG_ACCEPT_ERR_MASK;

	RTL_W32(tp, RX_CONFIG, rx_config);
}

static void __rtl8169_set_features(struct rtl8169_private *tp,
				   netdev_features_t features)
{
	netif_addr_lock_bh(tp->dev);
	rtl_set_rx_config_features(tp, features);
	netif_addr_unlock_bh(tp->dev);

	if (features & NETIF_F_RXCSUM)
		tp->cp_cmd |= RX_CHK_SUM;
	else
		tp->cp_cmd &= ~RX_CHK_SUM;

	if (features & NETIF_F_HW_VLAN_CTAG_RX)
		tp->cp_cmd |= RX_VLAN;
	else
		tp->cp_cmd &= ~RX_VLAN;

	RTL_W16(tp, C_PLUS_CMD, tp->cp_cmd);
	RTL_R16(tp, C_PLUS_CMD);
}

static int rtl8169_set_features(struct net_device *dev,
				netdev_features_t features)
{
	struct rtl8169_private *tp = netdev_priv(dev);

	rtl_lock_work(tp);
	if (test_bit(RTL_STATUS_CLK_ETN_SYS_EN, tp->status))
		__rtl8169_set_features(tp, features);
	rtl_unlock_work(tp);

	return 0;
}

static u32 rtl8169_tx_vlan_tag(struct sk_buff *skb)
{
	return skb_vlan_tag_present(skb) ?
		TX_VLAN_TAG | swab16(skb_vlan_tag_get(skb)) : 0x00;
}

static void rtl8169_rx_vlan_tag(struct rx_desc *desc, struct sk_buff *skb)
{
	u32 opts2 = le32_to_cpu(desc->opts2);

	if (opts2 & RX_VLAN_TAG)
		__vlan_hwaccel_put_tag(skb, htons(ETH_P_8021Q),
				       swab16(opts2 & 0xffff));
}

static void rtl_hw_phy_config(struct rtl8169_private *tp)
{
	/* power down PHY; genphy_soft_reset() in rtl8169_init_phy() will clear BMCR_PDOWN */
	phy_modify(tp->phydev, MII_BMCR, 0, BMCR_PDOWN);

	tp->chip->hw_phy_config(tp);
}

static void rtl_schedule_task(struct rtl8169_private *tp, enum rtl_flag flag)
{
	if (!test_and_set_bit(flag, tp->wk.flags))
		schedule_work(&tp->wk.work);
}

static void __rtl_rar_set(struct rtl8169_private *tp, const u8 *addr)
{
	rtl_unlock_config_regs(tp);

	RTL_W32(tp, MAC4, get_unaligned_le16(addr + 4));
	RTL_R32(tp, MAC4);

	RTL_W32(tp, MAC0, get_unaligned_le32(addr));
	RTL_R32(tp, MAC0);

	rtl_lock_config_regs(tp);
}

static void rtl_rar_set(struct rtl8169_private *tp, const u8 *addr)
{
	rtl_lock_work(tp);
	if (test_bit(RTL_STATUS_CLK_ETN_SYS_EN, tp->status))
		__rtl_rar_set(tp, addr);
	rtl_unlock_work(tp);
}

static void rtl8169_init_phy(struct rtl8169_private *tp)
{
	rtl_hw_phy_config(tp);

	/* disable now_is_oob */
	RTL_W8(tp, MCU, RTL_R8(tp, MCU) & ~NOW_IS_OOB);

	/* We may have called phy_speed_down before */
	phy_speed_up(tp->phydev);

	genphy_soft_reset(tp->phydev);
}

static int rtl_set_mac_address(struct net_device *dev, void *p)
{
	struct rtl8169_private *tp = netdev_priv(dev);
	struct sockaddr *addr = p;

	if (!is_valid_ether_addr(addr->sa_data)) {
		dev_dbg(tp_to_dev(tp), "invalid MAC address %pM\n",
			addr->sa_data);
		return -EADDRNOTAVAIL;
	}

	eth_hw_addr_set(dev, addr->sa_data);

	ether_addr_copy(tp->mac_addr, addr->sa_data);

	rtl_rar_set(tp, addr->sa_data);

	return 0;
}

static void rtl_init_rxcfg(struct rtl8169_private *tp)
{
	/* disable RX128_INT_EN to reduce CPU loading */
	RTL_W32(tp, RX_CONFIG, RX_DMA_BURST | RX_EARLY_OFF);
}

static void rtl8169_init_ring_indexes(struct rtl8169_private *tp)
{
	tp->dirty_tx = 0;
	tp->cur_tx = 0;
	tp->cur_rx = 0;
}

DECLARE_RTL_COND(rtl_chipcmd_cond)
{
	return RTL_R8(tp, CHIP_CMD) & CMD_RESET;
}

static void rtl_hw_reset(struct rtl8169_private *tp)
{
	RTL_W8(tp, CHIP_CMD, CMD_RESET);

	rtl_loop_wait_low(tp, &rtl_chipcmd_cond, 100, 100);
}

static void rtl_rx_close(struct rtl8169_private *tp)
{
	RTL_W32(tp, RX_CONFIG, RTL_R32(tp, RX_CONFIG) & ~RX_CONFIG_ACCEPT_MASK);
}

DECLARE_RTL_COND(rtl_txcfg_empty_cond)
{
	return RTL_R32(tp, TX_CONFIG) & TXCFG_EMPTY;
}

DECLARE_RTL_COND(rtl_rxtx_empty_cond)
{
	return (RTL_R8(tp, MCU) & RXTX_EMPTY) == RXTX_EMPTY;
}

static void rtl_wait_txrx_fifo_empty(struct rtl8169_private *tp)
{
	rtl_loop_wait_high(tp, &rtl_txcfg_empty_cond, 100, 42);
	rtl_loop_wait_high(tp, &rtl_rxtx_empty_cond, 100, 42);
}

static void rtl_disable_rxdvgate(struct rtl8169_private *tp)
{
	RTL_W32(tp, MISC, RTL_R32(tp, MISC) & ~RXDV_GATED_EN);
}

static void rtl_enable_rxdvgate(struct rtl8169_private *tp)
{
	RTL_W32(tp, MISC, RTL_R32(tp, MISC) | RXDV_GATED_EN);
	fsleep(2000);
	rtl_wait_txrx_fifo_empty(tp);
}

static void rtl_set_tx_config_registers(struct rtl8169_private *tp)
{
	/* Set DMA burst size and Interframe Gap Time */
	RTL_W32(tp, TX_CONFIG, (TX_DMA_BURST << TX_DMA_SHIFT) |
		(INTER_FRAME_GAP << TX_INTER_FRAME_GAP_SHIFT));
}

static void rtl_set_rx_max_size(struct rtl8169_private *tp)
{
	/* Low hurts. Let's disable the filtering. */
	RTL_W16(tp, RX_MAX_SIZE, RX_BUF_SIZE);
}

static void rtl_set_rx_tx_desc_registers(struct rtl8169_private *tp)
{
	RTL_W32(tp, TX_DESC_START_ADDR_HIGH, ((u64)tp->tx_phy_addr) >> 32);
	RTL_W32(tp, TX_DESC_START_ADDR_LOW,
		((u64)tp->tx_phy_addr) & DMA_BIT_MASK(32));
	RTL_W32(tp, RX_DESC_ADDR_HIGH, ((u64)tp->rx_phy_addr) >> 32);
	RTL_W32(tp, RX_DESC_ADDR_LOW,
		((u64)tp->rx_phy_addr) & DMA_BIT_MASK(32));
}

static void rtl_set_rx_mode(struct net_device *dev)
{
	u32 rx_mode = ACCEPT_BROADCAST | ACCEPT_MY_PHYS | ACCEPT_MULTICAST;
	/* Multicast hash filter */
	u32 mc_filter[2] = { 0xffffffff, 0xffffffff };
	struct rtl8169_private *tp = netdev_priv(dev);
	u32 tmp;

	if (!test_bit(RTL_STATUS_CLK_ETN_SYS_EN, tp->status))
		return;

	if (dev->flags & IFF_PROMISC) {
		rx_mode |= ACCEPT_ALL_PHYS;
	} else if (!(dev->flags & IFF_MULTICAST)) {
		rx_mode &= ~ACCEPT_MULTICAST;
	} else if (netdev_mc_count(dev) > MC_FILTER_LIMIT ||
		   (dev->flags & IFF_ALLMULTI)) {
		/* Too many to filter perfectly -- accept all multicasts. */
	} else {
		struct netdev_hw_addr *ha;

		mc_filter[1] = 0;
		mc_filter[0] = 0;
		netdev_for_each_mc_addr(ha, dev) {
			u32 bit_nr = eth_hw_addr_crc(ha) >> 26;

			mc_filter[bit_nr >> 5] |= BIT(bit_nr & 31);
		}
	}

	tmp = mc_filter[0];

	mc_filter[0] = swab32(mc_filter[1]);
	mc_filter[1] = swab32(tmp);

	RTL_W32(tp, MAR0 + 4, mc_filter[1]);
	RTL_W32(tp, MAR0 + 0, mc_filter[0]);

	tmp = RTL_R32(tp, RX_CONFIG);
	RTL_W32(tp, RX_CONFIG, (tmp & ~RX_CONFIG_ACCEPT_OK_MASK) | rx_mode);
}

static void rtl_led_set(struct rtl8169_private *tp)
{
	RTL_W32(tp, LEDSEL, tp->chip->led_cfg);
}

static void rtl_hw_start(struct rtl8169_private *tp)
{
	u32 phy_status;

	rtl_unlock_config_regs(tp);

	rtl_set_rx_max_size(tp);

	tp->cp_cmd |= RTL_R16(tp, C_PLUS_CMD) | PKT_CNTR_DISABLE | INTT_3;

	RTL_W16(tp, C_PLUS_CMD, tp->cp_cmd);

	RTL_W16(tp, INTR_MITIGATE, 0x5151);

	rtl_set_rx_tx_desc_registers(tp);

	rtl_set_tx_config_registers(tp);

	if (tp->chip->features & RTL_FEATURE_TX_NO_CLOSE) {
		/* enable tx no close mode */
		rtl_ocp_write(tp, OCP_TCR_0,
			      rtl_ocp_read(tp, OCP_TCR_0) |
			      (SEL_PAGE_FLAG | TX_CLOSE_DISABLE));
	}

	/* TX FIFO threshold */
	rtl_ocp_write(tp, OCP_TFIFOFULL_TH_0, 0x0006);
	rtl_ocp_write(tp, OCP_TFIFOFULL_TH_1, 0x0010);

	/* RX FIFO threshold */
	rtl_ocp_write(tp, OCP_RFIFOFULL_TH_0, 0x0002);
	rtl_ocp_write(tp, OCP_RFIFOFULL_TH_1, 0x0008);

	if (tp->chip->features & RTL_FEATURE_ADJUST_FIFO) {
		phy_status = rtl_ocp_read(tp, OCP_FPGA_GPHY0);
		if ((phy_status & GPHY0_SPEED_MASK) == GPHY0_SPEED_1000) {
			/* 1000 Mbps */
			rtl_ocp_write(tp, OCP_RFIFONFULL_TH_0, 0x0088);
			rtl_ocp_write(tp, OCP_RFIFOEMPTY_TH_0, 0x00a8);
		} else {
			/* 10/100 Mbps */
			rtl_ocp_write(tp, OCP_RFIFONFULL_TH_0, 0x0038);
			rtl_ocp_write(tp, OCP_RFIFOEMPTY_TH_0, 0x0048);
		}
	} else {
		rtl_ocp_write(tp, OCP_RFIFONFULL_TH_0, 0x0038);
		rtl_ocp_write(tp, OCP_RFIFOEMPTY_TH_0, 0x0048);
	}

	RTL_W8(tp, CONFIG5, RTL_R8(tp, CONFIG5) & ~LAN_WAKE);
	RTL_W8(tp, CONFIG3, RTL_R8(tp, CONFIG3) & ~MAGIC_PKT);

	RTL_W32(tp, TX_CONFIG, RTL_R32(tp, TX_CONFIG) | TXCFG_AUTO_FIFO);

	rtl_reset_packet_filter(tp);
	rtl_eri_write(tp, ERI_PLA_CKCTRL_0, ERIAR_MASK_0011, 0x1d8f);

	rtl_disable_rxdvgate(tp);

	RTL_W8(tp, MAX_TX_PACKET_SIZE, EARLY_SIZE);

	rtl_eri_write(tp, ERI_VMQ_CONTROL, ERIAR_MASK_0011, 0x0000);
	rtl_eri_write(tp, ERI_RSS_CONTROL_0, ERIAR_MASK_0011, 0x0000);

	rtl_w0w1_eri(tp, ERI_MISC_2, 0x01, 0x06);
	rtl_eri_clear_bits(tp, ERI_EEE_CR, ERI_PAUSE_TX_EN);

	/* disable aspm and clock request before access ephy */
	RTL_W8(tp, CONFIG2, RTL_R8(tp, CONFIG2) & ~CLKREQ_EN_LOCK);
	RTL_W8(tp, CONFIG5, RTL_R8(tp, CONFIG5) & ~ASPM_EN);

	rtl_lock_config_regs(tp);

	RTL_W8(tp, CHIP_CMD, CMD_TX_ENB | CMD_RX_ENB);

	netif_addr_lock_bh(tp->dev);
	rtl_set_rx_config_features(tp, tp->dev->features);
	rtl_set_rx_mode(tp->dev);
	netif_addr_unlock_bh(tp->dev);

	RTL_W16(tp, MULTI_INTR, RTL_R16(tp, MULTI_INTR) & 0xf000);

	rtl_led_set(tp);

	rtl_irq_enable(tp);
}

static int rtl8169_change_mtu(struct net_device *dev, int new_mtu)
{
	WRITE_ONCE(dev->mtu, new_mtu);
	netdev_update_features(dev);

	return 0;
}

static void rtl8169_mark_to_asic(struct rx_desc *desc)
{
	u32 eor = le32_to_cpu(desc->opts1) & RING_END;

	desc->opts2 = 0;
	/* Force memory writes to complete before releasing descriptor */
	dma_wmb();
	WRITE_ONCE(desc->opts1, cpu_to_le32(DESC_OWN | eor | RX_BUF_SIZE));
}

static struct page *rtl8169_alloc_rx_data(struct rtl8169_private *tp,
					  struct rx_desc *desc)
{
	struct device *d = tp_to_dev(tp);
	int node = dev_to_node(d);
	dma_addr_t mapping;
	struct page *data;

	data = alloc_pages_node(node, GFP_KERNEL, get_order(RX_BUF_SIZE));
	if (!data)
		return NULL;

	mapping = dma_map_page(d, data, 0, RX_BUF_SIZE, DMA_FROM_DEVICE);
	if (unlikely(dma_mapping_error(d, mapping))) {
		if (net_ratelimit())
			netdev_err(tp->dev, "Failed to map RX DMA!\n");
		__free_pages(data, get_order(RX_BUF_SIZE));
		return NULL;
	}

	desc->addr = cpu_to_le64(mapping);
	rtl8169_mark_to_asic(desc);

	return data;
}

static void rtl8169_rx_clear(struct rtl8169_private *tp)
{
	int i;

	for (i = 0; i < NUM_RX_DESC && tp->rx_databuff[i]; i++) {
		dma_unmap_page(tp_to_dev(tp),
			       le64_to_cpu(tp->rx_desc_array[i].addr),
			       RX_BUF_SIZE, DMA_FROM_DEVICE);
		__free_pages(tp->rx_databuff[i], get_order(RX_BUF_SIZE));
		tp->rx_databuff[i] = NULL;
		tp->rx_desc_array[i].addr = 0;
		tp->rx_desc_array[i].opts1 = 0;
	}
}

static int rtl8169_rx_fill(struct rtl8169_private *tp)
{
	int i;

	for (i = 0; i < NUM_RX_DESC; i++) {
		struct page *data;

		data = rtl8169_alloc_rx_data(tp, tp->rx_desc_array + i);
		if (!data) {
			rtl8169_rx_clear(tp);
			return -ENOMEM;
		}
		tp->rx_databuff[i] = data;
	}

	/* mark as last descriptor in the ring */
	tp->rx_desc_array[NUM_RX_DESC - 1].opts1 |= cpu_to_le32(RING_END);

	return 0;
}

static int rtl8169_init_ring(struct rtl8169_private *tp)
{
	rtl8169_init_ring_indexes(tp);

	memset(tp->tx_skb, 0x0, sizeof(tp->tx_skb));
	memset(tp->rx_databuff, 0x0, sizeof(tp->rx_databuff));

	return rtl8169_rx_fill(tp);
}

static void rtl8169_unmap_tx_skb(struct rtl8169_private *tp, unsigned int entry)
{
	struct tx_desc *desc = tp->tx_desc_array + entry;
	struct ring_info *tx_skb = tp->tx_skb + entry;

	dma_unmap_single(tp_to_dev(tp), le64_to_cpu(desc->addr), tx_skb->len,
			 DMA_TO_DEVICE);

	memset(desc, 0, sizeof(*desc));
	memset(tx_skb, 0, sizeof(*tx_skb));
}

static void rtl8169_tx_clear_range(struct rtl8169_private *tp, u32 start,
				   unsigned int n)
{
	unsigned int i;

	for (i = 0; i < n; i++) {
		unsigned int entry = (start + i) % NUM_TX_DESC;
		struct ring_info *tx_skb = tp->tx_skb + entry;
		unsigned int len = tx_skb->len;

		if (len) {
			struct sk_buff *skb = tx_skb->skb;

			rtl8169_unmap_tx_skb(tp, entry);
			if (skb) {
				tp->dev->stats.tx_dropped++;
				dev_kfree_skb_any(skb);
			}
		}
	}
}

static void rtl8169_tx_clear(struct rtl8169_private *tp)
{
	rtl8169_tx_clear_range(tp, tp->dirty_tx, NUM_TX_DESC);
	netdev_reset_queue(tp->dev);
	tp->cur_tx = 0;
	tp->dirty_tx = 0;
}

static void rtl8169_cleanup(struct rtl8169_private *tp)
{
	napi_disable(&tp->napi);

	/* Give a racing hard_start_xmit a few cycles to complete. */
	synchronize_net();

	rtl8169_irq_mask_and_ack(tp);

	rtl_rx_close(tp);

	rtl_enable_rxdvgate(tp);
	/* Wait for MAC DMA to settle before reset */
	fsleep(2000);

	rtl_hw_reset(tp);

	rtl8169_tx_clear(tp);
	rtl8169_init_ring_indexes(tp);

	if (tp->chip->features & RTL_FEATURE_TX_NO_CLOSE) {
		/* disable tx no close mode */
		rtl_ocp_write(tp, OCP_TCR_0,
			      rtl_ocp_read(tp, OCP_TCR_0) &
			      ~(SEL_PAGE_FLAG | TX_CLOSE_DISABLE));
	}
}

static void rtl_reset_work(struct rtl8169_private *tp)
{
	struct net_device *dev = tp->dev;
	int i;

	netif_stop_queue(dev);

	rtl8169_cleanup(tp);

	for (i = 0; i < NUM_RX_DESC; i++)
		rtl8169_mark_to_asic(tp->rx_desc_array + i);

	napi_enable(&tp->napi);
	rtl_hw_start(tp);

	netif_wake_queue(dev);
}

static void rtl8169_tx_timeout(struct net_device *dev, unsigned int txqueue)
{
	struct rtl8169_private *tp = netdev_priv(dev);

	netdev_warn(dev, "TX timeout, resetting MAC\n");
	rtl_schedule_task(tp, RTL_FLAG_TASK_TX_TIMEOUT);
}

static int rtl8169_tx_map(struct rtl8169_private *tp, const u32 *opts, u32 len,
			  void *addr, unsigned int entry, bool desc_own)
{
	struct tx_desc *txd = tp->tx_desc_array + entry;
	struct device *d = tp_to_dev(tp);
	dma_addr_t mapping;
	u32 opts1;
	int ret;

	mapping = dma_map_single(d, addr, len, DMA_TO_DEVICE);
	ret = dma_mapping_error(d, mapping);
	if (unlikely(ret)) {
		if (net_ratelimit())
			netdev_err(tp->dev, "Failed to map TX data!\n");
		return ret;
	}

	txd->addr = cpu_to_le64(mapping);
	txd->opts2 = cpu_to_le32(opts[1]);

	opts1 = opts[0] | len;
	if (entry == NUM_TX_DESC - 1)
		opts1 |= RING_END;
	if (desc_own)
		opts1 |= DESC_OWN;
	txd->opts1 = cpu_to_le32(opts1);

	tp->tx_skb[entry].len = len;

	return 0;
}

static int rtl8169_xmit_frags(struct rtl8169_private *tp, struct sk_buff *skb,
			      const u32 *opts, unsigned int entry)
{
	struct skb_shared_info *info = skb_shinfo(skb);
	unsigned int cur_frag;

	for (cur_frag = 0; cur_frag < info->nr_frags; cur_frag++) {
		const skb_frag_t *frag = info->frags + cur_frag;
		void *addr = skb_frag_address(frag);
		u32 len = skb_frag_size(frag);

		entry = (entry + 1) % NUM_TX_DESC;

		if (unlikely(rtl8169_tx_map(tp, opts, len, addr, entry, true)))
			goto err_out;
	}

	return 0;

err_out:
	rtl8169_tx_clear_range(tp, tp->cur_tx + 1, cur_frag);
	return -EIO;
}

static bool rtl8169_tso_csum(struct sk_buff *skb, u32 *opts)
{
	u32 mss = skb_shinfo(skb)->gso_size;

	if (mss) {
		/* SoC GMAC LSO descriptor uses TD_LSO in opts[0] and MSS in opts[1] */
		opts[0] |= TD_LSO;
		opts[1] |= min(mss, TD_MSS_MAX) << TD1_MSS_SHIFT;
	} else if (skb->ip_summed == CHECKSUM_PARTIAL) {
		const struct iphdr *ip;

		if (vlan_get_protocol(skb) != htons(ETH_P_IP))
			return !skb_checksum_help(skb);

		ip = ip_hdr(skb);
		if (ip->protocol == IPPROTO_TCP)
			opts[1] |= TD1_IP_CS | TD1_TCP_CS;
		else if (ip->protocol == IPPROTO_UDP)
			opts[1] |= TD1_IP_CS | TD1_UDP_CS;
		else
			return !skb_checksum_help(skb);
	}

	return true;
}

static unsigned int rtl_tx_slots_avail(struct rtl8169_private *tp)
{
	return READ_ONCE(tp->dirty_tx) + NUM_TX_DESC - READ_ONCE(tp->cur_tx);
}

static void rtl8169_doorbell(struct rtl8169_private *tp)
{
	RTL_W8(tp, TX_POLL, NPQ);
}

static netdev_tx_t rtl8169_start_xmit(struct sk_buff *skb,
				      struct net_device *dev)
{
	unsigned int frags = skb_shinfo(skb)->nr_frags;
	struct rtl8169_private *tp = netdev_priv(dev);
	unsigned int entry = tp->cur_tx % NUM_TX_DESC;
	struct tx_desc *txd_first, *txd_last;
	bool stop_queue, door_bell;
	u16 close_idx;
	u16 tail_idx;
	u32 opts[2];

	if (unlikely(rtl_tx_slots_avail(tp) < R8169_TX_STOP_THRS)) {
		if (net_ratelimit())
			netdev_err(dev, "BUG! Tx Ring full when queue awake!\n");
		goto err_stop_0;
	}

	txd_first = tp->tx_desc_array + entry;

	if (tp->chip->features & RTL_FEATURE_TX_NO_CLOSE) {
		close_idx = RTL_R16(tp, TX_DESC_CLOSE_IDX) & TX_DESC_CNT_MASK;
		tail_idx = READ_ONCE(tp->cur_tx) & TX_DESC_CNT_MASK;
		if ((tail_idx > close_idx &&
		     (tail_idx - close_idx == NUM_TX_DESC)) ||
		    (tail_idx < close_idx &&
		     (TX_DESC_CNT_SIZE - close_idx + tail_idx == NUM_TX_DESC)))
			goto err_stop_0;
	} else {
		if (unlikely(le32_to_cpu(txd_first->opts1) & DESC_OWN))
			goto err_stop_0;
	}

	opts[1] = rtl8169_tx_vlan_tag(skb);
	opts[0] = 0;

	if (unlikely(!rtl8169_tso_csum(skb, opts)))
		goto err_dma_0;

	if (unlikely(rtl8169_tx_map(tp, opts, skb_headlen(skb), skb->data,
				    entry, false)))
		goto err_dma_0;

	if (frags) {
		if (rtl8169_xmit_frags(tp, skb, opts, entry))
			goto err_dma_1;
		entry = (entry + frags) % NUM_TX_DESC;
	}

	txd_last = tp->tx_desc_array + entry;
	txd_last->opts1 |= cpu_to_le32(LAST_FRAG);
	tp->tx_skb[entry].skb = skb;

	skb_tx_timestamp(skb);

	/* Force memory writes to complete before releasing descriptor */
	dma_wmb();

	door_bell = __netdev_sent_queue(dev, skb->len, netdev_xmit_more());

	txd_first->opts1 |= cpu_to_le32(DESC_OWN | FIRST_FRAG);

	/* rtl_tx needs to see descriptor changes before updated tp->cur_tx */
	smp_wmb();

	WRITE_ONCE(tp->cur_tx, tp->cur_tx + frags + 1);

	if (tp->chip->features & RTL_FEATURE_TX_NO_CLOSE)
		RTL_W16(tp, TX_DESC_TAIL_IDX,
			READ_ONCE(tp->cur_tx) & TX_DESC_CNT_MASK);

	stop_queue = !netif_subqueue_maybe_stop(dev, 0, rtl_tx_slots_avail(tp),
						R8169_TX_STOP_THRS,
						R8169_TX_START_THRS);
	if (door_bell || stop_queue)
		rtl8169_doorbell(tp);

	return NETDEV_TX_OK;

err_dma_1:
	rtl8169_unmap_tx_skb(tp, entry);
err_dma_0:
	dev_kfree_skb_any(skb);
	dev->stats.tx_dropped++;
	return NETDEV_TX_OK;

err_stop_0:
	netif_stop_queue(dev);
	return NETDEV_TX_BUSY;
}

static void rtl_tx(struct net_device *dev, struct rtl8169_private *tp,
		   int budget)
{
	unsigned int dirty_tx, tx_left, bytes_compl = 0, pkts_compl = 0;
	struct sk_buff *skb = NULL;
	u16 dirty_tx_idx;
	u16 close_idx;

	dirty_tx = tp->dirty_tx;
	if (tp->chip->features & RTL_FEATURE_TX_NO_CLOSE) {
		close_idx = RTL_R16(tp, TX_DESC_CLOSE_IDX) & TX_DESC_CNT_MASK;
		dirty_tx_idx = dirty_tx & TX_DESC_CNT_MASK;
		smp_rmb(); /* make sure dirty_tx and close_idx are updated */

		if (dirty_tx_idx <= close_idx)
			tx_left = close_idx - dirty_tx_idx;
		else
			tx_left = close_idx + TX_DESC_CNT_SIZE - dirty_tx_idx;
	} else {
		smp_rmb(); /* make sure dirty_tx is updated */
		tx_left = READ_ONCE(tp->cur_tx) - dirty_tx;
	}

	while (tx_left > 0) {
		unsigned int entry = dirty_tx % NUM_TX_DESC;
		u32 status;

		status = le32_to_cpu(READ_ONCE(tp->tx_desc_array[entry].opts1));
		if (!(tp->chip->features & RTL_FEATURE_TX_NO_CLOSE) &&
		    (status & DESC_OWN))
			break;

		skb = tp->tx_skb[entry].skb;
		rtl8169_unmap_tx_skb(tp, entry);

		if (skb) {
			pkts_compl++;
			bytes_compl += skb->len;
			napi_consume_skb(skb, budget);
		}
		dirty_tx++;
		tx_left--;
	}

	if (tp->dirty_tx != dirty_tx) {
		WRITE_ONCE(tp->dirty_tx, dirty_tx);

		netif_subqueue_completed_wake(dev, 0, pkts_compl, bytes_compl,
					      rtl_tx_slots_avail(tp),
					      R8169_TX_START_THRS);

		dev_sw_netstats_tx_add(dev, pkts_compl, bytes_compl);

		/* Kick an extra TX_POLL request when a burst of start_xmit
		 * activity is detected.
		 */
		if (READ_ONCE(tp->cur_tx) != dirty_tx && skb)
			rtl8169_doorbell(tp);
	}
}

static int rtl8169_fragmented_frame(u32 status)
{
	return (status & (FIRST_FRAG | LAST_FRAG)) != (FIRST_FRAG | LAST_FRAG);
}

static void rtl8169_rx_csum(struct net_device *dev, struct sk_buff *skb,
			    u32 opts1)
{
	u32 status = opts1 & (RX_PROTO_MASK | RX_CS_FAIL_MASK);

	if ((dev->features & NETIF_F_RXCSUM) &&
	    (status == RX_PROTO_TCP || status == RX_PROTO_UDP))
		skb->ip_summed = CHECKSUM_UNNECESSARY;
	else
		skb_checksum_none_assert(skb);
}

static int rtl_rx(struct net_device *dev, struct rtl8169_private *tp,
		  int budget)
{
	struct device *d = tp_to_dev(tp);
	int count;

	for (count = 0; count < budget; count++, tp->cur_rx++) {
		unsigned int pkt_size, entry = tp->cur_rx % NUM_RX_DESC;
		struct rx_desc *desc = tp->rx_desc_array + entry;
		struct sk_buff *skb;
		const void *rx_buf;
		dma_addr_t addr;
		u32 status;

		status = le32_to_cpu(READ_ONCE(desc->opts1));
		if (status & DESC_OWN)
			break;

		/* This barrier is needed to keep us from reading
		 * any other fields out of the Rx descriptor until
		 * we know the status of DescOwn
		 */
		dma_rmb();

		if (unlikely(status & RX_RES)) {
			if (net_ratelimit())
				netdev_warn(dev, "Rx ERROR. status = %08x\n",
					    status);
			dev->stats.rx_errors++;
			if (status & (RX_RWT | RX_RUNT))
				dev->stats.rx_length_errors++;
			if (status & RX_CRC)
				dev->stats.rx_crc_errors++;
			if (!(dev->features & NETIF_F_RXALL))
				goto release_descriptor;
			else if ((status & RX_RWT) ||
				 !(status & (RX_RUNT | RX_CRC)))
				goto release_descriptor;
		}

		pkt_size = status & GENMASK(13, 0);
		if (unlikely(pkt_size < ETH_HLEN + ETH_FCS_LEN)) {
			dev->stats.rx_dropped++;
			dev->stats.rx_length_errors++;
			goto release_descriptor;
		}

		if (likely(!(dev->features & NETIF_F_RXFCS)))
			pkt_size -= ETH_FCS_LEN;

		if (unlikely(pkt_size > RX_BUF_SIZE)) {
			dev->stats.rx_dropped++;
			dev->stats.rx_length_errors++;
			goto release_descriptor;
		}

		/* The driver does not support incoming fragmented frames.
		 * They are seen as a symptom of over-mtu sized frames.
		 */
		if (unlikely(rtl8169_fragmented_frame(status))) {
			dev->stats.rx_dropped++;
			dev->stats.rx_length_errors++;
			goto release_descriptor;
		}

		skb = napi_alloc_skb(&tp->napi, pkt_size);
		if (unlikely(!skb)) {
			dev->stats.rx_dropped++;
			goto release_descriptor;
		}

		addr = le64_to_cpu(desc->addr);
		rx_buf = page_address(tp->rx_databuff[entry]);

		dma_sync_single_for_cpu(d, addr, pkt_size, DMA_FROM_DEVICE);
		prefetch(rx_buf);
		skb_copy_to_linear_data(skb, rx_buf, pkt_size);
		skb_put(skb, pkt_size);
		dma_sync_single_for_device(d, addr, pkt_size, DMA_FROM_DEVICE);

		rtl8169_rx_csum(dev, skb, status);
		skb->protocol = eth_type_trans(skb, dev);

		rtl8169_rx_vlan_tag(desc, skb);

		if (skb->pkt_type == PACKET_MULTICAST)
			dev->stats.multicast++;

		napi_gro_receive(&tp->napi, skb);

		dev_sw_netstats_rx_add(dev, pkt_size);
release_descriptor:
		rtl8169_mark_to_asic(desc);
	}

	return count;
}

static irqreturn_t rtl8169_interrupt(int irq, void *dev_instance)
{
	struct rtl8169_private *tp = dev_instance;
	u16 status;

	if (unlikely(!test_bit(RTL_STATUS_CLK_ETN_SYS_EN, tp->status)))
		return IRQ_NONE;

	status = rtl_get_events(tp);
	if (status == 0xffff || !(status & tp->irq_mask))
		return IRQ_NONE;

	if (status & LINK_CHG)
		phy_mac_interrupt(tp->phydev);

	rtl_irq_disable(tp);
	napi_schedule(&tp->napi);

	return IRQ_HANDLED;
}

static void rtl_mac_reinit(struct rtl8169_private *tp);

/* Workqueue context. */
static void rtl_task(struct work_struct *work)
{
	static const struct {
		void (*action)(struct rtl8169_private *tp);
		int bitnr;
	} rtl_work[] = {
		{ rtl_reset_work, RTL_FLAG_TASK_RESET_PENDING },
		{ rtl_mac_reinit, RTL_FLAG_TASK_TX_TIMEOUT },
	};
	struct rtl8169_private *tp =
		container_of(work, struct rtl8169_private, wk.work);
	struct net_device *dev = tp->dev;
	int i;

	rtl_lock_work(tp);

	if (!netif_running(dev) ||
	    !test_bit(RTL_FLAG_TASK_ENABLED, tp->wk.flags))
		goto out_unlock;

	for (i = 0; i < ARRAY_SIZE(rtl_work); i++) {
		bool pending;

		pending = test_and_clear_bit(rtl_work[i].bitnr, tp->wk.flags);
		if (pending)
			rtl_work[i].action(tp);
	}

out_unlock:
	rtl_unlock_work(tp);
}

static int rtl8169_poll(struct napi_struct *napi, int budget)
{
	struct rtl8169_private *tp = container_of(napi, struct rtl8169_private,
						  napi);
	struct net_device *dev = tp->dev;
	u16 status = rtl_get_events(tp);
	int work_done = 0;

	rtl_ack_events(tp, status & ~RX_OVERFLOW);

	rtl_tx(dev, tp, budget);

	/* always check rx queue */
	work_done = rtl_rx(dev, tp, budget);

	if ((status & RX_OVERFLOW) && work_done > 0)
		rtl_ack_events(tp, RX_OVERFLOW);

	if (work_done < budget && napi_complete_done(napi, work_done))
		rtl_irq_enable(tp);

	return work_done;
}

static void r8169soc_adjust_link(struct net_device *ndev)
{
	struct rtl8169_private *tp = netdev_priv(ndev);

	if (netif_carrier_ok(ndev)) {
		/* prevent ALDPS enter MAC Powercut Tx/Rx disable */
		/* use MAC reset to set counter to offset 0 */
		rtl_schedule_task(tp, RTL_FLAG_TASK_RESET_PENDING);
	}

	phy_print_status(tp->phydev);
}

static int r8169_phy_connect(struct rtl8169_private *tp)
{
	struct phy_device *phydev = tp->phydev;
	phy_interface_t phy_mode;
	int ret;

	phy_mode = tp->chip->features & RTL_FEATURE_GMII ?
		   PHY_INTERFACE_MODE_GMII : PHY_INTERFACE_MODE_MII;

	ret = phy_connect_direct(tp->dev, phydev, r8169soc_adjust_link,
				 phy_mode);
	if (ret) {
		netdev_err(tp->dev, "failed to connect PHY: %d\n", ret);
		return ret;
	}

	if (!(tp->chip->features & RTL_FEATURE_GMII))
		phy_set_max_speed(phydev, SPEED_100);

	phy_attached_info(phydev);

	return 0;
}

static void rtl8169_down(struct rtl8169_private *tp)
{
	if (test_and_set_bit(RTL_STATUS_DOWN, tp->status))
		return;

	phy_stop(tp->phydev);

	/* Clear all task flags after stopping PHY state machine */
	bitmap_zero(tp->wk.flags, RTL_FLAG_MAX);

	rtl8169_cleanup(tp);
}

static void rtl8169_up(struct rtl8169_private *tp)
{
	phy_init_hw(tp->phydev);
	phy_resume(tp->phydev);
	if (test_and_clear_bit(RTL_STATUS_DOWN, tp->status))
		rtl8169_init_phy(tp);
	napi_enable(&tp->napi);
	set_bit(RTL_FLAG_TASK_ENABLED, tp->wk.flags);
	rtl_reset_work(tp);

	phy_start(tp->phydev);
}

static int __rtl8169_close(struct net_device *dev)
{
	struct rtl8169_private *tp = netdev_priv(dev);
	struct platform_device *pdev = tp->pdev;

	netif_stop_queue(dev);

	rtl8169_down(tp);

	rtl8169_rx_clear(tp);

	cancel_work(&tp->wk.work);

	free_irq(dev->irq, tp);

	phy_disconnect(tp->phydev);

	dma_free_coherent(&pdev->dev, R8169_RX_RING_BYTES,
			  tp->rx_desc_array, tp->rx_phy_addr);
	dma_free_coherent(&pdev->dev, R8169_TX_RING_BYTES,
			  tp->tx_desc_array, tp->tx_phy_addr);
	tp->tx_desc_array = NULL;
	tp->rx_desc_array = NULL;

	return 0;
}

static int rtl8169_close(struct net_device *dev)
{
	struct rtl8169_private *tp = netdev_priv(dev);
	int ret;

	rtl_lock_work(tp);
	ret = __rtl8169_close(dev);
	rtl_unlock_work(tp);
	return ret;
}

#ifdef CONFIG_NET_POLL_CONTROLLER
static void rtl8169_netpoll(struct net_device *dev)
{
	struct rtl8169_private *tp = netdev_priv(dev);

	rtl8169_interrupt(dev->irq, tp);
}
#endif

static void rtl_hw_initialize(struct rtl8169_private *tp)
{
	u32 data;

	rtl_enable_rxdvgate(tp);

	RTL_W8(tp, CHIP_CMD,
	       RTL_R8(tp, CHIP_CMD) & ~(CMD_TX_ENB | CMD_RX_ENB));
	fsleep(1000);
	RTL_W8(tp, MCU, RTL_R8(tp, MCU) & ~NOW_IS_OOB);

	data = rtl_ocp_read(tp, OCP_SFF_STS_7);
	data &= ~SFF_MCU_BORW_EN;
	rtl_ocp_write(tp, OCP_SFF_STS_7, data);

	rtl_loop_wait_high(tp, &rtl_link_list_ready_cond, 100, 42);

	data = rtl_ocp_read(tp, OCP_SFF_STS_7);
	data |= SFF_RE_INIT_LL;
	rtl_ocp_write(tp, OCP_SFF_STS_7, data);

	rtl_loop_wait_high(tp, &rtl_link_list_ready_cond, 100, 42);
}

static int __rtl_reinit_mac_phy(struct rtl8169_private *tp)
{
	struct device *d = tp_to_dev(tp);
	int ret;

	ret = tp->chip->pll_clock_init(tp);
	if (ret) {
		dev_dbg(d, "failed to initialize PLL clock: %d\n", ret);
		return ret;
	}

	ret = tp->chip->mdio_init(tp);
	if (ret) {
		dev_dbg(d, "failed to initialize MDIO: %d\n", ret);
		return ret;
	}

	/* Enable ALDPS */
	ret = rtl_phy_modify(tp, PHY_PAGE_A43, PHY_PHYCR1_REG, 0,
			     PHYCR1_ALDPS_EN);
	if (ret) {
		dev_dbg(d, "failed to enable ALDPS: %d\n", ret);
		return ret;
	}

	rtl_init_rxcfg(tp);

	rtl8169_irq_mask_and_ack(tp);

	rtl_hw_initialize(tp);

	rtl_hw_reset(tp);

	rtl_unlock_config_regs(tp);
	RTL_W8(tp, CONFIG1, RTL_R8(tp, CONFIG1) | PM_ENABLE);
	/* Clear CONFIG5[7:1] wakeup bits and keep bit 0 */
	RTL_W8(tp, CONFIG5, RTL_R8(tp, CONFIG5) & ASPM_EN);

	/* disable magic packet WOL */
	RTL_W8(tp, CONFIG3, RTL_R8(tp, CONFIG3) & ~MAGIC_PKT);
	rtl_lock_config_regs(tp);

	if (test_bit(RTL_STATUS_REINIT, tp->status))
		__rtl_rar_set(tp, tp->mac_addr);

	rtl_led_set(tp);

	return 0;
}

static int rtl_reinit_mac_phy(struct rtl8169_private *tp)
{
	int ret;

	phy_lock_mdio_bus(tp->phydev);
	set_bit(RTL_STATUS_REINIT, tp->status);

	ret = tp->chip->reset_phy_gmac(tp);
	if (ret)
		dev_dbg(tp_to_dev(tp), "failed to reset PHY/GMAC: %d\n", ret);
	else
		ret = __rtl_reinit_mac_phy(tp);

	clear_bit(RTL_STATUS_REINIT, tp->status);
	phy_unlock_mdio_bus(tp->phydev);
	return ret;
}

static int rtl_open(struct net_device *dev)
{
	struct rtl8169_private *tp = netdev_priv(dev);
	struct platform_device *pdev = tp->pdev;
	int retval = -ENOMEM;

	/* Rx and Tx descriptors needs 256 bytes alignment.
	 * dma_alloc_coherent provides more.
	 */
	tp->tx_desc_array = dma_alloc_coherent(&pdev->dev, R8169_TX_RING_BYTES,
					       &tp->tx_phy_addr, GFP_KERNEL);
	if (!tp->tx_desc_array)
		goto out;

	tp->rx_desc_array = dma_alloc_coherent(&pdev->dev, R8169_RX_RING_BYTES,
					       &tp->rx_phy_addr, GFP_KERNEL);
	if (!tp->rx_desc_array)
		goto err_free_tx_0;

	retval = rtl8169_init_ring(tp);
	if (retval < 0) {
		dev_dbg(&pdev->dev, "failed to initialize RX ring: %d\n",
			retval);
		goto err_free_rx_1;
	}

	rtl_lock_work(tp);

	if (!test_bit(RTL_STATUS_CLK_ETN_SYS_EN, tp->status)) {
		retval = rtl_reinit_mac_phy(tp);
		if (retval)
			goto err_free_rx_2;
	}

	smp_mb(); /* make sure TX/RX rings are ready */

	retval = request_irq(dev->irq, rtl8169_interrupt, 0, dev->name, tp);
	if (retval < 0) {
		netdev_err(dev, "failed to request IRQ %d: %d\n",
			   dev->irq, retval);
		goto err_free_rx_2;
	}

	retval = r8169_phy_connect(tp);
	if (retval)
		goto err_free_irq;

	rtl8169_up(tp);

	rtl_unlock_work(tp);

	netif_start_queue(dev);

out:
	return retval;

err_free_irq:
	free_irq(dev->irq, tp);
err_free_rx_2:
	rtl_unlock_work(tp);
	rtl8169_rx_clear(tp);
err_free_rx_1:
	dma_free_coherent(&pdev->dev, R8169_RX_RING_BYTES,
			  tp->rx_desc_array, tp->rx_phy_addr);
	tp->rx_desc_array = NULL;
err_free_tx_0:
	dma_free_coherent(&pdev->dev, R8169_TX_RING_BYTES,
			  tp->tx_desc_array, tp->tx_phy_addr);
	tp->tx_desc_array = NULL;
	goto out;
}

static void rtl8169_get_stats64(struct net_device *dev,
				struct rtnl_link_stats64 *stats)
{
	netdev_stats_to_stats64(stats, &dev->stats);
	dev_fetch_sw_netstats(stats, dev->tstats);
}

static void rtl_mac_reinit(struct rtl8169_private *tp)
{
	int ret;

	netif_stop_queue(tp->dev);
	rtl8169_down(tp);

	ret = rtl_reinit_mac_phy(tp);
	if (ret) {
		netdev_err(tp->dev, "hardware re-initialization failed: %d\n",
			   ret);
		netif_carrier_off(tp->dev);
		return;
	}

	rtl8169_up(tp);
	netif_wake_queue(tp->dev);
}

static void rtl_shutdown(struct platform_device *pdev)
{
	struct rtl8169_private *tp = platform_get_drvdata(pdev);

	rtl_lock_work(tp);
	netif_device_detach(tp->dev);
	if (netif_running(tp->dev))
		rtl8169_down(tp);

	/* Restore permanent MAC address */
	if (test_bit(RTL_STATUS_CLK_ETN_SYS_EN, tp->status) &&
	    is_valid_ether_addr(tp->dev->perm_addr))
		__rtl_rar_set(tp, tp->dev->perm_addr);
	rtl_unlock_work(tp);
}

static void rtl_hw_uninit(void *data)
{
	struct rtl8169_private *tp = data;

	if (test_and_clear_bit(RTL_STATUS_CLK_ETN_250M_EN, tp->status))
		clk_disable_unprepare(tp->clk_etn_250m);
	if (test_and_clear_bit(RTL_STATUS_CLK_ETN_SYS_EN, tp->status))
		clk_disable_unprepare(tp->clk_etn_sys);
	reset_control_assert(tp->rstc_gmac);
	reset_control_assert(tp->rstc_gphy);
	if (test_and_clear_bit(RTL_STATUS_CLK_MISC_EN, tp->status))
		clk_disable_unprepare(tp->clk_misc);
	reset_control_assert(tp->rstc_misc);
}

static void rtl_remove_one(struct platform_device *pdev)
{
	struct rtl8169_private *tp = platform_get_drvdata(pdev);

	unregister_netdev(tp->dev);

	cancel_work_sync(&tp->wk.work);

	netif_napi_del(&tp->napi);

	/* restore permanent MAC address */
	if (test_bit(RTL_STATUS_CLK_ETN_SYS_EN, tp->status) &&
	    is_valid_ether_addr(tp->dev->perm_addr))
		__rtl_rar_set(tp, tp->dev->perm_addr);
}

static void rtl8169soc_get_drvinfo(struct net_device *dev,
				   struct ethtool_drvinfo *info)
{
	strscpy(info->driver, KBUILD_MODNAME, sizeof(info->driver));
}

static const struct ethtool_ops rtl8169soc_ethtool_ops = {
	.get_drvinfo		= rtl8169soc_get_drvinfo,
	.nway_reset		= phy_ethtool_nway_reset,
	.get_link		= ethtool_op_get_link,
	.get_ts_info		= ethtool_op_get_ts_info,
	.get_link_ksettings	= phy_ethtool_get_link_ksettings,
	.set_link_ksettings	= phy_ethtool_set_link_ksettings,
};

static const struct net_device_ops rtl_netdev_ops = {
	.ndo_open		= rtl_open,
	.ndo_stop		= rtl8169_close,
	.ndo_get_stats64	= rtl8169_get_stats64,
	.ndo_start_xmit		= rtl8169_start_xmit,
	.ndo_tx_timeout		= rtl8169_tx_timeout,
	.ndo_validate_addr	= eth_validate_addr,
	.ndo_change_mtu		= rtl8169_change_mtu,
	.ndo_fix_features	= rtl8169_fix_features,
	.ndo_set_features	= rtl8169_set_features,
	.ndo_set_mac_address	= rtl_set_mac_address,
	.ndo_eth_ioctl		= phy_do_ioctl_running,
	.ndo_set_rx_mode	= rtl_set_rx_mode,
#ifdef CONFIG_NET_POLL_CONTROLLER
	.ndo_poll_controller	= rtl8169_netpoll,
#endif
};

static void rtl_set_irq_mask(struct rtl8169_private *tp)
{
	tp->irq_mask = RX_OK | RX_ERR | RX_OVERFLOW | TX_OK | TX_ERR |
		       LINK_CHG;
}

static int r8169_mdio_read_reg(struct mii_bus *mii_bus, int phyaddr, int phyreg)
{
	struct rtl8169_private *tp = mii_bus->priv;

	if (phyaddr > 0)
		return -ENODEV;

	return rtl_phy_read(tp, CURRENT_MDIO_PAGE, phyreg);
}

static int r8169_mdio_write_reg(struct mii_bus *mii_bus, int phyaddr,
				int phyreg, u16 val)
{
	struct rtl8169_private *tp = mii_bus->priv;

	if (phyaddr > 0)
		return -ENODEV;

	return rtl_phy_write(tp, CURRENT_MDIO_PAGE, phyreg, val);
}

static int r8169_mdio_register(struct rtl8169_private *tp)
{
	struct platform_device *pdev = tp->pdev;
	struct mii_bus *new_bus;
	int ret;

	new_bus = devm_mdiobus_alloc(&pdev->dev);
	if (!new_bus)
		return -ENOMEM;

	new_bus->name = KBUILD_MODNAME;
	new_bus->priv = tp;
	new_bus->parent = &pdev->dev;
	new_bus->irq[0] = PHY_MAC_INTERRUPT;
	new_bus->phy_mask = GENMASK(31, 1);
	snprintf(new_bus->id, MII_BUS_ID_SIZE, "%s-0", KBUILD_MODNAME);

	new_bus->read = r8169_mdio_read_reg;
	new_bus->write = r8169_mdio_write_reg;

	ret = devm_mdiobus_register(&pdev->dev, new_bus);
	if (ret)
		return dev_err_probe(&pdev->dev, ret,
				     "failed to register MDIO bus\n");

	tp->phydev = mdiobus_get_phy(new_bus, 0);
	if (!tp->phydev)
		return dev_err_probe(&pdev->dev, -ENODEV, "no phydev found\n");

	if (!tp->phydev->drv)
		return dev_err_probe(&pdev->dev, -EUNATCH,
				     "no dedicated PHY driver found for PHY ID 0x%08x\n",
				     tp->phydev->phy_id);

	/* PHY will be woken up in rtl_open() */
	phy_suspend(tp->phydev);
	set_bit(RTL_STATUS_DOWN, tp->status);

	return 0;
}

static int dummy_reset_phy_gmac(struct rtl8169_private *tp)
{
	return 0;
}

static int dummy_pll_clock_init(struct rtl8169_private *tp)
{
	return 0;
}

static int dummy_mdio_init(struct rtl8169_private *tp)
{
	return 0;
}

static void dummy_hw_phy_config(struct rtl8169_private *tp)
{
}

/* RTD1625 */
static void rtd1625_mdio_lock(struct rtl8169_private *tp)
{
	u32 wait_cnt = 0;
	u32 log_de4e;

	/* disable EEE IMR */
	rtl_ocp_write(tp, OCP_EEE_IMR,
		      rtl_ocp_read(tp, OCP_EEE_IMR) & ~EEE_IMR_MASK);
	/* disable timer 2 */
	rtl_ocp_write(tp, OCP_TIMER2_CTRL,
		      rtl_ocp_read(tp, OCP_TIMER2_CTRL) | TIMER2_DISABLE);
	/* wait MDIO channel is free */
	log_de4e = rtl_ocp_read(tp, OCP_MDIO_NON_IDLE) & MDIO_NON_IDLE_FLAG;
	log_de4e = (log_de4e << 1) |
		   (rtl_ocp_read(tp, OCP_MDIO_NON_IDLE) & MDIO_NON_IDLE_FLAG);
	/* check if 0 for continuous 2 times */
	while (log_de4e & GENMASK(1, 0)) {
		wait_cnt++;
		udelay(1);
		log_de4e = (log_de4e << 1) |
			   (rtl_ocp_read(tp, OCP_MDIO_NON_IDLE) &
			    MDIO_NON_IDLE_FLAG);
		if (wait_cnt > MDIO_WAIT_TIMEOUT)
			break;
	}
	/* enter driver mode */
	rtl_ocp_write(tp, OCP_FPGA_GPHY1,
		      rtl_ocp_read(tp, OCP_FPGA_GPHY1) | GPHY1_DRV_MODE);
	if (wait_cnt > MDIO_WAIT_TIMEOUT)
		dev_err(tp_to_dev(tp), "MDIO lock timeout\n");
}

static void rtd1625_mdio_unlock(struct rtl8169_private *tp)
{
	/* exit driver mode */
	rtl_ocp_write(tp, OCP_FPGA_GPHY1,
		      rtl_ocp_read(tp, OCP_FPGA_GPHY1) & ~GPHY1_DRV_MODE);
	/* enable timer 2 */
	rtl_ocp_write(tp, OCP_TIMER2_CTRL,
		      rtl_ocp_read(tp, OCP_TIMER2_CTRL) & ~TIMER2_DISABLE);
	/* enable EEE IMR */
	rtl_ocp_write(tp, OCP_EEE_IMR,
		      rtl_ocp_read(tp, OCP_EEE_IMR) | EEE_IMR_MASK);
}

static int rtd1625_reset_phy_gmac(struct rtl8169_private *tp)
{
	struct device *d = tp_to_dev(tp);
	bool clk_en;
	int ret;

	if (!test_bit(RTL_STATUS_REINIT, tp->status)) {
		if (!test_bit(RTL_STATUS_CLK_ETN_SYS_EN, tp->status)) {
			ret = clk_prepare_enable(tp->clk_etn_sys);
			if (ret) {
				dev_dbg(d, "failed to enable etn_sys clk: %d\n",
					ret);
				return ret;
			}
			set_bit(RTL_STATUS_CLK_ETN_SYS_EN, tp->status);
		}

		if (!test_bit(RTL_STATUS_CLK_ETN_250M_EN, tp->status)) {
			ret = clk_prepare_enable(tp->clk_etn_250m);
			if (ret) {
				dev_dbg(d, "failed to enable etn_250m clk: %d\n",
					ret);
				return ret;
			}
			set_bit(RTL_STATUS_CLK_ETN_250M_EN, tp->status);
		}

		ret = reset_control_deassert(tp->rstc_misc);
		if (ret) {
			dev_dbg(d, "failed to deassert misc reset: %d\n", ret);
			return ret;
		}

		if (!test_bit(RTL_STATUS_CLK_MISC_EN, tp->status)) {
			ret = clk_prepare_enable(tp->clk_misc);
			if (ret) {
				dev_dbg(d, "failed to enable misc clk: %d\n",
					ret);
				return ret;
			}
			set_bit(RTL_STATUS_CLK_MISC_EN, tp->status);
		}
	} else {
		ret = reset_control_deassert(tp->rstc_misc);
		if (ret) {
			dev_dbg(d, "failed to deassert misc reset: %d\n", ret);
			return ret;
		}
	}

	ret = reset_control_deassert(tp->rstc_gphy);
	if (ret) {
		dev_dbg(d, "failed to deassert gphy reset: %d\n", ret);
		return ret;
	}

	/* Disable DBUS clock gating */
	ret = regmap_update_bits_base(tp->m2tmx_base,
				      RTD1625_M2TMX_ETN_DBUS_CTRL,
				      BIT(0), 0, NULL, false, true);
	if (ret) {
		dev_dbg(d, "failed to disable DBUS clock gating: %d\n", ret);
		return ret;
	}

	/* Serialize against rtl_set_rx_mode() and ISR before disabling MAC clock */
	netif_addr_lock_bh(tp->dev);
	clk_en = test_and_clear_bit(RTL_STATUS_CLK_ETN_SYS_EN, tp->status);
	netif_addr_unlock_bh(tp->dev);
	if (clk_en) {
		synchronize_irq(tp->dev->irq);
		clk_disable_unprepare(tp->clk_etn_sys);
	}
	if (test_and_clear_bit(RTL_STATUS_CLK_ETN_250M_EN, tp->status))
		clk_disable_unprepare(tp->clk_etn_250m);

	ret = reset_control_assert(tp->rstc_gphy);
	if (ret) {
		dev_dbg(d, "failed to assert gphy reset: %d\n", ret);
		return ret;
	}

	ret = reset_control_assert(tp->rstc_gmac);
	if (ret) {
		dev_dbg(d, "failed to assert gmac reset: %d\n", ret);
		return ret;
	}

	/* Enable bypass mode */
	ret = regmap_update_bits_base(tp->iso_base, ISO_ETN_TESTIO,
				      BIT(1), BIT(1), NULL, false, true);
	if (ret) {
		dev_dbg(d, "failed to enable bypass mode: %d\n", ret);
		return ret;
	}

	/* Set embedded PHY address to 0 */
	ret = regmap_write(tp->m2tmx_base, RTD1625_M2TMX_PWRCUT_ETN,
			   RTD1625_PWRCUT_ETN_DEFAULT);
	if (ret) {
		dev_dbg(d, "failed to set PWRCUT_ETN: %d\n", ret);
		return ret;
	}

	fsleep(1000);
	return 0;
}

static int rtd1625_pll_clock_init(struct rtl8169_private *tp)
{
	struct device *d = tp_to_dev(tp);
	u32 val = 0;
	u32 tmp;
	int ret;

	/* Clear ETN PHY interrupt for bypass mode */
	ret = regmap_write(tp->iso_base, ISO_UMSK_ISR, BIT(27));
	if (ret) {
		dev_dbg(d, "failed to clear ETN PHY interrupt: %d\n", ret);
		return ret;
	}

	ret = reset_control_deassert(tp->rstc_gphy);
	if (ret) {
		dev_dbg(d, "failed to deassert gphy reset: %d\n", ret);
		return ret;
	}

	fsleep(1000);	/* wait 1ms for PHY PLL stable */

	/* Enable bypass mode */
	ret = regmap_update_bits_base(tp->iso_base, ISO_ETN_TESTIO,
				      BIT(1), BIT(1), NULL, false, true);
	if (ret) {
		dev_dbg(d, "failed to enable bypass mode: %d\n", ret);
		return ret;
	}

	ret = reset_control_deassert(tp->rstc_gmac);
	if (ret) {
		dev_dbg(d, "failed to deassert gmac reset: %d\n", ret);
		return ret;
	}

	if (!test_bit(RTL_STATUS_CLK_ETN_SYS_EN, tp->status)) {
		ret = clk_prepare_enable(tp->clk_etn_sys);
		if (ret) {
			dev_dbg(d, "failed to enable etn_sys clk: %d\n", ret);
			return ret;
		}
		set_bit(RTL_STATUS_CLK_ETN_SYS_EN, tp->status);
	}

	if (!test_bit(RTL_STATUS_CLK_ETN_250M_EN, tp->status)) {
		ret = clk_prepare_enable(tp->clk_etn_250m);
		if (ret) {
			dev_dbg(d, "failed to enable etn_250m clk: %d\n", ret);
			return ret;
		}
		set_bit(RTL_STATUS_CLK_ETN_250M_EN, tp->status);
	}

	/* Bit 0 of ISO_PLL_WDOUT indicates init_autoload_done (ETN RBUS valid) */
	ret = regmap_read(tp->iso_base, ISO_PLL_WDOUT, &val);
	if (ret) {
		dev_dbg(d, "failed to read ISO_PLL_WDOUT: %d\n", ret);
		return ret;
	}

	tmp = 0;
	while ((val & BIT(0)) != 0x1) {
		tmp += 1;
		fsleep(1000);
		if (tmp >= MAC_INIT_TIMEOUT) {
			dev_err(d, "GMAC init timeout\n");
			return -ETIMEDOUT;
		}
		ret = regmap_read(tp->iso_base, ISO_PLL_WDOUT, &val);
		if (ret) {
			dev_dbg(d, "failed to read ISO_PLL_WDOUT: %d\n", ret);
			return ret;
		}
	}
	dev_dbg(d, "GMAC wait %d ms for init_autoload_done\n", tmp);
	return 0;
}

static int rtd1625_mdio_init(struct rtl8169_private *tp)
{
	struct device *d = tp_to_dev(tp);
	u32 reg;
	int ret;
	int val;
	u32 i;

	fsleep(10000);	/* wait for MDIO ready */

	/* PHY will stay in state 1 mode */
	for (i = 0; i < MDIO_INIT_TIMEOUT; i++) {
		val = int_mdio_read(tp, PHY_PAGE_A42, PHY_STATUS_A42_REG);
		if (val < 0) {
			dev_dbg(d, "failed to read PHY bypass status: %d\n",
				val);
			return val;
		}
		if ((val & PHY_STATUS_A42_MASK) == PHY_STATUS_BYPASS)
			break;
		fsleep(1000);
	}
	if (i >= MDIO_INIT_TIMEOUT) {
		dev_err(d, "PHY status is not 0x1 in bypass mode, current = 0x%02x\n",
			val & PHY_STATUS_A42_MASK);
		return -ETIMEDOUT;
	}

	/* ETN spec. set MDC freq = 8.9MHZ */
	reg = rtl_ocp_read(tp, OCP_GPHY_MDCMDIO_CFG) & ~MDCMDIO_PERIOD_MASK;
	reg |= MDCMDIO_PERIOD_8_9MHZ;
	rtl_ocp_write(tp, OCP_GPHY_MDCMDIO_CFG, reg);
	reg = rtl_ocp_read(tp, OCP_EPHY_MDCMDIO_CFG) & ~MDCMDIO_PERIOD_MASK;
	reg |= MDCMDIO_PERIOD_8_9MHZ;
	rtl_ocp_write(tp, OCP_EPHY_MDCMDIO_CFG, reg);

	/* fill fuse_rdy & rg_ext_ini_done */
	val = int_mdio_read(tp, PHY_PAGE_A46, PHY_PHYSCR_REG);
	if (val < 0) {
		dev_dbg(d, "failed to read PHY_PHYSCR_REG: %d\n", val);
		return val;
	}
	ret = int_mdio_write(tp, PHY_PAGE_A46, PHY_PHYSCR_REG,
			     val | PHYSCR_CFG_DONE);
	if (ret) {
		dev_dbg(d, "failed to write PHY_PHYSCR_REG: %d\n", ret);
		return ret;
	}

	/* init_autoload_done = 1 */
	reg = rtl_ocp_read(tp, OCP_BOOT_CTRL_REG);
	reg |= INIT_AUTOLOAD_DONE;
	rtl_ocp_write(tp, OCP_BOOT_CTRL_REG, reg);

	/* Set ee_mode = 3 to unlock config registers */
	rtl_unlock_config_regs(tp);

	/* wait LAN-ON */
	for (i = 0; i < MDIO_INIT_TIMEOUT; i++) {
		fsleep(1000);
		val = int_mdio_read(tp, PHY_PAGE_A42, PHY_STATUS_A42_REG);
		if (val < 0) {
			rtl_lock_config_regs(tp);
			dev_dbg(d, "failed to read PHY LAN-ON status: %d\n",
				val);
			return val;
		}
		if ((val & PHY_STATUS_A42_MASK) == PHY_STATUS_LAN_ON)
			break;
	}
	if (i >= MDIO_INIT_TIMEOUT) {
		dev_err(d, "PHY status is not 0x3, current = 0x%02x\n",
			val & PHY_STATUS_A42_MASK);
		rtl_lock_config_regs(tp);
		return -ETIMEDOUT;
	}
	rtl_lock_config_regs(tp);
	dev_dbg(d, "wait %d ms for PHY ready, current = 0x%x\n", i + 1, val);

	/* ISO spec, set data path to FEPHY */
	reg = rtl_ocp_read(tp, OCP_RMII_REG);
	reg &= ~RMII_ENABLE;
	rtl_ocp_write(tp, OCP_RMII_REG, reg);

	reg = rtl_ocp_read(tp, OCP_RGMII_REG);
	reg &= ~(MII_ENABLE | RGMII_ENABLE);
	reg |= MII_ENABLE; /* FEPHY */
	rtl_ocp_write(tp, OCP_RGMII_REG, reg);

	return 0;
}

static const struct r8169soc_chip_info rtd1625_info = {
	.name			= "RTD1625",
	.mdio_lock		= rtd1625_mdio_lock,
	.mdio_unlock		= rtd1625_mdio_unlock,
	.reset_phy_gmac		= rtd1625_reset_phy_gmac,
	.pll_clock_init		= rtd1625_pll_clock_init,
	.mdio_init		= rtd1625_mdio_init,
	.jumbo_max		= JUMBO_1K,
	.jumbo_tx_csum		= false,
	.led_cfg		= 0x170000a9,
	.features		= RTL_FEATURE_TX_NO_CLOSE |
				  RTL_FEATURE_ADJUST_FIFO |
				  RTL_FEATURE_OCP_MDIO,
};

static const struct of_device_id r8169soc_dt_ids[] = {
	{
		.compatible = "realtek,rtd1625-r8169soc",
		.data = &rtd1625_info,
	},
	{ /* sentinel */ }
};
MODULE_DEVICE_TABLE(of, r8169soc_dt_ids);

static void rtk_chip_info_check(struct r8169soc_chip_info *chip)
{
	if (!chip->mdio_lock)
		chip->mdio_lock = dummy_mdio_lock;
	if (!chip->mdio_unlock)
		chip->mdio_unlock = dummy_mdio_unlock;
	if (!chip->reset_phy_gmac)
		chip->reset_phy_gmac = dummy_reset_phy_gmac;
	if (!chip->pll_clock_init)
		chip->pll_clock_init = dummy_pll_clock_init;
	if (!chip->mdio_init)
		chip->mdio_init = dummy_mdio_init;
	if (!chip->hw_phy_config)
		chip->hw_phy_config = dummy_hw_phy_config;
}

static void rtl_init_mac_address(struct rtl8169_private *tp)
{
	/* Default placeholder MAC in DTB when factory MAC is not programmed
	 * by the bootloader; treat it as unconfigured and use a random MAC.
	 */
	static const u8 default_mac[ETH_ALEN] = {
		0x00, 0x10, 0x20, 0x30, 0x40, 0x50
	};
	struct net_device *dev = tp->dev;
	u8 mac_addr[ETH_ALEN] = {};
	int rc;

	rc = eth_platform_get_mac_address(tp_to_dev(tp), mac_addr);
	if (!rc && is_valid_ether_addr(mac_addr) &&
	    !ether_addr_equal(mac_addr, default_mac)) {
		ether_addr_copy(dev->perm_addr, mac_addr);
		goto done;
	}

	eth_random_addr(mac_addr);
	dev->addr_assign_type = NET_ADDR_RANDOM;
	dev_warn(tp_to_dev(tp), "using random MAC address %pM\n", mac_addr);
done:
	eth_hw_addr_set(dev, mac_addr);
	ether_addr_copy(tp->mac_addr, mac_addr);
	__rtl_rar_set(tp, mac_addr);
}

static int rtl_init_clks_and_resets(struct rtl8169_private *tp)
{
	struct device *dev = &tp->pdev->dev;

	tp->clk_etn_sys = devm_clk_get(dev, "etn_sys");
	if (IS_ERR(tp->clk_etn_sys))
		return dev_err_probe(dev, PTR_ERR(tp->clk_etn_sys),
				     "failed to get etn_sys clk\n");

	tp->clk_etn_250m = devm_clk_get(dev, "etn_250m");
	if (IS_ERR(tp->clk_etn_250m))
		return dev_err_probe(dev, PTR_ERR(tp->clk_etn_250m),
				     "failed to get etn_250m clk\n");

	tp->clk_misc = devm_clk_get(dev, "misc");
	if (IS_ERR(tp->clk_misc))
		return dev_err_probe(dev, PTR_ERR(tp->clk_misc),
				     "failed to get misc clk\n");

	tp->rstc_gphy = devm_reset_control_get_exclusive(dev, "gphy");
	if (IS_ERR(tp->rstc_gphy))
		return dev_err_probe(dev, PTR_ERR(tp->rstc_gphy),
				     "failed to get gphy reset\n");

	tp->rstc_gmac = devm_reset_control_get_exclusive(dev, "gmac");
	if (IS_ERR(tp->rstc_gmac))
		return dev_err_probe(dev, PTR_ERR(tp->rstc_gmac),
				     "failed to get gmac reset\n");

	tp->rstc_misc = devm_reset_control_get_exclusive(dev, "misc");
	if (IS_ERR(tp->rstc_misc))
		return dev_err_probe(dev, PTR_ERR(tp->rstc_misc),
				     "failed to get misc reset\n");

	return 0;
}

static int rtl_init_one(struct platform_device *pdev)
{
	const struct r8169soc_chip_info *chip;
	struct rtl8169_private *tp;
	struct net_device *ndev;
	void __iomem *ioaddr;
	int irq;
	int rc;

	chip = of_device_get_match_data(&pdev->dev);
	if (!chip)
		return dev_err_probe(&pdev->dev, -EINVAL,
				     "no proper chip matched\n");

	irq = platform_get_irq(pdev, 0);
	if (irq < 0)
		return irq;

	rc = dma_set_mask_and_coherent(&pdev->dev, DMA_BIT_MASK(32));
	if (rc)
		return dev_err_probe(&pdev->dev, rc, "failed to set DMA mask\n");

	ioaddr = devm_platform_ioremap_resource(pdev, 0);
	if (IS_ERR(ioaddr))
		return PTR_ERR(ioaddr);

	ndev = devm_alloc_etherdev(&pdev->dev, sizeof(*tp));
	if (!ndev)
		return -ENOMEM;

	SET_NETDEV_DEV(ndev, &pdev->dev);
	ndev->irq = irq;
	ndev->netdev_ops = &rtl_netdev_ops;
	ndev->ethtool_ops = &rtl8169soc_ethtool_ops;
	tp = netdev_priv(ndev);
	tp->dev = ndev;
	tp->pdev = pdev;
	tp->chip_info = *chip;
	tp->chip = &tp->chip_info;
	rtk_chip_info_check(tp->chip);
	tp->mmio_addr = ioaddr;

	ndev->pcpu_stat_type = NETDEV_PCPU_STAT_TSTATS;

	tp->iso_base = syscon_regmap_lookup_by_phandle(pdev->dev.of_node,
						       "realtek,iso");
	if (IS_ERR(tp->iso_base))
		return dev_err_probe(&pdev->dev, PTR_ERR(tp->iso_base),
				     "Fail to get iso_base address\n");

	tp->m2tmx_base = syscon_regmap_lookup_by_phandle(pdev->dev.of_node,
							 "realtek,m2tmx");
	if (IS_ERR(tp->m2tmx_base))
		return dev_err_probe(&pdev->dev, PTR_ERR(tp->m2tmx_base),
				     "Fail to get m2tmx_base address\n");

	rc = rtl_init_clks_and_resets(tp);
	if (rc)
		return rc;

	rc = devm_add_action_or_reset(&pdev->dev, rtl_hw_uninit, tp);
	if (rc)
		return rc;

	raw_spin_lock_init(&tp->mac_ocp_lock);

	rtl_init_mdio_ops(tp);
	rc = tp->chip->reset_phy_gmac(tp);
	if (rc)
		return dev_err_probe(&pdev->dev, rc,
				     "failed to reset PHY/GMAC\n");

	rc = __rtl_reinit_mac_phy(tp);
	if (rc)
		return dev_err_probe(&pdev->dev, rc,
				     "failed to initialize MAC/PHY\n");

	mutex_init(&tp->wk.mutex);

	INIT_WORK(&tp->wk.work, rtl_task);

	rtl_init_mac_address(tp);

	rtl_set_irq_mask(tp);

	rc = r8169_mdio_register(tp);
	if (rc)
		return rc;

	ndev->watchdog_timeo = RTL8169_TX_TIMEOUT;

	netif_napi_add(ndev, &tp->napi, rtl8169_poll);

	ndev->hw_features = NETIF_F_SG | NETIF_F_IP_CSUM | NETIF_F_TSO |
		NETIF_F_RXCSUM | NETIF_F_HW_VLAN_CTAG_TX |
		NETIF_F_HW_VLAN_CTAG_RX | NETIF_F_GRO_UDP_FWD;

	ndev->features |= ndev->hw_features;

	ndev->vlan_features = NETIF_F_SG | NETIF_F_IP_CSUM | NETIF_F_TSO;
	ndev->priv_flags |= IFF_LIVE_ADDR_CHANGE;

	netif_set_tso_max_size(ndev, RTL_GSO_MAX_SIZE_V1);
	netif_set_tso_max_segs(ndev, RTL_GSO_MAX_SEGS_V1);

	ndev->hw_features |= NETIF_F_RXALL;
	ndev->hw_features |= NETIF_F_RXFCS;

	netdev_sw_irq_coalesce_default_on(ndev);

	/* configure chip for default features */
	__rtl8169_set_features(tp, ndev->features);

	ndev->min_mtu = ETH_ZLEN;
	ndev->max_mtu = tp->chip->jumbo_max;

	platform_set_drvdata(pdev, tp);

	netif_carrier_off(ndev);

	rc = register_netdev(ndev);
	if (rc < 0) {
		netif_napi_del(&tp->napi);
		return dev_err_probe(&pdev->dev, rc,
				     "failed to register netdev\n");
	}

	netdev_info(ndev, "%s, %pM, IRQ %d\n",
		    tp->chip->name, ndev->dev_addr, ndev->irq);

	return 0;
}

static struct platform_driver rtl8169_soc_driver = {
	.probe		= rtl_init_one,
	.remove		= rtl_remove_one,
	.shutdown	= rtl_shutdown,
	.driver = {
		.name		= KBUILD_MODNAME,
		.of_match_table = r8169soc_dt_ids,
	},
};
module_platform_driver(rtl8169_soc_driver);
