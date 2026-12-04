/* SPDX-License-Identifier: GPL-2.0-only */
/* rtl8169soc.h: the embedded Realtek STB SoC 8169soc Ethernet driver.
 *
 * Copyright (c) 2002 Realtek Semiconductor Corp.
 * Copyright (c) 2002 ShuChen <shuchen@realtek.com.tw>
 * Copyright (c) 2003-2007 Francois Romieu <romieu@fr.zoreil.com>
 * Copyright (c) 2014 YuKuen Wu <yukuen@realtek.com>
 * Copyright (c) 2015-2026 Eric Wang <ericwang@realtek.com>
 */

#ifndef __RTL8169SOC_H__
#define __RTL8169SOC_H__

#include <linux/bitops.h>
#include <linux/bits.h>
#include <linux/clk.h>
#include <linux/if_ether.h>
#include <linux/io.h>
#include <linux/mutex.h>
#include <linux/netdevice.h>
#include <linux/phy.h>
#include <linux/platform_device.h>
#include <linux/regmap.h>
#include <linux/reset.h>
#include <linux/spinlock.h>
#include <linux/types.h>
#include <linux/workqueue.h>

#define CURRENT_MDIO_PAGE	0xffffffff

/* Maximum number of multicast addresses to filter (vs. Rx-all-multicast).
 * The RTL chips use a 64 element hash table based on the Ethernet CRC.
 */
#define MC_FILTER_LIMIT		32

#define TX_DMA_BURST		4	/* Maximum DMA burst, '7' is unlimited */
#define INTER_FRAME_GAP		0x03	/* 3 means INTER_FRAME_GAP = the shortest one */

#define NUM_TX_DESC		1024U	/* Number of Tx descriptor registers */
#define NUM_RX_DESC		1024U	/* Number of Rx descriptor registers */
#define R8169_TX_RING_BYTES	(NUM_TX_DESC * sizeof(struct tx_desc))
#define R8169_RX_RING_BYTES	(NUM_RX_DESC * sizeof(struct rx_desc))
#define R8169_TX_STOP_THRS	(MAX_SKB_FRAGS + 1)
#define R8169_TX_START_THRS	(2 * R8169_TX_STOP_THRS)

#define RTL_GSO_MAX_SIZE_V1	32000
#define RTL_GSO_MAX_SEGS_V1	24

#define RTL8169_TX_TIMEOUT	(6 * HZ)
#define MAC_INIT_TIMEOUT	20
#define MDIO_INIT_TIMEOUT	2000
#define MDIO_WAIT_TIMEOUT	100

#define RX_BUF_SIZE		0x05f3	/* 0x05f3 = 1522 bytes + 1 */

/* write/read MMIO register */
#define RTL_W8(tp, reg, val8)	writeb((val8), (tp)->mmio_addr + (reg))
#define RTL_W16(tp, reg, val16)	writew((val16), (tp)->mmio_addr + (reg))
#define RTL_W32(tp, reg, val32)	writel((val32), (tp)->mmio_addr + (reg))
#define RTL_R8(tp, reg)		readb((tp)->mmio_addr + (reg))
#define RTL_R16(tp, reg)	readw((tp)->mmio_addr + (reg))
#define RTL_R32(tp, reg)	readl((tp)->mmio_addr + (reg))

#define JUMBO_1K		ETH_DATA_LEN

enum rtl_registers {
	MAC0				= 0,	/* Ethernet hardware address. */
	MAC4				= 4,
	MAR0				= 8,	/* Multicast filter. */
	LEDSEL				= 0x18,
	TX_DESC_START_ADDR_LOW		= 0x20,
	TX_DESC_START_ADDR_HIGH		= 0x24,
	CHIP_CMD			= 0x37,
	TX_POLL				= 0x38,
	INTR_MASK			= 0x3c,
	INTR_STATUS			= 0x3e,

	TX_CONFIG			= 0x40,
#define TXCFG_AUTO_FIFO			BIT(7)
#define TXCFG_EMPTY			BIT(11)

	RX_CONFIG			= 0x44,
#define RX_EARLY_OFF			BIT(11)
#define RXCFG_DMA_SHIFT			8
#define RX_DMA_BURST			(3 << RXCFG_DMA_SHIFT)	/* 128 bytes */

	CFG9346				= 0x50,
	CONFIG1				= 0x52,
	CONFIG2				= 0x53,
	CONFIG3				= 0x54,
	CONFIG5				= 0x56,
	MULTI_INTR			= 0x5c,
	PHYAR				= 0x60,
#define PHYAR_FLAG			0x80000000
#define PHYAR_WRITE_CMD			0x80000000
#define PHYAR_READ_CMD			0x00000000
#define PHYAR_REG_MASK			0x1f
#define PHYAR_REG_SHIFT			16
#define PHY_DATA_MASK			0xffff
	ERIDR				= 0x70,
	ERIAR				= 0x74,
#define ERIAR_FLAG			0x80000000
#define ERIAR_WRITE_CMD			0x80000000
#define ERIAR_READ_CMD			0x00000000
#define ERIAR_TYPE_SHIFT		16
#define ERIAR_EXGMAC			(0x00 << ERIAR_TYPE_SHIFT)
#define ERIAR_MASK_SHIFT		12
#define ERIAR_MASK_0011			(0x3 << ERIAR_MASK_SHIFT)
#define ERIAR_MASK_1111			(0xf << ERIAR_MASK_SHIFT)
	OCPDR				= 0xb0,	/* OCP GPHY access */
#define OCPDR_WRITE_CMD			0x80000000
#define OCPDR_READ_CMD			0x00000000
#define OCPDR_REG_MASK			0x7fff
#define OCPDR_REG_SHIFT			16
#define OCPDR_DATA_MASK			0xffff
	MCU				= 0xd3,
#define NOW_IS_OOB			BIT(7)
#define TX_EMPTY			BIT(5)
#define RX_EMPTY			BIT(4)
#define RXTX_EMPTY			(TX_EMPTY | RX_EMPTY)
#define LINK_LIST_RDY			BIT(1)
	RX_MAX_SIZE			= 0xda,
	C_PLUS_CMD			= 0xe0,
	INTR_MITIGATE			= 0xe2,
	RX_DESC_ADDR_LOW		= 0xe4,
	RX_DESC_ADDR_HIGH		= 0xe8,
	MAX_TX_PACKET_SIZE		= 0xec,	/* Unit of 128 bytes. */
#define EARLY_SIZE			0x27
	MISC				= 0xf0,
#define RXDV_GATED_EN			BIT(19)
};

/* When TX_CLOSE_DISABLE and SEL_PAGE_FLAG are set in OCP_TCR_0, MMIO offsets
 * 0x20 and 0x22 are remapped from TX_DESC_START_ADDR_LOW to 16-bit TX no-close
 * tail and close descriptor index registers.
 */
enum r8169soc_registers {
	TX_DESC_TAIL_IDX		= 0x20,	/* the last descriptor index */
	TX_DESC_CLOSE_IDX		= 0x22,	/* the closed descriptor index */
#define TX_DESC_CNT_MASK		0x3fff
#define TX_DESC_CNT_SIZE		0x4000
};

/* MAC OCP indirect access registers (via OCPDR) */
enum rtl_ocp_registers {
	/* RX_MEM_REG (0xc000 ~ 0xd3ff) */
	OCP_RFIFOFULL_TH_0		= 0xc0a0,
	OCP_RFIFOFULL_TH_1		= 0xc0a2,
	OCP_RFIFONFULL_TH_0		= 0xc0a4,
	OCP_RFIFOEMPTY_TH_0		= 0xc0a8,

	/* PICO (0xdc00 ~ 0xdfff) */
	OCP_SW_GPHY_MDCMDIO_DATA	= 0xde08,
	OCP_SW_GPHY_MDCMDIO_CMD		= 0xde0a,
#define SW_GPHY_MDCMDIO_WRITE_CMD	BIT(15)
#define SW_GPHY_MDCMDIO_BUSY		BIT(14)
	OCP_SW_GPHY_MDCMDIO_PAGE	= 0xde0c,
	OCP_GPHY_MDCMDIO_CFG		= 0xde10,
	OCP_EPHY_MDCMDIO_CFG		= 0xde30,
#define MDCMDIO_PERIOD_MASK		(BIT(7) | BIT(6))
#define MDCMDIO_PERIOD_8_9MHZ		BIT(6)
	OCP_FPGA_GPHY0			= 0xde40,
#define GPHY0_SPEED_MASK		0x0030
#define GPHY0_SPEED_1000		0x0020
	OCP_FPGA_GPHY1			= 0xde42,
#define GPHY1_DRV_MODE			BIT(0)
	OCP_MDIO_NON_IDLE		= 0xde4e,
#define MDIO_NON_IDLE_FLAG		BIT(0)

	/* PME (0xe000 ~ 0xe3ff) */
	OCP_BOOT_CTRL_REG		= 0xe004,
#define INIT_AUTOLOAD_DONE		BIT(7)
	OCP_EEE_IMR			= 0xe044,
#define EEE_IMR_MASK			GENMASK(3, 0)
	OCP_TIMER2_CTRL			= 0xe404,
#define TIMER2_DISABLE			BIT(9)

	/* TX_MEM_REG (0xe600 ~ 0xe7ff) */
	OCP_TCR_0			= 0xe610,
#define TX_CLOSE_DISABLE		BIT(6)
#define SEL_PAGE_FLAG			BIT(4)
	OCP_TFIFOFULL_TH_0		= 0xe618,
	OCP_TFIFOFULL_TH_1		= 0xe61a,

	/* MISC (0xe800 ~ 0xebff) */
	OCP_SFF_STS_7			= 0xe8de,
#define SFF_RE_INIT_LL			BIT(15)
#define SFF_MCU_BORW_EN			BIT(14)
	OCP_RMII_REG			= 0xea30,
#define RMII_ENABLE			BIT(0)
	OCP_RGMII_REG			= 0xea34,
#define MII_ENABLE			BIT(1)
#define RGMII_ENABLE			BIT(0)
};

/* MAC ERI indirect access registers (via ERIDR / ERIAR) */
enum rtl_eri_registers {
	ERI_RSS_CONTROL_0		= 0x0b8,
	ERI_VMQ_CONTROL			= 0x0c0,
	ERI_FTR_MCU_CTRL		= 0x0dc,
#define ERI_FTR_MCU_EN			BIT(0)
	ERI_EEE_CR			= 0x1b0,
#define ERI_PAUSE_TX_EN			BIT(12)
	ERI_PLA_CKCTRL_0		= 0x2f8,
	ERI_MISC_2			= 0x2fc,
};

/* Realtek PHY pages and registers (via PHYAR / OCP MDIO) */
enum rtl_phy_pages {
	PHY_PAGE_A42			= 0x0a42,
	PHY_PAGE_A43			= 0x0a43,
	PHY_PAGE_A46			= 0x0a46,
};

enum rtl_phy_registers {
	/* Page 0xa42 */
	PHY_STATUS_A42_REG		= 16,
#define PHY_STATUS_A42_MASK		0x07
#define PHY_STATUS_BYPASS		0x01
#define PHY_STATUS_LAN_ON		0x03

	/* Page 0xa43 */
	PHY_PHYCR1_REG			= 24,
#define PHYCR1_ALDPS_EN			BIT(2)
	PHY_PAGSR_REG			= 31,

	/* Page 0xa46 */
	PHY_PHYSCR_REG			= 20,
#define PHYSCR_CFG_DONE			(BIT(1) | BIT(0))
};

enum rtl_register_content {
	/* InterruptStatusBits */
	LINK_CHG			= 0x0020,
	RX_OVERFLOW			= 0x0010,
	TX_ERR				= 0x0008,
	TX_OK				= 0x0004,
	RX_ERR				= 0x0002,
	RX_OK				= 0x0001,

	/* RxStatusDesc */
	RX_RWT				= BIT(22),
	RX_RES				= BIT(21),
	RX_RUNT				= BIT(20),
	RX_CRC				= BIT(19),

	/* ChipCmdBits */
	CMD_RESET			= 0x10,
	CMD_RX_ENB			= 0x08,
	CMD_TX_ENB			= 0x04,

	/* TXPoll register */
	NPQ				= 0x40,	/* Poll cmd on the low prio queue */

	/* Cfg9346Bits */
	CFG9346_LOCK			= 0x00,
	CFG9346_UNLOCK			= 0xc0,

	/* rx_mode_bits */
	ACCEPT_ERR			= 0x20,
	ACCEPT_RUNT			= 0x10,
#define RX_CONFIG_ACCEPT_ERR_MASK	(ACCEPT_ERR | ACCEPT_RUNT)
	ACCEPT_BROADCAST		= 0x08,
	ACCEPT_MULTICAST		= 0x04,
	ACCEPT_MY_PHYS			= 0x02,
	ACCEPT_ALL_PHYS			= 0x01,
#define RX_CONFIG_ACCEPT_OK_MASK	(ACCEPT_BROADCAST | ACCEPT_MULTICAST | \
					 ACCEPT_MY_PHYS | ACCEPT_ALL_PHYS)
#define RX_CONFIG_ACCEPT_MASK		(RX_CONFIG_ACCEPT_ERR_MASK | \
					 RX_CONFIG_ACCEPT_OK_MASK)

	/* TxConfigBits */
	TX_INTER_FRAME_GAP_SHIFT	= 24,
	TX_DMA_SHIFT			= 8,	/* DMA burst value (0-7)
						 * is shift this many bits
						 */

	/* CONFIG1 register (0x52) */
	PM_ENABLE			= BIT(0),	/* Power Management Enable */

	/* CONFIG2 register (0x53) */
	CLKREQ_EN_LOCK			= BIT(7),	/* clk request enable */

	/* CONFIG3 register (0x54) */
	MAGIC_PKT			= BIT(5),	/* Wake up when receives a Magic Pkt */

	/* CONFIG5 register (0x56) */
	LAN_WAKE			= BIT(1),	/* LAN_WAKE enable/disable */
	ASPM_EN				= BIT(0),	/* ASPM enable */

	/* C_PLUS_CMD */
	PKT_CNTR_DISABLE		= BIT(7),
	RX_VLAN				= BIT(6),
	RX_CHK_SUM			= BIT(5),
	INTT_3				= 0x0003,
};

enum rtl_desc_bit {
	/* First doubleword. */
	DESC_OWN			= BIT(31), /* Descriptor is owned by NIC */
	RING_END			= BIT(30), /* End of descriptor ring */
	FIRST_FRAG			= BIT(29), /* First segment of a packet */
	LAST_FRAG			= BIT(28), /* Final segment of a packet */
};

/* Generic case. */
enum rtl_tx_desc_bit {
	/* First doubleword. */
	TD_LSO				= BIT(27),	/* Large Send Offload */
#define TD_MSS_MAX			0x07ffu		/* MSS value */

	/* Second doubleword. */
	TX_VLAN_TAG			= BIT(17),	/* Add VLAN tag */
};

enum rtl_tx_desc_bit_1 {
	/* Second doubleword. */
#define TD1_MSS_SHIFT			18		/* MSS position (11 bits) */
	TD1_IP_CS			= BIT(29),	/* Calculate IP checksum */
	TD1_TCP_CS			= BIT(30),	/* Calculate TCP/IP checksum */
	TD1_UDP_CS			= BIT(31),	/* Calculate UDP/IP checksum */
};

enum rtl_rx_desc_bit {
	/* Rx private */
	PID1				= BIT(18), /* Protocol ID bit 1/2 */
	PID0				= BIT(17), /* Protocol ID bit 2/2 */

#define RX_PROTO_UDP			(PID1)
#define RX_PROTO_TCP			(PID0)
#define RX_PROTO_IP			(PID1 | PID0)
#define RX_PROTO_MASK			RX_PROTO_IP

	IP_FAIL				= BIT(16), /* IP checksum failed */
	UDP_FAIL			= BIT(15), /* UDP/IP checksum failed */
	TCP_FAIL			= BIT(14), /* TCP/IP checksum failed */

#define RX_CS_FAIL_MASK			(IP_FAIL | UDP_FAIL | TCP_FAIL)

	RX_VLAN_TAG			= BIT(16), /* VLAN tag available */
};

struct tx_desc {
	__le32 opts1;
	__le32 opts2;
	__le64 addr;
};

struct rx_desc {
	__le32 opts1;
	__le32 opts2;
	__le64 addr;
};

struct ring_info {
	struct sk_buff	*skb;
	u32		len;
};

enum features {
	RTL_FEATURE_GMII		= BIT(2),
	RTL_FEATURE_TX_NO_CLOSE		= BIT(3),
	RTL_FEATURE_ADJUST_FIFO		= BIT(5),
	RTL_FEATURE_OCP_MDIO		= BIT(8),
};

enum rtl_flag {
	RTL_FLAG_TASK_ENABLED = 0,
	RTL_FLAG_TASK_RESET_PENDING,
	RTL_FLAG_TASK_TX_TIMEOUT,
	RTL_FLAG_MAX
};

enum drv_status {
	RTL_STATUS_DOWN = 0,
	RTL_STATUS_REINIT,
	RTL_STATUS_CLK_ETN_SYS_EN,
	RTL_STATUS_CLK_ETN_250M_EN,
	RTL_STATUS_CLK_MISC_EN,
	RTL_STATUS_MAX
};

/* ISO system controller registers */
enum common_iso_registers {
	ISO_UMSK_ISR			= 0x0004,
	ISO_ETN_TESTIO			= 0x0060,
	ISO_PLL_WDOUT			= 0x0070,
};

/* RTD1625 MAIN2 misc system controller registers */
enum rtd1625_m2tmx_registers {
	RTD1625_M2TMX_PWRCUT_ETN	= 0x0180,
#define RTD1625_PWRCUT_ETN_DEFAULT	0x04012713
	RTD1625_M2TMX_ETN_DBUS_CTRL	= 0x0188, /* DBUS clock gating */
};

struct rtl8169_private;

struct r8169soc_chip_info {
	const char *name;
	int (*mdio_write)(struct rtl8169_private *tp, int page, int reg, int value);
	int (*mdio_read)(struct rtl8169_private *tp, int page, int reg);
	void (*mdio_lock)(struct rtl8169_private *tp);
	void (*mdio_unlock)(struct rtl8169_private *tp);
	int (*reset_phy_gmac)(struct rtl8169_private *tp);
	int (*pll_clock_init)(struct rtl8169_private *tp);
	int (*mdio_init)(struct rtl8169_private *tp);
	void (*hw_phy_config)(struct rtl8169_private *tp);

	u32 led_cfg;
	u32 features;
	u16 jumbo_max;
	bool jumbo_tx_csum;
};

struct rtl8169_private {
	void __iomem *mmio_addr;	/* memory map physical address */
	struct regmap *iso_base;
	struct regmap *m2tmx_base;

	struct clk *clk_etn_250m;
	struct clk *clk_etn_sys;
	struct clk *clk_misc;
	struct reset_control *rstc_gmac;
	struct reset_control *rstc_gphy;
	struct reset_control *rstc_misc;

	struct platform_device *pdev;
	struct net_device *dev;
	struct phy_device *phydev;
	struct napi_struct napi;
	u32 cur_rx; /* Index into the Rx descriptor buffer of next Rx pkt. */
	u32 cur_tx; /* Index into the Tx descriptor buffer of next Tx pkt. */
	u32 dirty_tx;

	struct tx_desc *tx_desc_array;	/* 256-aligned Tx descriptor ring */
	struct rx_desc *rx_desc_array;	/* 256-aligned Rx descriptor ring */
	dma_addr_t tx_phy_addr;
	dma_addr_t rx_phy_addr;

	struct page *rx_databuff[NUM_RX_DESC];	/* Rx data buffers */
	struct ring_info tx_skb[NUM_TX_DESC];	/* Tx data buffers */
	u16 cp_cmd;
	u16 irq_mask;

	struct {
		DECLARE_BITMAP(flags, RTL_FLAG_MAX);
		struct mutex mutex; /* mutex for work */
		struct work_struct work;
	} wk;

	raw_spinlock_t mac_ocp_lock;

	u8 mac_addr[ETH_ALEN];

	struct r8169soc_chip_info chip_info;
	struct r8169soc_chip_info *chip;

	DECLARE_BITMAP(status, RTL_STATUS_MAX);
};

struct rtl_cond {
	bool (*check)(struct rtl8169_private *tp);
	const char *msg;
};

#define DECLARE_RTL_COND(name)				\
static bool name ## _check(struct rtl8169_private *tp);	\
							\
static const struct rtl_cond name = {			\
	.check	= name ## _check,			\
	.msg	= #name					\
};							\
							\
static bool name ## _check(struct rtl8169_private *tp)

static inline struct device *tp_to_dev(struct rtl8169_private *tp)
{
	return &tp->pdev->dev;
}

static inline void rtl_lock_config_regs(struct rtl8169_private *tp)
{
	RTL_W8(tp, CFG9346, CFG9346_LOCK);
}

static inline void rtl_unlock_config_regs(struct rtl8169_private *tp)
{
	RTL_W8(tp, CFG9346, CFG9346_UNLOCK);
}

static inline int rtl_phy_write(struct rtl8169_private *tp, int page, int reg, u32 val)
{
	return tp->chip->mdio_write(tp, page, reg, val);
}

static inline int rtl_phy_read(struct rtl8169_private *tp, int page, int reg)
{
	return tp->chip->mdio_read(tp, page, reg);
}

static inline int rtl_phy_modify(struct rtl8169_private *tp, int page, int reg,
				 u16 mask, u16 set)
{
	int val = rtl_phy_read(tp, page, reg);

	if (val < 0)
		return val;

	return rtl_phy_write(tp, page, reg, (val & ~mask) | set);
}

#endif /* __RTL8169SOC_H__ */
