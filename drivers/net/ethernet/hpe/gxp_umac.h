/* SPDX-License-Identifier: GPL-2.0 */
/*
 * HPE GXP UMAC ethernet driver
 *
 * Copyright (C) 2019 Hewlett Packard Enterprise Development LP.
 * Copyright (C) 2026 9elements GmbH
 */

#ifndef _GXP_UMAC_H_
#define _GXP_UMAC_H_

#include <linux/bits.h>
#include <linux/types.h>

#define UMAC_CONFIG_STATUS 0x00
#define UMAC_CFG_PROMISC BIT(15)
#define UMAC_CFG_TXEN BIT(12)
#define UMAC_CFG_RXEN BIT(11)
#define UMAC_CFG_GTX_CLK_EN BIT(10)
#define UMAC_CFG_TX_CLK_EN BIT(9)
#define UMAC_CFG_GIGABIT_MODE BIT(2)
#define UMAC_CFG_FULL_DUPLEX BIT(0)

#define UMAC_RING_PTR 0x04
#define UMAC_TX_RING_PTR_MASK GENMASK(30, 16)
#define UMAC_RX_RING_PTR_MASK GENMASK(14, 0)

#define UMAC_RING_PROMPT 0x08
#define UMAC_CLEAR_STATUS 0x0C
#define UMAC_CKSUM_CONFIG 0x10

#define UMAC_RING_SIZE 0x14
#define UMAC_TX_RING_SIZE_MASK GENMASK(31, 24)
#define UMAC_RX_RING_SIZE_MASK GENMASK(23, 16)
#define UMAC_RING_SIZE_VAL(n) ((n) / 4 - 1)

#define UMAC_MAC_ADDR_HI 0x18
#define UMAC_MAC_ADDR_MID 0x1C
#define UMAC_MAC_ADDR_LO 0x20
#define UMAC_MC_ADDR_FILT_HI 0x24
#define UMAC_MC_ADDR_FILT_LO 0x28

#define UMAC_CONFIG_STATUS2 0x2C
#define UMAC_STS2_TX_IDLE BIT(16)
#define UMAC_STS2_RX_IDLE BIT(15)
#define UMAC_STS2_IDLE_MASK (UMAC_STS2_TX_IDLE | UMAC_STS2_RX_IDLE)

#define UMAC_INTERRUPT 0x30
#define UMAC_RX_INTEN BIT(3)
#define UMAC_RX_INT BIT(2)
#define UMAC_TX_INTEN BIT(1)
#define UMAC_TX_INT BIT(0)

#define UMAC_RX_RING_ADDR 0x4C
#define UMAC_TX_RING_ADDR 0x50

#define UMAC_DMA_CONFIG 0x54
#define UMAC_DMA_CFG_BURST_SIZE 0x22

#define UMAC_MDIO_MII 0x80
#define UMAC_MDIO_PHY_ADDR GENMASK(20, 16)
#define UMAC_MDIO_MOWNER BIT(9)
#define UMAC_MDIO_MRNW BIT(8)
#define UMAC_MDIO_REG_ADDR GENMASK(4, 0)
#define UMAC_MDIO_DATA 0x84
#define UMAC_MDIO_DATA_MASK GENMASK(15, 0)

#define UMAC_MAX_TX_DESC_ENTRIES 256
#define UMAC_MAX_RX_DESC_ENTRIES 256
#define UMAC_MAX_RX_FRAME_SIZE 1536
#define UMAC_RX_BUF_SIZE 2048

#define UMAC_MAX_PAYLOAD_SIZE 1500
#define UMAC_MAX_FRAME_SIZE 1514

#define UMAC_TIMEOUT_US 10000
#define UMAC_SLEEP_US 100

#define UMAC_RING_ENTRY_HW_OWN BIT(15)
#define UMAC_RING_RX_FRAME_ERR BIT(14)
#define UMAC_RING_RX_CRC_ERR BIT(13)
#define UMAC_RING_RX_LEN_ERR BIT(12)
#define UMAC_RING_RX_OVERRUN BIT(11)
#define UMAC_RING_RX_MII_ERR BIT(7)
#define UMAC_RING_RX_CAR_EXT_ERR BIT(6)
#define UMAC_RING_RX_BAD_PAUSE_ERR BIT(5)
#define UMAC_RING_RX_ERR_MASK                                                 \
	(UMAC_RING_RX_CRC_ERR | UMAC_RING_RX_LEN_ERR | UMAC_RING_RX_OVERRUN | \
	 UMAC_RING_RX_MII_ERR | UMAC_RING_RX_CAR_EXT_ERR |                    \
	 UMAC_RING_RX_BAD_PAUSE_ERR)

struct umac_rx_desc_entry {
	__le32 dmaaddress;
	__le16 status;
	__le16 count;
	__le16 checksum;
	__le16 control;
	__le32 reserved;
} __aligned(16);

struct umac_rx_descs {
	struct umac_rx_desc_entry entrylist[UMAC_MAX_RX_DESC_ENTRIES];
};

struct umac_tx_desc_entry {
	__le32 dmaaddress;
	__le16 status;
	__le16 count;
	__le32 cksumoffset;
	__le32 reserved;
} __aligned(16);

struct umac_tx_descs {
	struct umac_tx_desc_entry entrylist[UMAC_MAX_TX_DESC_ENTRIES];
};

#endif
