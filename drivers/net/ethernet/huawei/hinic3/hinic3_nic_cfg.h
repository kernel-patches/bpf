/* SPDX-License-Identifier: GPL-2.0 */
/* Copyright (c) Huawei Technologies Co., Ltd. 2025. All rights reserved. */

#ifndef _HINIC3_NIC_CFG_H_
#define _HINIC3_NIC_CFG_H_

#include <linux/types.h>

#include "hinic3_hwif.h"
#include "hinic3_hw_intf.h"
#include "hinic3_mgmt_interface.h"

struct hinic3_hwdev;
struct hinic3_nic_dev;

#define HINIC3_MIN_MTU_SIZE          256
#define HINIC3_MAX_JUMBO_FRAME_SIZE  9600

#define HINIC3_VLAN_ID_MASK          0x7FFF
#define HINIC3_PF_SET_VF_ALREADY     0x4
#define HINIC3_MGMT_STATUS_EXIST     0x6

enum hinic3_nic_event_type {
	HINIC3_NIC_EVENT_LINK_DOWN = 0,
	HINIC3_NIC_EVENT_LINK_UP   = 1,
	HINIC3_NIC_EVENT_PORT_MODULE_EVENT = 2,
};

struct hinic3_sq_attr {
	u8  dma_attr_off;
	u8  pending_limit;
	u8  coalescing_time;
	u8  intr_en;
	u16 intr_idx;
	u32 l2nic_sqn;
	u64 ci_dma_base;
};

enum mag_cmd_port_an {
	PORT_CFG_AN_ON  = 1,
};

/* mag supported/advertised link mode bitmap */
enum mag_cmd_link_mode {
	LINK_MODE_GE            = 0,
	LINK_MODE_10GE_BASE_R   = 1,
	LINK_MODE_25GE_BASE_R   = 2,
	LINK_MODE_40GE_BASE_R4  = 3,
	LINK_MODE_50GE_BASE_R   = 4,
	LINK_MODE_50GE_BASE_R2  = 5,
	LINK_MODE_100GE_BASE_R  = 6,
	LINK_MODE_100GE_BASE_R2 = 7,
	LINK_MODE_100GE_BASE_R4 = 8,
	LINK_MODE_200GE_BASE_R2 = 9,
	LINK_MODE_200GE_BASE_R4 = 10,
	LINK_MODE_MAX_NUMBERS,

	LINK_MODE_UNKNOWN       = 0xFFFF
};

struct mag_cmd_get_port_info {
	struct mgmt_msg_head head;

	u8                   port_id;
	u8                   rsvd0[3];

	u8                   wire_type;
	u8                   an_support;
	u8                   an_en;
	u8                   duplex;

	u8                   speed;
	u8                   fec;
	u8                   lanes;
	u8                   rsvd1;

	u32                  supported_mode;
	u32                  advertised_mode;
	u8                   rsvd2[8];
};

#define MAG_CMD_PORT_DISABLE    0x0
#define MAG_CMD_TX_ENABLE       0x1
#define MAG_CMD_RX_ENABLE       0x2
/* the physical port is disabled only when all pf of the port are set to down,
 * if any pf is enabled, the port is enabled
 */
struct mag_cmd_set_port_enable {
	struct mgmt_msg_head head;

	u16                  function_id;
	u16                  rsvd0;

	/* bitmap bit0:tx_en bit1:rx_en */
	u8                   state;
	u8                   rsvd1[3];
};

/* xsfp wire type, refers to cmis protocol definition */
enum mag_wire_type {
	MAG_CMD_WIRE_TYPE_UNKNOWN   = 0x0,
	MAG_CMD_WIRE_TYPE_MM        = 0x1,
	MAG_CMD_WIRE_TYPE_SM        = 0x2,
	MAG_CMD_WIRE_TYPE_COPPER    = 0x3,
	MAG_CMD_WIRE_TYPE_ACC       = 0x4,
	MAG_CMD_WIRE_TYPE_BASET     = 0x5,
	MAG_CMD_WIRE_TYPE_AOC       = 0x40,
	MAG_CMD_WIRE_TYPE_ELECTRIC  = 0x41,
	MAG_CMD_WIRE_TYPE_BACKPLANE = 0x42
};

#define XSFP_INFO_MAX_SIZE    640
struct mag_cmd_get_xsfp_info {
	struct mgmt_msg_head head;

	u8                   port_id;
	u8                   wire_type;
	u16                  out_len;
	u32                  rsvd;
	u8                   sfp_info[XSFP_INFO_MAX_SIZE];
};

struct mag_cmd_get_xsfp_present {
	struct mgmt_msg_head head;

	u8                   port_id;
	/* 0:present, 1:absent */
	u8                   abs_status;
	u8                   rsvd[2];
};

struct mag_cmd_port_stats {
	__le64 mac_tx_fragment_pkts;
	__le64 mac_tx_undersize_pkts;
	__le64 mac_tx_undermin_pkts;
	__le64 mac_tx_64_oct_pkts;
	__le64 mac_tx_65_127_oct_pkts;
	__le64 mac_tx_128_255_oct_pkts;
	__le64 mac_tx_256_511_oct_pkts;
	__le64 mac_tx_512_1023_oct_pkts;
	__le64 mac_tx_1024_1518_oct_pkts;
	__le64 mac_tx_1519_2047_oct_pkts;
	__le64 mac_tx_2048_4095_oct_pkts;
	__le64 mac_tx_4096_8191_oct_pkts;
	__le64 mac_tx_8192_9216_oct_pkts;
	__le64 mac_tx_9217_12287_oct_pkts;
	__le64 mac_tx_12288_16383_oct_pkts;
	__le64 mac_tx_jabber_bad_pkts;
	__le64 mac_tx_jabber_good_pkts;
	__le64 mac_tx_oversize_pkts;
	__le64 mac_tx_ieee_jabber_pkts;
	__le64 mac_tx_bad_pkts;
	__le64 mac_tx_bad_octs;
	__le64 mac_tx_good_pkts;
	__le64 mac_tx_good_octs;
	__le64 mac_tx_total_pkts;
	__le64 mac_tx_total_octs;
	__le64 mac_tx_uni_pkts;
	__le64 mac_tx_multi_pkts;
	__le64 mac_tx_broad_pkts;
	__le64 mac_tx_pause_pkts;
	__le64 mac_tx_pfc_pkts;
	__le64 mac_tx_pfc_pri0_pkts;
	__le64 mac_tx_pfc_pri1_pkts;
	__le64 mac_tx_pfc_pri2_pkts;
	__le64 mac_tx_pfc_pri3_pkts;
	__le64 mac_tx_pfc_pri4_pkts;
	__le64 mac_tx_pfc_pri5_pkts;
	__le64 mac_tx_pfc_pri6_pkts;
	__le64 mac_tx_pfc_pri7_pkts;
	__le64 mac_tx_control_pkts;
	__le64 mac_tx_err_all_pkts;
	__le64 mac_tx_from_app_good_pkts;
	__le64 mac_tx_from_app_bad_pkts;

	__le64 mac_rx_fragment_pkts;
	__le64 mac_rx_undersize_pkts;
	__le64 mac_rx_undermin_pkts;
	__le64 mac_rx_64_oct_pkts;
	__le64 mac_rx_65_127_oct_pkts;
	__le64 mac_rx_128_255_oct_pkts;
	__le64 mac_rx_256_511_oct_pkts;
	__le64 mac_rx_512_1023_oct_pkts;
	__le64 mac_rx_1024_1518_oct_pkts;
	__le64 mac_rx_1519_2047_oct_pkts;
	__le64 mac_rx_2048_4095_oct_pkts;
	__le64 mac_rx_4096_8191_oct_pkts;
	__le64 mac_rx_8192_9216_oct_pkts;
	__le64 mac_rx_9217_12287_oct_pkts;
	__le64 mac_rx_12288_16383_oct_pkts;
	__le64 mac_rx_jabber_bad_pkts;
	__le64 mac_rx_jabber_good_pkts;
	__le64 mac_rx_oversize_pkts;
	__le64 mac_rx_ieee_jabber_pkts;
	__le64 mac_rx_bad_pkts;
	__le64 mac_rx_bad_octs;
	__le64 mac_rx_good_pkts;
	__le64 mac_rx_good_octs;
	__le64 mac_rx_total_pkts;
	__le64 mac_rx_total_octs;
	__le64 mac_rx_uni_pkts;
	__le64 mac_rx_multi_pkts;
	__le64 mac_rx_broad_pkts;
	__le64 mac_rx_pause_pkts;
	__le64 mac_rx_pfc_pkts;
	__le64 mac_rx_pfc_pri0_pkts;
	__le64 mac_rx_pfc_pri1_pkts;
	__le64 mac_rx_pfc_pri2_pkts;
	__le64 mac_rx_pfc_pri3_pkts;
	__le64 mac_rx_pfc_pri4_pkts;
	__le64 mac_rx_pfc_pri5_pkts;
	__le64 mac_rx_pfc_pri6_pkts;
	__le64 mac_rx_pfc_pri7_pkts;
	__le64 mac_rx_control_pkts;
	__le64 mac_rx_sym_err_pkts;
	__le64 mac_rx_fcs_err_pkts;
	__le64 mac_rx_send_app_good_pkts;
	__le64 mac_rx_send_app_bad_pkts;
	__le64 mac_rx_unfilter_pkts;
};

struct mag_cmd_get_port_stats_in {
	struct mgmt_msg_head head;

	u8                   port_id;
	u8                   rsvd0[3];
};

struct mag_cmd_get_port_stats_out {
	struct mgmt_msg_head      head;

	struct mag_cmd_port_stats counter;
	u64                       rsvd1[15];
};

enum link_err_type {
	LINK_ERR_MODULE_UNRECOGENIZED,
	LINK_ERR_NUM,
};

enum port_module_event_type {
	HINIC3_PORT_MODULE_CABLE_PLUGGED,
	HINIC3_PORT_MODULE_CABLE_UNPLUGGED,
	HINIC3_PORT_MODULE_LINK_ERR,
	HINIC3_PORT_MODULE_MAX_EVENT,
};

struct hinic3_port_module_event {
	enum port_module_event_type type;
	enum link_err_type          err_type;
};

struct hinic3_nic_port_info {
	u8  port_type;
	u8  autoneg_cap;
	u8  autoneg_state;
	u8  duplex;
	u8  speed;
	u8  fec;
	u32 supported_mode;
	u32 advertised_mode;
};

struct hinic3_nic_pause_config {
	u8 auto_neg;
	u8 rx_pause;
	u8 tx_pause;
};

struct hinic3_nic_cfg {
	/* protects the cached pause state and serializes pause updates */
	struct mutex                   cfg_mutex;
	struct hinic3_nic_pause_config nic_pause;

	u8                             pfc_en;
	u8                             pfc_bitmap;

	struct hinic3_nic_port_info    port_info;
};

int hinic3_get_nic_feature_from_hw(struct hinic3_nic_dev *nic_dev);
int hinic3_set_nic_feature_to_hw(struct hinic3_nic_dev *nic_dev);
bool hinic3_test_support(struct hinic3_nic_dev *nic_dev,
			 enum hinic3_nic_feature_cap feature_bits);
void hinic3_update_nic_feature(struct hinic3_nic_dev *nic_dev, u64 feature_cap);

int hinic3_set_rx_lro_state(struct hinic3_hwdev *hwdev, u8 lro_en,
			    u32 lro_timer, u8 lro_max_pkt_len);
int hinic3_set_rx_vlan_offload(struct hinic3_hwdev *hwdev, u8 en);
int hinic3_set_vlan_filter(struct hinic3_hwdev *hwdev, u32 vlan_filter_ctrl);

int hinic3_init_function_table(struct hinic3_nic_dev *nic_dev);
int hinic3_set_port_mtu(struct net_device *netdev, u16 new_mtu);

int hinic3_get_default_mac(struct hinic3_hwdev *hwdev, u8 *mac_addr);
int hinic3_set_mac(struct hinic3_hwdev *hwdev, const u8 *mac_addr, u16 vlan_id,
		   u16 func_id);
int hinic3_del_mac(struct hinic3_hwdev *hwdev, const u8 *mac_addr, u16 vlan_id,
		   u16 func_id);
int hinic3_update_mac(struct hinic3_hwdev *hwdev, const u8 *old_mac,
		      u8 *new_mac, u16 vlan_id, u16 func_id);

int hinic3_set_ci_table(struct hinic3_hwdev *hwdev,
			struct hinic3_sq_attr *attr);
int hinic3_flush_qps_res(struct hinic3_hwdev *hwdev);
int hinic3_force_drop_tx_pkt(struct hinic3_hwdev *hwdev);
int hinic3_set_rx_mode(struct hinic3_hwdev *hwdev, u32 rx_mode);

int hinic3_sync_dcb_state(struct hinic3_hwdev *hwdev, u8 op_code, u8 state);
int hinic3_set_port_enable(struct hinic3_hwdev *hwdev, bool enable);
int hinic3_get_link_status(struct hinic3_hwdev *hwdev, bool *link_status_up);
int hinic3_get_port_info(struct hinic3_hwdev *hwdev,
			 struct hinic3_nic_port_info *port_info);
int hinic3_set_vport_enable(struct hinic3_hwdev *hwdev, u16 func_id,
			    bool enable);
int hinic3_add_vlan(struct hinic3_hwdev *hwdev, u16 vlan_id, u16 func_id);
int hinic3_del_vlan(struct hinic3_hwdev *hwdev, u16 vlan_id, u16 func_id);

int hinic3_get_pause_info(struct hinic3_nic_dev *nic_dev,
			  struct hinic3_nic_pause_config *nic_pause);
int hinic3_set_pause_info(struct hinic3_nic_dev *nic_dev,
			  struct hinic3_nic_pause_config *nic_pause);

int hinic3_get_vport_stats(struct hinic3_hwdev *hwdev, u16 func_id,
			   struct l2nic_vport_stats *stats);
int hinic3_get_phy_port_stats(struct hinic3_hwdev *hwdev,
			      struct mag_cmd_port_stats *stats);
#endif
