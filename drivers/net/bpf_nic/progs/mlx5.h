/* SPDX-License-Identifier: GPL-2.0 OR Linux-OpenIB */
/*
 * Registers and layouts of the card, and the state of the driver. Most layouts
 * come from include/linux/mlx5/mlx5_ifc.h. The other headers there do not
 * compile for BPF, so this file repeats what the driver needs of them.
 *
 * Copyright (c) 2013-2021, Mellanox Technologies. All rights reserved.
 * Copyright (c) 2021, NVIDIA CORPORATION & AFFILIATES.
 */
#ifndef _BPF_NIC_MLX5_H
#define _BPF_NIC_MLX5_H

#include <linux/stddef.h>

#define HEAP_END	BIT(30)		/* the firmware can take half of it */
#include "driver.h"

#define BIT_ULL(n)		(1ULL << (n))
#define BUILD_BUG_ON(cond)	((void)sizeof(char[1 - 2 * !!(cond)]))
#define DECLARE_FLEX_ARRAY	__DECLARE_FLEX_ARRAY
#define FIELD_GET(mask, val)	(((val) & (mask)) >> __builtin_ctz(mask))

#define cpu_to_be16		bpf_htons
#define cpu_to_be32		bpf_htonl
#define cpu_to_be64		bpf_cpu_to_be64
#define be16_to_cpu		bpf_ntohs
#define be32_to_cpu		bpf_ntohl
#define be64_to_cpu		bpf_be64_to_cpu

#define USEC_PER_MSEC		1000
#define NSEC_PER_MSEC		1000000ULL
#define VLAN_HLEN		4

/* linux-next renames these fields. Use the new names once that is merged. */
#define pci_relaxed_ordered_read	relaxed_ordering_read
#define order_write_after_write		relaxed_ordering_write
#define mkc_order_write_after_write_ro	relaxed_ordering_write

#include "linux/mlx5/mlx5_ifc.h"
#include "linux/mlx5/mlx5_ifc_macros.h"

/* All layouts are in the arena */
#undef MLX5_ADDR_OF
#define MLX5_ADDR_OF(typ, p, fld) \
	((void __arena *)(p) + MLX5_BYTE_OFF(typ, fld))

#define MLX5_CAP_GEN(mdev, cap) \
	MLX5_GET(cmd_hca_cap, (mdev)->caps.gen, cap)
#define MLX5_CAP_GEN_MAX(mdev, cap) \
	MLX5_GET(cmd_hca_cap, (mdev)->caps.gen_max, cap)
#define MLX5_CAP_ETH(mdev, cap) \
	MLX5_GET(per_protocol_networking_offload_caps, (mdev)->caps.eth, cap)
#define MLX5_CAP_FLOWTABLE_NIC_RX(mdev, cap) \
	MLX5_GET(flow_table_nic_cap, (mdev)->caps.flow_table, \
		 flow_table_properties_nic_receive.cap)

#define PCI_VENDOR_ID_MELLANOX		0x15b3
#define MLX5_DEV_ID_CONNECTX6_DX	0x101d
#define MLX5_DEV_ID_VF			0x101e
#define MLX5_DEV_ID_CONNECTX7		0x1021
#define MLX5_DEV_ID_CONNECTX8		0x1023
#define MLX5_DEV_ID_BLUEFIELD3		0xa2dc

/* Registers: struct mlx5_init_seg, at the start of BAR 0 */
#define MLX5_ISEG_CMDIF_REV_FW_SUB	0x0004
#define  MLX5_CMDIF_REV			0xffff0000
#define MLX5_ISEG_CMDQ_ADDR_H		0x0010
#define MLX5_ISEG_CMDQ_ADDR_L_SZ	0x0014
#define  MLX5_NIC_IFC			0x00000700
#define  MLX5_LOG_CMDQ_SIZE		0x000000f0
#define  MLX5_LOG_CMDQ_STRIDE		0x0000000f
#define MLX5_ISEG_CMD_DBELL		0x0018
#define MLX5_ISEG_INITIALIZING		0x01fc
#define  MLX5_INITIALIZING		0x80000000
#define  MLX5_EMBEDDED_CPU		0x00800000
#define MLX5_ISEG_HEALTH_FW_VER		0x0230
#define MLX5_ISEG_HEALTH_RFR		0x0238
#define  MLX5_RFR			0x80000000
#define MLX5_ISEG_HEALTH_SYND		0x023c
#define  MLX5_SYND			0x00ff0000
#define MLX5_ISEG_HEALTH_COUNTER	0x1010

/* Registers in a UAR, which is a page of BAR 0 */
#define MLX5_CQ_DOORBELL		0x020
#define MLX5_EQ_DOORBELL_ARM		0x040
#define MLX5_EQ_DOORBELL		0x048
#define MLX5_BF_OFFSET			0x800
#define MLX5_CI_MASK			0xffffff
#define MLX5_EQN_SHIFT			24

/* Registers of the command ACCESS_REG */
#define MLX5_REG_PMTU			0x5003
#define MLX5_REG_PTYS			0x5004
#define MLX5_REG_PAOS			0x5006
#define MLX5_REG_HOST_ENDIANNESS	0x7004
#define MLX5_HOST_ENDIANNESS_SZ		16

/* Capabilities */
#define MLX5_CAP_GENERAL		0
#define MLX5_CAP_ETHERNET_OFFLOADS	1
#define MLX5_CAP_FLOW_TABLE		7
#define MLX5_LOG_MAX_QP			12
#define MLX5_LOG_MAX_LSO		16

/* Timeouts */
#define MLX5_SW_RESET_MS		2000
#define MLX5_PCI_GONE_MS		2000
#define MLX5_FW_INIT_MS			60000
#define MLX5_VITAL_MS			5000
#define MLX5_CMD_MS			60000
#define MLX5_HEARTBEAT_MS		6000
#define MLX5_RECLAIM_MS			1250
#define MLX5_CMD_POLL_US		5000
#define MLX5_POLLS_PER_HEARTBEAT	100
#define MLX5_HEALTH_POLL_NS		(900 * NSEC_PER_MSEC)

/* Pages */
#define MLX5_ADAPTER_PAGE_SHIFT		12
#define MLX5_ADAPTER_PAGE_SIZE		BIT(MLX5_ADAPTER_PAGE_SHIFT)
#define MLX5_MAX_FW_PAGES		BIT(17)
#define MLX5_FW_CHUNK			(256 * MLX5_ADAPTER_PAGE_SIZE)
#define MLX5_PAGES_CANT_GIVE		0
#define MLX5_PAGES_GIVE			1
#define MLX5_PAGES_TAKE			2

/* The command queue */
#define CMD_IF_REV			5
#define CMD_OWNER_HW			1
#define MLX5_ISSI			1
#define MLX5_LOG_MAX_COMMANDS		5
#define MLX5_CMD_INLINE_SIZE		16
#define MLX5_CMD_DATA_BLOCK_SIZE	512
#define MLX5_CMD_BLOCKS			16
#define MLX5_CMD_MAX_PAGES \
	(MLX5_CMD_BLOCKS * MLX5_CMD_DATA_BLOCK_SIZE / sizeof(__be64))
#define MLX5_CMD_MAX_WARNINGS		64

struct mlx5_cmd_layout {
	u8	type;
	u8	rsvd0[3];
	__be32	inlen;
	__be64	in_ptr;
	u8	in[MLX5_CMD_INLINE_SIZE];
	u8	out[MLX5_CMD_INLINE_SIZE];
	__be64	out_ptr;
	__be32	outlen;
	u8	token;
	u8	sig;
	u8	rsvd1;
	u8	status_own;
};

struct mlx5_cmd_prot_block {
	u8	data[MLX5_CMD_DATA_BLOCK_SIZE];
	u8	rsvd0[48];
	__be64	next;
	__be32	block_num;
	u8	rsvd1;
	u8	token;
	u8	ctrl_sig;
	u8	sig;
	u8	pad[448];	/* blocks are aligned to 1K */
};

/* Event queues */
#define MLX5_LOG_EQ_SIZE		8
#define MLX5_EQ_SIZE			BIT(MLX5_LOG_EQ_SIZE)
#define MLX5_EQ_POLLING_BUDGET		64
#define MLX5_NUM_ASYNC_EQS		2
#define MLX5_EQE_OWNER_INIT_VAL		1
#define EC_FUNCTION_MASK		BIT(31)

struct mlx5_eqe {
	u8	rsvd0;
	u8	type;
	u8	rsvd1[30];
	__be32	function;	/* of a request for pages */
	__be32	num_pages;
	u8	rsvd2[16];
	__be32	cqn;		/* the CQ that has completions */
	u8	rsvd3[3];
	u8	owner;
};

/* Completion queues */
#define MLX5_RX_CQ_MODERATION_USEC	8	/* short, for low latency */
#define MLX5_TX_CQ_MODERATION_USEC	32
#define MLX5_CQ_MODERATION_PKTS		128
#define MLX5_CQ_MODIFY_PERIOD		BIT(0)
#define MLX5_CQ_MODIFY_COUNT		BIT(1)
#define MLX5_CQN_MASK			0xffffff
#define MLX5_CQ_SN_SHIFT		28
#define MLX5_CQ_SN_MASK			3
#define MLX5_CQ_INIT_CMD_SN		(2 << MLX5_CQ_SN_SHIFT)

#define CQE_TUNNELED			BIT(0)
#define CQE_RSS_HTYPE_IP		0x0c
#define CQE_RSS_HTYPE_L4		0xc0
#define CQE_L3_OK			BIT(1)
#define CQE_L4_OK			BIT(2)
#define CQE_L4_HDR_TYPE			0x70
#define CQE_FILLER			0x8000
#define CQE_CONSUMED_STRIDES		0x7fff
#define CQE_OPCODE_SHIFT		4
#define MLX5_CQE_OWNER_MASK		1

#define MLX5_CQE_SYNDROME_LOCAL_QP_OP_ERR	2
#define MLX5_CQE_SYNDROME_LOCAL_PROT_ERR	4
#define MLX5_CQE_SYNDROME_WR_FLUSH_ERR		5

struct mlx5_cqe64 {
	u8	tls_outer_l3_tunneled;
	u8	rsvd0;
	__be16	wqe_id;
	u8	rsvd1[8];
	__be32	rss_hash_result;
	u8	rss_hash_type;
	u8	rsvd2[11];
	u8	hds_ip_ext;
	u8	l4_l3_hdr_type;
	u8	rsvd3[14];
	__be16	filler_consumed_strides;
	__be16	byte_cnt;
	u8	rsvd4[7];
	u8	syndrome;	/* the reason, in a CQE for an error */
	__be32	sop_drop_qpn;
	__be16	wqe_counter;	/* in a striding RQ: the first stride */
	u8	validity_iteration_count;
	u8	op_own;
};

/* Work queues */
#define MLX5_SEND_WQE_DS		16
#define MLX5_LOG_SEND_WQE_BB		6
#define MLX5_SEND_WQE_BB		BIT(MLX5_LOG_SEND_WQE_BB)
#define MLX5_SEND_WQEBB_NUM_DS		(MLX5_SEND_WQE_BB / MLX5_SEND_WQE_DS)
#define MLX5_WQE_CTRL_WQE_INDEX_SHIFT	8
#define MLX5_WQE_CTRL_QPN_SHIFT		8
#define MLX5_WQE_CTRL_CQ_UPDATE		(2 << 2)
#define MLX5_ETH_WQE_L3_CSUM		BIT(6)
#define MLX5_ETH_WQE_L4_CSUM		BIT(7)
#define MLX5_MKEY_INDEX_SHIFT		8

#define MLX5_CAP_INLINE_MODE_L2			0
#define MLX5_CAP_INLINE_MODE_VPORT_CONTEXT	1
#define MLX5_INLINE_MODE_NONE			0
#define MLX5_INLINE_MODE_L2			1
#define MLX5_INLINE_MODE_IP			2
#define MLX5_INLINE_L2_SIZE			(ETH_HLEN + 2 * VLAN_HLEN)
#define MLX5_INLINE_L4_SIZE			128

#define MLX5_LOG_RX_WQE_SIZE			5
#define MLX5_MPWQE_LOG_NUM_STRIDES_BASE		9
#define MLX5_MPWQE_LOG_STRIDE_SZ_BASE		6

struct mlx5_wqe_ctrl_seg {
	__be32	opmod_idx_opcode;
	__be32	qpn_ds;
	__be32	fm_ce_se;
	__be32	general_id;
};

struct mlx5_wqe_eth_seg {
	__be32	swp_offsets;
	u8	cs_flags;
	u8	swp_flags;
	__be16	mss;
	__be32	flow_table_metadata;
	__be16	inline_hdr_sz;
	u8	inline_hdr[2];	/* it goes on in the next segments */
};

struct mlx5_wqe_data_seg {
	__be32	byte_count;
	__be32	lkey;
	__be64	addr;
};

/* A basic block (WQEBB) of the SQ. A WQE can take more than one. */
struct mlx5_tx_wqe {
	struct mlx5_wqe_ctrl_seg ctrl;
	struct mlx5_wqe_eth_seg eth;
	struct mlx5_wqe_data_seg data[2];
};

struct mlx5_rx_wqe {
	u8	rsvd0[2];
	__be16	next_wqe_index;
	u8	rsvd1[12];
	struct mlx5_wqe_data_seg data;
};

/* Doorbell records: counters that the card reads from memory */
struct mlx5_cq_db {
	__be32	set_ci;
	__be32	arm;
} __cacheline;

struct mlx5_wq_db {
	__be32	rcv;
	__be32	snd;
} __cacheline;

struct mlx5_db {
	struct mlx5_cq_db rx_cq;
	struct mlx5_cq_db tx_cq;
	struct mlx5_wq_db rq;
	struct mlx5_wq_db sq;
};

/*
 * A WQE of the RQ is a buffer for many frames. Each frame takes as many strides
 * as it needs:
 *
 *   |<--------------- MLX5_RX_BUF_SIZE --------------->|
 *   | stride | stride | stride | stride | ... | stride |
 *   | frame 0         | frame 1| frame 2  ... | unused |
 */
#define MLX5_LOG_RQ_SIZE	3
#define MLX5_LOG_NUM_STRIDES	10
#define MLX5_LOG_STRIDE_SIZE	8
#define MLX5_RQ_SIZE		BIT(MLX5_LOG_RQ_SIZE)
#define MLX5_NUM_STRIDES	BIT(MLX5_LOG_NUM_STRIDES)
#define MLX5_STRIDE_SIZE	BIT(MLX5_LOG_STRIDE_SIZE)
#define MLX5_RX_BUF_SIZE	(MLX5_NUM_STRIDES * MLX5_STRIDE_SIZE)
#define MLX5_RX_CQ_SIZE		(MLX5_RQ_SIZE * MLX5_NUM_STRIDES)
#define MLX5_CQ_BATCH		64

#define MLX5_LOG_SQ_SIZE	10
#define MLX5_SQ_SIZE		BIT(MLX5_LOG_SQ_SIZE)
#define MLX5_TX_CQ_SIZE		MLX5_SQ_SIZE
#define MLX5_INLINE_OFFSET	offsetof(struct mlx5_tx_wqe, eth.inline_hdr)
#define MLX5_MAX_WQEBBS \
	DIV_ROUND_UP(MLX5_INLINE_OFFSET + BPF_NIC_TX_MAX_HDR + \
		     sizeof(struct mlx5_wqe_data_seg), MLX5_SEND_WQE_BB)

/* The port and the vport */
#define MLX5E_ETH_HARD_MTU		(ETH_HLEN + VLAN_HLEN + ETH_FCS_LEN)
#define MLX5_PORT_UP			1
#define MLX5_PORT_DOWN			2
#define MLX5_PTYS_EN			BIT(2)
#define VPORT_STATE_UP			1
#define MLX5_VPORT_ADMIN_STATE_DOWN	0
#define MLX5_VPORT_ADMIN_STATE_AUTO	2
#define MLX5_NVPRT_LIST_TYPE_UC		0
#define MLX5_NVPRT_LIST_TYPE_MC		1

/* RSS */
#define MLX5_RQT_SIZE			256
#define MLX5_RSS_KEY_SIZE	MLX5_FLD_SZ_BYTES(tirc, rx_hash_toeplitz_key)
#define MLX5_L3_PROT_TYPE_IPV6		1
#define MLX5_L4_PROT_TYPE_UDP		1
#define MLX5_HASH_IP			0x03
#define MLX5_HASH_IP_L4PORTS		0x0f
#define MLX5_HASH_IP_IPSEC_SPI		0x13

/* Steering. Addresses are in the format of ether_addr_to_u64(). */
#define MLX5_MATCH_OUTER_HEADERS	BIT(0)
#define MLX5_ADDR_MULTICAST		0x010000000000
#define MLX5_ADDR_BROADCAST		0xffffffffffff
#define MLX5_MAX_ADDRS			(2 + BPF_NIC_MAX_MC)

/* A table can only forward to a higher level */
#define MLX5_L2_FT_LEVEL		1
#define MLX5_TTC_FT_LEVEL		2
#define MLX5_ANCHOR_FT_LEVEL		3

/* The entries of the L2 table: one for each address, then these two */
#define MLX5_L2_ALLMULTI		MLX5_MAX_ADDRS
#define MLX5_L2_PROMISC			(MLX5_MAX_ADDRS + 1)
#define MLX5_LOG_L2_FT_SIZE		8

/* The entries of the TTC table, the classifier of traffic types */
enum mlx5_traffic_types {
	MLX5_TT_IPV4_TCP,
	MLX5_TT_IPV6_TCP,
	MLX5_TT_IPV4_UDP,
	MLX5_TT_IPV6_UDP,
	MLX5_TT_IPV4_IPSEC_AH,
	MLX5_TT_IPV6_IPSEC_AH,
	MLX5_TT_IPV4_IPSEC_ESP,
	MLX5_TT_IPV6_IPSEC_ESP,
	MLX5_TT_IPV4,
	MLX5_TT_IPV6,
	MLX5_TT_ANY,
	MLX5_NUM_TT,
};

#define MLX5_LOG_TTC_FT_SIZE		4

/* A flow group is a range of entries that have the same mask */
enum {
	MLX5_FG_ADDRS,
	MLX5_FG_ALLMULTI,
	MLX5_FG_PROMISC,
	MLX5_FG_TTC_L4,
	MLX5_FG_TTC_L3,
	MLX5_FG_TTC_ANY,
	MLX5_NUM_FG,
};

/* The value of an entry, or the mask of a group */
struct mlx5_match {
	u16 ethertype;
	u8 ip_version;
	u8 ip_protocol;
	u64 dmac;
};

/* The rest is the state of the driver. Counters of rings are free running. */

/* Something that a command has created in the card */
struct mlx5_obj {
	struct mlx5_obj __arena *prev;
	u32 id;
	u32 table_id;		/* of a flow group */
	u16 destroy_opcode;
	bool exists;
};

/* The input or the output of a command */
struct mlx5_cmd_msg {
	u8 first[MLX5_CMD_INLINE_SIZE];
	u8 rest[MLX5_CMD_BLOCKS][MLX5_CMD_DATA_BLOCK_SIZE];
};

/* An entry of the command queue, and its two mailboxes */
struct mlx5_cmd {
	struct mlx5_cmd_layout __arena *lay;
	struct mlx5_cmd_prot_block __arena *in_blocks;
	struct mlx5_cmd_prot_block __arena *out_blocks;
	u32 index;
	u32 inlen;
	struct mlx5_cmd_msg in;
	struct mlx5_cmd_msg out;
};

struct mlx5_eq {
	struct mlx5_obj obj;
	struct mlx5_eqe __arena *eqes;
	u32 cons_index;
};

struct mlx5_cq {
	struct mlx5_obj obj;
	struct mlx5_cqe64 __arena *cqes;
	struct mlx5_cq_db __arena *db;
	u32 size;
	u32 cons_index;
	u32 prod_index;		/* end of the batch that poll() has found */
	u32 arm_sn;		/* number of events, to arm the CQ with */
};

struct mlx5_rq {
	struct mlx5_obj obj;
	struct mlx5_rx_wqe __arena *wqes;
	struct mlx5_wq_db __arena *db;
	struct rx_buf bufs[MLX5_RQ_SIZE];
	u32 tail;		/* WQEs that were used up */
	u32 consumed_strides[MLX5_RQ_SIZE];
};

struct mlx5_sq {
	struct mlx5_obj obj;
	struct mlx5_tx_wqe __arena *wqes;
	struct mlx5_wq_db __arena *db;
	struct mlx5_tx_wqe __arena *last;	/* NULL after tx_flush() */
	struct tx_buf buf;
	u32 pc;
	u32 frames_sent;
	/* For a WQE that gets a CQE: how many frames were sent up to it */
	u32 frames_at[MLX5_SQ_SIZE];
};

/* What the kernel calls a queue */
struct mlx5_channel {
	/* poll() */
	struct mlx5_eq eq __cacheline;
	struct mlx5_cq rx_cq;
	struct mlx5_cq tx_cq;
	struct mlx5_rq rq;
	u32 frames_done;

	/* xmit() */
	struct mlx5_sq sq __cacheline;
};

struct mlx5_dev {
	bool enabled;		/* from ENABLE_HCA to DISABLE_HCA */
	bool initialized;	/* INIT_HCA has run */
	bool lost;		/* no command can run until the next reset */
	u32 health_counter;
	u64 last_heartbeat;
	u64 next_health_poll;

	/* The driver needs only the start of each */
	struct {
		u32 gen[MLX5_ST_SZ_DW(cmd_hca_cap)];
		u32 gen_max[MLX5_ST_SZ_DW(cmd_hca_cap)];
		u32 eth[MLX5_ST_SZ_DW(cmd_hca_cap)];
		u32 flow_table[MLX5_ST_SZ_DW(cmd_hca_cap)];
	} caps;

	struct mlx5_obj __arena *last_obj;
	struct mlx5_obj __arena *last_probe_obj;
	struct mlx5_obj uar;
	struct mlx5_eq pages_eq;	/* polled, never armed */

	struct mlx5_eq async_eq;	/* from open() to close() */
	struct mlx5_obj pd;
	struct mlx5_obj td;
	struct mlx5_obj mkey;
	struct mlx5_obj tis;
	struct mlx5_obj q_counter;
	u32 out_of_buffer;
	u32 inline_mode;
	u32 min_inline;
	bool queue_error;
	bool up;
	u32 num_channels;
	struct mlx5_channel channels[BPF_NIC_MAX_QUEUES];

	struct mlx5_obj rqt;
	struct mlx5_obj tirs[MLX5_NUM_TT];
	u32 rss_key[MLX5_RSS_KEY_SIZE / sizeof(u32)];

	struct mlx5_obj anchor_ft;
	struct mlx5_obj l2_ft;
	struct mlx5_obj ttc_ft;
	struct mlx5_obj groups[MLX5_NUM_FG];
	u32 num_ttc_rules;
	u64 addrs[MLX5_MAX_ADDRS];	/* by entry of l2_ft, 0 if free */
	u64 new_addrs[MLX5_MAX_ADDRS];
	bool allmulti;
	bool promisc;

	u64 perm_addr;
	u32 max_mtu;
	u32 mtu;
	bool link_changed;

	/* pages_cmd can run while cmd does, see mlx5_cmd_run() */
	struct mlx5_cmd cmd;
	struct mlx5_cmd pages_cmd;
	u32 cmd_failures;
	u8 token;

	u32 func_id;
	u32 fw_pages;
	u32 num_free_pages;
	__be64 free_pages[MLX5_MAX_FW_PAGES];
};

/*
 * For ops that sleep. Global functions are verified once. The loops make many
 * trips. With may_goto they could be cancelled in a slow op. A loop with
 * bpf_for() gets no may_goto.
 */
__weak __noinline void arena_memset(void __arena *dst, u8 val, u32 len)
{
	u8 __arena *to = dst;
	u32 i;

	bpf_for(i, 0, len)
		to[i] = val;
}

__weak __noinline void arena_memcpy(void __arena *dst, const void __arena *src,
				    u32 len)
{
	const u8 __arena *from = src;
	u8 __arena *to = dst;
	u32 i;

	bpf_for(i, 0, len)
		to[i] = from[i];
}

static inline void arena_random(u32 __arena *dst, u32 len)
{
	for (u32 i = 0; i < len / sizeof(*dst); i++)
		dst[i] = bpf_get_prandom_u32();
}

#endif /* _BPF_NIC_MLX5_H */
