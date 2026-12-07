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
#define MLX5_EQ_DOORBELL_ARM		0x040
#define MLX5_EQ_DOORBELL		0x048
#define MLX5_CI_MASK			0xffffff
#define MLX5_EQN_SHIFT			24

/* Registers of the command ACCESS_REG */
#define MLX5_REG_HOST_ENDIANNESS	0x7004
#define MLX5_HOST_ENDIANNESS_SZ		16

/* Capabilities */
#define MLX5_CAP_GENERAL		0
#define MLX5_CAP_ETHERNET_OFFLOADS	1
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

/* The rest is the state of the driver. Counters of rings are free running. */

/* Something that a command has created in the card */
struct mlx5_obj {
	struct mlx5_obj __arena *prev;
	u32 id;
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
	} caps;

	struct mlx5_obj __arena *last_obj;
	struct mlx5_obj uar;
	struct mlx5_eq pages_eq;	/* polled, never armed */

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
