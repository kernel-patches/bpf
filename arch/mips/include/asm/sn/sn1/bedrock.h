/* SPDX-License-Identifier: GPL-2.0 */
/*
 * SN1 (Bedrock) hub registers.
 *
 * Copyright (C) 2026 Imre Kaloz <kaloz@kernel.org>
 */
#ifndef _ASM_SN_SN1_BEDROCK_H
#define _ASM_SN_SN1_BEDROCK_H

/*
 * LB_REV_ID, at the base of the LB block and so at Hub's NI_STATUS_REV_ID
 * offset, holds the node id in bits 39:32.
 */
#define BEDR_LRI_NODEID_SHFT	32
#define BEDR_LRI_NODEID_MASK	0xff

/*
 * Bits 47:46 give the system size: 0, 1 or 2 is log2 of the nodes per
 * region, and 2 is N mode.
 */
#define BEDR_LRI_SYSTEM_SIZE(id)	(((id) >> 46) & 0x3)
#define BEDR_LRI_SYSTEM_SIZE_NMODE	2

#endif /* _ASM_SN_SN1_BEDROCK_H */
