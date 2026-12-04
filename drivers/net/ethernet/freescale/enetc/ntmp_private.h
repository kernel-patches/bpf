/* SPDX-License-Identifier: (GPL-2.0+ OR BSD-3-Clause) */
/*
 * NTMP table request and response data buffer formats
 * Copyright 2025-2026 NXP
 */

#ifndef __NTMP_PRIVATE_H
#define __NTMP_PRIVATE_H

#include <linux/bitfield.h>
#include <linux/fsl/ntmp.h>

#define NTMP_EID_REQ_LEN	8
#define NTMP_STATUS_RESP_LEN	4
#define NETC_CBDR_BD_NUM	256
#define NETC_CBDRCIR_INDEX	GENMASK(9, 0)
#define NETC_CBDRCIR_SBE	BIT(31)
#define NETC_CBDR_CLEAN_WORK	16

union netc_cbd {
	struct {
		__le64 addr;
		__le32 len;
#define NTMP_RESP_LEN		GENMASK(19, 0)
#define NTMP_REQ_LEN		GENMASK(31, 20)
#define NTMP_LEN(req, resp)	(FIELD_PREP(NTMP_REQ_LEN, (req)) | \
				((resp) & NTMP_RESP_LEN))
		u8 cmd;
#define NTMP_CMD_DELETE		BIT(0)
#define NTMP_CMD_UPDATE		BIT(1)
#define NTMP_CMD_QUERY		BIT(2)
#define NTMP_CMD_ADD		BIT(3)
#define NTMP_CMD_QU		(NTMP_CMD_QUERY | NTMP_CMD_UPDATE)
#define NTMP_CMD_AQ		(NTMP_CMD_ADD | NTMP_CMD_QUERY)
		u8 access_method;
#define NTMP_ACCESS_METHOD	GENMASK(7, 4)
#define NTMP_AM_ENTRY_ID	0
#define NTMP_AM_EXACT_KEY	1
#define NTMP_AM_SEARCH		2
#define NTMP_AM_TERNARY_KEY	3
		u8 table_id;
		u8 ver_cci_rr;
#define NTMP_HDR_VERSION	GENMASK(5, 0)
#define NTMP_HDR_VER2		2
#define NTMP_CCI		BIT(6)
#define NTMP_RR			BIT(7)
		__le32 resv[3];
		__le32 npf;
#define NTMP_NPF		BIT(15)
	} req_hdr;	/* NTMP Request Message Header Format */

	struct {
		__le32 resv0[3];
		__le16 num_matched;
		__le16 error_rr;
#define NTMP_RESP_ERROR		GENMASK(11, 0)
#define NTMP_RESP_RR		BIT(15)
		__le32 resv1[4];
	} resp_hdr; /* NTMP Response Message Header Format */
};

struct ntmp_cmn_req_data {
	__le16 update_act;
	u8 dbg_opt;
	u8 tblv_qact;
#define NTMP_QUERY_ACT		GENMASK(3, 0)
#define NTMP_TBL_VER		GENMASK(7, 4)
#define NTMP_TBLV_QACT(v, a)	(FIELD_PREP(NTMP_TBL_VER, (v)) | \
				 ((a) & NTMP_QUERY_ACT))
};

struct ntmp_cmn_resp_query {
	__le32 entry_id;
};

/* Generic structure for request data by entry ID  */
struct ntmp_req_by_eid {
	struct ntmp_cmn_req_data crd;
	__le32 entry_id;
};

/**
 * struct ntmp_tbl_ops - Generic per-table buffer pack/unpack operations
 * @req_ua_len: The request data buffer length of add or update operation
 * @resp_query_len: The response data buffer length of query operation
 * @pack: Pack a logical *_entry_data into the hardware request data buffer.
 *     Used by the add or update operation. access_method selects how the
 *     entry is accessed. Besides entry_id, some tables also support other
 *     access methods such as Exact key or Ternary key, and the format of
 *     the ACCESS_KEY field in the request data differs per method. It has
 *     no effect for tables that only support entry_id access.
 * @unpack: Unpack the hardware response data buffer into a logical
 *     *_entry_data. Used by the query operation. Note that some tables have
 *     entry IDs assigned by the hardware, the "Add followed by a Query"
 *     command is usually used to get the hardware-generated entry ID. So
 *     only_eid means only unpacking the entry_id responded by the hardware.
 *     It has no effect for tables whose entry IDs are assigned by software.
 *
 * This is a generic structure that most NTMP tables can reuse. The buffer
 * layout of a table may differ between hardware versions, so each table
 * provides one instance of these operations per supported version. @pack
 * and @unpack take void pointers because the generic NTMP helpers are
 * table-agnostic; type safety is enforced by each table's own wrappers,
 * which cast to the concrete *_entry_data and *_req_add / *_req_ua /
 * *_resp_query types.
 */
struct ntmp_tbl_ops {
	u32 req_ua_len;
	u32 resp_query_len;
	void (*pack)(const void *entry, void *buf, int access_method);
	void (*unpack)(const void *buf, void *entry, bool only_eid);
};

struct maft_keye_data {
	u8 mac_addr[ETH_ALEN];
	__le16 resv;
};

struct maft_cfge_data {
	__le16 si_bitmap;
	__le16 resv;
};

/* MAC Address Filter Table Request Data Buffer Format of Add action */
struct maft_req_add {
	struct ntmp_req_by_eid rbe;
	struct maft_keye_data keye;
	struct maft_cfge_data cfge;
};

/* MAC Address Filter Table Response Data Buffer Format of Query action */
struct maft_resp_query {
	__le32 entry_id;
	struct maft_keye_data keye;
	struct maft_cfge_data cfge;
};

/* RSS Table Request Data Buffer Format of Update action */
struct rsst_req_update {
	struct ntmp_req_by_eid rbe;
	u8 groups[];
};

/* Ingress Port Filter Table Key Element Data */
struct ipft_keye_data {
	__le16 precedence;
	__le16 resv0[3];
	__le16 frm_attr_flags;
	__le16 frm_attr_flags_mask;
	__le16 dscp;
	__le16 src_port; /* This field is reserved for ENETC */
	__be16 outer_vlan_tci;
	__be16 outer_vlan_tci_mask;
	u8 dmac[ETH_ALEN];
	u8 dmac_mask[ETH_ALEN];
	u8 smac[ETH_ALEN];
	u8 smac_mask[ETH_ALEN];
	__be16 inner_vlan_tci;
	__be16 inner_vlan_tci_mask;
	__be16 ethertype;
	__be16 ethertype_mask;
	u8 ip_protocol;
	u8 ip_protocol_mask;
	__le16 resv1[7];
	__be32 ip_src[4];
	__le32 resv2[2];
	__be32 ip_src_mask[4];
	__be16 l4_src_port;
	__be16 l4_src_port_mask;
	__le32 resv3;
	__be32 ip_dst[4];
	__le32 resv4[2];
	__be32 ip_dst_mask[4];
	__be16 l4_dst_port;
	__be16 l4_dst_port_mask;
	__le32 resv5;
	struct ipft_pld_byte byte[IPFT_MAX_PLD_LEN];
};

/* Ingress Port Filter Table Configuration Element Data */
struct ipft_cfge_data {
	__le32 cfg;
	__le32 flta_tgt;
};

/* Ingress Port Filter Table Response Data Buffer Format of Query action */
struct ipft_resp_query {
	__le32 status;
	__le32 entry_id;
	struct ipft_keye_data keye;
	__le64 match_count; /* STSE_DATA */
	struct ipft_cfge_data cfge;
} __packed;

struct ipft_ak_eid {
	__le32 entry_id;
	__le32 resv[52];
};

union ipft_access_key {
	struct ipft_ak_eid eid;
	struct ipft_keye_data keye;
};

/* Ingress Port Filter Table Request Data Buffer Format of Update and
 * Add actions
 */
struct ipft_req_ua {
	struct ntmp_cmn_req_data crd;
	union ipft_access_key ak;
	struct ipft_cfge_data cfge;
};

/* Ingress Port Filter Table Request Data Buffer Format of Query and
 * Delete actions
 */
struct ipft_req_qd {
	struct ntmp_req_by_eid rbe;
	__le32 resv[52];
};

/* FDB Table Key Element Data */
struct fdbt_keye_data {
	u8 mac_addr[ETH_ALEN]; /* big-endian */
	__le16 resv0;
	__le16 fid;
	__le16 resv1;
};

/* FDB Table Configuration Element Data */
struct fdbt_cfge_data {
	__le32 port_bitmap;
	__le32 cfg;
	__le32 et_eid;
};

/* Access Key Format of FDB Table */
struct fdbt_ak_eid {
	__le32 entry_id;
	__le32 resv[7];
};

struct fdbt_ak_exact {
	struct fdbt_keye_data keye;
	__le32 resv[5];
};

struct fdbt_ak_search {
	__le32 resume_eid;
	struct fdbt_keye_data keye;
	struct fdbt_cfge_data cfge;
	u8 acte;
	u8 keye_mc;
#define FDBT_KEYE_MAC		GENMASK(1, 0)
	u8 cfge_mc;
#define FDBT_CFGE_MC		GENMASK(2, 0)
#define FDBT_CFGE_MC_ANY	0
#define FDBT_CFGE_MC_DYNAMIC	1
#define FDBT_CFGE_MC_PORT_BITMAP	2
#define FDBT_CFGE_MC_DYNAMIC_AND_PORT_BITMAP	3
	u8 acte_mc;
#define FDBT_ACTE_MC		BIT(0)
};

union fdbt_access_key {
	struct fdbt_ak_eid eid;
	struct fdbt_ak_exact exact;
	struct fdbt_ak_search search;
};

/* FDB Table Request Data Buffer Format of Update and Add actions */
struct fdbt_req_ua {
	struct ntmp_cmn_req_data crd;
	union fdbt_access_key ak;
	struct fdbt_cfge_data cfge;
};

/* FDB Table Request Data Buffer Format of Query and Delete actions */
struct fdbt_req_qd {
	struct ntmp_cmn_req_data crd;
	union fdbt_access_key ak;
};

/* FDB Table Response Data Buffer Format of Query action */
struct fdbt_resp_query {
	__le32 status;
	__le32 entry_id;
	struct fdbt_keye_data keye;
	struct fdbt_cfge_data cfge;
	u8 acte;
	u8 resv[3];
};

/* VLAN Filter Table Configuration Element Data */
struct vft_cfge_data {
	__le32 bitmap_stg;
	__le16 fid;
	__le16 cfg;
	__le32 eta_port_bitmap;
	__le32 et_eid;
};

/* Access Key Format of VLAN Filter Table */
struct vft_ak_exact {
	__le16 vid; /* bit0~11: VLAN ID, other bits are reserved */
	__le16 resv;
};

union vft_access_key {
	__le32 entry_id; /* entry_id match */
	struct vft_ak_exact exact;
	__le32 resume_entry_id; /* search */
};

/* VLAN Filter Table Request Data Buffer Format of Update and Add actions */
struct vft_req_ua {
	struct ntmp_cmn_req_data crd;
	union vft_access_key ak;
	struct vft_cfge_data cfge;
};

/* VLAN Filter Table Request Data Buffer Format of Query and Delete actions */
struct vft_req_qd {
	struct ntmp_cmn_req_data crd;
	union vft_access_key ak;
};

struct vft_resp_query {
	__le32 status;
	__le32 entry_id;
	__le16 vid; /* KEYE_DATA */
	__le16 resv;
	struct vft_cfge_data cfge;
};

/* Egress Treatment Table Configuration Element Data */
struct ett_cfge_data {
	__le16 efm_cfg;
	__le16 efm_data_len;
	__le32 efm_eid;
	__le32 ec_eid;
	__le32 esqa_tgt_eid;
};

/* Egress Treatment Table Request Data Buffer Format of Update and Add
 * actions
 */
struct ett_req_ua {
	struct ntmp_req_by_eid rbe;
	struct ett_cfge_data cfge;
};

/* Buffer Pool Table Statistics Element Data */
struct bpt_bpse_data {
	__le32 amount_used;
	__le32 amount_used_hwm;
	u8 bpd_fc_state;
} __packed;

/* Buffer Pool Table Configuration Element Data */
struct bpt_cfge_data {
	u8 fccfg_sbpen;
	u8 pfc_vector;
	__le16 max_thresh;
	__le16 fc_on_thresh;
	__le16 fc_off_thresh;
	__le16 sbp_thresh;
	__le16 resv;
	__le32 sbp_eid;
	__le32 fc_ports;
};

/* Buffer Pool Table Request Data Buffer Format of Update action */
struct bpt_req_update {
	struct ntmp_req_by_eid rbe;
	struct bpt_cfge_data cfge;
};

#endif
