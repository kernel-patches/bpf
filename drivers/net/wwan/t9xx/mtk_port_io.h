/* SPDX-License-Identifier: GPL-2.0-only
 *
 * Copyright (c) 2022, MediaTek Inc.
 */

#ifndef __MTK_PORT_IO_H__
#define __MTK_PORT_IO_H__

#include <linux/skbuff.h>

#include "mtk_port.h"

extern struct mutex mtk_port_mngr_grp_mtx;

struct mtk_port_ops {
	int (*init)(struct mtk_port *port);
	void (*exit)(struct mtk_port *port);
	void (*enable)(struct mtk_port *port);
	void (*disable)(struct mtk_port *port);
	/* recv and tx_complete may sleep, but also run from HIF teardown with
	 * trans->submit_lock held: they must not take a lock that is ever held
	 * across a call into the HIF.
	 */
	int (*recv)(struct mtk_port *port, struct sk_buff *skb);
	void (*tx_complete)(struct mtk_port *port);
};

const struct mtk_port_ops *mtk_port_get_ops(enum mtk_port_type type);

struct mtk_port *mtk_port_internal_open(struct mtk_md_dev *mdev, char *name, int flag);
int mtk_port_internal_close(struct mtk_port *port);
int mtk_port_internal_write(struct mtk_port *port, struct sk_buff *skb);
void mtk_port_internal_recv_register(struct mtk_port *port,
				     int (*cb)(void *priv, struct sk_buff *skb),
				     void *arg);

#endif /* __MTK_PORT_IO_H__ */
