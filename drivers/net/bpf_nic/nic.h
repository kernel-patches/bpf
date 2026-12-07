/* SPDX-License-Identifier: GPL-2.0 */
/* Internal to the kernel side of bpf_nic. Drivers in BPF include ops.h. */
#ifndef _BPF_NIC_H
#define _BPF_NIC_H

#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/dma-mapping.h>
#include <linux/etherdevice.h>
#include <linux/pci.h>
#include <linux/xarray.h>

#include "ops.h"

/*
 * A received frame that poll() has reported. The kernel drops it if it has
 * neither @skb nor @page.
 */
struct bpf_nic_frame {
	struct sk_buff *skb;		/* the copy, if it was copied */
	struct page *page;		/* the first page, if it is lent */
	void *data;
	u32 len;
	u32 hash;
	u32 flags;
};

/* A pair of rx and tx queues */
struct bpf_nic_queue {
	struct napi_struct napi;
	struct bpf_nic *nic;
	u32 index;
	u32 busy_rounds;
	u32 rx_headlen;			/* headers of the last lent frame */
	u32 rx_pages;			/* that bpf_nic_rx_busy() can check */

	/* What the current poll() has reported */
	u32 rx_count;
	u32 tx_done;
	struct bpf_nic_frame rx_frames[NAPI_POLL_WEIGHT];

	/* Frames in flight, under the lock of the tx queue */
	u32 tx_head ____cacheline_aligned;
	u32 tx_tail;
	u32 tx_bytes;
	struct sk_buff *tx_skbs[BPF_NIC_TX_FRAMES];
};

/*
 * A PCI function with a driver attached, netdev_priv(). Lock order: the device
 * lock, RTNL, the instance lock of the netdev.
 */
struct bpf_nic {
	struct net_device *dev;
	struct pci_dev *pdev;
	void __iomem *regs;

	/* Under the device lock. @ops changes while the driver is halted */
	const struct bpf_nic_ops *ops;
	const struct bpf_link *link;
	bool probed;
	bool suspended;			/* a reset does not start the driver */
	unsigned long restarted;	/* jiffies of the last restart */
	unsigned long pause;		/* shortest time to the next one */

	/* The device needs a reset. Any context can set this */
	bool failed;
	struct delayed_work work;

	/* Under the instance lock */
	bool opened;
	u32 speed;
	struct bpf_nic_config config;

	/* For the ops that can sleep. One of them runs at a time */
	unsigned long deadline;
	struct dma_iova_state iova;
	void *arena;			/* NAPI reads this and @dma_pages */
	struct xarray dma_pages;

	u32 nr_queues;
	struct bpf_nic_queue queues[];
};

/* pci.c */
extern struct pci_driver bpf_nic_pci_driver;
int bpf_nic_attach(struct pci_dev *pdev, const struct bpf_nic_ops *ops,
		   const struct bpf_link *link);
int bpf_nic_replace(struct bpf_nic *nic, const struct bpf_nic_ops *ops);
void bpf_nic_detach(struct bpf_nic *nic);

/* dma.c */
int bpf_nic_check_isolation(struct pci_dev *pdev);
long bpf_nic_arena_offset(struct bpf_prog_aux *aux, void *mem, u32 len);
struct page *bpf_nic_dma_page(struct bpf_nic *nic, void *mem);
void bpf_nic_dma_unmap_all(struct bpf_nic *nic);

/* netdev.c */
struct bpf_nic *bpf_nic_alloc(struct pci_dev *pdev, u32 max_queues);
int bpf_nic_result(struct bpf_nic *nic, const char *op, int ret);
void bpf_nic_start(struct bpf_nic *nic);
void bpf_nic_service(struct bpf_nic *nic);
void bpf_nic_halt(struct bpf_nic *nic);

/* txrx.c */
netdev_features_t bpf_nic_features_check(struct sk_buff *skb,
					 struct net_device *dev,
					 netdev_features_t features);
netdev_tx_t bpf_nic_xmit(struct sk_buff *skb, struct net_device *dev);
int bpf_nic_napi_poll(struct napi_struct *napi, int budget);
void bpf_nic_tx_purge(struct bpf_nic_queue *q);

#endif /* _BPF_NIC_H */
