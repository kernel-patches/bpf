/* SPDX-License-Identifier: GPL-2.0 */
/* Internal to the kernel side of bpf_nic. Drivers in BPF include ops.h. */
#ifndef _BPF_NIC_H
#define _BPF_NIC_H

#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/dma-mapping.h>
#include <linux/pci.h>
#include <linux/xarray.h>

#include "ops.h"

/*
 * A PCI function with a driver attached, netdev_priv(). Lock order: the device
 * lock, RTNL, the instance lock of the netdev.
 */
struct bpf_nic {
	struct pci_dev *pdev;

	/* For the ops that can sleep. One of them runs at a time */
	struct dma_iova_state iova;
	void *arena;			/* NAPI reads this and @dma_pages */
	struct xarray dma_pages;
};

/* dma.c */
int bpf_nic_check_isolation(struct pci_dev *pdev);
long bpf_nic_arena_offset(struct bpf_prog_aux *aux, void *mem, u32 len);
struct page *bpf_nic_dma_page(struct bpf_nic *nic, void *mem);
void bpf_nic_dma_unmap_all(struct bpf_nic *nic);

#endif /* _BPF_NIC_H */
