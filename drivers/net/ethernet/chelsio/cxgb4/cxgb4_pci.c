// SPDX-License-Identifier: GPL-2.0-only
/*
 * This file is part of the Chelsio T4/T5/T6/T7 Ethernet driver for Linux.
 *
 * Copyright (C) 2026 Chelsio Communications.  All rights reserved.
 *
 */

#include <linux/crash_dump.h>

#include "cxgb4.h"
#include "t4_regs.h"

#include "cxgb4_pci.h"

#define SEGMENT_SIZE 128

int cxgb4_pci_resource_init(struct adapter *adap)
{
	struct pci_dev *pdev = adap->pdev;
	int ret;

	ret = pci_request_regions(pdev, KBUILD_MODNAME);
	if (ret) {
		/* Just info, some other driver may have claimed the device. */
		dev_info(adap->pdev_dev, "cannot obtain PCI resources\n");
		return ret;
	}

	ret = pci_enable_device(pdev);
	if (ret) {
		dev_err(adap->pdev_dev, "cannot enable PCI device\n");
		goto out_release_regions;
	}
	adap->flags |= CXGB4_DEV_ENABLED;

	adap->regs = pci_ioremap_bar(pdev, 0);
	if (!adap->regs) {
		dev_err(adap->pdev_dev, "cannot map device registers\n");
		ret = -ENOMEM;
		goto out_disable_device;
	}

	adap->sge.tx_db_addr = adap->regs + MYPF_REG(SGE_PF_KDOORBELL_A);
	adap->sge.rx_db_addr = adap->regs + MYPF_REG(SGE_PF_GTS_A);

	adap->name = pci_name(pdev);
	adap->primary_pf = CXGB4_UNIFIED_PF;
	return 0;

out_disable_device:
	pci_disable_device(pdev);

out_release_regions:
	pci_release_regions(pdev);
	return ret;
}

void cxgb4_pci_resource_free(struct adapter *adap)
{
	struct pci_dev *pdev = adap->pdev;

	iounmap(adap->regs);
	if ((adap->flags & CXGB4_DEV_ENABLED))
		pci_disable_device(pdev);
	pci_release_regions(pdev);
}

int cxgb4_pci_chip_init(struct adapter *adap)
{
	struct pci_dev *pdev = adap->pdev;
	u16 device_id;
	u32 whoami;
	u8 func;
	int ret;

	/*
	 * Note that we use the PL_WHOAMI register to figure out to which PF
	 * we're actually attached rather than PCI_FUNC(pdev->devfn).  We do
	 * this because we could be operating within a Virtual Machine where,
	 * say, PF4 has been inserted via some form of "PCI Pass Through"
	 * resulting in the VM PCI Device having a completely different PCI
	 * Function Number, say, PF0.  However, there are many communications
	 * with the firmware (and the hardware) where we need to use the
	 * actual Physical Function Number and we can get this from the
	 * PL_WHOAMI register ...
	 */
	whoami = t4_read_reg(adap, PL_WHOAMI_A);
	pci_read_config_word(pdev, PCI_DEVICE_ID, &device_id);
	ret = t4_get_chip_type(adap, CHELSIO_PCI_ID_VER(device_id));
	if (ret < 0)
		return ret;

	adap->params.chip = ret;
	func = CHELSIO_CHIP_VERSION(adap->params.chip) <= CHELSIO_T5 ?
		       SOURCEPF_G(whoami) :
		       T6_SOURCEPF_G(whoami);

	adap->mbox = func;
	adap->pf = func;

	ret = cxgb4_mbox_log_init(adap);
	if (ret < 0)
		return ret;

	/*
	 * If we're not the MASTER Physical Function, there's not much more
	 * we need to do.
	 */
	if (!cxgb4_is_primary_pf(adap)) {
		/* We must be a PCIe SR-IOV Virtual Function.  We won't be
		 * doing any DMA, but we will be offering VF Management
		 * services ...
		 */
		pci_disable_device(pdev);
		adap->flags &= ~CXGB4_DEV_ENABLED;
		pci_save_state(pdev); /* to restore SR-IOV later */
		return 0;
	}

	ret = dma_set_mask_and_coherent(adap->pdev_dev, DMA_BIT_MASK(64));
	if (ret) {
		dev_err(adap->pdev_dev, "no usable DMA configuration\n");
		goto out_free_mbox_log;
	}

	pci_set_master(pdev);
	pci_save_state(pdev);

	if (!is_t4(adap->params.chip)) {
		unsigned int qpp, num_seg;

		qpp = 1 << t4_sge_get_qpp(adap,
					  SGE_EGRESS_QUEUES_PER_PAGE_PF_A);
		num_seg = PAGE_SIZE / SEGMENT_SIZE;

		/* Each segment size is 128B. Write coalescing is enabled only
		 * when SGE_EGRESS_QUEUES_PER_PAGE_PF reg value for the
		 * queue is less no of segments that can be accommodated in
		 * a page size.
		 */
		if (qpp > num_seg) {
			dev_err(adap->pdev_dev,
				"Incorrect number of egress queues per page\n");
			ret = -EINVAL;
			goto out_free_mbox_log;
		}

		adap->bar2 = ioremap_wc(pci_resource_start(pdev, 2),
					pci_resource_len(pdev, 2));
		if (!adap->bar2) {
			dev_err(adap->pdev_dev,
				"cannot map device bar2 region\n");
			ret = -ENOMEM;
			goto out_free_mbox_log;
		}
	}

       /* check for PCI Express bandwidth capabiltites */
	pcie_print_link_status(pdev);

	/* PCIe EEH recovery on powerpc platforms needs fundamental reset */
	pdev->needs_freset = 1;

	return 0;

out_free_mbox_log:
	kfree(adap->mbox_log);
	return ret;
}

void cxgb4_pci_chip_free(struct adapter *adap)
{
	if (!is_t4(adap->params.chip)) {
		if (adap->bar2)
			iounmap(adap->bar2);
	}

	kfree(adap->mbox_log);
}

void cxgb4_pci_setup_memwin(struct adapter *adap)
{
	u32 nic_win_base = t4_get_util_window(adap);

	t4_setup_memwin(adap, nic_win_base, MEMWIN_NIC);
}

void cxgb4_pci_setup_memwin_rdma(struct adapter *adap)
{
	unsigned int sz_kb;
	u32 start;

	if (!adap->vres.ocq.size)
		return;

	start = t4_read_pcie_cfg4(adap, PCI_BASE_ADDRESS_2);
	start &= PCI_BASE_ADDRESS_MEM_MASK;
	start += OCQ_WIN_OFFSET(adap->pdev, &adap->vres);
	sz_kb = roundup_pow_of_two(adap->vres.ocq.size) >> WINDOW_SHIFT_X;

	/*
	 * Set up RDMA memory window for accessing adapter memory
	 * ranges.  (Read back MA register to ensure that changes
	 * propagate before we attempt to use the new values.)
	 */
	t4_write_reg(adap, t4_pcie_mem_access_base_win_reg(adap, MEMWIN_RDMA),
		     start | BIR_V(1) | WINDOW_V(ilog2(sz_kb)));
	t4_pcie_mem_access_offset_write(adap, adap->vres.ocq.start, MEMWIN_RDMA,
					0);
}

int cxgb4_pci_fw_init(struct adapter *adap, enum dev_state *state)
{
	int ret;

	/* Contact FW, advertising Master capability */
	ret = t4_fw_hello(adap, adap->mbox, adap->mbox,
			  is_kdump_kernel() ? MASTER_MUST : MASTER_MAY, state);
	if (ret < 0) {
		dev_err(adap->pdev_dev, "could not connect to FW, error %d\n",
			ret);
		return ret;
	}

	return ret;
}

bool cxgb4_pci_msix_enabled(struct adapter *adap)
{
	if (!pci_dev_msi_enabled(adap->pdev))
		return false;

	return adap->pdev->msix_enabled;
}

bool cxgb4_pci_msi_enabled(struct adapter *adap)
{
	if (!pci_dev_msi_enabled(adap->pdev))
		return false;

	return adap->pdev->msi_enabled;
}

#ifdef CONFIG_PCI_IOV
static int cxgb4_pci_sriov_configure(struct pci_dev *pdev, int num_vfs)
{
	if (pci_is_bridge(pdev))
		return -EOPNOTSUPP;

	return cxgb4_iov_configure(pdev, num_vfs);
}
#endif

static int cxgb4_pci_init_one(struct pci_dev *pdev,
			      const struct pci_device_id *ent)
{
	struct adapter *adap;
	int ret;

	if (pci_is_bridge(pdev))
		return 0;

	adap = devm_kzalloc(&pdev->dev, sizeof(struct adapter), GFP_KERNEL);
	if (!adap)
		return -ENOMEM;

	pci_set_drvdata(pdev, adap);

	adap->pdev = pdev;
	adap->pdev_dev = &pdev->dev;

	ret = cxgb4_adap_probe(adap);
	if (ret < 0)
		goto out_err;

	return 0;

out_err:
	pci_set_drvdata(pdev, NULL);
	return ret;
}

static void cxgb4_pci_remove_one(struct pci_dev *pdev)
{
	if (pci_is_bridge(pdev))
		return;

	cxgb4_adap_remove(pci_get_drvdata(pdev));
	pci_set_drvdata(pdev, NULL);
}

static void cxgb4_pci_shutdown_one(struct pci_dev *pdev)
{
	if (pci_is_bridge(pdev))
		return;

	cxgb4_adap_shutdown(pci_get_drvdata(pdev));
}

#define CH_PCI_DEVICE_ID_TABLE_DEFINE_BEGIN \
static const struct pci_device_id cxgb4_pci_tbl[] = {
#define CH_PCI_DEVICE_ID_FUNCTION CXGB4_UNIFIED_PF
#define CH_PCI_DEVICE_ID_FUNCTION2 0x0
#define CH_PCI_DEVICE_ID_T7

#define CH_PCI_ID_TABLE_ENTRY(devid) \
	{ PCI_VDEVICE(CHELSIO, (devid)), CXGB4_UNIFIED_PF }

#define CH_PCI_DEVICE_ID_TABLE_DEFINE_END \
	{ 0, } \
}

#include "t4_pci_id_tbl.h"

static const struct pci_error_handlers cxgb4_pci_eeh = {
	.error_detected = cxgb4_pci_eeh_err_detected,
	.slot_reset = cxgb4_pci_eeh_slot_reset,
	.resume = cxgb4_pci_eeh_resume,
	.reset_prepare = cxgb4_pci_eeh_reset_prepare,
	.reset_done = cxgb4_pci_eeh_reset_done,
};

static struct pci_driver cxgb4_pci_driver = {
	.name = KBUILD_MODNAME,
	.id_table = cxgb4_pci_tbl,
	.probe = cxgb4_pci_init_one,
	.remove = cxgb4_pci_remove_one,
	.shutdown = cxgb4_pci_shutdown_one,
#ifdef CONFIG_PCI_IOV
	.sriov_configure = cxgb4_pci_sriov_configure,
#endif
	.err_handler = &cxgb4_pci_eeh,
};

int cxgb4_pci_driver_register(void)
{
	return pci_register_driver(&cxgb4_pci_driver);
}

void cxgb4_pci_driver_unregister(void)
{
	pci_unregister_driver(&cxgb4_pci_driver);
}

MODULE_DEVICE_TABLE(pci, cxgb4_pci_tbl);
