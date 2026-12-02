// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (c) 2022, MediaTek Inc.
 */

#include <linux/acpi.h>
#include <linux/bitfield.h>
#include <linux/delay.h>
#include <linux/device.h>
#include <linux/dma-mapping.h>
#include <linux/iopoll.h>
#include <linux/kernel.h>
#include <linux/kexec.h>
#include <linux/module.h>
#include <linux/pci.h>

#include "../mtk_dev.h"
#include "../mtk_fsm.h"
#include "mtk_trans_ctrl.h"
#include "mtk_pci.h"
#include "mtk_pci_reg.h"

#define MTK_MHCCIF_RC_BASE_ADDR		0x1000A000

#define MTK_PLDR_READY_POLL_MS		20
#define MTK_PLDR_READY_POLLS		50
#define MTK_MHCCIF_RESET_POLLS		150
/* T900 bit layout, not T7xx's: MISC_CTRL bit 6 forces the MAC active, and
 * RESOURCE_STATUS bits 1-6 all read 1 once the device is held active.
 */
#define MTK_FORCE_MAC_ACTIVE		BIT(6)
#define MTK_DIS_LOWPWR_L1		BIT(1)
#define MTK_RESOURCE_ACTIVE_MASK	0x7E
#define MTK_RESOURCE_POLL_US		10
#define MTK_RESOURCE_TIMEOUT_US		10000
/* BAR0/1: end of the highest MAC register; BAR2/3: the ATR window */
#define MTK_BAR_0_1_MIN_LEN		(REG_IMASK_HOST_MSIX_GRP0_0 + 4)
#define MTK_BAR_2_3_MIN_LEN		ATR_PCIE_REG_SIZE

static const int mtk_pci_irq_tbl[MTK_IRQ_SRC_MAX] = {
	[MTK_IRQ_SRC_MHCCIF] = 28,
	[MTK_IRQ_SRC_CLDMA0] = 27,
	[MTK_IRQ_SRC_CLDMA1] = 26,
};

#define MTK_PCI_TRANSPARENT_ATR_SIZE	(0x3F)
#define MTK_PCI_MINIMUM_ATR_SIZE	(0x1000)
#define ATR_SIZE_LO32_MASK		GENMASK_ULL(31, 0)
#define ATR_SIZE_HI32_MASK		GENMASK_ULL(63, 32)
#define ATR_SIZE_BIAS_FROM_LO32		2
#define ATR_ADDR_ALIGN_MASK		0xFFFFF000
#define ATR_EN				BIT(0)
#define ATR_PARAM_OFFSET		16

struct mtk_mhccif_cb {
	struct list_head entry;
	void (*evt_cb)(u32 status, void *data);
	void *data;
	u32 chs;
};

/**
 * mtk_pci_setup_atr() - Configure a PCIe address translation rule
 * @mdev: MTK MD device
 * @cfg: ATR configuration parameters
 *
 * Return: 0 on success, negative error code on failure.
 */
static int mtk_pci_setup_atr(struct mtk_md_dev *mdev, struct mtk_atr_cfg *cfg)
{
	struct mtk_pci_priv *priv = mdev->hw_priv;
	u32 addr, val, size_h, size_l;
	int atr_size, pos, offset;

	if (cfg->transparent) {
		/* No address conversion is performed */
		atr_size = MTK_PCI_TRANSPARENT_ATR_SIZE;
	} else {
		if (cfg->size < MTK_PCI_MINIMUM_ATR_SIZE)
			cfg->size = MTK_PCI_MINIMUM_ATR_SIZE;

		if (cfg->src_addr & (cfg->size - 1)) {
			dev_err(mdev->dev, "Invalid atr src addr is not aligned to size\n");
			return -EINVAL;
		}

		if (cfg->trsl_addr & (cfg->size - 1)) {
			dev_err(mdev->dev,
				"Invalid atr trsl addr is not aligned to size, %llx, %llx\n",
				cfg->trsl_addr, cfg->size - 1);
			return -EINVAL;
		}

		size_l = FIELD_GET(ATR_SIZE_LO32_MASK, cfg->size);
		size_h = FIELD_GET(ATR_SIZE_HI32_MASK, cfg->size);
		pos = ffs(size_l);
		if (pos) {
			atr_size = pos - ATR_SIZE_BIAS_FROM_LO32;
		} else {
			pos = ffs(size_h);
			atr_size = pos + 32 - ATR_SIZE_BIAS_FROM_LO32;
		}
	}

	/* Calculate table offset */
	offset = ATR_PORT_OFFSET * cfg->port + ATR_TABLE_OFFSET * cfg->table;

	addr = REG_ATR_PCIE_WIN0_T0_SRC_ADDR_MSB + offset;
	val = (u32)(cfg->src_addr >> 32);
	mtk_pci_mac_write32(priv, addr, val);

	addr = REG_ATR_PCIE_WIN0_T0_TRSL_ADDR_MSB + offset;
	val = (u32)(cfg->trsl_addr >> 32);
	mtk_pci_mac_write32(priv, addr, val);

	addr = REG_ATR_PCIE_WIN0_T0_TRSL_ADDR_LSB + offset;
	val = (u32)(cfg->trsl_addr & ATR_ADDR_ALIGN_MASK);
	mtk_pci_mac_write32(priv, addr, val);

	/* TRSL_PARAM */
	addr = REG_ATR_PCIE_WIN0_T0_TRSL_PARAM + offset;
	val = (cfg->trsl_param << ATR_PARAM_OFFSET) | cfg->trsl_id;
	mtk_pci_mac_write32(priv, addr, val);

	/* Enable ATR last, after translation target is fully programmed */
	addr = REG_ATR_PCIE_WIN0_T0_SRC_ADDR_LSB + offset;
	val = (u32)(cfg->src_addr & ATR_ADDR_ALIGN_MASK) | (atr_size << 1) | ATR_EN;
	mtk_pci_mac_write32(priv, addr, val);

	/* Ensure ATR is set */
	mtk_pci_mac_read32(priv, addr);

	return 0;
}

/**
 * mtk_pci_atr_disable() - Disable all PCIe address translation rules
 * @priv: MTK PCI private data
 */
static void mtk_pci_atr_disable(struct mtk_pci_priv *priv)
{
	int port, tbl, offset;
	u32 val;

	/* Disable all ATR table for all ports */
	for (port = ATR_SRC_PCI_WIN0; port <= ATR_SRC_AXIS_3; port++)
		for (tbl = 0; tbl < ATR_TABLE_NUM_PER_ATR; tbl++) {
			/* Calculate table offset */
			offset = ATR_PORT_OFFSET * port + ATR_TABLE_OFFSET * tbl;
			val = mtk_pci_mac_read32(priv, REG_ATR_PCIE_WIN0_T0_SRC_ADDR_LSB + offset);
			val = val & (~BIT(0));
			/* Disable table by SRC_ADDR_L */
			mtk_pci_mac_write32(priv, REG_ATR_PCIE_WIN0_T0_SRC_ADDR_LSB + offset, val);
		}
}

/**
 * mtk_pci_get_dev_state() - Read the device state from the modem
 * @mdev: MTK MD device
 *
 * Return: Device state value.
 */
u32 mtk_pci_get_dev_state(struct mtk_md_dev *mdev)
{
	return mtk_pci_mac_read32(mdev->hw_priv, REG_PCIE_DEBUG_DUMMY_7);
}

/**
 * mtk_pci_get_irq_id() - Map an IRQ source to its hardware IRQ ID
 * @mdev: MTK MD device
 * @irq_src: IRQ source enum
 *
 * Return: IRQ ID on success, -EINVAL on failure.
 */
int mtk_pci_get_irq_id(struct mtk_md_dev *mdev, enum mtk_irq_src irq_src)
{
	int irq_id = -EINVAL;

	if (irq_src > MTK_IRQ_SRC_MIN && irq_src < MTK_IRQ_SRC_MAX) {
		irq_id = mtk_pci_irq_tbl[irq_src];
		if (irq_id < 0 || irq_id >= MTK_IRQ_CNT_MAX)
			irq_id = -EINVAL;
	}

	return irq_id;
}

/**
 * mtk_pci_get_virq_id() - Get the Linux virtual IRQ for a hardware IRQ ID
 * @mdev: MTK MD device
 * @irq_id: Hardware IRQ ID
 *
 * Return: Virtual IRQ number on success, negative error code on failure.
 */
int mtk_pci_get_virq_id(struct mtk_md_dev *mdev, int irq_id)
{
	struct pci_dev *pdev = to_pci_dev(mdev->dev);
	struct mtk_pci_priv *priv = mdev->hw_priv;

	if (irq_id < 0 || irq_id >= priv->irq_cnt)
		return -EINVAL;

	return pci_irq_vector(pdev, irq_id);
}

/**
 * mtk_pci_register_irq() - Register a callback for a hardware IRQ
 * @mdev: MTK MD device
 * @irq_id: Hardware IRQ ID
 * @irq_cb: Callback function
 * @data: Private data passed to callback
 *
 * Return: 0 on success, negative error code on failure.
 */
int mtk_pci_register_irq(struct mtk_md_dev *mdev, int irq_id,
			 void (*irq_cb)(int irq_id, void *data), void *data)
{
	struct mtk_pci_priv *priv = mdev->hw_priv;

	if ((irq_id < 0 || irq_id >= MTK_IRQ_CNT_MAX) || !irq_cb)
		return -EINVAL;

	spin_lock(&priv->irq_cb_lock);
	if (priv->irq_cb_list[irq_id]) {
		spin_unlock(&priv->irq_cb_lock);
		dev_err(mdev->dev,
			"Unable to register irq, irq_id=%d, it's already been register by %ps.\n",
			irq_id, priv->irq_cb_list[irq_id]);
		return -EBUSY;
	}
	priv->irq_cb_data[irq_id] = data;
	smp_wmb(); /* Ensure data is visible before callback */
	WRITE_ONCE(priv->irq_cb_list[irq_id], irq_cb);
	spin_unlock(&priv->irq_cb_lock);

	return 0;
}

/**
 * mtk_pci_unregister_irq() - Unregister a hardware IRQ callback
 * @mdev: MTK MD device
 * @irq_id: Hardware IRQ ID
 *
 * Return: 0 on success, negative error code on failure.
 */
int mtk_pci_unregister_irq(struct mtk_md_dev *mdev, int irq_id)
{
	struct mtk_pci_priv *priv = mdev->hw_priv;
	int virq_id;

	if (irq_id < 0 || irq_id >= MTK_IRQ_CNT_MAX)
		return -EINVAL;

	if (!READ_ONCE(priv->irq_cb_list[irq_id])) {
		dev_err(mdev->dev, "irq_id=%d has not been registered\n", irq_id);
		return -ENOENT;
	}

	/* mtk_pci_irq_handler() loads the callback and its data separately, so
	 * the data may only be cleared once no handler can still hold a live
	 * callback pointer.
	 */
	mtk_pci_mask_irq(mdev, irq_id);

	spin_lock(&priv->irq_cb_lock);
	WRITE_ONCE(priv->irq_cb_list[irq_id], NULL);
	spin_unlock(&priv->irq_cb_lock);

	virq_id = mtk_pci_get_virq_id(mdev, irq_id);
	if (virq_id >= 0)
		synchronize_irq(virq_id);

	priv->irq_cb_data[irq_id] = NULL;

	return 0;
}

/**
 * mtk_pci_mask_irq() - Mask (disable) a hardware IRQ
 * @mdev: MTK MD device
 * @irq_id: Hardware IRQ ID
 *
 * Return: 0 on success, negative error code on failure.
 */
int mtk_pci_mask_irq(struct mtk_md_dev *mdev, int irq_id)
{
	struct mtk_pci_priv *priv = mdev->hw_priv;

	if (irq_id < 0 || irq_id >= MTK_IRQ_CNT_MAX) {
		dev_err(mdev->dev, "Failed to mask irq: input irq_id=%d\n", irq_id);
		return -EINVAL;
	}

	mtk_pci_mac_write32(priv, REG_IMASK_HOST_MSIX_CLR_GRP0_0, BIT(irq_id));

	return 0;
}

/**
 * mtk_pci_unmask_irq() - Unmask (enable) a hardware IRQ
 * @mdev: MTK MD device
 * @irq_id: Hardware IRQ ID
 *
 * Return: 0 on success, negative error code on failure.
 */
int mtk_pci_unmask_irq(struct mtk_md_dev *mdev, int irq_id)
{
	struct mtk_pci_priv *priv = mdev->hw_priv;

	if (irq_id < 0 || irq_id >= MTK_IRQ_CNT_MAX) {
		dev_err(mdev->dev, "Failed to unmask irq: input irq_id=%d\n", irq_id);
		return -EINVAL;
	}

	mtk_pci_mac_write32(priv, REG_IMASK_HOST_MSIX_SET_GRP0_0, BIT(irq_id));

	return 0;
}

/**
 * mtk_pci_clear_irq() - Clear (acknowledge) a hardware IRQ
 * @mdev: MTK MD device
 * @irq_id: Hardware IRQ ID
 *
 * Return: 0 on success, negative error code on failure.
 */
int mtk_pci_clear_irq(struct mtk_md_dev *mdev, int irq_id)
{
	struct mtk_pci_priv *priv = mdev->hw_priv;

	if (irq_id < 0 || irq_id >= MTK_IRQ_CNT_MAX) {
		dev_err(mdev->dev, "Failed to clear irq: input irq_id=%d\n", irq_id);
		return -EINVAL;
	}

	mtk_pci_mac_write32(priv, REG_MSIX_ISTATUS_HOST_GRP0_0, BIT(irq_id));

	return 0;
}

static u32 mtk_pci_map_evt_bit(u32 val, u32 from, u32 to)
{
	return (val & from) ? to : 0;
}

static u32 mtk_pci_ext_d2h_evt_hw_bits(u32 chs)
{
	return mtk_pci_map_evt_bit(chs, DEV_EVT_D2H_BOOT_FLOW_SYNC,
				   MHCCIF_EP2RC_EVT_BOOT_FLOW_SYNC) |
	       mtk_pci_map_evt_bit(chs, DEV_EVT_D2H_ASYNC_HS_NOTIFY_SAP,
				   MHCCIF_EP2RC_EVT_ASYNC_HS_NOTIFY_SAP) |
	       mtk_pci_map_evt_bit(chs, DEV_EVT_D2H_ASYNC_HS_NOTIFY_MD,
				   MHCCIF_EP2RC_EVT_ASYNC_HS_NOTIFY_MD);
}

static u32 mtk_pci_ext_d2h_evt_chs(u32 hw_bits)
{
	return mtk_pci_map_evt_bit(hw_bits, MHCCIF_EP2RC_EVT_BOOT_FLOW_SYNC,
				   DEV_EVT_D2H_BOOT_FLOW_SYNC) |
	       mtk_pci_map_evt_bit(hw_bits, MHCCIF_EP2RC_EVT_ASYNC_HS_NOTIFY_SAP,
				   DEV_EVT_D2H_ASYNC_HS_NOTIFY_SAP) |
	       mtk_pci_map_evt_bit(hw_bits, MHCCIF_EP2RC_EVT_ASYNC_HS_NOTIFY_MD,
				   DEV_EVT_D2H_ASYNC_HS_NOTIFY_MD);
}

/**
 * mtk_pci_register_ext_evt() - Register a callback for MHCCIF device events
 * @mdev: MTK MD device
 * @chs: Bitmask of event channels to register; must not overlap the
 *	 channels of a callback already registered
 * @evt_cb: Callback function, called from a work item with mhccif_lock
 *	    held: it must not (un)register MHCCIF callbacks
 * @data: Private data passed to callback
 *
 * Return: 0 on success, negative error code on failure.
 */
int mtk_pci_register_ext_evt(struct mtk_md_dev *mdev, u32 chs,
			     void (*evt_cb)(u32 status, void *data), void *data)
{
	struct mtk_pci_priv *priv = mdev->hw_priv;
	struct mtk_mhccif_cb *cb;
	int ret = 0;

	if (!chs || !evt_cb)
		return -EINVAL;

	mutex_lock(&priv->mhccif_lock);
	list_for_each_entry(cb, &priv->mhccif_cb_list, entry) {
		if (cb->chs & chs) {
			ret = -EBUSY;
			dev_err(mdev->dev,
				"Unable to register evt, intersection: chs=0x%08x&0x%08x cb=%ps\n",
				chs, cb->chs, cb->evt_cb);
			goto err_unlock;
		}
	}
	cb = kzalloc_obj(*cb);
	if (!cb) {
		ret = -ENOMEM;
		goto err_unlock;
	}
	cb->evt_cb = evt_cb;
	cb->data = data;
	cb->chs = chs;
	list_add_tail(&cb->entry, &priv->mhccif_cb_list);
err_unlock:
	mutex_unlock(&priv->mhccif_lock);

	return ret;
}

/**
 * mtk_pci_unregister_ext_evt() - Unregister an MHCCIF device event callback
 * @mdev: MTK MD device
 * @chs: Bitmask of event channels to unregister, exactly as registered
 */
void mtk_pci_unregister_ext_evt(struct mtk_md_dev *mdev, u32 chs)
{
	struct mtk_pci_priv *priv = mdev->hw_priv;
	struct mtk_mhccif_cb *cb, *next;

	if (!chs)
		return;

	mutex_lock(&priv->mhccif_lock);
	list_for_each_entry_safe(cb, next, &priv->mhccif_cb_list, entry) {
		if (cb->chs == chs) {
			list_del(&cb->entry);
			kfree(cb);
			goto out;
		}
	}
	dev_warn(mdev->dev,
		 "Unable to unregister evt, no chs=0x%08x has been registered.\n", chs);
out:
	mutex_unlock(&priv->mhccif_lock);
}

/**
 * mtk_pci_mask_ext_evt() - Mask (disable) MHCCIF device events
 * @mdev: MTK MD device
 * @chs: Bitmask of event channels to mask
 */
void mtk_pci_mask_ext_evt(struct mtk_md_dev *mdev, u32 chs)
{
	u32 hw_bits = mtk_pci_ext_d2h_evt_hw_bits(chs);

	mtk_pci_write32(mdev, MTK_MHCCIF_RC_BASE_ADDR +
			MHCCIF_EP2RC_SW_INT_EAP_MASK_SET, hw_bits);
}

/**
 * mtk_pci_unmask_ext_evt() - Unmask (enable) MHCCIF device events
 * @mdev: MTK MD device
 * @chs: Bitmask of event channels to unmask
 */
void mtk_pci_unmask_ext_evt(struct mtk_md_dev *mdev, u32 chs)
{
	u32 hw_bits = mtk_pci_ext_d2h_evt_hw_bits(chs);

	mtk_pci_write32(mdev, MTK_MHCCIF_RC_BASE_ADDR +
			MHCCIF_EP2RC_SW_INT_EAP_MASK_CLR, hw_bits);
}

static u32 mtk_pci_ext_h2d_evt_hw_bits(u32 chs)
{
	return mtk_pci_map_evt_bit(chs, DEV_EVT_H2D_DEVICE_RESET,
				   MHCCIF_RC2EP_EVT_DEVICE_RESET);
}

/**
 * mtk_pci_send_ext_evt() - Send an MHCCIF event to the modem
 * @mdev: MTK MD device
 * @ch: One DEV_EVT_H2D_* event channel
 */
static void mtk_pci_send_ext_evt(struct mtk_md_dev *mdev, u32 ch)
{
	u32 rc_base = MTK_MHCCIF_RC_BASE_ADDR;
	u32 hw_bits = mtk_pci_ext_h2d_evt_hw_bits(ch);

	mtk_pci_write32(mdev, rc_base + MHCCIF_RC2EP_SW_BSY, hw_bits);
	mtk_pci_write32(mdev, rc_base + MHCCIF_RC2EP_SW_TCHNUM, ffs(hw_bits) - 1);
}

static u32 mtk_pci_get_ext_evt_hw_status(struct mtk_md_dev *mdev)
{
	return mtk_pci_read32(mdev, MTK_MHCCIF_RC_BASE_ADDR +
			      MHCCIF_EP2RC_SW_INT_STS);
}

static void mtk_pci_ack_ext_evt_hw(struct mtk_md_dev *mdev, u32 hw_bits)
{
	mtk_pci_write32(mdev, MTK_MHCCIF_RC_BASE_ADDR +
			MHCCIF_EP2RC_SW_INT_ACK, hw_bits);
	/* Flush the ack before the callbacks run: one landing late would
	 * erase an event they make the device raise.
	 */
	mtk_pci_read32(mdev, MTK_MHCCIF_RC_BASE_ADDR +
		       MHCCIF_EP2RC_SW_INT_STS);
}

/**
 * mtk_pci_pldr() - Reset the modem via its ACPI MRST._RST method
 * @mdev: MTK MD device
 *
 * Return:
 * * 0       - Success, device was reset.
 * * -ENODEV - No ACPI, no handle or no MRST._RST method.  Device
 *             untouched.
 * * -EIO    - MRST._RST failed.
 */
static int mtk_pci_pldr(struct mtk_md_dev *mdev)
{
	acpi_status acpi_ret;
	acpi_handle handle;

	if (acpi_disabled) {
		dev_dbg(mdev->dev, "ACPI is disabled\n");
		return -ENODEV;
	}

	handle = ACPI_HANDLE(mdev->dev);
	if (!handle) {
		dev_dbg(mdev->dev, "ACPI handle not found\n");
		return -ENODEV;
	}
	if (!acpi_has_method(handle, "MRST._RST")) {
		dev_dbg(mdev->dev, "MRST._RST method not found\n");
		return -ENODEV;
	}
	acpi_ret = acpi_evaluate_object(handle, "MRST._RST", NULL, NULL);
	if (ACPI_FAILURE(acpi_ret)) {
		dev_err(mdev->dev, "Failed to execute MRST._RST method: %s\n",
			acpi_format_exception(acpi_ret));
		return -EIO;
	}

	return 0;
}

/**
 * mtk_pci_link_check() - Check if the PCIe link to the modem is active
 * @mdev: MTK MD device
 *
 * Return: true if the device is present, false otherwise.
 */
static bool mtk_pci_link_check(struct mtk_md_dev *mdev)
{
	return pci_device_is_present(to_pci_dev(mdev->dev));
}

static void mtk_mhccif_isr_work(struct work_struct *work)
{
	struct mtk_pci_priv *priv =
		container_of(work, struct mtk_pci_priv, mhccif_work);
	struct mtk_md_dev *mdev = priv->mdev;
	struct mtk_mhccif_cb *cb;
	u32 stat, mask, chs;

	/* Clear level 1 before reading level 2: an event raised after the
	 * clear latches level 1 again and fires on the unmask below, one
	 * raised before it is in the read.
	 */
	mtk_pci_clear_irq(mdev, priv->mhccif_irq_id);
	stat = mtk_pci_get_ext_evt_hw_status(mdev);
	mask = mtk_pci_read32(mdev, MTK_MHCCIF_RC_BASE_ADDR
		+ MHCCIF_EP2RC_SW_INT_EAP_MASK);
	if (unlikely(stat == U32_MAX && !(mtk_pci_link_check(mdev)))) {
		/* When link failed, we don't need to unmask. */
		dev_err(mdev->dev, "Failed to check link in MHCCIF handler.\n");
		return;
	}

	stat &= ~mask;
	/* Acknowledge level 2 before dispatch: an event that re-asserts
	 * while a callback runs must survive as a new status bit.
	 */
	if (stat)
		mtk_pci_ack_ext_evt_hw(mdev, stat);

	chs = mtk_pci_ext_d2h_evt_chs(stat);
	/* Callbacks must not modify mhccif_cb_list */
	mutex_lock(&priv->mhccif_lock);
	list_for_each_entry(cb, &priv->mhccif_cb_list, entry) {
		if (cb->chs & chs)
			cb->evt_cb(cb->chs & chs, cb->data);
	}
	mutex_unlock(&priv->mhccif_lock);

	mtk_pci_unmask_irq(mdev, priv->mhccif_irq_id);
}

static const struct pci_device_id t9xx_pci_table[] = {
	{ PCI_DEVICE(PCI_VENDOR_ID_MEDIATEK, 0x0900),
	  .class = MTK_PCI_CLASS, .class_mask = ~0 },
	{ PCI_DEVICE(0x03f0, 0x01ca),  /* HP RMM-G4 */
	  .class = MTK_PCI_CLASS, .class_mask = ~0 },
	{/* end: all zeroes */}
};

MODULE_DEVICE_TABLE(pci, t9xx_pci_table);

static int mtk_pci_atr_init(struct mtk_md_dev *mdev)
{
	struct pci_dev *pdev = to_pci_dev(mdev->dev);
	struct mtk_pci_priv *priv = mdev->hw_priv;
	struct mtk_atr_cfg cfg;
	int port, ret;

	mtk_pci_atr_disable(priv);

	/* Config ATR for RC to access device's register */
	cfg.src_addr = pci_bus_address(pdev, MTK_BAR_2_3_IDX);
	cfg.size = ATR_PCIE_REG_SIZE;
	cfg.trsl_addr = ATR_PCIE_REG_TRSL_ADDR;
	cfg.port = ATR_PCIE_REG_PORT;
	cfg.table = ATR_PCIE_REG_TABLE_NUM;
	cfg.trsl_id = ATR_PCIE_REG_TRSL_PORT;
	cfg.trsl_param = 0x0;
	cfg.transparent = 0x0;
	ret = mtk_pci_setup_atr(mdev, &cfg);
	if (ret)
		return ret;

	/* Config ATR for EP to access RC's memory */
	for (port = ATR_SRC_AXIS_0; port <= ATR_SRC_AXIS_3; port++) {
		cfg.src_addr = ATR_PCIE_DEV_DMA_SRC_ADDR;
		cfg.size = ATR_PCIE_DEV_DMA_SIZE;
		cfg.trsl_addr = ATR_PCIE_DEV_DMA_TRSL_ADDR;
		cfg.port = port;
		cfg.table = ATR_PCIE_DEV_DMA_TABLE_NUM;
		cfg.trsl_id = ATR_DST_PCI_TRX;
		cfg.trsl_param = 0x0;
		/* Enable transparent translation */
		cfg.transparent = ATR_PCIE_DEV_DMA_TRANSPARENT;
		ret = mtk_pci_setup_atr(mdev, &cfg);
		if (ret)
			return ret;
	}

	return 0;
}

/* Keep the device out of its low-power states; only a failed probe or a
 * reset of the device releases it.
 */
static void mtk_pci_hold_active(struct mtk_md_dev *mdev)
{
	struct mtk_pci_priv *priv = mdev->hw_priv;
	u32 val;

	val = mtk_pci_mac_read32(priv, REG_PCIE_MISC_CTRL);
	mtk_pci_mac_write32(priv, REG_PCIE_MISC_CTRL, val | MTK_FORCE_MAC_ACTIVE);
	mtk_pci_mac_write32(priv, REG_DIS_ASPM_LOWPWR_SET_0, MTK_DIS_LOWPWR_L1);

	if (read_poll_timeout(mtk_pci_mac_read32, val,
			      val == U32_MAX ||
			      (val & MTK_RESOURCE_ACTIVE_MASK) == MTK_RESOURCE_ACTIVE_MASK,
			      MTK_RESOURCE_POLL_US, MTK_RESOURCE_TIMEOUT_US, false,
			      priv, REG_PCIE_RESOURCE_STATUS) || val == U32_MAX)
		dev_warn(mdev->dev, "device not active, resource status %#x\n", val);
}

static int mtk_pci_bar_init(struct mtk_md_dev *mdev)
{
	struct pci_dev *pdev = to_pci_dev(mdev->dev);
	struct mtk_pci_priv *priv = mdev->hw_priv;

	if (pci_resource_len(pdev, MTK_BAR_0_1_IDX) < MTK_BAR_0_1_MIN_LEN ||
	    pci_resource_len(pdev, MTK_BAR_2_3_IDX) < MTK_BAR_2_3_MIN_LEN) {
		dev_err(mdev->dev, "BARs too small for the register map\n");
		return -ENODEV;
	}

	priv->mac_reg_base = pcim_iomap_region(pdev, MTK_BAR_0_1_IDX,
					       KBUILD_MODNAME);
	if (IS_ERR(priv->mac_reg_base)) {
		dev_err(mdev->dev, "Failed to map BAR0/1\n");
		return PTR_ERR(priv->mac_reg_base);
	}

	priv->bar23_addr = pcim_iomap_region(pdev, MTK_BAR_2_3_IDX,
					     KBUILD_MODNAME);
	if (IS_ERR(priv->bar23_addr)) {
		dev_err(mdev->dev, "Failed to map BAR2/3\n");
		return PTR_ERR(priv->bar23_addr);
	}

	/* We use MD view base address "0" to observe registers */
	priv->ext_reg_base = priv->bar23_addr - ATR_PCIE_REG_TRSL_ADDR;

	return 0;
}

static void mtk_mhccif_irq_cb(int irq_id, void *data)
{
	struct mtk_md_dev *mdev = data;
	struct mtk_pci_priv *priv;

	priv = mdev->hw_priv;
	queue_work(system_highpri_wq, &priv->mhccif_work);
}

static int mtk_mhccif_init(struct mtk_md_dev *mdev)
{
	struct mtk_pci_priv *priv = mdev->hw_priv;
	int ret;

	INIT_LIST_HEAD(&priv->mhccif_cb_list);
	mutex_init(&priv->mhccif_lock);
	INIT_WORK(&priv->mhccif_work, mtk_mhccif_isr_work);

	/* The write below goes through the BAR 2/3 ATR window, so this
	 * function must run after mtk_pci_atr_init().
	 * Mask every channel; consumers unmask the channels they need.
	 * Do NOT ack here: EP2RC status bits are latched one-shot
	 * notifications (e.g. BOOT_FLOW_SYNC raised before the driver
	 * loads) that the device never re-sends.  Masking blocks
	 * delivery but preserves the bit for delivery on unmask; an
	 * ack would erase it and the boot flow would hang silently.
	 */
	mtk_pci_write32(mdev, MTK_MHCCIF_RC_BASE_ADDR +
			MHCCIF_EP2RC_SW_INT_EAP_MASK_SET, U32_MAX);

	ret = mtk_pci_get_irq_id(mdev, MTK_IRQ_SRC_MHCCIF);
	if (ret < 0) {
		dev_err(mdev->dev, "Failed to get mhccif_irq_id. ret=%d\n", ret);
		return ret;
	}
	priv->mhccif_irq_id = ret;

	ret = mtk_pci_register_irq(mdev, priv->mhccif_irq_id, mtk_mhccif_irq_cb, mdev);
	if (ret) {
		dev_err(mdev->dev, "Failed to register mhccif_irq callback\n");
		return ret;
	}

	return 0;
}

static void mtk_mhccif_exit(struct mtk_md_dev *mdev)
{
	struct mtk_pci_priv *priv = mdev->hw_priv;
	struct mtk_mhccif_cb *cb, *tmp;

	mtk_pci_unregister_irq(mdev, priv->mhccif_irq_id);
	cancel_work_sync(&priv->mhccif_work);
	/* The work unmasks the source on its way out, so leave it masked. */
	mtk_pci_mask_irq(mdev, priv->mhccif_irq_id);

	list_for_each_entry_safe(cb, tmp, &priv->mhccif_cb_list, entry) {
		list_del(&cb->entry);
		kfree(cb);
	}
}

static irqreturn_t mtk_pci_irq_handler(struct mtk_md_dev *mdev, u32 irq_state)
{
	struct mtk_pci_priv *priv = mdev->hw_priv;
	int irq_id;

	/* Check whether each set bit has a callback, if has, call it */
	do {
		void (*cb)(int irq_id, void *data);

		irq_id = fls(irq_state) - 1;
		irq_state &= ~BIT(irq_id);
		cb = READ_ONCE(priv->irq_cb_list[irq_id]);
		if (likely(cb)) {
			smp_rmb(); /* Ensure data is read after callback */
			cb(irq_id, priv->irq_cb_data[irq_id]);
		} else {
			dev_err_ratelimited(mdev->dev,
					    "Unhandled irq_id=%d, no callback for it.\n",
					    irq_id);
			mtk_pci_clear_irq(mdev, irq_id);
		}
	} while (irq_state);

	return IRQ_HANDLED;
}

static irqreturn_t mtk_pci_irq_msix(int irq, void *data)
{
	struct mtk_pci_irq_desc *irq_desc = data;
	struct mtk_md_dev *mdev = irq_desc->mdev;
	struct mtk_pci_priv *priv;
	u32 irq_state, irq_enable;

	priv = mdev->hw_priv;
	irq_state = mtk_pci_mac_read32(priv, REG_MSIX_ISTATUS_HOST_GRP0_0);
	irq_enable = mtk_pci_mac_read32(priv, REG_IMASK_HOST_MSIX_GRP0_0);
	irq_state &= irq_enable;

	if (unlikely(irq_state == U32_MAX && irq_enable == U32_MAX))
		return IRQ_NONE; /* device gone */

	irq_state &= irq_desc->msix_bits; /* scope to this vector */
	if (unlikely(!irq_state))
		return IRQ_NONE;

	/* Mask the bit; the consumer unmasks it when it is done */
	mtk_pci_mac_write32(priv, REG_IMASK_HOST_MSIX_CLR_GRP0_0, irq_state);

	return mtk_pci_irq_handler(mdev, irq_state);
}

static int mtk_pci_request_irq_msix(struct mtk_md_dev *mdev)
{
	struct mtk_pci_priv *priv = mdev->hw_priv;
	struct mtk_pci_irq_desc *irq_desc;
	struct pci_dev *pdev;
	int ret, i;

	pdev = to_pci_dev(mdev->dev);
	irq_desc = priv->irq_desc;

	priv->irq_cnt = MTK_IRQ_CNT_MAX;

	for (i = 0; i < MTK_IRQ_CNT_MAX; i++) {
		irq_desc[i].mdev = mdev;
		irq_desc[i].msix_bits = BIT(i);
		ret = pci_request_irq(pdev, i, mtk_pci_irq_msix, NULL, &irq_desc[i],
				      "msix%d-%s", i, dev_name(mdev->dev));
		if (ret) {
			dev_err(mdev->dev, "Failed to request MSI-X vector %d: ret=%d\n",
				i, ret);
			for (i--; i >= 0; i--)
				pci_free_irq(pdev, i, &irq_desc[i]);
			return ret;
		}
	}

	return 0;
}

static int mtk_pci_request_irq(struct mtk_md_dev *mdev)
{
	struct pci_dev *pdev = to_pci_dev(mdev->dev);
	int ret;

	/* 32 vectors map 1:1 at the MAC's power-on default and the driver
	 * never merges them, so the MSI-X config register is left alone.
	 */
	ret = pci_alloc_irq_vectors(pdev, MTK_IRQ_CNT_MAX,
				    MTK_IRQ_CNT_MAX, PCI_IRQ_MSIX);
	if (ret < 0) {
		dev_err(mdev->dev,
			"Unable to alloc %d MSI-X vectors: ret=%d\n",
			MTK_IRQ_CNT_MAX, ret);
		return ret;
	}

	return mtk_pci_request_irq_msix(mdev);
}

static void mtk_pci_free_irq(struct mtk_md_dev *mdev)
{
	struct pci_dev *pdev = to_pci_dev(mdev->dev);
	struct mtk_pci_priv *priv = mdev->hw_priv;
	int i;

	for (i = 0; i < priv->irq_cnt; i++)
		pci_free_irq(pdev, i, &priv->irq_desc[i]);
}

static int mtk_pci_dev_init(struct mtk_md_dev *mdev)
{
	int ret;

	ret = mtk_fsm_init(mdev);
	if (ret) {
		dev_err(mdev->dev, "Failed to initialize FSM: %d\n", ret);
		return ret;
	}

	ret = mtk_trans_ctrl_init(mdev);
	if (ret)
		goto free_fsm;

	return 0;
free_fsm:
	mtk_fsm_exit(mdev);
	return ret;
}

static void mtk_pci_dev_exit(struct mtk_md_dev *mdev)
{
	int ret;

	ret = mtk_fsm_evt_submit(mdev, FSM_EVT_DEV_RM, 0, NULL,
				 EVT_MODE_BLOCKING | EVT_MODE_TOHEAD);
	if (ret < 0)
		dev_err(mdev->dev, "FSM DEV_RM failed: %d, forcing cleanup\n", ret);
	/* Close the event gate and stop the FSM thread before the transport
	 * plane it drives is torn down.
	 */
	mtk_fsm_stop(mdev);
	mtk_trans_ctrl_exit(mdev);
	mtk_fsm_exit(mdev);
}

static int mtk_pci_dev_start(struct mtk_md_dev *mdev)
{
	return mtk_fsm_evt_submit(mdev, FSM_EVT_DEV_ADD, 0, NULL, 0);
}

static int mtk_pci_probe(struct pci_dev *pdev, const struct pci_device_id *id)
{
	struct device *dev = &pdev->dev;
	struct mtk_pci_priv *priv;
	struct mtk_md_dev *mdev;
	int ret;

	mdev = devm_kzalloc_obj(dev, *mdev);
	if (!mdev) {
		ret = -ENOMEM;
		goto log_err;
	}
	mdev->dev = dev;

	priv = devm_kzalloc_obj(dev, *priv);
	if (!priv) {
		ret = -ENOMEM;
		goto log_err;
	}

	pci_set_drvdata(pdev, mdev);
	priv->mdev = mdev;
	mdev->hw_ver  = pdev->device;
	mdev->hw_priv = priv;

	ret = pcim_enable_device(pdev);
	if (ret) {
		dev_err(mdev->dev, "Failed to enable pci device.\n");
		goto log_err;
	}

	ret = dma_set_mask_and_coherent(&pdev->dev, DMA_BIT_MASK(64));
	if (ret) {
		dev_err(mdev->dev, "Failed to set DMA Mask and Coherent. (ret=%d)\n", ret);
		goto log_err;
	}

	ret = mtk_pci_bar_init(mdev);
	if (ret)
		goto log_err;

	mtk_pci_hold_active(mdev);

	ret = mtk_pci_atr_init(mdev);
	if (ret)
		goto disable_atr;

	spin_lock_init(&priv->irq_cb_lock);

	ret = mtk_mhccif_init(mdev);
	if (ret)
		goto disable_atr;

	/* Mask every source before the handlers go in, so a source
	 * left enabled by firmware or a previous bind cannot fire
	 * into a half-initialised driver.
	 */
	mtk_pci_mac_write32(priv, REG_IMASK_HOST_MSIX_CLR_GRP0_0, U32_MAX);

	ret = mtk_pci_request_irq(mdev);
	if (ret)
		goto free_mhccif;

	ret = mtk_pci_dev_init(mdev);
	if (ret)
		goto free_irq;

	if (!mtk_pci_link_check(mdev)) {
		ret = -ENOLINK;
		goto dev_exit;
	}

	pci_set_master(pdev);
	mtk_pci_unmask_irq(mdev, priv->mhccif_irq_id);

	ret = mtk_pci_dev_start(mdev);
	if (ret) {
		dev_err(mdev->dev, "Failed to start dev.\n");
		goto clear_master;
	}

	return 0;

clear_master:
	pci_clear_master(pdev);
dev_exit:
	mtk_pci_dev_exit(mdev);
free_irq:
	mtk_pci_free_irq(mdev);
free_mhccif:
	mtk_mhccif_exit(mdev);
	pci_free_irq_vectors(pdev);
	priv->irq_cnt = 0;
disable_atr:
	mtk_pci_atr_disable(priv);
	mtk_pci_mac_write32(priv, REG_PCIE_MISC_CTRL,
			    mtk_pci_mac_read32(priv, REG_PCIE_MISC_CTRL) & ~MTK_FORCE_MAC_ACTIVE);
	mtk_pci_mac_write32(priv, REG_DIS_ASPM_LOWPWR_CLR_0, MTK_DIS_LOWPWR_L1);
log_err:
	dev_err(dev, "Failed to probe device, ret=%d\n", ret);

	return ret;
}

/* Probe enabled memory decoding and only a reset of the endpoint clears
 * it again, so the bit reading back clear means the device has been
 * reset and answers config requests.  A dead link reads all-ones.
 */
static bool mtk_pci_reset_seen(struct pci_dev *pdev)
{
	u16 cmd;

	pci_read_config_word(pdev, PCI_COMMAND, &cmd);
	return !PCI_POSSIBLE_ERROR(cmd) && !(cmd & PCI_COMMAND_MEMORY);
}

static void mtk_pci_remove(struct pci_dev *pdev)
{
	struct mtk_md_dev *mdev = pci_get_drvdata(pdev);
	struct mtk_pci_priv *priv = mdev->hw_priv;
	struct device *dev = &pdev->dev;
	int i, ret, polls = 0;

	/* A hot-remove can follow a kexec shutdown that already ran this. */
	if (!priv->irq_cnt)
		return;

	mtk_pci_dev_exit(mdev);

	/* Silence every source before the IRQ and MHCCIF teardown below. */
	mtk_pci_mac_write32(priv, REG_IMASK_HOST_MSIX_CLR_GRP0_0, U32_MAX);

	/* Free the handlers before mtk_mhccif_exit() and the vectors after
	 * it: MSI-X, and so INTx disable, stays on until the work is gone.
	 * devres would free the vectors only after the reset below.
	 */
	mtk_pci_free_irq(mdev);
	mtk_mhccif_exit(mdev);
	pci_free_irq_vectors(pdev);
	priv->irq_cnt = 0;
	pci_clear_master(pdev);
	/* A dead link reads all-ones: keep the copy saved while it was up. */
	if (mtk_pci_link_check(mdev))
		pci_save_state(pdev);

	/* Reset last: the endpoint comes back at power-on defaults, so no MMIO
	 * and no MSI-X teardown may follow it.
	 */
	ret = mtk_pci_pldr(mdev);
	if (!ret) {
		/* Already hot-removed: its config space is out of reach, so
		 * there is nothing to wait for and nothing to restore.
		 */
		if (pci_dev_is_disconnected(pdev))
			return;
		polls = MTK_PLDR_READY_POLLS;
	} else if (!mtk_pci_link_check(mdev)) {
		dev_warn(dev, "PLDR failed (%d) and link is down, modem not reset\n", ret);
	} else {
		if (ret == -ENODEV)
			dev_info(dev, "no MRST._RST, trying MHCCIF reset\n");
		else
			dev_warn(dev, "PLDR failed (%d), trying MHCCIF reset\n", ret);
		mtk_pci_send_ext_evt(mdev, DEV_EVT_H2D_DEVICE_RESET);
		polls = MTK_MHCCIF_RESET_POLLS;
	}

	/* Wait for the reset to show before the restore below: a config
	 * write the device does not take is simply lost, and one it takes
	 * before the reset is wiped by it.
	 */
	for (i = 0; i < polls && !mtk_pci_reset_seen(pdev); i++)
		msleep(MTK_PLDR_READY_POLL_MS);
	if (polls && !mtk_pci_reset_seen(pdev))
		dev_warn(dev, "device not back %d ms after reset, its config space may not be restored\n",
			 polls * MTK_PLDR_READY_POLL_MS);

	/* The reset returned the endpoint to its power-on defaults: put back
	 * the saved config space for the next driver that binds.
	 */
	pci_restore_state(pdev);
}

/* A kexec reboot neither resets nor powers down the slot, and the boot
 * notification the next kernel waits for is one-shot, so reset the modem
 * on the way down the same way remove() does.
 */
static void mtk_pci_shutdown(struct pci_dev *pdev)
{
	if (kexec_is_in_progress())
		mtk_pci_remove(pdev);
}

static pci_ers_result_t mtk_pci_error_detected(struct pci_dev *pdev,
					       pci_channel_state_t state)
{
	struct mtk_md_dev *mdev = pci_get_drvdata(pdev);

	dev_err(mdev->dev, "AER detected: pci_channel_state_t=%u\n", state);

	/* AER recovery is not supported */
	return PCI_ERS_RESULT_DISCONNECT;
}

static const struct pci_error_handlers mtk_pci_err_handler = {
	.error_detected = mtk_pci_error_detected,
};

static struct pci_driver mtk_pci_drv = {
	.name = KBUILD_MODNAME,
	.id_table = t9xx_pci_table,
	.probe = mtk_pci_probe,
	.remove = mtk_pci_remove,
	.shutdown = mtk_pci_shutdown,
	.err_handler = &mtk_pci_err_handler
};

module_pci_driver(mtk_pci_drv);

MODULE_DESCRIPTION("MediaTek T9xx PCIe WWAN driver");
MODULE_LICENSE("GPL");
