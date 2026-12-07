// SPDX-License-Identifier: GPL-2.0
/*
 * The PCI driver. It has no ID table and binds through driver_override.
 *
 * A BPF driver always starts on a device that was just reset, so all starts
 * take one path:
 *
 *   attach:  bpf_nic_attach() ---+
 *   update:  bpf_nic_replace() --+--> bpf_nic_reset() --+
 *   error:   bpf_nic_restart() --+                      |
 *                                                       v
 *   reset by a user in sysfs -----> the PCI core resets the device:
 *
 *                                   bpf_nic_reset_prepare()
 *                                     ops->close(), ops->remove()
 *                                   the reset, which stops all DMA
 *                                   bpf_nic_reset_done()
 *                                     unmap the arena
 *                                     ops->probe()
 *                                     if the netdev is up:
 *                                       ops->open(), ops->configure()
 */
#include <linux/delay.h>
#include <linux/interrupt.h>

#include "nic.h"

#define BPF_NIC_MAX_PAUSE	(30 * HZ)

static bool bpf_nic_can_start(struct bpf_nic *nic)
{
	return !nic->suspended && pci_device_is_present(nic->pdev);
}

static void bpf_nic_reset_prepare(struct pci_dev *pdev)
{
	struct bpf_nic *nic = pci_get_drvdata(pdev);
	u16 cmd;

	if (nic)
		bpf_nic_halt(nic);

	/*
	 * The PCI core saves config space after this, and restores it after the
	 * reset. If the device has lost its config space, restore it first.
	 */
	pci_read_config_word(pdev, PCI_COMMAND, &cmd);
	if (!(cmd & PCI_COMMAND_MEMORY))
		pci_restore_state(pdev);
	pci_clear_master(pdev);
}

static void bpf_nic_reset_done(struct pci_dev *pdev)
{
	struct bpf_nic *nic = pci_get_drvdata(pdev);

	if (!nic)
		return;

	bpf_nic_dma_unmap_all(nic);
	if (!bpf_nic_can_start(nic))
		return;
	pci_set_master(pdev);
	bpf_nic_start(nic);
}

/* The caller holds the device lock */
static int bpf_nic_reset(struct bpf_nic *nic)
{
	int err;

	pci_cfg_access_lock(nic->pdev);
	err = pci_reset_function_locked(nic->pdev);
	pci_cfg_access_unlock(nic->pdev);
	if (err)
		return err;
	return READ_ONCE(nic->failed) ? -EIO : 0;
}

/* A driver that keeps failing waits longer each time */
static void bpf_nic_restart(struct bpf_nic *nic)
{
	unsigned long since = jiffies - nic->restarted;

	if (!READ_ONCE(nic->failed) || since < nic->pause ||
	    !bpf_nic_can_start(nic))
		return;

	if (since > 2 * BPF_NIC_MAX_PAUSE)
		nic->pause = 0;
	nic->pause = clamp(2 * nic->pause, HZ, BPF_NIC_MAX_PAUSE);
	bpf_nic_reset(nic);
	nic->restarted = jiffies;
}

static void bpf_nic_work(struct work_struct *work)
{
	struct bpf_nic *nic = container_of(work, struct bpf_nic, work.work);

	bpf_nic_service(nic);

	/* Only try: whoever holds the device lock may wait for this work */
	if (READ_ONCE(nic->failed) && device_trylock(&nic->pdev->dev)) {
		bpf_nic_restart(nic);
		device_unlock(&nic->pdev->dev);
	}

	/* A storm of interrupts must not tie the worker to this CPU */
	fsleep(USEC_PER_MSEC);
	queue_delayed_work(system_dfl_long_wq, &nic->work, HZ);
}

static irqreturn_t bpf_nic_service_irq(int irq, void *data)
{
	struct bpf_nic *nic = data;

	mod_delayed_work(system_dfl_long_wq, &nic->work, 0);
	return IRQ_HANDLED;
}

static irqreturn_t bpf_nic_queue_irq(int irq, void *napi)
{
	napi_schedule_irqoff(napi);
	return IRQ_HANDLED;
}

static void bpf_nic_free_irqs(struct bpf_nic *nic, u32 queues)
{
	u32 i;

	for (i = 0; i < nic->dev->num_tx_queues; i++)
		netif_napi_set_irq(&nic->queues[i].napi, -1);
	for (i = 0; i < queues; i++)
		pci_free_irq(nic->pdev, i + 1, &nic->queues[i].napi);
	pci_free_irq(nic->pdev, 0, nic);
	disable_delayed_work_sync(&nic->work);
}

static int bpf_nic_request_irqs(struct bpf_nic *nic)
{
	struct pci_dev *pdev = nic->pdev;
	int err;
	u32 i;

	err = pci_request_irq(pdev, 0, bpf_nic_service_irq, NULL, nic,
			      "bpf_nic@%s", pci_name(pdev));
	if (err)
		return err;

	for (i = 0; i < nic->dev->num_tx_queues; i++) {
		err = pci_request_irq(pdev, i + 1, bpf_nic_queue_irq, NULL,
				      &nic->queues[i].napi, "bpf_nic%u@%s", i,
				      pci_name(pdev));
		if (err) {
			bpf_nic_free_irqs(nic, i);
			return err;
		}
	}
	return 0;
}

int bpf_nic_attach(struct pci_dev *pdev, const struct bpf_nic_ops *ops,
		   const struct bpf_link *link)
{
	struct bpf_nic *nic;
	int vectors, err;

	vectors = 1 + min(netif_get_num_default_rss_queues(),
			  BPF_NIC_MAX_QUEUES);
	vectors = pci_alloc_irq_vectors(pdev, 2, vectors, PCI_IRQ_MSIX);
	if (vectors < 0)
		return vectors;

	err = -ENOMEM;
	nic = bpf_nic_alloc(pdev, vectors - 1);
	if (!nic)
		goto err_free_vectors;
	nic->ops = ops;
	nic->link = link;
	INIT_DELAYED_WORK(&nic->work, bpf_nic_work);

	nic->regs = pci_ioremap_bar(pdev, 0);
	if (!nic->regs)
		goto err_free_netdev;
	if (!dma_iova_try_alloc(&pdev->dev, &nic->iova, 0, SZ_4G))
		goto err_unmap_regs;
	err = bpf_nic_request_irqs(nic);
	if (err)
		goto err_free_iova;

	pci_set_drvdata(pdev, nic);
	err = bpf_nic_reset(nic);
	if (!err)
		err = netif_set_real_num_queues(nic->dev, nic->nr_queues,
						nic->nr_queues);
	if (!err)
		err = register_netdev(nic->dev);
	if (err) {
		bpf_nic_detach(nic);
		return err;
	}
	queue_delayed_work(system_dfl_long_wq, &nic->work, HZ);
	return 0;

err_free_iova:
	dma_iova_free(&pdev->dev, &nic->iova);
err_unmap_regs:
	iounmap(nic->regs);
err_free_netdev:
	free_netdev(nic->dev);
err_free_vectors:
	pci_free_irq_vectors(pdev);
	return err;
}

int bpf_nic_replace(struct bpf_nic *nic, const struct bpf_nic_ops *ops)
{
	bpf_nic_halt(nic);
	nic->ops = ops;
	nic->pause = 0;
	return bpf_nic_reset(nic);
}

void bpf_nic_detach(struct bpf_nic *nic)
{
	struct pci_dev *pdev = nic->pdev;

	bpf_nic_halt(nic);
	if (nic->dev->reg_state == NETREG_REGISTERED)
		unregister_netdev(nic->dev);

	/* Leave no DMA running for the next driver of the device */
	nic->suspended = true;
	bpf_nic_reset(nic);
	pci_clear_master(pdev);
	bpf_nic_dma_unmap_all(nic);
	pci_set_drvdata(pdev, NULL);

	bpf_nic_free_irqs(nic, nic->dev->num_tx_queues);
	dma_iova_free(&pdev->dev, &nic->iova);
	iounmap(nic->regs);
	free_netdev(nic->dev);
	pci_free_irq_vectors(pdev);
}

static int bpf_nic_probe(struct pci_dev *pdev, const struct pci_device_id *id)
{
	int err;

	err = bpf_nic_check_isolation(pdev);
	if (err)
		return err;
	err = pcim_request_all_regions(pdev, "bpf_nic");
	if (err)
		return err;
	err = pci_enable_device(pdev);
	if (err)
		return err;
	pci_save_state(pdev);
	dma_set_mask(&pdev->dev, DMA_BIT_MASK(48));
	return 0;
}

static void bpf_nic_remove(struct pci_dev *pdev)
{
	struct bpf_nic *nic = pci_get_drvdata(pdev);

	if (nic)
		bpf_nic_detach(nic);
	pci_disable_device(pdev);
}

static int bpf_nic_suspend(struct device *dev)
{
	struct bpf_nic *nic = dev_get_drvdata(dev);

	if (nic)
		nic->suspended = true;
	bpf_nic_reset_prepare(to_pci_dev(dev));
	return 0;
}

/* bpf_nic_suspend() has set @failed, so bpf_nic_work() restarts the driver */
static int bpf_nic_resume(struct device *dev)
{
	struct bpf_nic *nic = dev_get_drvdata(dev);

	if (nic)
		nic->suspended = false;
	return 0;
}

static void bpf_nic_shutdown(struct pci_dev *pdev)
{
	bpf_nic_suspend(&pdev->dev);
}

static pci_ers_result_t bpf_nic_error_detected(struct pci_dev *pdev,
					       pci_channel_state_t state)
{
	bpf_nic_suspend(&pdev->dev);
	if (state != pci_channel_io_perm_failure)
		return PCI_ERS_RESULT_CAN_RECOVER;

	/*
	 * The PCI core does not call resume() after this. But another device
	 * can be the one that failed, so let bpf_nic_work() try a restart.
	 */
	bpf_nic_resume(&pdev->dev);
	return PCI_ERS_RESULT_DISCONNECT;
}

static void bpf_nic_error_resume(struct pci_dev *pdev)
{
	pci_restore_state(pdev);
	bpf_nic_resume(&pdev->dev);
}

static const struct pci_error_handlers bpf_nic_err_handler = {
	.error_detected	= bpf_nic_error_detected,
	.resume		= bpf_nic_error_resume,
	.reset_prepare	= bpf_nic_reset_prepare,
	.reset_done	= bpf_nic_reset_done,
};

static DEFINE_SIMPLE_DEV_PM_OPS(bpf_nic_pm, bpf_nic_suspend, bpf_nic_resume);

struct pci_driver bpf_nic_pci_driver = {
	.name		= "bpf_nic",
	.probe		= bpf_nic_probe,
	.remove		= bpf_nic_remove,
	.shutdown	= bpf_nic_shutdown,
	.err_handler	= &bpf_nic_err_handler,
	.driver.pm	= pm_sleep_ptr(&bpf_nic_pm),
};
builtin_pci_driver(bpf_nic_pci_driver);
