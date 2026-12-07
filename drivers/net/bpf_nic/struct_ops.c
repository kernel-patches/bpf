// SPDX-License-Identifier: GPL-2.0
/*
 * The struct_ops: attach, update and detach a driver. Also the kfuncs for
 * registers, barriers and sleep.
 */
#include <linux/bpf_verifier.h>
#include <linux/btf_ids.h>
#include <linux/delay.h>

#include "nic.h"

static bool bpf_nic_reg_ok(struct bpf_nic *nic, u32 offset, u32 size)
{
	return IS_ALIGNED(offset, size) &&
	       offset < pci_resource_len(nic->pdev, 0) &&
	       !pci_channel_offline(nic->pdev);
}

__bpf_kfunc_start_defs();

/**
 * bpf_nic_read32 - read a register
 * @nic: the device
 * @offset: in BAR 0
 *
 * A hung device is slow to answer, so only ops that sleep can read.
 *
 * Return: the value. All ones if @offset is bad or the op is out of time.
 */
__bpf_kfunc u32 bpf_nic_read32(struct bpf_nic *nic, u32 offset)
{
	if (!bpf_nic_reg_ok(nic, offset, sizeof(u32)) ||
	    time_is_before_jiffies(nic->deadline))
		return U32_MAX;

	cond_resched();
	return readl(nic->regs + offset);
}

/**
 * bpf_nic_write32 - write a register, after all earlier stores to the arena
 * @nic: the device
 * @offset: in BAR 0. Nothing is written if it is bad.
 * @val: the value
 */
__bpf_kfunc void bpf_nic_write32(struct bpf_nic *nic, u32 offset, u32 val)
{
	if (bpf_nic_reg_ok(nic, offset, sizeof(val)))
		writel(val, nic->regs + offset);
}

/**
 * bpf_nic_write64 - like bpf_nic_write32(), for a register of 64 bits
 * @nic: the device
 * @offset: in BAR 0
 * @val: the value
 */
__bpf_kfunc void bpf_nic_write64(struct bpf_nic *nic, u32 offset, u64 val)
{
	if (bpf_nic_reg_ok(nic, offset, sizeof(val)))
		writeq(val, nic->regs + offset);
}

/**
 * bpf_nic_dma_rmb - dma_rmb()
 */
__bpf_kfunc void bpf_nic_dma_rmb(void)
{
	dma_rmb();
}

/**
 * bpf_nic_dma_wmb - dma_wmb()
 */
__bpf_kfunc void bpf_nic_dma_wmb(void)
{
	dma_wmb();
}

/**
 * bpf_nic_sleep - wait for the device
 * @nic: the device
 * @usecs: how long, a second at most
 *
 * An op that is out of time does not sleep. If it goes on waiting, it spins
 * and is cancelled like any other endless loop.
 *
 * Return: 0, or -ETIME if the op is out of time.
 */
__bpf_kfunc int bpf_nic_sleep(struct bpf_nic *nic, u32 usecs)
{
	if (time_is_before_jiffies(nic->deadline))
		return -ETIME;

	fsleep(min(usecs, USEC_PER_SEC));
	cond_resched();
	return 0;
}

__bpf_kfunc_end_defs();

/*
 * Any struct_ops program can call the barriers. The other kfuncs need a first
 * argument that only the ops of bpf_nic get.
 */
BTF_KFUNCS_START(bpf_nic_kfuncs)
BTF_ID_FLAGS(func, bpf_nic_read32, KF_SLEEPABLE)
BTF_ID_FLAGS(func, bpf_nic_write32)
BTF_ID_FLAGS(func, bpf_nic_write64)
BTF_ID_FLAGS(func, bpf_nic_dma_rmb)
BTF_ID_FLAGS(func, bpf_nic_dma_wmb)
BTF_ID_FLAGS(func, bpf_nic_sleep, KF_SLEEPABLE)
BTF_ID_FLAGS(func, bpf_nic_dma_map, KF_SLEEPABLE | KF_IMPLICIT_ARGS)
BTF_ID_FLAGS(func, bpf_nic_set_info, KF_SLEEPABLE)
BTF_ID_FLAGS(func, bpf_nic_set_link, KF_SLEEPABLE)
BTF_ID_FLAGS(func, bpf_nic_rx_missed)
BTF_ID_FLAGS(func, bpf_nic_tx_copy, KF_IMPLICIT_ARGS)
BTF_ID_FLAGS(func, bpf_nic_tx_done)
BTF_ID_FLAGS(func, bpf_nic_rx)
BTF_ID_FLAGS(func, bpf_nic_rx_busy)
BTF_KFUNCS_END(bpf_nic_kfuncs)

static const struct btf_kfunc_id_set bpf_nic_kfunc_set = {
	.owner	= THIS_MODULE,
	.set	= &bpf_nic_kfuncs,
};

/* Find the device among those that are bound to bpf_nic, and lock it */
static struct device *bpf_nic_get_device(const struct bpf_nic_ops *ops)
{
	struct device_driver *drv = &bpf_nic_pci_driver.driver;
	struct device *dev;

	dev = driver_find_device_by_name(drv, ops->device);
	if (!dev)
		return NULL;

	device_lock(dev);
	if (dev->driver == drv)
		return dev;
	device_unlock(dev);
	put_device(dev);
	return NULL;
}

static void bpf_nic_put_device(struct device *dev)
{
	device_unlock(dev);
	put_device(dev);
}

static int bpf_nic_reg(void *kdata, struct bpf_link *link)
{
	struct device *dev = bpf_nic_get_device(kdata);
	int err = -EBUSY;

	if (!dev)
		return -ENODEV;

	if (!dev_get_drvdata(dev))
		err = bpf_nic_attach(to_pci_dev(dev), kdata, link);
	bpf_nic_put_device(dev);
	return err;
}

static int bpf_nic_update(void *kdata, void *old_kdata, struct bpf_link *link)
{
	struct device *dev = bpf_nic_get_device(kdata);
	struct bpf_nic *nic;
	int err = -ENODEV;

	if (!dev)
		return err;

	nic = dev_get_drvdata(dev);
	if (nic && nic->link == link) {
		err = bpf_nic_replace(nic, kdata);
		if (err) {
			/*
			 * Go back to the old driver. bpf_nic_work() starts it,
			 * since update_mutex is held here.
			 */
			bpf_nic_halt(nic);
			nic->ops = old_kdata;
		}
	}
	bpf_nic_put_device(dev);
	return err;
}

static void bpf_nic_unreg(void *kdata, struct bpf_link *link)
{
	struct device *dev = bpf_nic_get_device(kdata);
	struct bpf_nic *nic;

	/* The link outlives an unbind of the device */
	if (!dev)
		return;

	nic = dev_get_drvdata(dev);
	if (nic && nic->link == link && nic->ops == kdata)
		bpf_nic_detach(nic);
	bpf_nic_put_device(dev);
}

static int bpf_nic_validate(void *kdata)
{
	const struct bpf_nic_ops *ops = kdata;

	if (!capable(CAP_SYS_RAWIO))
		return -EPERM;
	if (!ops->probe || !ops->remove || !ops->open || !ops->close ||
	    !ops->configure || !ops->service || !ops->xmit || !ops->tx_flush ||
	    !ops->poll || !ops->irq_enable)
		return -EINVAL;
	return 0;
}

static int bpf_nic_init_member(const struct btf_type *t,
			       const struct btf_member *member,
			       void *kdata, const void *udata)
{
	u32 offset = __btf_member_bit_offset(t, member) / 8;
	const struct bpf_nic_ops *uops = udata;
	struct bpf_nic_ops *ops = kdata;

	if (offset != offsetof(struct bpf_nic_ops, device))
		return 0;
	return strscpy(ops->device, uops->device) > 0 ? 1 : -EINVAL;
}

static int bpf_nic_check_member(const struct btf_type *t,
				const struct btf_member *member,
				const struct bpf_prog *prog)
{
	u32 offset = __btf_member_bit_offset(t, member) / 8;

	if (prog->sleepable && offset >= offsetof(struct bpf_nic_ops, xmit))
		return -EINVAL;
	return 0;
}

/*
 * A bad access to the arena or an endless loop cancels the op. The op then
 * returns this error, and the kernel resets the device.
 */
static int bpf_nic_cancelled_retval(const struct bpf_prog *prog)
{
	return -ECANCELED;
}

static int bpf_nic_init_btf(struct btf *btf)
{
	return 0;
}

static int bpf_nic_stub(struct bpf_nic *nic)
{
	return 0;
}

static int bpf_nic_stub_probe(struct bpf_nic *nic, const struct bpf_nic_hw *hw)
{
	return 0;
}

static int bpf_nic_stub_configure(struct bpf_nic *nic,
				  const struct bpf_nic_config *cfg)
{
	return 0;
}

static int bpf_nic_stub_xmit(struct bpf_nic *nic, struct bpf_nic_tx *tx)
{
	return 0;
}

static int bpf_nic_stub_poll(struct bpf_nic *nic, struct bpf_nic_poll *poll)
{
	return 0;
}

static int bpf_nic_stub_queue(struct bpf_nic *nic, u32 queue)
{
	return 0;
}

static struct bpf_nic_ops bpf_nic_stubs = {
	.probe		= bpf_nic_stub_probe,
	.remove		= bpf_nic_stub,
	.open		= bpf_nic_stub,
	.close		= bpf_nic_stub,
	.configure	= bpf_nic_stub_configure,
	.service	= bpf_nic_stub,
	.xmit		= bpf_nic_stub_xmit,
	.tx_flush	= bpf_nic_stub_queue,
	.poll		= bpf_nic_stub_poll,
	.irq_enable	= bpf_nic_stub_queue,
};

static const struct bpf_verifier_ops bpf_nic_verifier_ops = {
	.get_func_proto		= bpf_base_func_proto,
	.is_valid_access	= bpf_tracing_btf_ctx_access,
};

static struct bpf_struct_ops bpf_nic_struct_ops = {
	.verifier_ops		= &bpf_nic_verifier_ops,
	.init			= bpf_nic_init_btf,
	.init_member		= bpf_nic_init_member,
	.check_member		= bpf_nic_check_member,
	.validate		= bpf_nic_validate,
	.reg			= bpf_nic_reg,
	.update			= bpf_nic_update,
	.unreg			= bpf_nic_unreg,
	.cancelled_retval	= bpf_nic_cancelled_retval,
	.cfi_stubs		= &bpf_nic_stubs,
	.name			= "bpf_nic_ops",
	.owner			= THIS_MODULE,
};

static int __init bpf_nic_init(void)
{
	int err;

	err = register_btf_kfunc_id_set(BPF_PROG_TYPE_STRUCT_OPS,
					&bpf_nic_kfunc_set);
	if (err)
		return err;
	return register_bpf_struct_ops(&bpf_nic_struct_ops, bpf_nic_ops);
}
late_initcall(bpf_nic_init);
