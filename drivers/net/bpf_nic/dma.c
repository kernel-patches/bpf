// SPDX-License-Identifier: GPL-2.0
/*
 * The memory that the device can reach. The driver writes DMA addresses into
 * descriptors, and a bug can make them wrong. A wrong address must not corrupt
 * the kernel, so the IOMMU maps only pages of the arena:
 *
 *   driver:  start of the arena + offset ---+
 *                                           +--> page of the arena
 *   device:  dma_base + offset -------------+
 *
 *   device:  any other address ----------------> fault in the IOMMU
 */
#include <linux/iommu.h>
#include <linux/memcontrol.h>
#include <linux/vmalloc.h>

#include "nic.h"

static int bpf_nic_is_other_dev(struct device *dev, void *self)
{
	return dev != self;
}

int bpf_nic_check_isolation(struct pci_dev *pdev)
{
	struct device *dev = &pdev->dev;
	struct iommu_group *group;
	const char *why = NULL;

	group = iommu_group_get(dev);
	if (!group || !iommu_is_dma_domain(iommu_get_domain_for_dev(dev)))
		why = "no IOMMU translates its DMA";
	else if (iommu_group_for_each_dev(group, dev, bpf_nic_is_other_dev))
		why = "it shares its IOMMU group";
	else if (dev->iommu->require_direct)
		why = "the platform has mapped memory for it";
	else if (!iommu_group_has_isolated_msi(group))
		why = "its interrupts are not remapped";
	else if (!device_iommu_capable(dev, IOMMU_CAP_CACHE_COHERENCY))
		why = "its DMA is not coherent";
	else if (pdev->ats_enabled)
		why = "ATS is on, the IOMMU would wait for a hung device";
	else if (pci_num_vf(pdev))
		why = "it has VFs";
	iommu_group_put(group);

	return why ? dev_err_probe(dev, -EPERM, "refused: %s\n", why) : 0;
}

/*
 * Returns the offset of @mem in the arena. The verifier makes sure that @mem is
 * in the 4G of the arena. Check that @mem + @len is too.
 */
long bpf_nic_arena_offset(struct bpf_prog_aux *aux, void *mem, u32 len)
{
	u64 start = bpf_arena_get_kern_vm_start(aux->arena);
	u64 offset = (unsigned long)mem - start;

	return offset + len <= SZ_4G ? offset : -EFAULT;
}

/*
 * Returns the page that the device can reach at @mem, or NULL. NAPI can use the
 * page without a reference, since it stays mapped until NAPI is stopped.
 */
struct page *bpf_nic_dma_page(struct bpf_nic *nic, void *mem)
{
	return xa_load(&nic->dma_pages, PFN_DOWN(mem - READ_ONCE(nic->arena)));
}

/*
 * Map one page, and hold a reference to it until it is unmapped. Even if the
 * driver frees the page, nobody else gets it while the device can write to it.
 */
static int bpf_nic_map_page(struct bpf_nic *nic, void *mem, long offset)
{
	struct page *page = vmalloc_to_page(mem);
	int err = -EFAULT;

	if (!page || !get_page_unless_zero(page))
		return err;
	/* Another CPU could have freed it before we took the reference */
	if (vmalloc_to_page(mem) != page)
		goto err_put;

	err = xa_insert(&nic->dma_pages, PFN_DOWN(offset), NULL, GFP_KERNEL);
	if (err)
		goto err_put;

	err = dma_iova_link(&nic->pdev->dev, &nic->iova, page_to_phys(page),
			    offset, PAGE_SIZE, DMA_BIDIRECTIONAL, 0);
	if (err)
		goto err_erase;
	/* Store the page last: NAPI must not see one that an error path puts */
	xa_store(&nic->dma_pages, PFN_DOWN(offset), page, GFP_KERNEL);
	return 0;

err_erase:
	xa_erase(&nic->dma_pages, PFN_DOWN(offset));
err_put:
	put_page(page);
	return err;
}

void bpf_nic_dma_unmap_all(struct bpf_nic *nic)
{
	static DEFINE_MUTEX(uncharge_lock);	/* devices can share pages */
	unsigned long index, run = 0;
	struct page *page;

	/* One IOTLB flush for each run of pages. It is never deferred. */
	xa_for_each(&nic->dma_pages, index, page) {
		run++;
		if (xa_load(&nic->dma_pages, index + 1))
			continue;
		dma_iova_unlink(&nic->pdev->dev, &nic->iova,
				PFN_PHYS(index + 1 - run), PFN_PHYS(run),
				DMA_BIDIRECTIONAL, 0);
		run = 0;
	}

	mutex_lock(&uncharge_lock);
	xa_for_each(&nic->dma_pages, index, page) {
		/*
		 * A socket can still hold this page. Uncharge it, so that the
		 * cgroup does not pay for it and for the next driver too.
		 */
		if (page_ref_count(page) > 2)
			memcg_kmem_uncharge_page(page, 0);
		put_page(page);
	}
	mutex_unlock(&uncharge_lock);
	xa_destroy(&nic->dma_pages);
}

__bpf_kfunc_start_defs();

/**
 * bpf_nic_dma_map - let the device read and write pages of the arena
 * @nic: the device
 * @mem__arena: memory from bpf_arena_alloc_pages()
 * @size: a multiple of the page size
 * @aux: implicit argument
 *
 * The DMA address is &bpf_nic_hw.dma_base plus the offset in the arena. The
 * mapping lasts until the next reset.
 *
 * Return: 0 or a negative errno.
 */
__bpf_kfunc int bpf_nic_dma_map(struct bpf_nic *nic, void *mem__arena, u32 size,
				struct bpf_prog_aux *aux)
{
	long offset = bpf_nic_arena_offset(aux, mem__arena, size);
	u32 done;
	int err;

	if (offset < 0 || !size || !PAGE_ALIGNED(offset | size))
		return -EINVAL;

	WRITE_ONCE(nic->arena, mem__arena - offset);
	for (done = 0; done < size; done += PAGE_SIZE) {
		err = bpf_nic_map_page(nic, mem__arena + done, offset + done);
		if (err)
			return err;
		cond_resched();
	}
	return dma_iova_sync(&nic->pdev->dev, &nic->iova, offset, size);
}

__bpf_kfunc_end_defs();
