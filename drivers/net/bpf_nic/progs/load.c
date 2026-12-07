// SPDX-License-Identifier: GPL-2.0
/*
 * The loader of the NIC drivers in BPF. It attaches a driver to a PCI function,
 * or updates the BPF driver that the function already has.
 *
 * This file is built once for each driver. SKEL is the file with the light
 * skeleton of that driver, struct drv.
 */
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <stdio.h>
#include <string.h>
#include <linux/kernel.h>

#include SKEL
#include "../ops.h"

static char pin[PATH_MAX];
static const char *dev;

/* Paths are relative to the directory of the function in sysfs */
static unsigned int sysfs_read(const char *path)
{
	int fd = open(path, O_RDONLY);
	char val[16] = {};

	if (fd < 0 || read(fd, val, sizeof(val) - 1) < 0)
		err(1, "%s", path);
	close(fd);
	return strtoul(val, NULL, 0);
}

static int sysfs_write(const char *path, const char *val)
{
	int fd = open(path, O_WRONLY), ret;

	if (fd < 0)
		return fd;
	ret = write(fd, val, strlen(val));
	close(fd);
	return ret;
}

static bool is_supported(const struct drv *skel)
{
	for (int i = 0; i < ARRAY_SIZE(skel->rodata->pci_devices); i++)
		if (sysfs_read("device") == skel->rodata->pci_devices[i])
			return sysfs_read("vendor") == skel->rodata->pci_vendor;
	return false;
}

/*
 * Unbind the old driver, set the type of the IOMMU group, bind the new driver.
 * Ignore errors of these steps, since some of them may not be needed. The
 * caller finds out whether the new driver has the card.
 */
static void rebind(const char *unbind, const char *driver, const char *iommu)
{
	if (sysfs_write("driver_override", driver) < 0)
		err(1, "driver_override");
	sysfs_write(unbind, dev);
	sysfs_write("iommu_group/type", iommu);
	sysfs_write("subsystem/drivers_probe", dev);
}

static void take_card(void)
{
	if (!access("virtfn0", F_OK))
		errx(1, "%s has VFs, and would lose them", dev);
	rebind("driver/unbind", "bpf_nic", "DMA");
}

static void give_card_back(void)
{
	rebind("subsystem/drivers/bpf_nic/unbind", "\n", "auto");
	unlink(pin);
	if (access("driver", F_OK))
		errx(1, "no other driver has taken %s", dev);
}

static int pin_cmd(enum bpf_cmd cmd, int fd)
{
	union bpf_attr attr = { .pathname = (long)pin, .bpf_fd = fd };

	return skel_sys_bpf(cmd, &attr, offsetofend(union bpf_attr, bpf_fd));
}

static void load_driver(struct drv *skel)
{
	struct bpf_nic_ops ops = {};
	static char log[1 << 24];

	/* The skeleton fills in the rest of the ops */
	snprintf(ops.device, sizeof(ops.device), "%s", dev);
	skel->maps.driver.initial_value = (long)&ops;
	skel->maps.arena.max_entries = skel->rodata->arena_size / getpagesize();
	if (!drv__load(skel))
		return;
	if (errno == ENOENT)
		errx(1, "the kernel lacks CONFIG_BPF_NIC or a kfunc");

	/* The load failed. Try again, to get the log of the verifier. */
	skel->ctx.log_level = 1;
	skel->ctx.log_buf = (long)log;
	skel->ctx.log_size = sizeof(log);
	if (drv__load(skel))
		err(1, "%sload", log);
}

static void update_driver(const struct drv *skel)
{
	union bpf_attr attr = {
		.link_update.link_fd = pin_cmd(BPF_OBJ_GET, 0),
		.link_update.new_map_fd = skel->maps.driver.map_fd,
	};

	if ((int)attr.link_update.link_fd < 0)
		err(1, "open %s", pin);
	if (skel_sys_bpf(BPF_LINK_UPDATE, &attr, sizeof(attr.link_update)))
		err(1, "update %s (see dmesg)", dev);
}

/*
 * The first attach shows which driver has the card:
 *
 *	0	bpf_nic without a BPF driver: pin the link
 *	EBUSY	bpf_nic with a BPF driver: update the link that is pinned
 *	ENODEV	not bpf_nic: take the card, attach again, pin the link
 */
static void attach_driver(struct drv *skel)
{
	int link = drv__driver__attach(skel);

	if (link < 0 && errno == EBUSY)
		return update_driver(skel);
	if (link < 0 && errno != ENODEV)
		err(1, "attach to %s, left as it was (see dmesg)", dev);
	if (link < 0) {
		take_card();
		link = drv__driver__attach(skel);
	}
	if (link < 0) {
		warn("attach to %s (see dmesg)", dev);
	} else {
		unlink(pin);	/* left by a link whose device was unbound */
		if (!pin_cmd(BPF_OBJ_PIN, link))
			return;
		warn("pin %s (needs bpffs)", pin);
	}
	give_card_back();
	exit(1);
}

int main(int argc, char **argv)
{
	bool off = argc == 3 && !strcmp(argv[2], "off");
	struct drv *skel = drv__open();

	if (argc != 2 && !off)
		errx(2, "usage: %s 0000:01:00.0 [off]", argv[0]);
	if (!skel || chdir("/sys/bus/pci/devices") || chdir(argv[1]))
		err(1, "%s", argv[1]);
	dev = basename(getcwd(NULL, 0));
	if (!is_supported(skel))
		errx(1, "%s is not a card of this driver", dev);

	/* bpffs takes no dots */
	snprintf(pin, sizeof(pin), "/sys/fs/bpf/nic-%s", dev);
	*strchr(pin, '.') = '_';

	if (off) {
		give_card_back();
		return 0;
	}

	load_driver(skel);
	attach_driver(skel);
	return 0;
}
