// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026, Oracle and/or its affiliates. */
/*
 * Provide extra kernel BTF information for use by BPF tools.
 */
#include <linux/btf.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>

#if IS_BUILTIN(CONFIG_DEBUG_INFO_BTF_EXTRA)
extern char __start_BTF_extra[];
extern char __stop_BTF_extra[];
#endif

static int __init btf_vmlinux_extra_init(void)
{
#if IS_BUILTIN(CONFIG_DEBUG_INFO_BTF_EXTRA)
	size_t data_size = __stop_BTF_extra - __start_BTF_extra;

	if (data_size)
		sysfs_btf_add("vmlinux.extra", __start_BTF_extra, data_size, true, NULL);
#endif
	return 0;
}
subsys_initcall(btf_vmlinux_extra_init);

MODULE_DESCRIPTION("BTF extra information for vmlinux");
MODULE_LICENSE("GPL");
