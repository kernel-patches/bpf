/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (C) 2017-2019 Red Hat, Inc. All Rights Reserved.
 * Copyright (C) 2026 Opinsys Oy
 */

#ifndef _LINUX_RUNFD_H
#define _LINUX_RUNFD_H

#include <linux/types.h>

struct file;
struct nsproxy;
struct pid;

#ifdef CONFIG_RUNFD
bool runfd_is_file(struct file *file);
#else
static inline bool runfd_is_file(struct file *file)
{
	return false;
}
#endif /* CONFIG_RUNFD */

#endif /* _LINUX_RUNFD_H */
