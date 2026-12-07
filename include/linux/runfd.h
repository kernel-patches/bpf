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
struct pid_namespace;
struct task_struct;

#ifdef CONFIG_RUNFD
bool runfd_is_file(struct file *file);
struct nsproxy *runfd_get_nsproxy(struct file *file);
void runfd_copy(struct pid *pid, struct file *file);
void runfd_exit(struct pid_namespace *pid_ns, struct task_struct *tsk);
#else
static inline bool runfd_is_file(struct file *file)
{
	return false;
}

static inline struct nsproxy *runfd_get_nsproxy(struct file *file)
{
	return NULL;
}

static inline void runfd_copy(struct pid *pid, struct file *file)
{
}

static inline void runfd_exit(struct pid_namespace *pid_ns,
			      struct task_struct *tsk)
{
}
#endif /* CONFIG_RUNFD */

#endif /* _LINUX_RUNFD_H */
