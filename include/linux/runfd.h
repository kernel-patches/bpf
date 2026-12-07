/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (C) 2017-2019 Red Hat, Inc. All Rights Reserved.
 * Copyright (C) 2026 Opinsys Oy
 */

#ifndef _LINUX_RUNFD_H
#define _LINUX_RUNFD_H

#include <linux/types.h>

struct file;
struct kernel_clone_args;
struct nsproxy;
struct pid;
struct pid_namespace;
struct rusage;
struct siginfo;
struct task_struct;
struct waitid_info;

#ifdef CONFIG_RUNFD
bool runfd_is_file(struct file *file);
struct nsproxy *runfd_get_nsproxy(struct file *file);
void runfd_copy(struct pid *pid, struct file *file);
void runfd_exit(struct pid_namespace *pid_ns, struct task_struct *tsk);
long runfd_waitid(int upid, struct waitid_info *infop, int options,
		  struct rusage *ru);
int runfd_send_signal(struct file *file, int sig,
		      struct siginfo __user *info, unsigned int flags);
int runfd_prepare_fork(struct kernel_clone_args *args);
int runfd_finish_fork(struct kernel_clone_args *args,
		      struct task_struct *p);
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

static inline long runfd_waitid(int upid, struct waitid_info *infop,
				int options, struct rusage *ru)
{
	return -EINVAL;
}

static inline int runfd_send_signal(struct file *file, int sig,
				    struct siginfo __user *info,
				    unsigned int flags)
{
	return -EBADF;
}

static inline int runfd_prepare_fork(struct kernel_clone_args *args)
{
	return -EINVAL;
}

static inline int runfd_finish_fork(struct kernel_clone_args *args,
				    struct task_struct *p)
{
	return 0;
}
#endif /* CONFIG_RUNFD */

#endif /* _LINUX_RUNFD_H */
