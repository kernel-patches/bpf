/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (C) 2017-2019 Red Hat, Inc. All Rights Reserved.
 * Copyright (C) 2026 Opinsys Oy
 */

#ifndef _LINUX_RUNFD_H
#define _LINUX_RUNFD_H

#include <linux/refcount.h>
#include <linux/spinlock.h>
#include <linux/uidgid.h>
#include <linux/wait.h>
#include <uapi/linux/runfd.h>

#define RUNFD_ALL_FLAGS	RUNFD_AUTOKILL

struct file;
struct kernel_clone_args;
struct nsproxy;
struct pid;
struct pid_namespace;
struct rusage;
struct siginfo;
struct task_struct;
struct user_namespace;
struct waitid_info;

/**
 * enum runfd_state - run lifecycle states
 * @RUNFD_INIT:	Build phase after ``runfd()`` before any
 *			process has entered. ``RUNFD_SHARE_NSFD`` is
 *			permitted, ID mappings may be configured on the owning
 *			user namespace, and ``"/"`` must be mounted in the
 *			mount namespace before entry.
 * @RUNFD_FORKING:	Bootstrap phase while the first
 *			``clone3(CLONE_INTO_RUN)`` call creates PID 1.
 *			Concurrent callers wait killably; reverts to
 *			%RUNFD_INIT if ``copy_process()`` fails, or advances
 *			to %RUNFD_RUNNING once PID 1 is attached.
 * @RUNFD_RUNNING:	Live phase while PID 1 is attached. Subsequent
 *			``clone3(CLONE_INTO_RUN)`` calls join the PID
 *			namespace until teardown begins,
 *			``RUNFD_GET_NSFD(CLONE_NEWPID)`` and
 *			``pidfd_send_signal()`` are enabled, and
 *			``RUNFD_SHARE_NSFD`` returns ``-EBUSY``.
 * @RUNFD_DEAD:	Terminal phase entered after PID 1 exits and the PID
 *			namespace has killed and reaped all member processes.
 *			``poll()`` reports ``EPOLLHUP`` and
 *			``waitid(P_RUNFD, ...)`` reports PID 1's exit status
 *			without consuming it.
 *
 * State transitions advance from %RUNFD_INIT through %RUNFD_FORKING and
 * %RUNFD_RUNNING to %RUNFD_DEAD, reverting from %RUNFD_FORKING to
 * %RUNFD_INIT only if the initial bootstrap fork fails.
 */
enum runfd_state {
	RUNFD_INIT	= 0,
	RUNFD_FORKING	= 1,
	RUNFD_RUNNING	= 2,
	RUNFD_DEAD	= 3,
};

struct run {
	refcount_t		usage;
	int			exit_code;
#ifdef CONFIG_SECURITY
	void			*security;
#endif
	struct user_namespace	*user_ns;
	struct nsproxy		*ns;
	struct pid		*init_pid;
	kuid_t			init_uid;
	spinlock_t		lock;		/* Guards run lifecycle state */
	wait_queue_head_t	waitq;
	unsigned int		flags;
	enum runfd_state	state;
};

#ifdef CONFIG_RUNFD
void runfd_put(struct run *c);
bool runfd_is_file(struct file *file);
void runfd_copy(struct pid *pid, struct run *run);
void runfd_exit(struct pid_namespace *pid_ns, struct task_struct *tsk);
long runfd_waitid(int upid, struct waitid_info *infop, int options,
		  struct rusage *ru);
int runfd_send_signal(struct file *file, int sig,
		      struct siginfo __user *info, unsigned int flags);
int runfd_prepare_fork(struct kernel_clone_args *args);
int runfd_finish_fork(struct kernel_clone_args *args,
		      struct task_struct *p);
#else
static inline void runfd_put(struct run *c)
{
}

static inline bool runfd_is_file(struct file *file)
{
	return false;
}

static inline void runfd_copy(struct pid *pid, struct run *run)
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
