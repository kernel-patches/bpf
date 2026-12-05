// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2017-2019 Red Hat, Inc. All Rights Reserved.
 * Copyright (C) 2026 Opinsys Oy
 */

/**
 * DOC: Overview
 *
 * A run is one instance of a container, from setup through init exit.
 * ``runfd()`` creates a run and returns its control file descriptor before
 * any process starts. Namespaces can be configured through file descriptors
 * before ``clone3()`` starts init.
 */

#include <linux/poll.h>
#include <linux/wait.h>
#include <uapi/linux/wait.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/anon_inodes.h>
#include <linux/runfd.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/syscalls.h>
#include <linux/uaccess.h>
#include <linux/mnt_namespace.h>
#include <linux/nsproxy.h>
#include <linux/ns_common.h>
#include <linux/nsfs.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/time_namespace.h>
#include <linux/user_namespace.h>
#include <linux/idr.h>
#include <uapi/linux/runfd.h>

void runfd_put(struct run *c)
{
	if (!c || !refcount_dec_and_test(&c->usage))
		return;

	if (c->ns)
		put_nsproxy(c->ns);
	if (c->init_pid)
		put_pid(c->init_pid);
	if (c->user_ns) {
		ns_ref_active_put(c->user_ns);
		put_user_ns(c->user_ns);
	}
	kfree(c);
}

static __poll_t runfd_poll(struct file *file, poll_table *wait)
{
	struct run *run = file->private_data;
	__poll_t mask = 0;

	poll_wait(file, &run->waitq, wait);

	if (READ_ONCE(run->state) == RUNFD_DEAD)
		mask |= EPOLLHUP;

	return mask;
}

static int runfd_release(struct inode *inode, struct file *file)
{
	struct run *run = file->private_data;

	if (run->flags & RUNFD_AUTOKILL) {
		struct pid *pid = NULL;

		scoped_guard(spinlock, &run->lock) {
			if (run->state == RUNFD_RUNNING)
				pid = get_pid(run->init_pid);
		}
		if (pid) {
			kill_pid(pid, SIGKILL, true);
			put_pid(pid);
		}
	}
	runfd_put(run);
	return 0;
}

static const struct file_operations runfd_fops = {
	.poll		= runfd_poll,
	.release	= runfd_release,
};

bool runfd_is_file(struct file *file)
{
	return file->f_op == &runfd_fops;
}

void runfd_copy(struct pid *pid, struct run *c)
{
	if (likely(!c || !is_child_reaper(pid)))
		return;

	scoped_guard(spinlock, &c->lock) {
		if (c->state != RUNFD_FORKING)
			return;
		refcount_inc(&c->usage);
		ns_of_pid(pid)->run = c;
		WRITE_ONCE(c->init_pid, get_pid(pid));
		WRITE_ONCE(c->state, RUNFD_RUNNING);
	}
}

void runfd_exit(struct pid_namespace *pid_ns, struct task_struct *tsk)
{
	struct run *c = pid_ns->run;
	struct task_struct *leader;
	kuid_t uid;
	int status;

	if (!c)
		return;

	leader = tsk->group_leader;
	uid = task_uid(leader);
	status = (tsk->signal->flags & SIGNAL_GROUP_EXIT) ?
		 tsk->signal->group_exit_code : leader->exit_code;

	scoped_guard(spinlock, &c->lock) {
		c->exit_code = status;
		c->init_uid = uid;
		WRITE_ONCE(c->state, RUNFD_DEAD);
	}

	pid_ns->run = NULL;
	__wake_up(&c->waitq, TASK_NORMAL, 0, poll_to_key(EPOLLHUP));
	runfd_put(c);
}
