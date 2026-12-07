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
#include <linux/refcount.h>
#include <linux/spinlock.h>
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
#include <linux/cgroup_namespace.h>
#include <linux/ipc_namespace.h>
#include <linux/mnt_namespace.h>
#include <linux/nsproxy.h>
#include <linux/ns_common.h>
#include <linux/nsfs.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/time_namespace.h>
#include <linux/user_namespace.h>
#include <linux/uts_namespace.h>
#include <net/net_namespace.h>
#include <linux/idr.h>
#include <uapi/linux/runfd.h>

#define RUNFD_ALL_FLAGS	RUNFD_AUTOKILL

/**
 * enum runfd_state - run lifecycle states
 * @RUNFD_NEW:	Build phase after ``runfd()`` before any
 *			process has entered. ``RUNFD_SHARE_NSFD`` is
 *			permitted, and ``"/"`` must be mounted in the mount
 *			namespace before entry.
 * @RUNFD_STARTING:	Bootstrap phase while the first
 *			``clone3(CLONE_INTO_RUNFD)`` call creates PID 1.
 *			Concurrent callers wait killably; reverts to
 *			%RUNFD_NEW if ``copy_process()`` fails, or advances
 *			to %RUNFD_RUNNING once PID 1 is attached.
 * @RUNFD_RUNNING:	Live phase while PID 1 is attached. Subsequent
 *			``clone3(CLONE_INTO_RUNFD)`` calls join the PID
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
 * State transitions advance from %RUNFD_NEW through %RUNFD_STARTING and
 * %RUNFD_RUNNING to %RUNFD_DEAD, reverting from %RUNFD_STARTING to
 * %RUNFD_NEW only if the initial bootstrap fork fails.
 */
enum runfd_state {
	RUNFD_NEW	= 0,
	RUNFD_STARTING	= 1,
	RUNFD_RUNNING	= 2,
	RUNFD_DEAD	= 3,
};

struct run {
	refcount_t		usage;
	int			exit_code;
	struct user_namespace	*user_ns;
	struct nsproxy		*ns;
	struct pid		*init_pid;
	kuid_t			init_uid;
	spinlock_t		lock;		/* Guards run lifecycle state */
	wait_queue_head_t	waitq;
	unsigned int		flags;
	enum runfd_state	state;
};

static void runfd_put(struct run *c)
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

static long runfd_get_nsfd(struct run *run, unsigned long nstype)
{
	struct ns_common *ns = NULL;

	if (nstype > UINT_MAX)
		return -EINVAL;
	if (!ns_capable(run->user_ns, CAP_SYS_ADMIN))
		return -EPERM;

	if (nstype == CLONE_NEWPID) {
		if (!pidns_is_ancestor(run->ns->pid_ns_for_children,
				       task_active_pid_ns(current)))
			return -EXDEV;
		if (READ_ONCE(run->state) != RUNFD_RUNNING)
			return -ESRCH;
	}

	scoped_guard(spinlock, &run->lock) {
		switch (nstype) {
		case CLONE_NEWNS:
			ns = from_mnt_ns(run->ns->mnt_ns);
			break;
		case CLONE_NEWCGROUP:
			ns = to_ns_common(run->ns->cgroup_ns);
			break;
		case CLONE_NEWUTS:
			ns = to_ns_common(run->ns->uts_ns);
			break;
		case CLONE_NEWIPC:
			ns = to_ns_common(run->ns->ipc_ns);
			break;
		case CLONE_NEWUSER:
			ns = to_ns_common(run->user_ns);
			break;
		case CLONE_NEWPID:
			ns = to_ns_common(run->ns->pid_ns_for_children);
			break;
		case CLONE_NEWNET:
			ns = to_ns_common(run->ns->net_ns);
			break;
		case CLONE_NEWTIME:
#ifdef CONFIG_TIME_NS
			ns = to_ns_common(run->ns->time_ns);
			break;
#else
			return -EOPNOTSUPP;
#endif
		default:
			return -EINVAL;
		}

		if (!__ns_ref_get(ns))
			return -ESRCH;
	}

	return open_namespace(ns);
}

static long runfd_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct run *run = file->private_data;

	switch (cmd) {
	case RUNFD_GET_NSFD:
		return runfd_get_nsfd(run, arg);
	default:
		return -ENOIOCTLCMD;
	}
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
	.unlocked_ioctl	= runfd_ioctl,
	.compat_ioctl	= runfd_ioctl,
	.release	= runfd_release,
};

bool runfd_is_file(struct file *file)
{
	return file->f_op == &runfd_fops;
}

void runfd_copy(struct pid *pid, struct file *file)
{
	struct run *c;

	if (likely(!file || !is_child_reaper(pid)))
		return;

	c = file->private_data;

	scoped_guard(spinlock, &c->lock) {
		if (c->state != RUNFD_STARTING)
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

static struct user_namespace *runfd_create_user_ns(void)
{
	struct user_namespace *user_ns;
	struct cred *new;
	int ret;

	new = prepare_creds();
	if (!new)
		return ERR_PTR(-ENOMEM);

	ret = create_user_ns(new);
	if (ret < 0) {
		abort_creds(new);
		return ERR_PTR(ret);
	}

	user_ns = get_user_ns(new->user_ns);
	abort_creds(new);
	return user_ns;
}

static struct run *runfd_create(unsigned int flags)
{
	u64 clone_flags = CLONE_NEWNS | CLONE_EMPTY_MNTNS | CLONE_NEWPID |
			  CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC |
			  CLONE_NEWNET |
			  (IS_ENABLED(CONFIG_TIME_NS) ? CLONE_NEWTIME : 0);
	struct user_namespace *user_ns;
	struct nsproxy *ns;
	struct run *c;
	int ret;

	c = kzalloc_obj(*c, GFP_KERNEL);
	if (!c)
		return ERR_PTR(-ENOMEM);

	init_waitqueue_head(&c->waitq);
	spin_lock_init(&c->lock);
	refcount_set(&c->usage, 1);
	c->flags = flags;

	user_ns = runfd_create_user_ns();
	if (IS_ERR(user_ns)) {
		ret = PTR_ERR(user_ns);
		goto err_put;
	}
	c->user_ns = user_ns;
	ns_ref_active_get(user_ns);

	if (!ns_capable(user_ns, CAP_SYS_ADMIN)) {
		ret = -EPERM;
		goto err_put;
	}

	ns = create_new_namespaces(clone_flags, current, user_ns, NULL);
	if (IS_ERR(ns)) {
		ret = PTR_ERR(ns);
		goto err_put;
	}

	if (ns->time_ns != ns->time_ns_for_children) {
		get_time_ns(ns->time_ns_for_children);
		put_time_ns(ns->time_ns);
		ns->time_ns = ns->time_ns_for_children;
	}
	c->ns = ns;
	nsproxy_ns_active_get(ns);

	return c;

err_put:
	runfd_put(c);
	return ERR_PTR(ret);
}

/**
 * sys_runfd - Create a run and return its file descriptor
 * @flags: Combination of &enum runfd_flags values
 *
 * Allocate a run owning a fresh child user namespace (with the caller's
 * effective UID and GID as owner and initially empty ID mappings), an empty
 * mount namespace, and new PID, UTS, IPC, network, cgroup, and time
 * namespaces. The time namespace requires ``CONFIG_TIME_NS``. Control
 * operations authorize against capabilities in the run's owning user
 * namespace.
 *
 * Return: Close-on-exec run file descriptor on success, negative error code
 *         on failure.
 */
SYSCALL_DEFINE1(runfd, unsigned int, flags)
{
	struct run *c;
	int fd;

	if (flags & ~RUNFD_ALL_FLAGS)
		return -EINVAL;

	c = runfd_create(flags);
	if (IS_ERR(c))
		return PTR_ERR(c);

	fd = anon_inode_getfd("runfd", &runfd_fops, c, O_RDWR | O_CLOEXEC);
	if (fd < 0)
		runfd_put(c);

	return fd;
}
