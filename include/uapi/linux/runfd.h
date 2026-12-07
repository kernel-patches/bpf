/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * Copyright (C) 2017-2019 Red Hat, Inc. All Rights Reserved.
 * Copyright (C) 2026 Opinsys Oy
 */

#ifndef _UAPI_LINUX_RUNFD_H
#define _UAPI_LINUX_RUNFD_H

#include <linux/ioctl.h>

/**
 * enum runfd_flags - Flags for runfd()
 * @RUNFD_AUTOKILL:	Send %SIGKILL to run init on final fd release.
 *
 * Every run created by runfd() allocates a full set of
 * detached namespaces owned by a fresh user namespace and sets %O_CLOEXEC
 * on the returned control file descriptor.
 */
enum runfd_flags {
	RUNFD_AUTOKILL	= 0x00000001,
};

#define RUNFD_IOCTL_MAGIC	0xB9

/**
 * DOC: RUNFD_GET_NSFD
 *
 * ``ioctl(run_fd, RUNFD_GET_NSFD, nstype)`` opens an ``nsfs`` file
 * descriptor (with ``O_CLOEXEC``) for the member namespace identified by
 * ``nstype`` (one of ``CLONE_NEWNS``, ``CLONE_NEWCGROUP``,
 * ``CLONE_NEWUTS``, ``CLONE_NEWIPC``, ``CLONE_NEWUSER``, ``CLONE_NEWPID``,
 * ``CLONE_NEWNET``, or ``CLONE_NEWTIME``).
 *
 * Requires ``CAP_SYS_ADMIN`` in the run's user namespace.
 * Opening ``CLONE_NEWPID`` additionally requires running in an ancestor
 * active PID namespace and that run init is running.
 */
#define RUNFD_GET_NSFD	_IO(RUNFD_IOCTL_MAGIC, 0x01)

/**
 * DOC: RUNFD_SHARE_NSFD
 *
 * ``ioctl(run_fd, RUNFD_SHARE_NSFD, ns_fd)`` replaces the corresponding
 * member namespace of ``run_fd`` with ``ns_fd`` (``CLONE_NEWCGROUP``,
 * ``CLONE_NEWIPC``, ``CLONE_NEWUTS``, ``CLONE_NEWNET``, or ``CLONE_NEWTIME``)
 * while ``run_fd`` is in ``RUNFD_NEW``.
 *
 * Requires ``CAP_SYS_ADMIN`` in the run's user namespace, plus
 * ``CAP_SYS_ADMIN`` in ``ns_fd``'s owning user namespace when the caller is
 * not already a member of ``ns_fd``. Fails with ``-EBUSY`` while the run's
 * namespace set is held by another user.
 */
#define RUNFD_SHARE_NSFD	_IO(RUNFD_IOCTL_MAGIC, 0x02)

#endif /* _UAPI_LINUX_RUNFD_H */
