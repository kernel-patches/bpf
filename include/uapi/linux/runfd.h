/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * Copyright (C) 2017-2019 Red Hat, Inc. All Rights Reserved.
 * Copyright (C) 2026 Opinsys Oy
 */

#ifndef _UAPI_LINUX_RUNFD_H
#define _UAPI_LINUX_RUNFD_H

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

#endif /* _UAPI_LINUX_RUNFD_H */
