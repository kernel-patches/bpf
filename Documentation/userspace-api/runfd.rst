.. SPDX-License-Identifier: GPL-2.0

===========
runfd uAPI
===========

Overview
========

.. kernel-doc:: kernel/runfd.c
   :doc: Overview

The manager sets up the run from the outside. Its own credentials, root
directory and namespaces never change, so a multi-threaded manager can drive
the whole setup without helper processes.

runfd(2) allocates the following namespaces for each run:

=========  ========================================  ===========
Namespace  Initial state                             Replaceable
=========  ========================================  ===========
user       owned by the caller, no ID mappings       no
mount      empty                                     no
PID        new, no processes                         no
UTS        new                                       yes
IPC        new                                       yes
network    new                                       yes
cgroup     new                                       yes
time       new, if ``CONFIG_TIME_NS`` is enabled     yes
=========  ========================================  ===========

Replaceable namespaces can be swapped for existing ones with
``RUNFD_SHARE_NSFD`` before the run starts. It fails with ``-EBUSY`` while
``FSCONFIG_SET_RUNFD`` is binding a filesystem context to the run.

Lifecycle
=========

A run moves through four states:

==================  =====================================================
State               Meaning
==================  =====================================================
``RUNFD_NEW``       Being set up. No process has entered the run.
``RUNFD_STARTING``  The first clone3(2) is creating init.
``RUNFD_RUNNING``   Init is running. Other processes can join.
``RUNFD_DEAD``      Init has exited and the PID namespace has been reaped.
==================  =====================================================

A run returns from ``RUNFD_STARTING`` to ``RUNFD_NEW`` only if creating init
fails. The operations on a run depend on its state:

============================  ===========  ========  ========  ============
Operation                     NEW          STARTING  RUNNING   DEAD
============================  ===========  ========  ========  ============
``RUNFD_SHARE_NSFD``          yes          -EBUSY    -EBUSY    -EBUSY
``RUNFD_GET_NSFD``, PID       -ESRCH       -ESRCH    yes       -ESRCH
``RUNFD_GET_NSFD``, others    yes          yes       yes       yes
``clone3(CLONE_INTO_RUNFD)``  starts init  waits     joins     -ESRCH
``pidfd_send_signal()``       -ESRCH       -ESRCH    yes       -ESRCH
``waitid(P_RUNFD)``           -ECHILD      waits     waits     exit status
``poll()``                    none         none      none      ``EPOLLHUP``
============================  ===========  ========  ========  ============

Setting up a run
================

A run is set up and started in the following steps:

1. Create the run with runfd(2).
2. Optionally, replace namespaces with ``RUNFD_SHARE_NSFD``.
3. Install ID mappings with ``NS_SET_IDMAP``.
4. Create filesystems with ``FSCONFIG_SET_RUNFD`` and fsmount(2).
5. Install the root mount and other mounts with ``MOVE_MOUNT_T_MNTNS``.
6. Start init with ``clone3(CLONE_INTO_RUNFD)``.

ID mappings
-----------

The user namespace of a new run has no ID mappings. Instead of writing
``/proc/<pid>/uid_map`` and ``/proc/<pid>/gid_map`` of a helper task, the
manager installs them on the user namespace descriptor::

    run_fd = runfd(RUNFD_AUTOKILL);
    userns_fd = ioctl(run_fd, RUNFD_GET_NSFD, CLONE_NEWUSER);

    struct userns_idmap_extent ext = {
            .first = 0,
            .lower_first = 1000,
            .count = 1,
    };
    struct userns_idmap map = {
            .nr_uid_extents = 1,
            .nr_gid_extents = 1,
            .uid_extents = (__u64)(uintptr_t)&ext,
            .gid_extents = (__u64)(uintptr_t)&ext,
    };

    ioctl(userns_fd, NS_SET_IDMAP, &map);

``NS_SET_IDMAP`` works as follows:

- All requested UID, GID and project ID mappings are validated before any
  changes are made. If any mapping fails, no mapping or setgroups policy
  changes. Each type of mapping can be set only once; omitted types are
  left unchanged.
- Installing a GID mapping denies setgroups(2) unless the request includes
  ``USERNS_SETGROUPS_ALLOWED`` and setgroups(2) has not already been denied.
- The caller must be in the run's user namespace or its parent, and must have
  ``CAP_SYS_ADMIN`` in the run's user namespace. The normal user namespace
  mapping restrictions, including authorization of the parent IDs, apply.

An unprivileged manager can therefore pass ``userns_fd`` over ``SCM_RIGHTS``
to a privileged helper in the parent user namespace, which installs mappings
the manager is not allowed to install itself.

Filesystems
-----------

A filesystem context is bound to a run with ``FSCONFIG_SET_RUNFD``. The
superblock is then created for the run, even though the manager has not
entered it::

    fs_fd = fsopen("tmpfs", FSOPEN_CLOEXEC);
    fsconfig(fs_fd, FSCONFIG_SET_RUNFD, NULL, NULL, run_fd);
    fsconfig(fs_fd, FSCONFIG_CMD_CREATE, NULL, NULL, 0);
    root_fd = fsmount(fs_fd, FSMOUNT_CLOEXEC, 0);

A bound context uses the user and network namespaces of the run. The
following filesystems can be bound:

==========  ==========================================================
Filesystem  Notes
==========  ==========================================================
tmpfs
ramfs
devpts      Never reserves ptys for the host. ``ptmx`` is owned by root
            of the run, if mapped. ``uid=`` and ``gid=`` must be mapped
            in the run.
proc        Uses the run's PID namespace, which must be a descendant of
            the caller's PID namespace. ``pidns=`` is rejected.
mqueue      Uses the run's IPC namespace.
==========  ==========================================================

For proc and mqueue, the user namespace owning the PID or IPC namespace
becomes the user namespace of the context, and the caller must also have
``CAP_SYS_ADMIN`` in it.

A caller with ``CAP_SYS_ADMIN`` in its own mount namespace can also bind
filesystems that support being mounted into a user namespace from outside
it, such as nfs.

``FSCONFIG_SET_RUNFD`` is only accepted on a fresh fsopen(2) context. Pass
``NULL`` for both key and value, and the run fd as the last argument. Once
parameter parsing has begun, even if the filesystem rejected the parameter,
or the context has left the creation phase, it is too late to bind it.
A successful bind also prevents rebinding.

===============  ==========================================================
Error            Cause
===============  ==========================================================
``-EBADF``       Either nonnegative fd is not open.
``-EBUSY``       The context is no longer in a phase that allows binding.
``-EINVAL``      Invalid arguments or descriptor types, or a proc PID
                 namespace outside the caller's PID namespace subtree.
``-EPERM``       No ``CAP_SYS_ADMIN`` in the run's user namespace or in
                 the different user namespace selected by the filesystem.
``-EOPNOTSUPP``  The kernel or filesystem does not support binding to a run,
                 or the filesystem cannot be rebound to the run.
===============  ==========================================================

If validation fails before the kernel resets the context, the context is
unchanged. If filesystem initialization or namespace selection fails after
that reset, discard the context and start again with fsopen(2).

A caller without ``CAP_SYS_ADMIN`` in its own mount namespace is restricted:

- fsopen(2) succeeds only for filesystems in the table above and does not
  load filesystem modules.
- The context rejects every command other than ``FSCONFIG_SET_RUNFD`` with
  ``-EPERM`` until the context is bound.

fsmount(2) on a bound context works as follows:

- The caller must have ``CAP_SYS_ADMIN`` in the user namespace of the
  context.
- ``FSMOUNT_NAMESPACE`` is rejected with ``-EINVAL``.
- The detached mount is owned by the user namespace of the context and
  records the run's mount namespace as its origin. Ordinary move_mount(2)
  can attach it in the caller's current mount namespace, even outside the
  run, subject to the usual mount permission checks. With
  ``MOVE_MOUNT_T_MNTNS``, the origin must match either the destination
  or the caller's current mount namespace. The caller must have
  ``CAP_SYS_ADMIN`` in the user namespace owning the destination mount
  namespace.

Mounts
------

The mount namespace of a new run is empty. move_mount(2) with
``MOVE_MOUNT_T_MNTNS`` takes the mount namespace descriptor as ``to_dfd`` and
populates it without entering it::

    mntns_fd = ioctl(run_fd, RUNFD_GET_NSFD, CLONE_NEWNS);

    move_mount(root_fd, "", mntns_fd, "/",
               MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_MNTNS);
    move_mount(AT_FDCWD, "/usr", mntns_fd, "usr",
               MOVE_MOUNT_T_MNTNS | MOVE_MOUNT_CLONE);

``to_pathname`` selects where the mount is attached:

=================  =========================================================
``to_pathname``    Effect
=================  =========================================================
``"/"``            Installs the root mount of the run. Fails with ``-EBUSY``
                   once the root mount is installed, and with ``-EINVAL``
                   together with ``MOVE_MOUNT_BENEATH``.
relative path      Resolved beneath the root mount of the run. Fails with
                   ``-ENOENT`` until the root mount is installed.
absolute path      Fails with ``-EINVAL``.
=================  =========================================================

``MOVE_MOUNT_CLONE`` selects the source:

- Without it, the source must be a detached mount tree, such as one returned
  by fsmount(2) or by open_tree(2) with ``OPEN_TREE_CLONE``.
- With it, the source is a path in the caller's mount namespace. The tree is
  cloned recursively into the run, without requiring ``CAP_SYS_ADMIN`` in the
  caller's mount namespace.

``MOVE_MOUNT_CLONE`` is valid only together with ``MOVE_MOUNT_T_MNTNS``.

Further rules:

- The caller must have ``CAP_SYS_ADMIN`` in the user namespace of the run.
- ``MOVE_MOUNT_T_EMPTY_PATH`` and ``MOVE_MOUNT_SET_GROUP`` are rejected with
  ``-EINVAL``.
- A source mount namespace owned by an ancestor or unrelated user namespace
  is treated as foreign. The attached tree's mount flags are locked as in a
  less privileged mount namespace. Individual locked mounts cannot be
  unmounted inside the run. With ``MOVE_MOUNT_CLONE``, clones of shared
  mounts in a foreign source tree become slaves of their source.
- ``MOVE_MOUNT_T_MNTNS`` remains available after the run has started, so
  mounts can be added to a running run.

Starting and supervising a run
==============================

Once the root mount is installed, ``clone3(CLONE_INTO_RUNFD)`` starts init as
PID 1 of the run. Before that, it fails with ``-ENOENT``. Later calls create
additional processes in the running run.

The following example uses itself as a static init program. It copies the
executable from ``/proc/self/exe`` into a detached tmpfs, installs that mount
as the run's root, then starts and reaps init. With procfs mounted on the host,
build it against the headers from this kernel and run it::

    make headers_install INSTALL_HDR_PATH=/tmp/runfd-uapi
    cc -static -Wall -Wextra -I/tmp/runfd-uapi/include \
        Documentation/userspace-api/runfd-example.c -o /tmp/runfd-example
    /tmp/runfd-example

.. literalinclude:: runfd-example.c
   :language: c

``waitid(P_RUNFD)`` reports the run's exit status without reaping init. To
reap init, its parent must still wait for the child separately. For any
later children started from outside the run, their parents must reap them
without waiting for run exit or poll hangup first: PID namespace teardown
waits for them to be reaped. Use ``CLONE_AUTOREAP`` for those children if
their individual exit status is not needed.

The run fd supports the following operations:

==============================  ============================================
Operation                       Effect
==============================  ============================================
``clone3(CLONE_INTO_RUNFD)``    Starts init, or creates a process in the
                                running run.
``waitid(P_RUNFD)``             Reports the exit status of init without
                                consuming it.
``pidfd_send_signal()``         Attempts delivery once per thread group.
                                Success may mean only partial delivery.
``poll()``                      Reports ``EPOLLHUP`` once the run is dead.
``close()``                     Kills init on the final close, if the run
                                was created with ``RUNFD_AUTOKILL``.
==============================  ============================================

API reference
=============

runfd()
-------

.. kernel-doc:: kernel/runfd.c
   :identifiers: sys_runfd

.. kernel-doc:: include/uapi/linux/runfd.h
   :identifiers: runfd_flags

Lifecycle states
----------------

.. kernel-doc:: kernel/runfd.c
   :identifiers: runfd_state

RUNFD_GET_NSFD
--------------

.. kernel-doc:: include/uapi/linux/runfd.h
   :doc: RUNFD_GET_NSFD

RUNFD_SHARE_NSFD
----------------

.. kernel-doc:: include/uapi/linux/runfd.h
   :doc: RUNFD_SHARE_NSFD

CLONE_INTO_RUNFD
----------------

.. kernel-doc:: kernel/runfd.c
   :doc: CLONE_INTO_RUNFD

P_RUNFD
-------

.. kernel-doc:: kernel/runfd.c
   :doc: P_RUNFD

pidfd_send_signal()
-------------------

.. kernel-doc:: kernel/runfd.c
   :doc: pidfd_send_signal
