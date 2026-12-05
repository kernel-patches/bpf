.. SPDX-License-Identifier: GPL-2.0

===========
runfd uAPI
===========

Overview
========

.. kernel-doc:: kernel/runfd.c
   :doc: Overview

Lifecycle
=========

.. kernel-doc:: include/linux/runfd.h
   :identifiers: runfd_state

Flags
=====

.. kernel-doc:: include/uapi/linux/runfd.h
   :identifiers: runfd_flags

Ioctls
======

.. kernel-doc:: include/uapi/linux/runfd.h
   :doc: RUNFD_GET_NSFD

.. kernel-doc:: include/uapi/linux/runfd.h
   :doc: RUNFD_SHARE_NSFD

System calls
============

.. kernel-doc:: kernel/runfd.c
   :identifiers: sys_runfd

Process creation
================

.. kernel-doc:: kernel/runfd.c
   :doc: CLONE_INTO_RUN

Process waiting
===============

.. kernel-doc:: kernel/runfd.c
   :doc: P_RUNFD

Signal delivery
===============

.. kernel-doc:: kernel/runfd.c
   :doc: pidfd_send_signal

Filesystem configuration
========================

.. kernel-doc:: fs/fsopen.c
   :doc: FSCONFIG_SET_RUN

Mount tree installation
=======================

.. kernel-doc:: fs/namespace.c
   :doc: MOVE_MOUNT_T_MNTNS

User namespace ID mapping
=========================

.. kernel-doc:: include/uapi/linux/nsfs.h
   :identifiers: userns_idmap_extent userns_flags userns_idmap

.. kernel-doc:: kernel/user_namespace.c
   :identifiers: userns_set_idmap
