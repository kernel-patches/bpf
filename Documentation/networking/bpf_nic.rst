.. SPDX-License-Identifier: GPL-2.0

==================
NIC drivers in BPF
==================

Why
===

bpf_nic makes the kernel more secure. It lets a BPF program drive a PCI network
card, so that most bugs in the driver do not crash the kernel or corrupt its
memory. The kernel stops a driver that fails, resets the card and starts the
driver again. A fixed driver is loaded without a reboot. The netdev, its
addresses and its sockets stay.

=====================  ========================  ==========================
Bug in the driver      Driver in C               Driver in BPF
=====================  ========================  ==========================
NULL pointer           kernel crash              driver is restarted
write past a ring      memory corruption         stays in the arena
use after free         memory corruption         stays in the arena
frame length too big   memory corruption         frame is dropped
wrong DMA address      card can overwrite        IOMMU blocks the card
                       kernel memory
endless loop           CPU lockup                driver is restarted
=====================  ========================  ==========================

Parts
=====

bpf_nic is C code in the kernel. It owns the skbs, the PCI function and the
IOMMU mappings. The driver is a struct_ops in BPF: a table of functions, the
ops, that the kernel calls. It programs the card. Its memory is a BPF arena::

          sockets, TCP/IP
                ^
                | skbs
                v
    +------------------------+  ops: xmit, poll, ..  +------------------------+
    | bpf_nic, in C          | --------------------> | NIC driver, in BPF     |
    |                        |                       |                        |
    | netdev, NAPI, skbs     | <-------------------- | descriptors, doorbells |
    | PCI, interrupts, IOMMU |  kfuncs: rx, tx_copy  | setup of the card      |
    +------------------------+                       +------------------------+
                ^                                                ^
                | copy or lend frames                            | load, store
                v                                                v
    +-------------------------------------------------------------------------+
    | arena: rings, buffers, state of the driver                              |
    +-------------------------------------------------------------------------+
                ^
                | DMA. The IOMMU maps pages of the arena and nothing else.
                v
              card

What each side can reach:

======  =============  ==============  =================
Side    Kernel memory  Arena           Registers (BAR 0)
======  =============  ==============  =================
driver  read only      read and write  with kfuncs
card    nothing        mapped pages    n/a
======  =============  ==============  =================

Flow of packets
===============

Send
----

The kernel copies a frame into the arena, and the card reads it from there::

    bpf_nic (C)                driver (BPF)               card
    -----------                ------------               ----
    check the headers
    xmit()          ------->   find room in the arena
    copy the frame  <-------   bpf_nic_tx_copy()
                               write descriptors
    tx_flush()      ------->   ring the doorbell  ----->  read the frame from
                                                          the arena, send it
    NAPI            <-----------------------------------  interrupt
    poll()          ------->   read the completion
                    <-------   bpf_nic_tx_done()
    free the skb
    irq_enable()    ------->   enable the interrupt

The kernel stops a tx queue before the rings of the driver can be full.

Receive
-------

The card writes a frame into the arena. The kernel copies it into an skb, or
lends it to the stack::

    bpf_nic (C)                driver (BPF)               card
    -----------                ------------               ----
                                                          write the frame to
                                                          the arena
    NAPI            <-----------------------------------  interrupt
    poll()          ------->   read the descriptor
    check the length,  <----   bpf_nic_rx()
    copy or lend the frame
                               post a free buffer  ---->  can use the buffer
    pass the skb to GRO
    irq_enable()    ------->   enable the interrupt

The stack runs after poll() has returned. There is one irq_enable() for a round
of NAPI, when no work is left.

Lent frames
-----------

A small frame is copied into an skb. A large one is lent to the stack. The skb
gets a copy of the headers, and its frags point into the arena::

       skb head                        arena
    +-------------+            +---------+--------------------+
    |   headers   | <-- copy --| headers |      payload       |
    +-------------+            +---------+--------------------+
    |   frags     | -----------------------^
    +-------------+   each frag holds a reference to its page

The buffer is busy until the stack has dropped these references. Until then the
driver posts a spare buffer in its place. If the spare is busy too, the frame is
copied. So a slow reader does not stop a queue, and the driver never needs more
buffers. There is no page_pool.

- One unread byte keeps a whole buffer busy. So one slow reader can make its
  queue copy the frames of all flows. A process that has touched the buffers in
  an mmap() of the arena can do the same.
- truesize counts the frame, not the pages that it pins.
- The skb has SKBFL_SHARED_FRAG, since a buggy driver can write to its frags.
- Nothing waits for lent frames. Their pages outlive a restart, an update and
  the netdev. So sockets can hold one set of rx buffers for each restart. No
  cgroup is charged for these, like for the rx pages of a driver in C.

Life of a driver
================

A driver always starts on a card that was just reset, with nothing mapped::

    reset --> probe() --> open() --> configure() --> traffic
      ^                                                 |
      |                                     op fails, op is cancelled,
      |                                     tx timeout, update
      |                                                 |
      +------- remove() <------- close() <--------------+

An op fails if it returns anything but 0. The kernel log has the number. -125
is ECANCELED: the op made a bad access to the arena, or looped for too long.
Then the carrier goes off, and the kernel takes the path above. If the driver
keeps failing, the pause between restarts doubles from 1 to 30 seconds. An
open() that failed gets no close(), but every probe() gets a remove().

An update is a restart with the new driver. The new driver has to run as many
queues as the old one. If it does not start, the old one runs again. While the
netdev is down, only probe() of the new driver is tried.

probe() has 70 seconds, the other ops that sleep have 10. After that
bpf_nic_sleep() returns at once and registers read as all ones.

Security
========

The driver is trusted not to be malicious. Loading one takes CAP_BPF,
CAP_PERFMON and CAP_SYS_RAWIO. bpf_nic limits the damage that driver bugs do:

- The driver writes only to its arena, its maps and BAR 0 of its card. It can
  read kernel memory.
- The card reaches only pages of the arena. A wrong DMA address is a fault in
  the IOMMU.
- The kernel checks the lengths, counts and results that the driver reports.
- A fault in the arena or an endless loop cancels the op, and the driver is
  restarted.

The design does not contain:

- Frames that the driver drops or damages. An update fixes it.
- A bad pointer into memory of the arena that is in use. It damages the state of
  the driver, not the kernel.
- A buffer that is written or posted while it is lent. The stack reads the same
  memory, so payload can change after it was checked, and a socket can see the
  frames of others.
- PCIe errors that the platform makes fatal, and what the firmware of the card
  lets the PCI function do.
- A bug in bpf_nic itself.

Loading a driver
================

The kernel needs CONFIG_BPF_NIC, on x86-64 or arm64. The PCI function needs:

- an IOMMU group of its own, coherent DMA and remapped interrupts
- no memory that the platform maps for it (RMRR)
- no VFs of its own. A reset of the PF would break them. bpf_nic can run on a
  VF.
- ATS off. With ATS a card can bypass the page tables of the IOMMU, and an unmap
  waits for an answer from the card.
- MSI-X, its registers in BAR 0, and a reset method

On Intel, boot with ``intel_iommu=on`` unless that is the default. Building the
drivers needs clang 21, and the loader needs a mounted bpffs.

Each driver is built into a binary of its own, which needs only libc::

  make -C drivers/net/bpf_nic/progs OUTPUT=/tmp/o; cd /tmp/o

  ./bpf_nic_igb 0000:01:00.0          # take the card from the driver in C
  ./bpf_nic_igb.fixed 0000:01:00.0    # load the fixed driver
  ./bpf_nic_igb 0000:01:00.0 off      # give the card back

The loader takes the card only if the driver lists it and passes the verifier.
If the attach then fails, the driver in C gets the card back. A card that
bpf_nic had before stays with it until ``off``. Only an update keeps the netdev.
The link is pinned at /sys/fs/bpf/nic-0000:01:00_0.

The loader overwrites ``driver_override`` and the type of the IOMMU group, and
``off`` sets them to their defaults. Run one loader at a time on a card.

To see where poll() was cancelled::

  bpftool prog tracelog stderr name igb_poll

If two cards run the same driver, name the program by ``id``. If the attach or
the update fails, the new driver is unloaded and its stderr is lost.

Limitations
===========

- A frame to send is always copied, since the card reaches only the arena.
- Every error and every update resets the card, so traffic stops for a moment.

Reference
=========

.. kernel-doc:: drivers/net/bpf_nic/ops.h
.. kernel-doc:: drivers/net/bpf_nic/dma.c
.. kernel-doc:: drivers/net/bpf_nic/netdev.c
.. kernel-doc:: drivers/net/bpf_nic/txrx.c
.. kernel-doc:: drivers/net/bpf_nic/struct_ops.c
