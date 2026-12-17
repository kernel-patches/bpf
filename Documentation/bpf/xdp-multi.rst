.. SPDX-License-Identifier: GPL-2.0

====================
XDP multi attachment
====================

The ``BPF_XDP_INGRESS`` attach type lets several applications attach XDP
programs to the receive path of one network device. Each attachment is a
``BPF_LINK_TYPE_XDP`` multi link. The existing netlink and ``BPF_XDP`` link
interfaces keep managing a single legacy program on the same device and mode.
Their ``XDP_FLAGS_UPDATE_IF_NOEXIST`` and ``XDP_FLAGS_REPLACE`` flags only
apply to the legacy program, and removing the legacy program leaves the multi
links attached.

Attaching
=========

Use ``BPF_LINK_CREATE`` with ``BPF_XDP_INGRESS`` and the device's ifindex.
``link_create.xdp.mode`` is required: set it to ``XDP_FLAGS_SKB_MODE`` for
generic XDP or ``XDP_FLAGS_DRV_MODE`` for native XDP. Any other value,
including zero, is rejected with ``EINVAL``. Native mode requires a driver with
XDP support. Stacked devices propagate the attachment to their lower devices in
the same way as a legacy native program.

A link is appended by default. ``BPF_F_BEFORE`` and ``BPF_F_AFTER`` place it
relative to another multi link, given by the link or its program through
``relative_fd`` or, with ``BPF_F_ID``, ``relative_id``. Set ``BPF_F_LINK`` if
the reference names a link. The legacy program cannot be a reference.
``expected_revision`` rejects the request with ``ESTALE`` if the attachments
changed since the revision was queried. Zero skips the check.

``BPF_LINK_UPDATE`` replaces a link's program in place. A link is released
with ``BPF_LINK_DETACH`` or when its last reference is dropped. A chain holds
up to 63 links.

Removing the last multi link removes the chain and reinstalls the legacy
program, if one is attached, in its place. If the reinstall fails, the
chain stays and runs only the legacy program.

Execution order
===============

Multi links run in chain order, as reported by the query, followed by the
legacy program if one is attached. A program returns ``XDP_NEXT`` to continue
with the next program. ``XDP_NEXT`` from the last multi link, with no legacy
program, results in ``XDP_PASS``. Any other verdict ends the chain. Each
program sees the packet geometry changes made by the programs before it.
``XDP_NEXT`` is also accepted as the lookup failure action of
``bpf_redirect_map()``, so a program can redirect to an ``AF_XDP`` socket or
device when the map has an entry and let the chain continue otherwise.

The legacy program keeps its original verdict semantics: whatever it returns
is the final verdict, including a return value of ``XDP_NEXT``, which is
treated as an invalid action.

Native members and the legacy program must agree on fragment support.
Without a chain, the first multi link must match the legacy program, if one
is attached. A native chain keeps the fragment support of its first multi link
for as long as it exists. Generic mode chains require linear packets, so they
cannot be attached while TCP header-data split is enabled on the device, and
header-data split cannot be enabled while one is attached.

Unregistering the device detaches all multi links. Open or pinned links can
still be inspected afterwards, but no longer report a device or mode.

While a chain is installed, the driver, or the stack in generic mode, runs an
internal chain program. Invalid-action warnings and XDP tracepoints report that
program, which has no ID or name, rather than the program that returned the
verdict. Attach ``fexit`` to a member program to see its verdicts.

Query
=====

``BPF_PROG_QUERY`` with ``BPF_XDP_INGRESS`` reports the multi links of a
device in execution order, in the same format as tcx. Native and generic XDP
cannot be active on a device at the same time, so the query reports the mode
that has multi links. The legacy program is reported by rtnetlink as before.

``revision`` changes when multi links are attached, detached or updated,
not when the legacy program changes while multi links are attached. It is
one while the device has no chain and restarts at one when the chain is
removed.

rtnetlink reports a mode as attached while it has multi links. The program
ID attributes are only present for a legacy program, so a device with only
multi links reports an attached mode without a program ID.

``bpf_link_info.xdp.attach_type`` is ``BPF_XDP_INGRESS`` for a multi link and
``BPF_XDP`` for a legacy link. ``bpf_link_info.xdp.mode`` is
``XDP_FLAGS_SKB_MODE``, ``XDP_FLAGS_DRV_MODE`` or ``XDP_FLAGS_HW_MODE``, and
zero once the link has no device. The link's fdinfo shows the same values.

libbpf
======

``bpf_program__attach_xdp_multi()`` creates a multi link. ``mode`` is required
and selects ``XDP_FLAGS_SKB_MODE`` or ``XDP_FLAGS_DRV_MODE``; NULL opts or a
zero mode fail with ``EINVAL``.

.. code-block:: c

    #include <bpf/libbpf.h>
    #include <linux/if_link.h>

    struct bpf_link *attach_first(struct bpf_program *prog, int ifindex)
    {
	    LIBBPF_OPTS(bpf_xdp_multi_opts, opts,
			.flags = BPF_F_BEFORE,
			.mode = XDP_FLAGS_DRV_MODE);

	    return bpf_program__attach_xdp_multi(prog, ifindex, &opts);
    }
