/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _UAPI_LINUX_VSOCK_BPF_H
#define _UAPI_LINUX_VSOCK_BPF_H

/*
 * The vsock BPF loader: the host loads BPF programs into the guest's
 * kernel, and reads their ring buffers straight from guest memory.
 *
 * At boot, the guest kernel connects to the host on VSOCK_BPF_PORT, or
 * the port its command line gives, if it enables the loader there. The
 * host sends requests and the guest answers each in turn, each message
 * a __le32 length and then a struct vsock_bpf_req from the host, or a
 * struct vsock_bpf_reply from the guest. The host ends the exchange by
 * closing the connection; what it loaded stays loaded, unless it closed
 * the fds bpf() gave it.
 */

#include <linux/types.h>

#define VSOCK_BPF_PORT		191

/*
 * The largest request the guest takes. The loader reads a request whole,
 * with MSG_WAITALL, which vsock refuses for a read as large as the
 * socket's receive buffer, 256 KiB by default: keep it below that.
 */
#define VSOCK_BPF_REQ_SIZE	65536

/* Run one bpf() command, as the guest kernel itself would. */
#define VSOCK_BPF_OP_BPF	1
/*
 * Get the physical pages of a BPF_MAP_TYPE_RINGBUF map whose fd the
 * host's commands created. They stay the map's until the host closes its
 * fd, and the host stops reading and writing them before it does.
 */
#define VSOCK_BPF_OP_RINGBUF	2
/*
 * Close an fd the host's commands created, which detaches a link and
 * frees what nothing else holds. The host stops reading a ring buffer
 * before it closes its map's fd.
 */
#define VSOCK_BPF_OP_CLOSE	3

/*
 * A buffer an OP_BPF attr points to: its address is put into the attr at
 * attr_off, a multiple of 8 within the attr, as a __u64.
 */
struct vsock_bpf_buf {
	__le32 attr_off;
	__le32 len;
};

struct vsock_bpf_req {
	__le32 op;
	/* OP_BPF: the bpf() command. OP_RINGBUF, OP_CLOSE: the fd. */
	__le32 arg;
	/*
	 * OP_BPF: data has nr_bufs struct vsock_bpf_buf, then attr_size
	 * bytes of the union bpf_attr, then the buffers, in order. As with
	 * bpf(), the attr may be shorter than the guest's, and longer if
	 * the rest is zero.
	 */
	__le32 attr_size;
	__le32 nr_bufs;
	__u8 data[];
};

struct vsock_bpf_reply {
	/* What bpf() returned: a new fd, say, or a negative errno. */
	__le64 ret;
	/*
	 * OP_RINGBUF: ret addresses, of the consumer position page, the
	 * producer position page and the data pages, in order.
	 */
	__le64 addrs[];
};

#endif /* _UAPI_LINUX_VSOCK_BPF_H */
