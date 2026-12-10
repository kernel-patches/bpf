// SPDX-License-Identifier: GPL-2.0-only
/*
 * vsock BPF loader: lets the host load BPF programs into this kernel, to
 * trace it from outside, and read their ring buffers straight from
 * memory. At boot, a kernel thread connects to the host and runs the
 * bpf() commands it is sent through kern_sys_bpf(), as the kernel's own
 * light skeleton loaders do; see include/uapi/linux/vsock_bpf.h.
 *
 * It is off unless the kernel command line says bpf_loader.enable=1;
 * bpf_loader.port chooses another port in the reserved range, which,
 * with vhost-vsock, only a privileged process on the host can listen on.
 *
 * The fds bpf() returns are the kernel thread's, and the host passes
 * them back in later commands, and closes them when it is done. What it
 * does not close stays loaded. Kernel threads share their file table, so
 * the loader keeps track of the fds its commands created, and closes, or
 * gives the pages of, only those. It does not check the fds the host
 * names inside a bpf() attr.
 */

#include <linux/bpf.h>
#include <linux/delay.h>
#include <linux/fdtable.h>
#include <linux/kthread.h>
#include <linux/moduleparam.h>
#include <linux/net.h>
#include <linux/overflow.h>
#include <linux/slab.h>
#include <linux/vm_sockets.h>
#include <linux/vsock_bpf.h>
#include <linux/xarray.h>
#include <net/af_vsock.h>
#include <net/net_namespace.h>

/* From kernel/bpf/syscall.c; see tools/lib/bpf/skel_internal.h. */
int kern_sys_bpf(int cmd, union bpf_attr *attr, unsigned int size);

static bool vsock_bpf_enable;
module_param_named(enable, vsock_bpf_enable, bool, 0444);
MODULE_PARM_DESC(enable, "Connect to the host at boot (default: no)");

static uint vsock_bpf_port = VSOCK_BPF_PORT;
module_param_named(port, vsock_bpf_port, uint, 0444);
MODULE_PARM_DESC(port, "The host's port, 1 to 1023 (default: 191)");

/* The host may not be listening yet: try for a few seconds. */
#define CONNECT_TRIES		50
#define CONNECT_DELAY_MS	100

/*
 * The fds the host's commands created, each holding xa_mk_value(0), or,
 * for a ring buffer whose pages the host reads, its map, with a
 * reference that keeps the pages until the host closes the fd.
 */
static DEFINE_XARRAY(vsock_bpf_fds);

static int vsock_bpf_recv(struct socket *sock, void *buf, size_t len)
{
	struct kvec iov = { buf, len };
	struct msghdr msg = {};
	int ret = kernel_recvmsg(sock, &msg, &iov, 1, len, MSG_WAITALL);

	return ret == len ? 0 : ret < 0 ? ret : -EPIPE;
}

static int vsock_bpf_send(struct socket *sock, void *buf, size_t len)
{
	struct kvec iov = { buf, len };
	struct msghdr msg = {};
	int ret = kernel_sendmsg(sock, &msg, &iov, 1, len);

	return ret == len ? 0 : ret < 0 ? ret : -EPIPE;
}

/*
 * Runs the bpf() command, with the buffers that follow the attr in the
 * request, whose addresses go into the attr where the request says.
 */
static long vsock_bpf_run(struct vsock_bpf_req *req, unsigned int len)
{
	struct vsock_bpf_buf *bufs = (struct vsock_bpf_buf *)req->data;
	u32 attr_size = le32_to_cpu(req->attr_size);
	u32 nr_bufs = le32_to_cpu(req->nr_bufs);
	u8 *end = (u8 *)req + len, *attr_in, *buf;
	union bpf_attr attr = {};
	u32 i;

	if (size_add(array_size(nr_bufs, sizeof(*bufs)), attr_size) >
	    end - req->data)
		return -EINVAL;
	/* The attr follows the descriptors, and the buffers follow it. */
	attr_in = (u8 *)&bufs[nr_bufs];
	buf = attr_in + attr_size;

	/* As with bpf(), fields this kernel does not have must be unset. */
	if (attr_size > sizeof(attr) &&
	    memchr_inv(attr_in + sizeof(attr), 0, attr_size - sizeof(attr)))
		return -E2BIG;
	memcpy(&attr, attr_in, min_t(u32, attr_size, sizeof(attr)));

	for (i = 0; i < nr_bufs; i++) {
		u32 off = le32_to_cpu(bufs[i].attr_off);
		u32 buf_len = le32_to_cpu(bufs[i].len);
		u64 addr = (unsigned long)buf;

		if (off % sizeof(addr) || (u64)off + sizeof(addr) > attr_size ||
		    buf_len > end - buf)
			return -EINVAL;
		if (off + sizeof(addr) > sizeof(attr))
			return -E2BIG;
		memcpy((u8 *)&attr + off, &addr, sizeof(addr));
		buf += buf_len;
	}
	return kern_sys_bpf(le32_to_cpu(req->arg), &attr, sizeof(attr));
}

/* Keeps track of the fd a bpf() command created, if it did. */
static long vsock_bpf_own(u32 cmd, long fd)
{
	int err;

	switch (cmd) {
	case BPF_MAP_CREATE:
	case BPF_MAP_GET_FD_BY_ID:
	case BPF_PROG_LOAD:
	case BPF_BTF_LOAD:
	case BPF_LINK_CREATE:
	case BPF_RAW_TRACEPOINT_OPEN:
		break;
	default:
		return fd;
	}
	if (fd < 0)
		return fd;
	err = xa_err(xa_store(&vsock_bpf_fds, fd, xa_mk_value(0), GFP_KERNEL));
	if (err) {
		close_fd(fd);
		return err;
	}
	return fd;
}

/*
 * Gives the physical addresses of a ring buffer's pages, in the order of
 * its mmap(), in a reply of its own, as long as they need. The map
 * reference is kept, so that the pages stay while the host reads them,
 * until it closes the map's fd.
 */
static long vsock_bpf_ringbuf(int fd, struct vsock_bpf_reply **replyp,
			      u32 *reply_len)
{
	struct vsock_bpf_reply *reply = NULL;
	struct page **pages = NULL;
	struct bpf_map *map;
	void *old;
	int i, n;

	if (!xa_load(&vsock_bpf_fds, fd))
		return -EBADF;
	map = bpf_map_get(fd);
	if (IS_ERR(map))
		return PTR_ERR(map);
	/* A map that gives its pages has a fixed number of them. */
	n = bpf_map_get_pages(map, NULL, 0);
	if (n < 0)
		goto err;
	pages = kvmalloc_array(n, sizeof(*pages), GFP_KERNEL);
	reply = kvmalloc(struct_size(reply, addrs, n), GFP_KERNEL);
	if (!pages || !reply) {
		n = -ENOMEM;
		goto err;
	}
	bpf_map_get_pages(map, pages, n);
	old = xa_store(&vsock_bpf_fds, fd, map, GFP_KERNEL);
	if (xa_is_err(old)) {
		n = xa_err(old);
		goto err;
	}
	/* Asked again: keep one reference. */
	if (old && !xa_is_value(old))
		bpf_map_put(old);

	for (i = 0; i < n; i++)
		reply->addrs[i] = cpu_to_le64(page_to_phys(pages[i]));
	kvfree(pages);
	*replyp = reply;
	*reply_len = struct_size(reply, addrs, n);
	return n;
err:
	kvfree(reply);
	kvfree(pages);
	bpf_map_put(map);
	return n;
}

/*
 * Closes an fd the host's commands created, and drops the reference kept
 * on a ring buffer's map. No other: the kernel threads share their file
 * table.
 */
static long vsock_bpf_close(int fd)
{
	void *entry = xa_erase(&vsock_bpf_fds, fd);

	if (!entry)
		return -EBADF;
	if (!xa_is_value(entry))
		bpf_map_put(entry);
	return close_fd(fd);
}

static void vsock_bpf_serve(struct socket *sock, struct vsock_bpf_req *req)
{
	struct vsock_bpf_reply ret_only, *reply;
	__le32 len;
	u32 n, reply_len;
	long ret;
	int err;

	/* Until the host closes the connection, or sends garbage. */
	while (!vsock_bpf_recv(sock, &len, sizeof(len))) {
		n = le32_to_cpu(len);
		if (n < sizeof(*req) || n > VSOCK_BPF_REQ_SIZE ||
		    vsock_bpf_recv(sock, req, n))
			return;

		/* Only OP_RINGBUF replies with more than ret. */
		reply = &ret_only;
		reply_len = sizeof(*reply);
		if (le32_to_cpu(req->op) == VSOCK_BPF_OP_BPF)
			ret = vsock_bpf_own(le32_to_cpu(req->arg),
					    vsock_bpf_run(req, n));
		else if (le32_to_cpu(req->op) == VSOCK_BPF_OP_RINGBUF)
			ret = vsock_bpf_ringbuf(le32_to_cpu(req->arg), &reply,
						&reply_len);
		else if (le32_to_cpu(req->op) == VSOCK_BPF_OP_CLOSE)
			ret = vsock_bpf_close(le32_to_cpu(req->arg));
		else
			ret = -EOPNOTSUPP;
		reply->ret = cpu_to_le64(ret);

		len = cpu_to_le32(reply_len);
		err = vsock_bpf_send(sock, &len, sizeof(len)) ?:
		      vsock_bpf_send(sock, reply, reply_len);
		if (reply != &ret_only)
			kvfree(reply);
		if (err)
			return;
	}
}

static int vsock_bpf_thread(void *unused)
{
	struct sockaddr_vm addr = {
		.svm_family = AF_VSOCK,
		.svm_cid = VMADDR_CID_HOST,
		.svm_port = vsock_bpf_port,
	};
	struct vsock_bpf_req *req;
	struct socket *sock;
	int i, err = 0;

	/* Nothing does DMA from it: it may be anywhere. */
	req = kvmalloc(VSOCK_BPF_REQ_SIZE, GFP_KERNEL);
	if (!req)
		goto out;

	for (i = 0; i < CONNECT_TRIES; i++) {
		err = sock_create_kern(&init_net, AF_VSOCK, SOCK_STREAM, 0, &sock);
		if (err)
			goto out;
		err = kernel_connect(sock, (struct sockaddr_unsized *)&addr,
				     sizeof(addr), 0);
		if (!err)
			break;
		sock_release(sock);
		msleep(CONNECT_DELAY_MS);
	}
	if (err) {
		pr_info("vsock-bpf: no loader on the host's port %u (%d)\n",
			vsock_bpf_port, err);
		goto out;
	}

	vsock_bpf_serve(sock, req);
	sock_release(sock);
out:
	kvfree(req);
	return 0;
}

/*
 * After the late initcalls: fentry and fexit programs attach through a
 * BPF trampoline, and the x86 JIT sizes trampolines in a page it
 * allocates in a late initcall.
 */
static int __init vsock_bpf_init(void)
{
	if (!vsock_bpf_enable)
		return 0;
	if (!vsock_bpf_port || vsock_bpf_port > LAST_RESERVED_PORT) {
		pr_err("vsock-bpf: port %u is not in 1..%u\n", vsock_bpf_port,
		       LAST_RESERVED_PORT);
		return -EINVAL;
	}
	return PTR_ERR_OR_ZERO(kthread_run(vsock_bpf_thread, NULL, "vsock-bpf"));
}
late_initcall_sync(vsock_bpf_init);
