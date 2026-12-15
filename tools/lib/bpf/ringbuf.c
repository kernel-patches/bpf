// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/*
 * Ring buffer operations.
 *
 * Copyright (C) 2020 Facebook, Inc.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <unistd.h>
#include <linux/err.h>
#include <linux/bpf.h>
#include <asm/barrier.h>
#include <sys/mman.h>
#include <sys/epoll.h>
#include <time.h>

#include "libbpf.h"
#include "libbpf_internal.h"
#include "bpf.h"
#include "btf.h"

struct ring {
	struct ring_rec rec;
	/* always zero, in case struct ring_rec needs new fields */
	__u64 rec_reserved[2];
	ring_buffer_sample_fn sample_cb;
	void *ctx;
	void *data;
	unsigned long *consumer_pos;
	unsigned long *producer_pos;
	unsigned long *overwrite_pos;
	unsigned long mask;
	/* ring__next() state: position of the next record and cached producer_pos */
	unsigned long next_pos;
	unsigned long prod_pos;
	size_t page_size;
	int map_fd;
	bool overwrite;
	/* created by ring__new(), not owned by a ring_buffer */
	bool standalone;
};

struct ring_buffer {
	struct epoll_event *events;
	struct ring **rings;
	size_t page_size;
	int epoll_fd;
	int ring_cnt;
};

struct user_ring_buffer {
	struct epoll_event event;
	unsigned long *consumer_pos;
	unsigned long *producer_pos;
	void *data;
	unsigned long mask;
	size_t page_size;
	int map_fd;
	int epoll_fd;
};

/* 8-byte ring buffer header structure */
struct ringbuf_hdr {
	__u32 len;
	__u32 pad;
};

static void ringbuf_free_ring(struct ring *r)
{
	if (r->consumer_pos) {
		munmap(r->consumer_pos, r->page_size);
		r->consumer_pos = NULL;
	}
	if (r->producer_pos) {
		munmap(r->producer_pos, r->page_size + 2 * (r->mask + 1));
		r->producer_pos = NULL;
	}

	free(r);
}

/*
 * A 32-bit libbpf can run on a 64-bit kernel, so it gets the size of the
 * kernel's unsigned long from kernel BTF. Returns 0 if kernel BTF is
 * unavailable.
 */
static size_t ringbuf_kern_long_sz(void)
{
	static size_t kern_long_sz;
	struct btf *btf;
	size_t sz;

	sz = READ_ONCE(kern_long_sz);
	if (sz)
		return sz;

	btf = btf__load_vmlinux_btf();
	if (!btf)
		return 0;
	sz = btf__pointer_size(btf);
	btf__free(btf);
	WRITE_ONCE(kern_long_sz, sz);
	return sz;
}

/*
 * overwrite_pos is the third unsigned long in the producer page, after
 * producer_pos and pending_pos, so its offset depends on the size of the
 * kernel's unsigned long. Returns NULL if a 32-bit libbpf can't find that
 * size.
 */
static unsigned long *ringbuf_overwrite_pos(const struct ring *r)
{
	size_t long_sz = sizeof(unsigned long);

	if (long_sz != sizeof(__u64)) {
		long_sz = ringbuf_kern_long_sz();
		if (!long_sz)
			return NULL;
	}

	return (void *)r->producer_pos + 2 * long_sz;
}

static int ringbuf_map_ring(struct ring *r, int map_fd)
{
	struct bpf_map_info info;
	__u32 len = sizeof(info);
	__u64 mmap_sz;
	void *tmp;
	int err;

	memset(&info, 0, sizeof(info));

	err = bpf_map_get_info_by_fd(map_fd, &info, &len);
	if (err) {
		err = -errno;
		pr_warn("ringbuf: failed to get map info for fd=%d: %s\n",
			map_fd, errstr(err));
		return err;
	}

	if (info.type != BPF_MAP_TYPE_RINGBUF) {
		pr_warn("ringbuf: map fd=%d is not BPF_MAP_TYPE_RINGBUF\n",
			map_fd);
		return -EINVAL;
	}

	r->map_fd = map_fd;
	r->mask = info.max_entries - 1;
	r->overwrite = info.map_flags & BPF_F_RB_OVERWRITE;

	/* Map writable consumer page */
	tmp = mmap(NULL, r->page_size, PROT_READ | PROT_WRITE, MAP_SHARED, map_fd, 0);
	if (tmp == MAP_FAILED) {
		err = -errno;
		pr_warn("ringbuf: failed to mmap consumer page for map fd=%d: %s\n",
			map_fd, errstr(err));
		return err;
	}
	r->consumer_pos = tmp;

	/* Map read-only producer page and data pages. We map twice as big
	 * data size to allow simple reading of samples that wrap around the
	 * end of a ring buffer. See kernel implementation for details.
	 */
	mmap_sz = r->page_size + 2 * (__u64)info.max_entries;
	if (mmap_sz != (__u64)(size_t)mmap_sz) {
		pr_warn("ringbuf: ring buffer size (%u) is too big\n", info.max_entries);
		return -E2BIG;
	}
	tmp = mmap(NULL, (size_t)mmap_sz, PROT_READ, MAP_SHARED, map_fd, r->page_size);
	if (tmp == MAP_FAILED) {
		err = -errno;
		pr_warn("ringbuf: failed to mmap data pages for map fd=%d: %s\n",
			map_fd, errstr(err));
		return err;
	}
	r->producer_pos = tmp;
	r->data = tmp + r->page_size;
	if (r->overwrite)
		r->overwrite_pos = ringbuf_overwrite_pos(r);
	r->next_pos = smp_load_acquire(r->consumer_pos);
	r->prod_pos = r->next_pos;

	return 0;
}

/* Add extra RINGBUF maps to this ring buffer manager */
int ring_buffer__add(struct ring_buffer *rb, int map_fd,
		     ring_buffer_sample_fn sample_cb, void *ctx)
{
	struct epoll_event *e;
	struct ring *r;
	void *tmp;
	int err;

	r = calloc(1, sizeof(*r));
	if (!r)
		return libbpf_err(-ENOMEM);

	r->page_size = rb->page_size;
	r->sample_cb = sample_cb;
	r->ctx = ctx;

	err = ringbuf_map_ring(r, map_fd);
	if (err)
		goto err_out;

	tmp = libbpf_reallocarray(rb->rings, rb->ring_cnt + 1, sizeof(*rb->rings));
	if (!tmp) {
		err = -ENOMEM;
		goto err_out;
	}
	rb->rings = tmp;

	tmp = libbpf_reallocarray(rb->events, rb->ring_cnt + 1, sizeof(*rb->events));
	if (!tmp) {
		err = -ENOMEM;
		goto err_out;
	}
	rb->events = tmp;

	e = &rb->events[rb->ring_cnt];
	memset(e, 0, sizeof(*e));

	e->events = EPOLLIN;
	e->data.fd = rb->ring_cnt;
	if (epoll_ctl(rb->epoll_fd, EPOLL_CTL_ADD, map_fd, e) < 0) {
		err = -errno;
		pr_warn("ringbuf: failed to epoll add map fd=%d: %s\n",
			map_fd, errstr(err));
		goto err_out;
	}

	rb->rings[rb->ring_cnt] = r;
	rb->ring_cnt++;
	return 0;

err_out:
	ringbuf_free_ring(r);
	return libbpf_err(err);
}

struct ring *ring__new(int map_fd, const struct ring_opts *opts)
{
	struct ring *r;
	int err;

	if (!OPTS_VALID(opts, ring_opts))
		return errno = EINVAL, NULL;

	r = calloc(1, sizeof(*r));
	if (!r)
		return errno = ENOMEM, NULL;

	r->page_size = getpagesize();
	r->standalone = true;

	err = ringbuf_map_ring(r, map_fd);
	if (err) {
		ringbuf_free_ring(r);
		return errno = -err, NULL;
	}

	return r;
}

void ring__free(struct ring *r)
{
	if (!r)
		return;

	if (!r->standalone) {
		pr_warn("ringbuf: ring__free() called for a ring owned by ring_buffer, map fd=%d\n",
			r->map_fd);
		return;
	}

	ringbuf_free_ring(r);
}

void ring_buffer__free(struct ring_buffer *rb)
{
	int i;

	if (!rb)
		return;

	for (i = 0; i < rb->ring_cnt; ++i)
		ringbuf_free_ring(rb->rings[i]);
	if (rb->epoll_fd >= 0)
		close(rb->epoll_fd);

	free(rb->events);
	free(rb->rings);
	free(rb);
}

struct ring_buffer *
ring_buffer__new(int map_fd, ring_buffer_sample_fn sample_cb, void *ctx,
		 const struct ring_buffer_opts *opts)
{
	struct ring_buffer *rb;
	int err;

	if (!OPTS_VALID(opts, ring_buffer_opts))
		return errno = EINVAL, NULL;

	rb = calloc(1, sizeof(*rb));
	if (!rb)
		return errno = ENOMEM, NULL;

	rb->page_size = getpagesize();

	rb->epoll_fd = epoll_create1(EPOLL_CLOEXEC);
	if (rb->epoll_fd < 0) {
		err = -errno;
		pr_warn("ringbuf: failed to create epoll instance: %s\n", errstr(err));
		goto err_out;
	}

	err = ring_buffer__add(rb, map_fd, sample_cb, ctx);
	if (err)
		goto err_out;

	return rb;

err_out:
	ring_buffer__free(rb);
	return errno = -err, NULL;
}

static inline int roundup_len(__u32 len)
{
	/* clear out top 2 bits (discard and busy, if set) */
	len <<= 2;
	len >>= 2;
	/* add length prefix */
	len += BPF_RINGBUF_HDR_SZ;
	/* round up to 8 byte alignment */
	return (len + 7) / 8 * 8;
}

static int ringbuf_validate(const struct ring *r)
{
	if (unlikely(r->overwrite))
		return -EOPNOTSUPP;
	if (unlikely(!r->sample_cb))
		return -EINVAL;
	return 0;
}

static int ringbuf_validate_callbacks(const struct ring_buffer *rb)
{
	int i, err;

	for (i = 0; i < rb->ring_cnt; i++) {
		err = ringbuf_validate(rb->rings[i]);
		if (err)
			return err;
	}

	return 0;
}

static int64_t ringbuf_process_ring(struct ring *r, size_t n)
{
	int *len_ptr, len, err;
	/* 64-bit to avoid overflow in case of extreme application behavior */
	int64_t cnt = 0;
	unsigned long cons_pos, prod_pos;
	bool got_new_data;
	void *sample;

	err = ringbuf_validate(r);
	if (err)
		return err;
	if (n == 0)
		return 0;

	cons_pos = smp_load_acquire(r->consumer_pos);
	do {
		got_new_data = false;
		prod_pos = smp_load_acquire(r->producer_pos);
		while (prod_pos - cons_pos > 0) {
			len_ptr = r->data + (cons_pos & r->mask);
			len = smp_load_acquire(len_ptr);

			/* sample not committed yet, bail out for now */
			if (len & BPF_RINGBUF_BUSY_BIT)
				goto done;

			got_new_data = true;
			cons_pos += roundup_len(len);

			if ((len & BPF_RINGBUF_DISCARD_BIT) == 0) {
				sample = (void *)len_ptr + BPF_RINGBUF_HDR_SZ;
				err = r->sample_cb(r->ctx, sample, len);
				if (err < 0) {
					/* update consumer pos and bail out */
					smp_store_release(r->consumer_pos,
							  cons_pos);
					return err;
				}
				cnt++;
			}

			smp_store_release(r->consumer_pos, cons_pos);

			if (cnt >= n)
				goto done;
		}
	} while (got_new_data);
done:
	return cnt;
}

/* Consume available ring buffer(s) data without event polling, up to n
 * records.
 *
 * Returns number of records consumed across all registered ring buffers (or
 * n, whichever is less), or a negative error code on failure.
 */
int ring_buffer__consume_n(struct ring_buffer *rb, size_t n)
{
	int64_t err, res = 0;
	int i;

	err = ringbuf_validate_callbacks(rb);
	if (err)
		return libbpf_err(err);

	for (i = 0; i < rb->ring_cnt; i++) {
		struct ring *ring = rb->rings[i];

		err = ringbuf_process_ring(ring, n);
		if (err < 0)
			return libbpf_err(err);
		res += err;
		n -= err;

		if (n == 0)
			break;
	}
	return res > INT_MAX ? INT_MAX : res;
}

/* Consume available ring buffer(s) data without event polling.
 * Returns number of records consumed across all registered ring buffers (or
 * INT_MAX, whichever is less), or a negative error code on failure.
 */
int ring_buffer__consume(struct ring_buffer *rb)
{
	int64_t err, res = 0;
	int i;

	err = ringbuf_validate_callbacks(rb);
	if (err)
		return libbpf_err(err);

	for (i = 0; i < rb->ring_cnt; i++) {
		struct ring *ring = rb->rings[i];

		err = ringbuf_process_ring(ring, INT_MAX);
		if (err < 0)
			return libbpf_err(err);
		res += err;
		if (res > INT_MAX) {
			res = INT_MAX;
			break;
		}
	}
	return res;
}

/* Poll for available data and consume records, if any are available.
 * Returns number of records consumed (or INT_MAX, whichever is less), or
 * a negative error code on failure.
 */
int ring_buffer__poll(struct ring_buffer *rb, int timeout_ms)
{
	int i, cnt;
	int64_t err, res = 0;

	err = ringbuf_validate_callbacks(rb);
	if (err)
		return libbpf_err(err);

	cnt = ring_buffer__wait(rb, timeout_ms);
	if (cnt < 0)
		return cnt;

	for (i = 0; i < cnt; i++) {
		__u32 ring_id = rb->events[i].data.fd;
		struct ring *ring = rb->rings[ring_id];

		err = ringbuf_process_ring(ring, INT_MAX);
		if (err < 0)
			return libbpf_err(err);
		res += err;
	}
	if (res > INT_MAX)
		res = INT_MAX;
	return res;
}

/* Wait for data in the ring(s) without consuming it */
int ring_buffer__wait(struct ring_buffer *rb, int timeout_ms)
{
	int cnt;

	cnt = epoll_wait(rb->epoll_fd, rb->events, rb->ring_cnt, timeout_ms);
	if (cnt < 0)
		return libbpf_err(-errno);

	return cnt;
}

/* Get an fd that can be used to sleep until data is available in the ring(s) */
int ring_buffer__epoll_fd(const struct ring_buffer *rb)
{
	return rb->epoll_fd;
}

struct ring *ring_buffer__ring(struct ring_buffer *rb, unsigned int idx)
{
	if (idx >= rb->ring_cnt)
		return errno = ERANGE, NULL;

	return rb->rings[idx];
}

unsigned long ring__consumer_pos(const struct ring *r)
{
	/* Synchronizes with smp_store_release() in ringbuf_process_ring() and ring__release(). */
	return smp_load_acquire(r->consumer_pos);
}

unsigned long ring__producer_pos(const struct ring *r)
{
	/* Synchronizes with smp_store_release() in __bpf_ringbuf_reserve() in
	 * the kernel.
	 */
	return smp_load_acquire(r->producer_pos);
}

size_t ring__avail_data_size(const struct ring *r)
{
	unsigned long cons_pos, prod_pos, over_pos;

	cons_pos = ring__consumer_pos(r);
	if (!r->overwrite_pos)
		return ring__producer_pos(r) - cons_pos;

	/*
	 * Records before overwrite_pos are gone. Load it before producer_pos, like
	 * the kernel does, so that it can't be ahead of producer_pos.
	 */
	over_pos = smp_load_acquire(r->overwrite_pos);
	prod_pos = ring__producer_pos(r);
	return min(prod_pos - cons_pos, prod_pos - over_pos);
}

size_t ring__size(const struct ring *r)
{
	return r->mask + 1;
}

int ring__map_fd(const struct ring *r)
{
	return r->map_fd;
}

int ring__consume_n(struct ring *r, size_t n)
{
	int64_t res;

	res = ringbuf_process_ring(r, n);
	if (res < 0)
		return libbpf_err(res);

	return res > INT_MAX ? INT_MAX : res;
}

int ring__consume(struct ring *r)
{
	return ring__consume_n(r, INT_MAX);
}

/* ring__next() and friends can't be mixed with callbacks on the same ring */
static int ringbuf_validate_rec_api(const struct ring *r)
{
	if (unlikely(r->sample_cb))
		return -EINVAL;
	/* a 32-bit libbpf can't find overwrite_pos without kernel BTF */
	if (unlikely(r->overwrite && !r->overwrite_pos))
		return -EOPNOTSUPP;
	return 0;
}

/*
 * Overwrite mode: check that whatever was read at pos, and at later positions,
 * was not overwritten while we were reading it. The producer can overwrite pos
 * once producer_pos is at least a ring buffer size ahead of pos.
 */
static bool ringbuf_pos_valid(const struct ring *r, unsigned long pos, unsigned long *prod_pos)
{
	/* pairs with smp_wmb() after the producer_pos update in the kernel */
	smp_rmb();
	*prod_pos = smp_load_acquire(r->producer_pos);
	return *prod_pos - pos <= r->mask;
}

/* ring__next() for overwritable ring buffers */
static const struct ring_rec *ringbuf_overwrite_next(struct ring *r)
{
	unsigned long pos = r->next_pos, prod_pos;
	__u32 *len_ptr, len, rec_sz;

	prod_pos = smp_load_acquire(r->producer_pos);
	for (;;) {
		if (prod_pos - pos > r->mask) {
			/*
			 * The producer lapped us, continue from the oldest record.
			 * overwrite_pos is never ahead of a producer_pos that is
			 * loaded after it.
			 */
			pos = smp_load_acquire(r->overwrite_pos);
			prod_pos = smp_load_acquire(r->producer_pos);
			continue;
		}
		r->next_pos = pos;
		if (pos == prod_pos)
			return NULL;

		len_ptr = r->data + (pos & r->mask);
		len = smp_load_acquire(len_ptr);
		/* if the producer lapped us, this is not a record header */
		if (!ringbuf_pos_valid(r, pos, &prod_pos))
			continue;
		/* record is not committed yet */
		if (len & BPF_RINGBUF_BUSY_BIT)
			return NULL;

		rec_sz = roundup_len(len);
		/*
		 * A record never ends after prod_pos. If this one does, the producer
		 * lapped us by 4 GiB on 32-bit and this is not a record header.
		 */
		if (unlikely(rec_sz > prod_pos - pos)) {
			pos = smp_load_acquire(r->overwrite_pos);
			prod_pos = smp_load_acquire(r->producer_pos);
			continue;
		}

		r->next_pos = pos + rec_sz;
		if (len & BPF_RINGBUF_DISCARD_BIT) {
			pos = r->next_pos;
			continue;
		}
		r->rec.data = (void *)len_ptr + BPF_RINGBUF_HDR_SZ;
		r->rec.pos = pos;
		r->rec.len = len;
		return &r->rec;
	}
}

const struct ring_rec *ring__next(struct ring *r)
{
	unsigned long pos, prod_pos;
	__u32 *len_ptr, len, rec_sz;
	int err;

	err = ringbuf_validate_rec_api(r);
	if (err)
		return libbpf_err_ptr(err);

	if (unlikely(r->overwrite))
		return ringbuf_overwrite_next(r);

	pos = r->next_pos;
	prod_pos = r->prod_pos;
	for (;;) {
		if (pos == prod_pos) {
			prod_pos = smp_load_acquire(r->producer_pos);
			if (pos == prod_pos)
				return NULL;
		}

		len_ptr = r->data + (pos & r->mask);
		len = smp_load_acquire(len_ptr);
		/* record is not committed yet */
		if (len & BPF_RINGBUF_BUSY_BIT)
			return NULL;

		rec_sz = roundup_len(len);
		r->next_pos = pos + rec_sz;
		r->prod_pos = prod_pos;
		if (!(len & BPF_RINGBUF_DISCARD_BIT)) {
			r->rec.data = (void *)len_ptr + BPF_RINGBUF_HDR_SZ;
			r->rec.pos = pos;
			r->rec.len = len;
			return &r->rec;
		}
		pos += rec_sz;
	}
}

bool ring__invalidated(const struct ring *r)
{
	unsigned long prod_pos;

	/* rec.data is NULL until ring__next() returns a record */
	if (!r->overwrite || !r->rec.data)
		return false;

	return !ringbuf_pos_valid(r, r->rec.pos, &prod_pos);
}

int ring__release(struct ring *r)
{
	unsigned long pos = r->next_pos, prod_pos;
	__u32 len;
	int err;

	err = ringbuf_validate_rec_api(r);
	if (err)
		return libbpf_err(err);

	smp_store_release(r->consumer_pos, pos);
	/*
	 * bpf_ringbuf_commit() clears the busy bit of a record and then checks
	 * consumer_pos to see if it has to wake us up. We update consumer_pos
	 * and then check the record, so without a full barrier in between both
	 * sides can miss each other's update.
	 */
	smp_mb();

	r->prod_pos = smp_load_acquire(r->producer_pos);
	if (pos == r->prod_pos)
		return 0;
	len = smp_load_acquire((__u32 *)(r->data + (pos & r->mask)));
	if (!(len & BPF_RINGBUF_BUSY_BIT))
		return 1;
	/*
	 * A busy record wakes us up when it is committed, so return 0. In
	 * overwrite mode return 1 if the producer lapped us, as len was not
	 * read from a record header then.
	 */
	return r->overwrite && !ringbuf_pos_valid(r, pos, &prod_pos);
}

void ring__rewind(struct ring *r)
{
	r->next_pos = smp_load_acquire(r->consumer_pos);
}

static void user_ringbuf_unmap_ring(struct user_ring_buffer *rb)
{
	if (rb->consumer_pos) {
		munmap(rb->consumer_pos, rb->page_size);
		rb->consumer_pos = NULL;
	}
	if (rb->producer_pos) {
		munmap(rb->producer_pos, rb->page_size + 2 * (rb->mask + 1));
		rb->producer_pos = NULL;
	}
}

void user_ring_buffer__free(struct user_ring_buffer *rb)
{
	if (!rb)
		return;

	user_ringbuf_unmap_ring(rb);

	if (rb->epoll_fd >= 0)
		close(rb->epoll_fd);

	free(rb);
}

static int user_ringbuf_map(struct user_ring_buffer *rb, int map_fd)
{
	struct bpf_map_info info;
	__u32 len = sizeof(info);
	__u64 mmap_sz;
	void *tmp;
	struct epoll_event *rb_epoll;
	int err;

	memset(&info, 0, sizeof(info));

	err = bpf_map_get_info_by_fd(map_fd, &info, &len);
	if (err) {
		err = -errno;
		pr_warn("user ringbuf: failed to get map info for fd=%d: %s\n",
			map_fd, errstr(err));
		return err;
	}

	if (info.type != BPF_MAP_TYPE_USER_RINGBUF) {
		pr_warn("user ringbuf: map fd=%d is not BPF_MAP_TYPE_USER_RINGBUF\n", map_fd);
		return -EINVAL;
	}

	rb->map_fd = map_fd;
	rb->mask = info.max_entries - 1;

	/* Map read-only consumer page */
	tmp = mmap(NULL, rb->page_size, PROT_READ, MAP_SHARED, map_fd, 0);
	if (tmp == MAP_FAILED) {
		err = -errno;
		pr_warn("user ringbuf: failed to mmap consumer page for map fd=%d: %s\n",
			map_fd, errstr(err));
		return err;
	}
	rb->consumer_pos = tmp;

	/* Map read-write the producer page and data pages. We map the data
	 * region as twice the total size of the ring buffer to allow the
	 * simple reading and writing of samples that wrap around the end of
	 * the buffer.  See the kernel implementation for details.
	 */
	mmap_sz = rb->page_size + 2 * (__u64)info.max_entries;
	if (mmap_sz != (__u64)(size_t)mmap_sz) {
		pr_warn("user ringbuf: ring buf size (%u) is too big\n", info.max_entries);
		return -E2BIG;
	}
	tmp = mmap(NULL, (size_t)mmap_sz, PROT_READ | PROT_WRITE, MAP_SHARED,
		   map_fd, rb->page_size);
	if (tmp == MAP_FAILED) {
		err = -errno;
		pr_warn("user ringbuf: failed to mmap data pages for map fd=%d: %s\n",
			map_fd, errstr(err));
		return err;
	}

	rb->producer_pos = tmp;
	rb->data = tmp + rb->page_size;

	rb_epoll = &rb->event;
	rb_epoll->events = EPOLLOUT;
	if (epoll_ctl(rb->epoll_fd, EPOLL_CTL_ADD, map_fd, rb_epoll) < 0) {
		err = -errno;
		pr_warn("user ringbuf: failed to epoll add map fd=%d: %s\n", map_fd, errstr(err));
		return err;
	}

	return 0;
}

struct user_ring_buffer *
user_ring_buffer__new(int map_fd, const struct user_ring_buffer_opts *opts)
{
	struct user_ring_buffer *rb;
	int err;

	if (!OPTS_VALID(opts, user_ring_buffer_opts))
		return errno = EINVAL, NULL;

	rb = calloc(1, sizeof(*rb));
	if (!rb)
		return errno = ENOMEM, NULL;

	rb->page_size = getpagesize();

	rb->epoll_fd = epoll_create1(EPOLL_CLOEXEC);
	if (rb->epoll_fd < 0) {
		err = -errno;
		pr_warn("user ringbuf: failed to create epoll instance: %s\n", errstr(err));
		goto err_out;
	}

	err = user_ringbuf_map(rb, map_fd);
	if (err)
		goto err_out;

	return rb;

err_out:
	user_ring_buffer__free(rb);
	return errno = -err, NULL;
}

static void user_ringbuf_commit(struct user_ring_buffer *rb, void *sample, bool discard)
{
	__u32 new_len;
	struct ringbuf_hdr *hdr;
	uintptr_t hdr_offset;

	hdr_offset = rb->mask + 1 + (sample - rb->data) - BPF_RINGBUF_HDR_SZ;
	hdr = rb->data + (hdr_offset & rb->mask);

	new_len = hdr->len & ~BPF_RINGBUF_BUSY_BIT;
	if (discard)
		new_len |= BPF_RINGBUF_DISCARD_BIT;

	/* Synchronizes with smp_load_acquire() in __bpf_user_ringbuf_peek() in
	 * the kernel.
	 */
	__atomic_exchange_n(&hdr->len, new_len, __ATOMIC_ACQ_REL);
}

void user_ring_buffer__discard(struct user_ring_buffer *rb, void *sample)
{
	user_ringbuf_commit(rb, sample, true);
}

void user_ring_buffer__submit(struct user_ring_buffer *rb, void *sample)
{
	user_ringbuf_commit(rb, sample, false);
}

void *user_ring_buffer__reserve(struct user_ring_buffer *rb, __u32 size)
{
	__u32 avail_size, total_size, max_size;
	/* 64-bit to avoid overflow in case of extreme application behavior */
	__u64 cons_pos, prod_pos;
	struct ringbuf_hdr *hdr;

	/* The top two bits are used as special flags */
	if (size & (BPF_RINGBUF_BUSY_BIT | BPF_RINGBUF_DISCARD_BIT))
		return errno = E2BIG, NULL;

	/* Synchronizes with smp_store_release() in __bpf_user_ringbuf_peek() in
	 * the kernel.
	 */
	cons_pos = smp_load_acquire(rb->consumer_pos);
	/* Synchronizes with smp_store_release() in user_ringbuf_commit() */
	prod_pos = smp_load_acquire(rb->producer_pos);

	max_size = rb->mask + 1;
	avail_size = max_size - (prod_pos - cons_pos);
	/* Round up total size to a multiple of 8. */
	total_size = (size + BPF_RINGBUF_HDR_SZ + 7) / 8 * 8;

	if (total_size > max_size)
		return errno = E2BIG, NULL;

	if (avail_size < total_size)
		return errno = ENOSPC, NULL;

	hdr = rb->data + (prod_pos & rb->mask);
	hdr->len = size | BPF_RINGBUF_BUSY_BIT;
	hdr->pad = 0;

	/* Synchronizes with smp_load_acquire() in __bpf_user_ringbuf_peek() in
	 * the kernel.
	 */
	smp_store_release(rb->producer_pos, prod_pos + total_size);

	return (void *)rb->data + ((prod_pos + BPF_RINGBUF_HDR_SZ) & rb->mask);
}

static __u64 ns_elapsed_timespec(const struct timespec *start, const struct timespec *end)
{
	__u64 start_ns, end_ns, ns_per_s = 1000000000;

	start_ns = (__u64)start->tv_sec * ns_per_s + start->tv_nsec;
	end_ns = (__u64)end->tv_sec * ns_per_s + end->tv_nsec;

	return end_ns - start_ns;
}

void *user_ring_buffer__reserve_blocking(struct user_ring_buffer *rb, __u32 size, int timeout_ms)
{
	void *sample;
	int err, ms_remaining = timeout_ms;
	struct timespec start;

	if (timeout_ms < 0 && timeout_ms != -1)
		return errno = EINVAL, NULL;

	if (timeout_ms != -1) {
		err = clock_gettime(CLOCK_MONOTONIC, &start);
		if (err)
			return NULL;
	}

	do {
		int cnt, ms_elapsed;
		struct timespec curr;
		__u64 ns_per_ms = 1000000;

		sample = user_ring_buffer__reserve(rb, size);
		if (sample)
			return sample;
		else if (errno != ENOSPC)
			return NULL;

		/* The kernel guarantees at least one event notification
		 * delivery whenever at least one sample is drained from the
		 * ring buffer in an invocation to bpf_ringbuf_drain(). Other
		 * additional events may be delivered at any time, but only one
		 * event is guaranteed per bpf_ringbuf_drain() invocation,
		 * provided that a sample is drained, and the BPF program did
		 * not pass BPF_RB_NO_WAKEUP to bpf_ringbuf_drain(). If
		 * BPF_RB_FORCE_WAKEUP is passed to bpf_ringbuf_drain(), a
		 * wakeup event will be delivered even if no samples are
		 * drained.
		 */
		cnt = epoll_wait(rb->epoll_fd, &rb->event, 1, ms_remaining);
		if (cnt < 0)
			return NULL;

		if (timeout_ms == -1)
			continue;

		err = clock_gettime(CLOCK_MONOTONIC, &curr);
		if (err)
			return NULL;

		ms_elapsed = ns_elapsed_timespec(&start, &curr) / ns_per_ms;
		ms_remaining = timeout_ms - ms_elapsed;
	} while (ms_remaining > 0);

	/* Try one more time to reserve a sample after the specified timeout has elapsed. */
	return user_ring_buffer__reserve(rb, size);
}
