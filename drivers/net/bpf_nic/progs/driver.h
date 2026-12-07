/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Common code of the NIC drivers in BPF: types, kfuncs, the heap in the arena,
 * and the tx and rx buffers. Each driver includes this file.
 */
#ifndef _BPF_NIC_DRIVER_H
#define _BPF_NIC_DRIVER_H

#include <stdbool.h>
#include <linux/bpf.h>
#include <linux/errno.h>
#include <linux/if_ether.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

/*
 * Do not include vmlinux.h. If the C driver of a card is built in, vmlinux.h
 * has its types too. They clash with the register headers of that C driver,
 * which the BPF driver includes.
 */
typedef __u8 u8;
typedef __u16 u16;
typedef __u32 u32;
typedef __u64 u64;
typedef __s32 s32;

#define __arena		__attribute__((address_space(1), btf_type_tag("arena")))
#define __cacheline	__attribute__((aligned(64)))

#define ARRAY_SIZE(a)		(sizeof(a) / sizeof((a)[0]))
#define BIT(n)			(1UL << (n))
#define DIV_ROUND_UP(x, d)	(((x) + (d) - 1) / (d))
#define ALIGN(x, a)		(DIV_ROUND_UP(x, a) * (a))
#define READ_ONCE(x)		(*(volatile typeof(x) *)&(x))
#define WRITE_ONCE(x, val)	(*(volatile typeof(x) *)&(x) = (val))
#define smp_load_acquire(p)	__atomic_load_n(p, __ATOMIC_ACQUIRE)
#define smp_store_release(p, v)	__atomic_store_n(p, v, __ATOMIC_RELEASE)

static inline u32 min(u32 a, u32 b)
{
	return a < b ? a : b;
}

#pragma clang attribute push(__attribute__((preserve_access_index)), \
			     apply_to = record)
#include "../ops.h"
#pragma clang attribute pop

/* Opaque. libbpf does not match a forward declaration with a struct. */
struct bpf_nic {};

/* For the ops that can sleep */
u32 bpf_nic_read32(struct bpf_nic *nic, u32 offset) __ksym;
int bpf_nic_sleep(struct bpf_nic *nic, u32 usecs) __ksym;
int bpf_nic_dma_map(struct bpf_nic *nic, void __arena *mem, u32 size) __ksym;
int bpf_nic_set_info(struct bpf_nic *nic, u64 addr, u32 queues,
		     u32 max_mtu) __ksym;
void bpf_nic_set_link(struct bpf_nic *nic, bool up, u32 speed) __ksym;

/* For all ops */
void bpf_nic_write32(struct bpf_nic *nic, u32 offset, u32 val) __ksym;
void bpf_nic_write64(struct bpf_nic *nic, u32 offset, u64 val) __ksym;
void bpf_nic_dma_rmb(void) __ksym;
void bpf_nic_dma_wmb(void) __ksym;
void bpf_nic_rx_missed(struct bpf_nic *nic, u32 frames) __ksym;

/* For xmit() and poll() */
int bpf_nic_tx_copy(struct bpf_nic_tx *tx, void __arena *buf) __ksym;
void bpf_nic_tx_done(struct bpf_nic_poll *poll, u32 frames) __ksym;
void bpf_nic_rx(struct bpf_nic_poll *poll, void __arena *data, u32 len,
		u32 hash, u32 flags) __ksym;
bool bpf_nic_rx_busy(struct bpf_nic_poll *poll, void __arena *buf,
		     u32 size) __ksym;

void __arena *bpf_arena_alloc_pages(void *map, void __arena *addr, u32 pages,
				    int node, u64 flags) __ksym;
void bpf_arena_free_pages(void *map, void __arena *addr, u32 pages) __ksym;

enum page_size_enum___l { __PAGE_SIZE___l };
#define PAGE_SIZE bpf_core_enum_value(enum page_size_enum___l, __PAGE_SIZE___l)

#define HEAP_START	BIT(24)		/* no pages below, so NULL faults */
#ifndef HEAP_END
#define HEAP_END	BIT(28)		/* the most that a leak can take */
#endif

struct {
	__uint(type, BPF_MAP_TYPE_ARENA);
	__uint(map_flags, BPF_F_MMAPABLE | BPF_F_NO_USER_CONV);
	__uint(max_entries, HEAP_END / 65536);	/* for pages of 64K */
	__ulong(map_extra, BIT(32));
} arena SEC(".maps");

/* The loader knows the size of a page, and sets max_entries from this */
const u64 arena_size = HEAP_END;

static struct {
	u64 next;
	u64 dma_base;
	int node;
} heap;

/* For probe(). Frees all pages that the driver had before the reset. */
static inline void heap_init(const struct bpf_nic_hw *hw)
{
	bpf_arena_free_pages(&arena, (void __arena *)HEAP_START,
			     (HEAP_END - HEAP_START) / PAGE_SIZE);
	heap.next = HEAP_START;
	heap.dma_base = hw->dma_base;
	heap.node = hw->node;
}

/* Returns zeroed pages. A hole follows them, so an overrun faults. */
static inline void __arena *heap_alloc(u32 size)
{
	void __arena *addr = (void __arena *)heap.next;
	u32 pages = DIV_ROUND_UP(size, PAGE_SIZE);

	heap.next += (pages + 1) * PAGE_SIZE;
	return bpf_arena_alloc_pages(&arena, addr, pages, heap.node, 0);
}

/* Like heap_alloc(), and maps the pages for DMA until the next reset */
static inline void __arena *dma_alloc(struct bpf_nic *nic, u32 size)
{
	void __arena *mem = heap_alloc(size);

	if (!mem || bpf_nic_dma_map(nic, mem, ALIGN(size, PAGE_SIZE)))
		return NULL;
	return mem;
}

/* The low 32 bits of an arena pointer are the offset in the arena */
static inline u64 dma_addr(const void __arena *mem)
{
	return heap.dma_base + (u32)(unsigned long)mem;
}

/*
 * xmit() copies frames into a ring of bytes. A frame that does not fit before
 * the end goes to the start, and leaves a gap:
 *
 *	| frame | pad | free ... | frame | pad | frame | pad | gap |
 *	              ^ next                                       ^ TX_BUF_SIZE
 *
 * The ring cannot overflow. It has room for the gap, and for all frames that
 * the kernel lets be in flight, each padded to 64 bytes.
 */
#define TX_BUF_SIZE	(BPF_NIC_TX_BYTES + 64 * BPF_NIC_TX_FRAMES + \
			 2 * BPF_NIC_TX_MAX_LEN)

struct tx_buf {
	u8 __arena *mem;	/* dma_alloc(nic, TX_BUF_SIZE) */
	u32 next;
};

/* For xmit(). Returns the copy of the frame, or NULL. */
static inline u8 __arena *tx_buf_copy(struct tx_buf __arena *buf,
				      struct bpf_nic_tx *tx)
{
	u8 __arena *data;

	if (buf->next + tx->len > TX_BUF_SIZE)
		buf->next = 0;
	data = buf->mem + buf->next;
	buf->next += ALIGN(tx->len, 64);
	return bpf_nic_tx_copy(tx, data) ? NULL : data;
}

/*
 * Each rx buffer has a spare. So there is always memory to post, even if
 * sockets keep their frames for a long time:
 *
 *	device --DMA--> mem --+--> spare is free: lend the frame to the stack,
 *	                      |                   swap mem and spare, post mem
 *	                      |
 *	                      +--> spare is busy: copy the frame, post mem again
 *
 * A small frame is always copied.
 */
#define RX_COPYBREAK	1024	/* frames up to this length are copied */

struct rx_buf {
	u8 __arena *mem;	/* the device writes frames here */
	u8 __arena *spare;	/* busy while the stack has frames in it */
	u32 size;
	bool asked;		/* bpf_nic_rx_busy() was called for spare */
	bool lent;		/* spare is free, so large frames are lent */
};

static inline int rx_bufs_alloc(struct bpf_nic *nic, struct rx_buf __arena *buf,
				u32 count, u32 size)
{
	u8 __arena *mem = dma_alloc(nic, 2 * count * size);

	if (!mem)
		return -ENOMEM;

	for (u32 i = 0; i < count; i++) {
		buf[i].mem = mem + i * size;
		buf[i].spare = mem + (count + i) * size;
		buf[i].size = size;
	}
	return 0;
}

/* For open() and poll(). Returns the memory that the device gets next. */
static __always_inline u8 __arena *rx_buf_post(struct rx_buf __arena *buf)
{
	u8 __arena *mem = buf->mem;

	if (buf->lent) {
		buf->mem = buf->spare;
		buf->spare = mem;
	}
	buf->asked = false;
	buf->lent = false;
	return buf->mem;
}

/* For poll(). Passes the frame at @offset to the stack, lent or copied. */
static __always_inline void rx_buf_pass(struct rx_buf __arena *buf,
					struct bpf_nic_poll *poll, u32 offset,
					u32 len, u32 hash, u32 flags)
{
	if (len > RX_COPYBREAK && !buf->asked) {
		buf->asked = true;
		buf->lent = !bpf_nic_rx_busy(poll, buf->spare, buf->size);
	}
	if (len > RX_COPYBREAK && buf->lent)
		flags |= BPF_NIC_RX_LEND;
	bpf_nic_rx(poll, buf->mem + offset, len, hash, flags);
}

char _license[] SEC("license") = "GPL";

#endif /* _BPF_NIC_DRIVER_H */
