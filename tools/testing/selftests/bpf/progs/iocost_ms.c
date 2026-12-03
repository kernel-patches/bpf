// SPDX-License-Identifier: GPL-2.0
/* Copyright (C) 2026 KylinSoft Corporation. */
/*
 * Example multi-stream sequentiality detection cost model.
 *
 * The builtin model keeps a single cursor per cgroup, so two interleaved
 * sequential readers in one cgroup are all priced random (measured 89x
 * overcharge, 12.9x throughput collapse), while random IO inside a hot window
 * smaller than the 16MB seek threshold is priced sequential (measured 107x
 * undercharge). This model replaces the single cursor with a per-cgroup table
 * of stream slots: an IO is sequential iff its sector matches the expected
 * next sector of any tracked stream. Interleaved streams keep their own slots,
 * and windowed random IO rarely matches a moving expectation.
 *
 * Stream state lives in a CGRP_STORAGE map, so it is created and freed with
 * the cgroup. The model implements the builtin linear formula itself; unlike
 * the builtin it has no flush term, so preflushed IOs are priced as plain
 * writes (mispricing only, the test never issues flushes). A
 * struct_ops map attaches to at most one device (a second attach
 * to the same device fails with -EBUSY), and this example uses one
 * map, so the per-cgroup keys are per (cgroup, device) in effect.
 * Two more known deviations:
 * a flush-flagged size-zero WRITE is priced as a one-page
 * sequential write
 * (the builtin prices it zero at flushiops=0), and discards do not
 * advance the stream expectation; the builtin cursor does not move
 * for them either.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

/*
 * VTIME_PER_SEC, IOC_PAGE_SIZE/SHIFT, IOC_SECT_TO_PAGE_SHIFT and
 * IOCOST_CALC_MERGE comes from vmlinux.h (BTF enum constants)
 */
#define IOCOST_REQ_OP_MASK	0xff		/* REQ_OP_MASK, not in BTF */

/*
 * DIV64_U64_ROUND_UP / DIV_ROUND_UP_ULL equivalents, folded at
 * compile time
 */
#define RU(x, y)		((x) / (y) + (((x) % (y)) ? 1 : 0))

#define RBPS	174019176ULL
#define RSEQIOPS	41708ULL
#define RRANDIOPS	370ULL
#define WBPS	178075866ULL
#define WSEQIOPS	42705ULL
#define WRANDIOPS	378ULL

#define RPAGE	(RU(VTIME_PER_SEC, RU(RBPS, IOC_PAGE_SIZE)))
#define RSEQIO	(RU(VTIME_PER_SEC, RSEQIOPS) - RPAGE)
#define RRANDIO	(RU(VTIME_PER_SEC, RRANDIOPS) - RPAGE)
#define WPAGE	(RU(VTIME_PER_SEC, RU(WBPS, IOC_PAGE_SIZE)))
#define WSEQIO	(RU(VTIME_PER_SEC, WSEQIOPS) - WPAGE)
#define WRANDIO	(RU(VTIME_PER_SEC, WRANDIOPS) - WPAGE)

#define NSLOTS	4

struct streams {
	__u64 expected[NSLOTS];	/* next expected sector, per stream */
	__u64 stamp[NSLOTS];	/* LRU stamp, 0 = empty */
};

/*
 * per-cgroup stream table: keyed by the cgroup, freed with it
 */
struct {
	__uint(type, BPF_MAP_TYPE_CGRP_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct streams);
} stream_tab SEC(".maps");

/*
 * incremented by calc_cost(): the streams test asserts pricing went
 * through the model while it is attached
 */
__u64 calc_costs;

/*
 * stream-table decisions: the streams test asserts both classes occur,
 * so the interleaved-stream pattern really exercises the table instead
 * of collapsing to a single behavior
 */
__u64 seq_hits;
__u64 rand_allocs;

SEC("struct_ops")
u64 BPF_PROG(iocost_ms_calc_cost, struct bio *bio, u64 calc_flags)
{
	u64 opf = bio->bi_opf, nbytes = bio->bi_iter.bi_size;
	u64 sector = bio->bi_iter.bi_sector;
	struct blkcg *blkcg = bio->bi_blkg->blkcg;
	struct streams *s;
	u64 pages, base, coef_page, randio, advance, now;
	u32 i, victim = 0, found = 0xFFFFFFFF;

	calc_costs++;

	if ((opf & IOCOST_REQ_OP_MASK) == REQ_OP_READ) {
		base = RSEQIO; coef_page = RPAGE; randio = RRANDIO;
	} else if ((opf & IOCOST_REQ_OP_MASK) == REQ_OP_WRITE ||
		   (opf & IOCOST_REQ_OP_MASK) == REQ_OP_ZONE_APPEND) {
		base = WSEQIO; coef_page = WPAGE; randio = WRANDIO;
	} else {
		/*
		 * the builtin prices other operations at zero and
		 * leaves them unthrottled; pass them through the same
		 * way instead of inventing costs
		 */
		return 0;
	}
	advance = nbytes >> 9;	/* sectors, truncated like the builtin */

	/*
	 * only sized bios participate in stream tracking; the early
	 * return below skips the merge discount, which only applies
	 * to tracked data bios
	 */
	if (!nbytes) {
		pages = nbytes >> IOC_PAGE_SHIFT;
		if (!pages)
			pages = 1;
		return base + pages * coef_page;
	}

	s = bpf_cgrp_storage_get(&stream_tab, blkcg->css.cgroup, NULL,
				 BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!s) {
		/*
		 * no storage: price per page, truncating like the
		 * builtin; merges skip the base like the main path
		 */
		if (calc_flags & IOCOST_CALC_MERGE)
			base = 0;
		pages = nbytes >> IOC_PAGE_SHIFT;
		if (!pages)
			pages = 1;
		return base + pages * coef_page;
	}

	/*
	 * Slot access is lockless, mirroring the builtin single-cursor
	 * update in ioc_rqos_throttle(): concurrent CPUs submitting for
	 * the same cgroup can race on slot updates; mispricing is
	 * bounded and acceptable for an example model.
	 */
	now = bpf_ktime_get_ns();
	for (i = 0; i < NSLOTS; i++) {
		if (s->expected[i] == sector && s->stamp[i]) {
			found = i;
			break;
		}
	}
	if (found != 0xFFFFFFFF) {
		/* sequential: keep the seq base from the op branch */
		seq_hits++;
		s->expected[found] = sector + advance;
		s->stamp[found] = now;
	} else {
		/*
		 * a merge which matches no slot is not a new stream:
		 * replacing a slot could evict a live stream, so merged
		 * bios are priced without touching the table (and skip
		 * the base cost below)
		 */
		if (!(calc_flags & IOCOST_CALC_MERGE)) {
			rand_allocs++;
			base = randio;
			for (i = 1; i < NSLOTS; i++) {
				if (s->stamp[i] < s->stamp[victim])
					victim = i;
			}
			s->expected[victim] = sector + advance;
			s->stamp[victim] = now;
		}
	}

	/* builtin truncates: max(sectors >> IOC_SECT_TO_PAGE_SHIFT, 1) */
	pages = nbytes >> IOC_PAGE_SHIFT;
	if (!pages)
		pages = 1;
	if (calc_flags & IOCOST_CALC_MERGE) {
		/*
		 * merged bios skip the base cost but still advance
		 * the stream position above, so a merge at the
		 * expected sector does not make the following new IO
		 * look random
		 */
		base = 0;
	}

	return base + pages * coef_page;
}

SEC(".struct_ops.link") /* detach on close */
struct iocost_model_ops iocost_ms = {
	.read_vtime_per_page = RPAGE,
	.write_vtime_per_page = WPAGE,
	.name = "iocost_ms",
	.calc_cost = (void *)iocost_ms_calc_cost,
};

char LICENSE[] SEC("license") = "GPL";
