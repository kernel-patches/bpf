// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (c) 2024 Meta Platforms, Inc. and affiliates. */
#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/cacheflush.h>
#include <linux/err.h>
#include <linux/irq_work.h>
#include "linux/filter.h"
#include <linux/llist.h>
#include <linux/mman.h>
#include <linux/btf_ids.h>
#include <linux/vmalloc.h>
#include <linux/pagemap.h>
#include <linux/printk.h>
#include <linux/ratelimit.h>
#include <linux/rbtree_latch.h>
#include <linux/rcupdate_wait.h>
#include <asm/tlbflush.h>
#include "range_tree.h"

/*
 * bpf_arena is a sparsely populated shared memory region between bpf program and
 * user space process.
 *
 * For example on x86-64 the values could be:
 * user_vm_start 7f7d26200000     // picked by mmap()
 * kern_vm_start ffffc90001e69000 // picked by get_vm_area()
 * For user space all pointers within the arena are normal 8-byte addresses.
 * In this example 7f7d26200000 is the address of the first page (pgoff=0).
 * The bpf program will access it as: kern_vm_start + lower_32bit_of_user_ptr
 * (u32)7f7d26200000 -> 26200000
 * hence
 * ffffc90001e69000 + 26200000 == ffffc90028069000 is "pgoff=0" within 4Gb
 * kernel memory region.
 *
 * BPF JITs generate the following code to access arena:
 *   mov eax, eax  // eax has lower 32-bit of user pointer
 *   mov word ptr [rax + r12 + off], bx
 * where r12 == kern_vm_start and off is s16.
 * Hence allocate 4Gb + GUARD_SZ/2 on each side.
 *
 * Initially kernel vm_area and user vma are not populated.
 * User space can fault-in any address which will insert the page
 * into kernel and user vma.
 * bpf program can allocate a page via bpf_arena_alloc_pages() kfunc
 * which will insert it into kernel vm_area.
 * The later fault-in from user space will populate that page into user vma.
 */

/* number of bytes addressable by LDX/STX insn with 16-bit 'off' field */
#define GUARD_SZ round_up(1ull << sizeof_field(struct bpf_insn, off) * 8, PAGE_SIZE << 1)
#define KERN_VM_SZ (SZ_4G + GUARD_SZ)

static struct latch_tree_root arena_tree;
static DEFINE_SPINLOCK(arena_tree_lock);

static void arena_free_pages(struct bpf_arena *arena, long uaddr, long page_cnt, bool sleepable);

/*
 * The kernel range of an arena: the kernel addresses that programs access it
 * at, the range tree of its free pages, and the work that frees pages.
 * bpf_arena.raw is the kernel range described at the top of this file, which
 * user space maps too; it is called the raw arena below. Each typed arena has
 * a kernel range of its own, see struct typed_region.
 */
struct arena_base {
	struct bpf_arena *arena;
	struct latch_tree_node tnode;	/* in arena_tree, looked up by address on a fault */
	struct vm_struct *vm;
	unsigned long start;		/* address of offset 0 */
	unsigned long end;		/* end of the addresses that the fault handler covers */
	struct page *scratch_page;	/* raw arena only, see typed_region.scratch_pages */

	/* Protects the range tree and nr_pages. */
	rqspinlock_t spinlock;
	struct range_tree rt;		/* free pages, or free chunks of a typed arena */
	u64 nr_pages;

	/* Deferred frees, done in a context that can sleep. */
	struct irq_work free_irq;
	struct work_struct free_work;
	struct llist_head free_spans;
};

struct bpf_arena {
	struct bpf_map map;
	struct arena_base raw;
	struct rcu_work destroy_work;
	u64 user_vm_start;
	u64 user_vm_end;
	struct list_head vma_list;
	struct list_head typed_arenas;
	/* protects vma_list and typed_arenas */
	struct mutex lock;
	u64 zap_gen;
	struct mutex zap_mutex;
	struct arena_stacks __percpu *stacks;
};

/*
 * The stack in arena, see BPF_REG_ARENA_SP. An invocation of a program takes one
 * when it starts and gives it back when it exits.
 *
 * Nothing here is in arena: the program and user space can write there.
 *
 * Invocations on a cpu don't nest: a program that is preempted or sleeps can exit
 * before the one that started later. Hence a bit per stack and not a counter.
 * Programs don't migrate, so the stack is returned on the cpu it was taken on.
 *
 * Most of the time there is one invocation on a cpu. It takes the stack of
 * the cpu, see struct bpf_arena_cpu_stack, and doesn't need these.
 */
#define ARENA_STACK_SLOTS 16

struct arena_stack {
	u32 base;	/* low 32 bits of r12 when the main program starts */
	u32 size;	/* 0 until the first use */
};

struct arena_stacks {
	struct bpf_arena_cpu_stack cpu;
	unsigned long busy;
	struct arena_stack slot[ARENA_STACK_SLOTS];
};

static void arena_free_worker(struct work_struct *work);
static void arena_free_irq(struct irq_work *iw);

struct arena_free_span {
	struct llist_node node;
	unsigned long addr;
	u32 page_cnt;
};

u64 bpf_arena_get_kern_vm_start(struct bpf_arena *arena)
{
	return arena ? arena->raw.start : 0;
}

u64 bpf_arena_get_user_vm_start(struct bpf_arena *arena)
{
	return arena ? arena->user_vm_start : 0;
}

/**
 * bpf_arena_map_kern_vm_start - kern_vm_start lookup by struct bpf_map *
 * @map: a BPF_MAP_TYPE_ARENA map
 *
 * Return @map's kern_vm_start.
 */
u64 bpf_arena_map_kern_vm_start(struct bpf_map *map)
{
	return bpf_arena_get_kern_vm_start(container_of(map, struct bpf_arena, map));
}

/**
 * bpf_prog_arena - return the bpf_map of the arena referenced by @prog
 * @prog: a loaded BPF program
 *
 * The verifier enforces at most one arena per program and stores it in
 * prog->aux->arena. Return that arena's underlying bpf_map, or NULL if
 * @prog does not reference an arena.
 */
struct bpf_map *bpf_prog_arena(struct bpf_prog *prog)
{
	struct bpf_arena *arena = prog->aux->arena;

	return arena ? &arena->map : NULL;
}

static __always_inline bool arena_tree_less(struct latch_tree_node *a,
					   struct latch_tree_node *b)
{
	struct arena_base *left = container_of(a, struct arena_base, tnode);
	struct arena_base *right = container_of(b, struct arena_base, tnode);

	return left->start < right->start;
}

static __always_inline int arena_tree_comp(void *key, struct latch_tree_node *node)
{
	struct arena_base *base = container_of(node, struct arena_base, tnode);
	unsigned long addr = (unsigned long)key;

	if (addr < base->start)
		return -1;
	if (addr >= base->end)
		return 1;
	return 0;
}

static const struct latch_tree_ops arena_tree_ops = {
	.less = arena_tree_less,
	.comp = arena_tree_comp,
};

static int arena_base_init(struct arena_base *base, u32 count)
{
	init_llist_head(&base->free_spans);
	init_irq_work(&base->free_irq, arena_free_irq);
	INIT_WORK(&base->free_work, arena_free_worker);
	raw_res_spin_lock_init(&base->spinlock);
	range_tree_init(&base->rt);
	return range_tree_set(&base->rt, 0, count);
}

/* Let the arena page fault handler find the kernel range with arena_find(). */
static void arena_publish(struct arena_base *base)
{
	guard(spinlock)(&arena_tree_lock);
	latch_tree_insert(&base->tnode, &arena_tree, &arena_tree_ops);
}

/*
 * Hide the range from arena_find() and wait for queued frees. The caller must
 * wait for RCU readers before it tears the range down.
 */
static void arena_unpublish(struct arena_base *base)
{
	spin_lock(&arena_tree_lock);
	latch_tree_erase(&base->tnode, &arena_tree, &arena_tree_ops);
	spin_unlock(&arena_tree_lock);

	irq_work_sync(&base->free_irq);
	flush_work(&base->free_work);
}

/* Called under RCU, including from the arena page fault handler. */
static struct arena_base *arena_find(unsigned long addr)
{
	struct latch_tree_node *node;

	node = latch_tree_find((void *)addr, &arena_tree, &arena_tree_ops);
	return node ? container_of(node, struct arena_base, tnode) : NULL;
}

static long arena_map_peek_elem(struct bpf_map *map, void *value)
{
	return -EOPNOTSUPP;
}

static long arena_map_push_elem(struct bpf_map *map, void *value, u64 flags)
{
	return -EOPNOTSUPP;
}

static long arena_map_pop_elem(struct bpf_map *map, void *value)
{
	return -EOPNOTSUPP;
}

static long arena_map_delete_elem(struct bpf_map *map, void *value)
{
	return -EOPNOTSUPP;
}

static int arena_map_get_next_key(struct bpf_map *map, void *key, void *next_key)
{
	return -EOPNOTSUPP;
}

static long compute_pgoff(struct bpf_arena *arena, long uaddr)
{
	return (u32)(uaddr - (u32)arena->user_vm_start) >> PAGE_SHIFT;
}

/*
 * Typed arenas
 *
 * A typed arena holds objects of one struct type from a program's BTF, so that
 * the verifier can check accesses to them against the struct's special fields,
 * such as kptrs and timers, as it does for a map value. Programs and user space
 * can write any value at any address of the raw arena, so these fields cannot
 * live there. A typed arena is a separate 4 GiB region of kernel address space,
 * which user space does not map. An arena map gets one for each struct with
 * special fields that its programs use, see bpf_typed_arena_get().
 *
 * The region is an array of slots, each the size of the struct rounded up to a
 * power of two. Pages are allocated and freed in chunks, each the larger of a
 * slot and a page. With 4 KiB pages:
 *
 *   struct of 500 bytes: slot of 512 bytes, chunk of 4 KiB
 *
 *   base
 *   | slot 0 | slot 1 | ... | slot 7 | slot 8 | ...
 *   | chunk 0                        | chunk 1 ...
 *
 *   struct of 10000 bytes: slot and chunk of 16 KiB
 *
 *   base
 *   | page 0 | page 1 | page 2 | page 3 | page 0 | ...
 *   | chunk 0 = slot 0                  | chunk 1 = slot 1 ...
 *
 * The start of the region, base (ta.base), is aligned to 4 GiB, so the low 32
 * bits of an address in the region are its offset from base. For any value,
 * base + ((u32)value & ~(slot - 1)) is thus the start of a slot, and the start
 * of a slot maps to itself. The arena_type_cast instruction turns a scalar or
 * a raw arena pointer into a pointer to an object this way, see
 * bpf_typed_arena_mask(). Whatever value a program casts, the result points
 * to the start of a slot, so each access lands on the field that the verifier
 * checked it against.
 *
 * The pages of a chunk are separate allocations, so an object larger than a
 * page is contiguous only in the region, not in the direct mapping. When a
 * chunk is freed, the kernel unmaps it first, so that no program can reach its
 * objects, and then frees the special fields of each page through the page's
 * direct mapping, with a btf_record for that page; see typed_split_record().
 *
 * A helper or kfunc can be passed a slot that has no page. As in the raw arena,
 * the arena page fault handler then maps a scratch page at the faulting
 * address. The scratch memory of a typed arena is one chunk of pages, and page
 * i of any chunk gets scratch page i, so a field in scratch memory has the same
 * offset and type as in an object. A helper can leave a kptr or a timer there,
 * so scratch memory stays mapped, and the chunk that holds it is never
 * allocated, until the region is destroyed. Its fields are freed then. The
 * other pages mapped in the region are called data pages.
 */
struct typed_region {
	struct arena_base base;
	struct bpf_typed_arena ta;	/* what the verifier and the JITs use */
	struct list_head node;		/* in bpf_arena.typed_arenas */
	/* Protected by arena->lock, see bpf_typed_arena_get(). */
	refcount_t loads;
	bool kept;			/* kept by the map until the map is freed */
	struct btf_record **page_records;	/* fields of each page, if a chunk has several */
	struct page **scratch_pages;		/* one chunk */
	/* One bit per chunk, set while the chunk is allocated. Changed under base.spinlock. */
	unsigned long *allocated;
	/* Chunks that typed_free_range() unmapped and has not given back. Only it uses this. */
	unsigned long *unmapped;
	u64 fixed_mem;				/* bytes it holds besides its data pages */
};

/* The typed arena that @base belongs to, or NULL for the raw arena. */
static inline struct typed_region *arena_typed(struct arena_base *base)
{
	if (base == &base->arena->raw)
		return NULL;
	return container_of(base, struct typed_region, base);
}

static unsigned long typed_nr_chunks(const struct typed_region *r)
{
	return bpf_typed_arena_size(&r->ta) >> r->ta.chunk_shift;
}

static unsigned int typed_chunk_pages(const struct typed_region *r)
{
	return bpf_typed_arena_chunk(&r->ta) >> PAGE_SHIFT;
}

/*
 * The scratch page for page @index of a chunk. Chunks are aligned to their size,
 * which divides PMD_SIZE, so pte_index() of the address works as @index too.
 */
static struct page *arena_scratch_page(struct arena_base *base, unsigned int index)
{
	struct typed_region *r = arena_typed(base);

	if (r)
		return r->scratch_pages[index & (typed_chunk_pages(r) - 1)];
	return base->scratch_page;
}

/*
 * A helper that touches a slot with no page relies on the arena page fault
 * handler to map a scratch page there with ptep_try_set(). Only x86-64 and
 * arm64 call bpf_arena_handle_page_fault() from their fault handler. A chunk
 * must fit in a PMD, see arena_scratch_page().
 */
static bool typed_arena_supported(void)
{
#ifdef ptep_try_set
	return (IS_ENABLED(CONFIG_X86_64) || IS_ENABLED(CONFIG_ARM64)) &&
	       BPF_TYPED_ARENA_MAX_SLOT <= PMD_SIZE;
#else
	return false;
#endif
}

struct apply_range_data {
	struct arena_base *base;
	struct llist_head *pages;
	int i;
	bool can_flush;	/* the caller can flush TLB of all cpus after it drops the lock */
	bool flush;
};

struct clear_range_data {
	struct arena_base *base;
	struct llist_head *free_pages;
};

static int apply_range_set_cb(pte_t *pte, unsigned long addr, void *data)
{
	struct apply_range_data *d = data;
	struct llist_node *node;
	struct page *page;
	pte_t pteval;

	if (!data)
		return 0;

	node = READ_ONCE(d->pages->first);
	if (WARN_ON_ONCE(!node))
		return -EINVAL;
	page = llist_entry(node, struct page, pcp_llist);
	/* paranoia, similar to vmap_pages_pte_range() */
	if (WARN_ON_ONCE(!pfn_valid(page_to_pfn(page))))
		return -EINVAL;

	pteval = mk_pte(page, PAGE_KERNEL);
#ifdef ptep_try_set
	/*
	 * Kernel-fault recovery may have installed the scratch page here, and
	 * some architectures (arm64) prohibit valid->valid PTE transitions.
	 * Install atomically into a none slot. If scratch is present, clear it
	 * and flush_tlb_before_set() (break-before-make) before retrying.
	 */
	while (!ptep_try_set(pte, pteval)) {
		pte_t old = ptep_get(pte);

		if (pte_none(old))
			continue;
		/* A typed arena keeps its scratch pages, see typed_map_pages(). */
		if (arena_typed(d->base))
			return -EBUSY;
		if (WARN_ON_ONCE(pte_page(old) != d->base->scratch_page))
			return -EBUSY;
#ifndef flush_tlb_before_set
		/* The scratch page is in TLB, and it takes an IPI to flush it */
		if (!d->can_flush)
			return -EBUSY;
		d->flush = true;
#endif
		ptep_get_and_clear(&init_mm, addr, pte);
		flush_tlb_before_set(addr);
	}
#else
	/*
	 * Without ptep_try_set() there is no atomic installer, but such arches
	 * also do not wire up bpf_arena_handle_page_fault(), so no scratch page
	 * is ever installed and the slot is always none here.
	 */
	if (unlikely(!pte_none(ptep_get(pte))))
		return -EBUSY;
	set_pte_at(&init_mm, addr, pte, pteval);
#endif
	WARN_ON_ONCE(llist_del_first(d->pages) != node);
	d->i++;
	WRITE_ONCE(d->base->nr_pages, d->base->nr_pages + 1);
	return 0;
}

static void flush_vmap_cache(unsigned long start, unsigned long size)
{
	flush_cache_vmap(start, start + size);
}

static int apply_range_clear_cb(pte_t *pte, unsigned long addr, void *data)
{
	struct clear_range_data *d = data;
	struct typed_region *r = arena_typed(d->base);
	pte_t old_pte;
	struct page *page;

	/*
	 * A typed arena keeps its scratch pages until the region is destroyed,
	 * see struct typed_region. Leave an empty PTE alone too: the arena page
	 * fault handler can map a scratch page there at any time. Only a data
	 * page is cleared, and nothing else changes a PTE that maps one.
	 */
	if (r) {
		old_pte = ptep_get(pte);
		if (!pte_present(old_pte) ||
		    pte_page(old_pte) == arena_scratch_page(d->base, pte_index(addr)))
			return 0;
	}

	/*
	 * Pairs with ptep_try_set() in the kernel-fault scratch installer.
	 * Both sides must be atomic.
	 */
	old_pte = ptep_get_and_clear(&init_mm, addr, pte);
	if (pte_none(old_pte) || !pte_present(old_pte))
		return 0;

	page = pte_page(old_pte);
	if (WARN_ON_ONCE(!page))
		return -EINVAL;

	/*
	 * Skip the per-arena scratch page. A kernel fault on an unallocated uaddr
	 * scratches its PTE. A later bpf_arena_free_pages() over that range walks
	 * here. Without the skip, scratch_page would be freed.
	 */
	if (page == arena_scratch_page(d->base, pte_index(addr)))
		return 0;
	if (r)
		/* Keep the index of the page in its chunk for typed_free_range(). */
		set_page_private(page, pte_index(addr) & (typed_chunk_pages(r) - 1));

	__llist_add(&page->pcp_llist, d->free_pages);
	WRITE_ONCE(d->base->nr_pages, d->base->nr_pages - 1);
	return 0;
}

static int apply_range_set_scratch_cb(pte_t *pte, unsigned long addr, void *data)
{
	struct arena_base *base = data;

	if (!pte_none(ptep_get(pte)))
		return 0;
	/*
	 * typed_free_range() clears the PTEs under the lock and flushes the TLB
	 * after dropping it, so the page that it freed can still be in a TLB here.
	 */
	if (arena_typed(base))
		flush_tlb_before_set(addr);
	/*
	 * Best-effort install. ptep_try_set() returns false only if another
	 * installer (real allocation or concurrent fault) won the cmpxchg.
	 * Their PTE is already valid, so the access retry succeeds.
	 *
	 * No flush_tlb_kernel_range() needed. Stale "not mapped" entries just
	 * cause one extra re-fault through this same path.
	 */
	ptep_try_set(pte, mk_pte(arena_scratch_page(base, pte_index(addr)), PAGE_KERNEL));
	return 0;
}

static int arena_install_pages(struct apply_range_data *data, unsigned long start, u32 nr)
{
	int err;

	err = apply_to_page_range(&init_mm, start, (unsigned long)nr << PAGE_SHIFT,
				  apply_range_set_cb, data);
	if (data->i)
		flush_vmap_cache(start, (unsigned long)data->i << PAGE_SHIFT);
	return err;
}

static void arena_remove_pages(struct arena_base *base, unsigned long addr, u32 nr,
			       struct llist_head *pages)
{
	struct clear_range_data data = { .base = base, .free_pages = pages };

	apply_to_existing_page_range(&init_mm, addr, (unsigned long)nr << PAGE_SHIFT,
				     apply_range_clear_cb, &data);
}

static int populate_pgtable_except_pte(struct arena_base *base)
{
	return apply_to_page_range(&init_mm, base->start, base->end - base->start,
				   apply_range_set_cb, NULL);
}

static struct bpf_map *arena_map_alloc(union bpf_attr *attr)
{
	struct vm_struct *kern_vm;
	int numa_node = bpf_map_attr_numa_node(attr);
	struct bpf_arena *arena;
	u64 vm_range;
	int err = -ENOMEM;

	if (!bpf_jit_supports_arena())
		return ERR_PTR(-EOPNOTSUPP);

	if (attr->key_size || attr->value_size || attr->max_entries == 0 ||
	    /* BPF_F_MMAPABLE must be set */
	    !(attr->map_flags & BPF_F_MMAPABLE) ||
	    /* No unsupported flags present */
	    (attr->map_flags & ~(BPF_F_SEGV_ON_FAULT | BPF_F_MMAPABLE | BPF_F_NO_USER_CONV)))
		return ERR_PTR(-EINVAL);

	if (attr->map_extra & ~PAGE_MASK)
		/* If non-zero the map_extra is an expected user VMA start address */
		return ERR_PTR(-EINVAL);

	vm_range = (u64)attr->max_entries * PAGE_SIZE;
	if (vm_range > SZ_4G)
		return ERR_PTR(-E2BIG);

	if ((attr->map_extra >> 32) != ((attr->map_extra + vm_range - 1) >> 32))
		/* user vma must not cross 32-bit boundary */
		return ERR_PTR(-ERANGE);

	kern_vm = get_vm_area(KERN_VM_SZ, VM_SPARSE | VM_USERMAP);
	if (!kern_vm)
		return ERR_PTR(-ENOMEM);

	arena = bpf_map_area_alloc(sizeof(*arena), numa_node);
	if (!arena)
		goto err;

	arena->raw.arena = arena;
	arena->raw.vm = kern_vm;
	arena->raw.start = (unsigned long)kern_vm->addr + GUARD_SZ / 2;
	arena->raw.end = arena->raw.start + SZ_4G + GUARD_SZ / 2;
	arena->user_vm_start = attr->map_extra;
	if (arena->user_vm_start)
		arena->user_vm_end = arena->user_vm_start + vm_range;

	INIT_LIST_HEAD(&arena->vma_list);
	INIT_LIST_HEAD(&arena->typed_arenas);
	bpf_map_init_from_attr(&arena->map, attr);

	arena->raw.scratch_page = bpf_alloc_page(NUMA_NO_NODE, true);
	if (!arena->raw.scratch_page)
		goto err_free_arena;

	err = arena_base_init(&arena->raw, attr->max_entries);
	if (err)
		goto err_free_scratch;
	mutex_init(&arena->lock);
	mutex_init(&arena->zap_mutex);
	err = populate_pgtable_except_pte(&arena->raw);
	if (err)
		goto err_destroy_rt;

	arena_publish(&arena->raw);

	return &arena->map;

err_destroy_rt:
	range_tree_destroy(&arena->raw.rt);
err_free_scratch:
	__free_page(arena->raw.scratch_page);
err_free_arena:
	bpf_map_area_free(arena);
err:
	free_vm_area(kern_vm);
	return ERR_PTR(err);
}

/* The offset in page @index of a record's *_off member, or -EINVAL if it is not there. */
static int typed_page_off(int off, u32 index)
{
	return off >= 0 && off >> PAGE_SHIFT == index ? offset_in_page(off) : -EINVAL;
}

/*
 * For a chunk of several pages, split the struct's record by page:
 * page_records[i] gets the fields in page i of the chunk, with offsets from
 * the start of that page. The copies share the references that r->ta.record
 * holds.
 */
static int typed_split_record(struct typed_region *r)
{
	const struct btf_record *rec = r->ta.record;
	unsigned int nr = typed_chunk_pages(r);
	unsigned int i = 0;

	if (nr == 1)
		return 0;
	r->page_records = kvcalloc(nr, sizeof(*r->page_records), GFP_KERNEL_ACCOUNT);
	if (!r->page_records)
		return -ENOMEM;
	r->fixed_mem += nr * sizeof(*r->page_records);
	while (i < rec->cnt) {
		u32 index = rec->fields[i].offset >> PAGE_SHIFT;
		struct btf_record *sub;
		unsigned int first = i;
		size_t size;

		if (index >= nr || r->page_records[index])
			return -EINVAL;
		do {
			i++;
		} while (i < rec->cnt && rec->fields[i].offset >> PAGE_SHIFT == index);

		size = struct_size(sub, fields, i - first);
		sub = kvzalloc(size, GFP_KERNEL_ACCOUNT);
		if (!sub)
			return -ENOMEM;
		r->page_records[index] = sub;
		r->fixed_mem += size;
		sub->spin_lock_off = typed_page_off(rec->spin_lock_off, index);
		sub->res_spin_lock_off = typed_page_off(rec->res_spin_lock_off, index);
		sub->timer_off = typed_page_off(rec->timer_off, index);
		sub->wq_off = typed_page_off(rec->wq_off, index);
		sub->refcount_off = typed_page_off(rec->refcount_off, index);
		sub->task_work_off = typed_page_off(rec->task_work_off, index);
		sub->rcu_head_off = typed_page_off(rec->rcu_head_off, index);
		for (; first < i; first++) {
			struct btf_field *f = &sub->fields[sub->cnt++];

			*f = rec->fields[first];
			f->offset = offset_in_page(f->offset);
			sub->field_mask |= f->type;
		}
	}
	return 0;
}

/* Free page @index of a chunk, a data or scratch page, with the special fields in it. */
static void typed_free_page(struct typed_region *r, struct page *page, unsigned int index)
{
	u32 off;

	/* bpf_obj_free_fields() can free to the BPF memory allocator, which needs this. */
	migrate_disable();
	if (r->page_records) {
		bpf_obj_free_fields(r->page_records[index], page_address(page));
	} else {
		for (off = 0; off < PAGE_SIZE; off += bpf_typed_arena_slot(&r->ta))
			bpf_obj_free_fields(r->ta.record, page_address(page) + off);
	}
	migrate_enable();
	__free_page(page);
}

static int existing_page_cb(pte_t *ptep, unsigned long addr, void *data)
{
	struct arena_base *base = data;
	struct page *page;
	pte_t pte;

	pte = ptep_get(ptep);
	if (!pte_present(pte)) /* sanity check */
		return 0;
	page = pte_page(pte);
	/*
	 * Skip the scratch page. The walk is page-table-driven, not range-tree-driven,
	 * so it can visit scratch PTEs at uaddrs the BPF program never allocated.
	 */
	if (page == base->scratch_page)
		return 0;
	/*
	 * We do not update pte here:
	 * 1. Nobody should be accessing bpf_arena's range outside of a kernel bug
	 * 2. TLB flushing is batched or deferred. Even if we clear pte,
	 * the TLB entries can stick around and continue to permit access to
	 * the freed page. So it all relies on 1.
	 */
	__free_page(page);
	return 0;
}

/* Free pages that arena_remove_pages() collected, with their special fields. */
static void typed_free_pages(struct typed_region *r, struct llist_node *first)
{
	struct page *page, *tmp;

	llist_for_each_entry_safe(page, tmp, first, pcp_llist) {
		unsigned int index = page_private(page);

		set_page_private(page, 0);
		typed_free_page(r, page, index);
		cond_resched();
	}
}

/*
 * Free the data pages of a region that nothing can reach any more. Take them
 * out of the page tables first and free them with their special fields after
 * the walk, as typed_free_range() does: the destructors of kptrs and the
 * teardown of timers do not belong in the walk's lazy MMU section.
 */
static void typed_free_mapped_pages(struct typed_region *r)
{
	struct arena_base *base = &r->base;
	unsigned long addr;
	LLIST_HEAD(pages);

	for (addr = base->start; addr != base->end; addr += PMD_SIZE) {
		arena_remove_pages(base, addr, PMD_SIZE >> PAGE_SHIFT, &pages);
		typed_free_pages(r, __llist_del_all(&pages));
		cond_resched();
	}
}

static int typed_alloc_scratch(struct typed_region *r)
{
	unsigned int nr = typed_chunk_pages(r);
	unsigned int i;

	r->scratch_pages = kvcalloc(nr, sizeof(*r->scratch_pages), GFP_KERNEL_ACCOUNT);
	if (!r->scratch_pages)
		return -ENOMEM;
	r->fixed_mem += nr * (sizeof(*r->scratch_pages) + PAGE_SIZE);
	for (i = 0; i < nr; i++) {
		r->scratch_pages[i] = bpf_alloc_page(r->base.arena->map.numa_node, true);
		if (!r->scratch_pages[i])
			return -ENOMEM;
	}
	return 0;
}

/* Free a region that nothing can reach, including one typed_init() did not finish. */
static void typed_destroy(struct typed_region *r)
{
	struct arena_base *base = &r->base;
	unsigned int i;

	if (base->vm) {
		typed_free_mapped_pages(r);
		free_vm_area(base->vm);
	}
	range_tree_destroy(&base->rt);
	kvfree(r->allocated);
	if (r->scratch_pages) {
		for (i = 0; i < typed_chunk_pages(r); i++) {
			if (r->scratch_pages[i])
				typed_free_page(r, r->scratch_pages[i], i);
		}
		kvfree(r->scratch_pages);
	}
	if (r->page_records) {
		for (i = 0; i < typed_chunk_pages(r); i++)
			kvfree(r->page_records[i]);
		kvfree(r->page_records);
	}
	btf_record_free(r->ta.record);
	btf_put(r->ta.btf);
	kfree(r);
}

static int typed_init(struct typed_region *r, u32 size)
{
	struct arena_base *base = &r->base;
	int err;

	r->ta.slot_shift = order_base_2(size);
	r->ta.chunk_shift = max_t(u8, r->ta.slot_shift, PAGE_SHIFT);
	r->fixed_mem = sizeof(*r);
	err = arena_base_init(base, typed_nr_chunks(r));
	if (err)
		return err;
	/* r->unmapped is the second half of the allocation of r->allocated. */
	r->allocated = kvcalloc(2 * BITS_TO_LONGS(typed_nr_chunks(r)), sizeof(long), GFP_KERNEL_ACCOUNT);
	if (!r->allocated)
		return -ENOMEM;
	r->unmapped = r->allocated + BITS_TO_LONGS(typed_nr_chunks(r));
	r->fixed_mem += 2 * BITS_TO_LONGS(typed_nr_chunks(r)) * sizeof(long);
	err = typed_split_record(r);
	if (err)
		return err;
	err = typed_alloc_scratch(r);
	if (err)
		return err;

	base->vm = get_vm_area_align(SZ_4G, SZ_4G, VM_SPARSE);
	if (!base->vm)
		return -ENOMEM;
	base->start = (unsigned long)base->vm->addr;
	base->end = base->start + SZ_4G;
	r->ta.base = base->vm->addr;

	/*
	 * The arena page fault handler can run in NMI or under a spin lock, so
	 * it cannot allocate page tables. Allocate every level down to the PTE
	 * tables before bpf_typed_arena_get() publishes the region.
	 */
	err = populate_pgtable_except_pte(base);
	if (err)
		return err;
	/*
	 * The PTE tables of the range, 8 MiB with 4 KiB pages. They are not
	 * charged to the map, and stay for the next user of the addresses when the
	 * region goes away. The few tables above them are not counted.
	 */
	r->fixed_mem += (SZ_4G >> PMD_SHIFT) * PTRS_PER_PTE * sizeof(pte_t);
	return 0;
}

/* The typed arena of (@btf, @btf_id), with a reference for the caller, or NULL */
static struct typed_region *typed_find(struct bpf_arena *arena, struct btf *btf, u32 btf_id)
{
	struct typed_region *r;

	lockdep_assert_held(&arena->lock);
	list_for_each_entry(r, &arena->typed_arenas, node) {
		if (r->ta.btf == btf && r->ta.btf_id == btf_id) {
			refcount_inc(&r->loads);
			return r;
		}
	}
	return NULL;
}

/*
 * The verifier calls bpf_typed_arena_get() for each struct with special fields
 * that a program uses, and bpf_typed_arena_put() for each of them when the load
 * ends. A typed arena is looked up by BTF object and type ID, so programs
 * loaded with the same BTF object share it. It holds a reference to the BTF.
 *
 * Each load holds a reference until it ends. The first load that succeeds
 * hands its reference to the map and sets r->kept, and the typed arena then
 * lives until the map is freed. A typed arena that only failed loads have used
 * is destroyed when the last of them ends.
 *
 * arena_map_mmap() and arena_vm_close() take arena->lock under mmap_lock, so
 * a typed arena is created and destroyed without arena->lock, which only
 * covers the list and the references.
 */
struct bpf_typed_arena *bpf_typed_arena_get(struct bpf_map *map, struct btf *btf, u32 btf_id,
					    const struct btf_record *record)
{
	struct bpf_arena *arena = container_of(map, struct bpf_arena, map);
	const struct btf_type *t = btf_type_by_id(btf, btf_id);
	struct mem_cgroup *old_memcg, *new_memcg;
	struct typed_region *r, *found;
	int err = -ENOMEM;

	if (!typed_arena_supported())
		return ERR_PTR(-EOPNOTSUPP);
	if (!t || !t->size || !record)
		return ERR_PTR(-EINVAL);
	if (t->size > BPF_TYPED_ARENA_MAX_SLOT)
		return ERR_PTR(-E2BIG);

	scoped_guard(mutex, &arena->lock) {
		found = typed_find(arena, btf, btf_id);
		if (found)
			return &found->ta;
	}

	bpf_map_memcg_enter(map, &old_memcg, &new_memcg);
	r = kzalloc(sizeof(*r), GFP_KERNEL_ACCOUNT);
	if (r) {
		r->base.arena = arena;
		btf_get(btf);
		r->ta.btf = btf;
		r->ta.btf_id = btf_id;
		r->ta.record = btf_record_dup(record);
		refcount_set(&r->loads, 1);
		err = PTR_ERR_OR_ZERO(r->ta.record) ?: typed_init(r, t->size);
	}
	bpf_map_memcg_exit(old_memcg, new_memcg);
	if (err) {
		if (r)
			typed_destroy(r);
		return ERR_PTR(err);
	}

	scoped_guard(mutex, &arena->lock) {
		/* Another load can have created the typed arena meanwhile. */
		found = typed_find(arena, btf, btf_id);
		if (!found) {
			list_add(&r->node, &arena->typed_arenas);
			arena_publish(&r->base);
			return &r->ta;
		}
	}
	/* Unpublished, so nothing can reach it. */
	typed_destroy(r);
	return &found->ta;
}

void bpf_typed_arena_put(struct bpf_map *map, struct bpf_typed_arena *ta, bool success)
{
	struct typed_region *r = container_of(ta, struct typed_region, ta);
	struct bpf_arena *arena = container_of(map, struct bpf_arena, map);

	scoped_guard(mutex, &arena->lock) {
		if (success && !r->kept) {
			/* Read without the lock by typed_region_of(). */
			WRITE_ONCE(r->kept, true);
			return;
		}
		if (!refcount_dec_and_test(&r->loads))
			return;
		list_del(&r->node);
	}
	arena_unpublish(&r->base);
	synchronize_rcu();
	typed_destroy(r);
}

static void typed_arenas_free(struct bpf_arena *arena)
{
	struct typed_region *r, *tmp;

	if (list_empty(&arena->typed_arenas))
		return;
	list_for_each_entry(r, &arena->typed_arenas, node)
		arena_unpublish(&r->base);
	synchronize_rcu();
	list_for_each_entry_safe(r, tmp, &arena->typed_arenas, node) {
		list_del(&r->node);
		typed_destroy(r);
	}
}

static void arena_map_destroy(struct work_struct *work)
{
	struct bpf_arena *arena = container_of(to_rcu_work(work), struct bpf_arena,
					     destroy_work);

	typed_arenas_free(arena);
	/*
	 * Fault handlers that found the arena before arena_unpublish() have
	 * finished. Free the data pages before free_vm_area() clears their PTEs.
	 */
	apply_to_existing_page_range(&init_mm, arena->raw.start, arena->raw.end - arena->raw.start,
				     existing_page_cb, &arena->raw);
	free_vm_area(arena->raw.vm);
	range_tree_destroy(&arena->raw.rt);
	__free_page(arena->raw.scratch_page);
	free_percpu(arena->stacks);
	bpf_map_area_free(arena);
}

static void arena_map_free(struct bpf_map *map)
{
	struct bpf_arena *arena = container_of(map, struct bpf_arena, map);

	/*
	 * Check that user vma-s are not around when bpf map is freed.
	 * mmap() holds vm_file which holds bpf_map refcnt.
	 * munmap() must have happened on vma followed by arena_vm_close()
	 * which would clear arena->vma_list.
	 */
	if (WARN_ON_ONCE(!list_empty(&arena->vma_list)))
		return;

	arena_unpublish(&arena->raw);

	INIT_RCU_WORK(&arena->destroy_work, arena_map_destroy);
	queue_rcu_work(system_dfl_wq, &arena->destroy_work);
}

static void *arena_map_lookup_elem(struct bpf_map *map, void *key)
{
	return ERR_PTR(-EINVAL);
}

static long arena_map_update_elem(struct bpf_map *map, void *key,
				  void *value, u64 flags)
{
	return -EOPNOTSUPP;
}

static int arena_map_check_btf(struct bpf_map *map, const struct btf *btf,
			       const struct btf_type *key_type, const struct btf_type *value_type)
{
	return 0;
}

static u64 arena_map_mem_usage(const struct bpf_map *map)
{
	struct bpf_arena *arena = container_of(map, struct bpf_arena, map);
	u64 pages = READ_ONCE(arena->raw.nr_pages), bytes = 0;
	struct typed_region *r;

	guard(mutex)(&arena->lock);
	list_for_each_entry(r, &arena->typed_arenas, node) {
		pages += READ_ONCE(r->base.nr_pages);
		bytes += r->fixed_mem;
	}
	return (pages << PAGE_SHIFT) + bytes;
}

struct vma_list {
	struct vm_area_struct *vma;
	struct list_head head;
	refcount_t mmap_count;
	u64 zap_gen;
};

static int remember_vma(struct bpf_arena *arena, struct vm_area_struct *vma)
{
	struct vma_list *vml;

	vml = kmalloc_obj(*vml);
	if (!vml)
		return -ENOMEM;
	refcount_set(&vml->mmap_count, 1);
	vma->vm_private_data = vml;
	vml->vma = vma;
	vml->zap_gen = 0;
	list_add(&vml->head, &arena->vma_list);
	return 0;
}

static void arena_vm_open(struct vm_area_struct *vma)
{
	struct vma_list *vml = vma->vm_private_data;

	refcount_inc(&vml->mmap_count);
}

static int arena_vm_may_split(struct vm_area_struct *vma, unsigned long addr)
{
	return -EINVAL;
}

static int arena_vm_mremap(struct vm_area_struct *vma)
{
	return -EINVAL;
}

static void arena_vm_close(struct vm_area_struct *vma)
{
	struct bpf_map *map = vma->vm_file->private_data;
	struct bpf_arena *arena = container_of(map, struct bpf_arena, map);
	struct vma_list *vml = vma->vm_private_data;

	if (!refcount_dec_and_test(&vml->mmap_count))
		return;
	guard(mutex)(&arena->lock);
	/* update link list under lock */
	list_del(&vml->head);
	vma->vm_private_data = NULL;
	kfree(vml);
}

static vm_fault_t arena_vm_fault(struct vm_fault *vmf)
{
	struct bpf_map *map = vmf->vma->vm_file->private_data;
	struct bpf_arena *arena = container_of(map, struct bpf_arena, map);
	struct mem_cgroup *new_memcg, *old_memcg;
	LLIST_HEAD(pages);
	struct page *page, *new_page = NULL;
	struct apply_range_data data;
	vm_fault_t fault_ret;
	long kbase, kaddr;
	unsigned long flags;
	int ret;

	kbase = bpf_arena_get_kern_vm_start(arena);
	kaddr = kbase + (u32)(vmf->address);

	page = vmalloc_to_page((void *)kaddr);
	if (!page && !(arena->map.map_flags & BPF_F_SEGV_ON_FAULT)) {
		/*
		 * Preallocate outside the lock so the allocation can reclaim;
		 * __GFP_RETRY_MAYFAIL keeps the OOM killer out of it.
		 */
		bpf_map_memcg_enter(&arena->map, &old_memcg, &new_memcg);
		new_page = alloc_pages_node(map->numa_node,
					    GFP_KERNEL | __GFP_ZERO |
					    __GFP_ACCOUNT | __GFP_NOWARN |
					    __GFP_RETRY_MAYFAIL, 0);
		bpf_map_memcg_exit(old_memcg, new_memcg);
	}

	if (raw_res_spin_lock_irqsave(&arena->raw.spinlock, flags)) {
		/*
		 * A failed lock means a possible deadlock was detected. Don't
		 * return VM_FAULT_RETRY: this handler never took mmap_lock, but
		 * the fault path would re-take it on retry and deadlock. Fail.
		 */
		if (new_page)
			free_pages_nolock(new_page, 0);
		return VM_FAULT_SIGBUS;
	}

	page = vmalloc_to_page((void *)kaddr);
	if (page) {
		if (page == arena->raw.scratch_page) {
			/* BPF triggered scratch here; don't lazy-alloc over it */
			fault_ret = (arena->map.map_flags & BPF_F_SEGV_ON_FAULT)
				    ? VM_FAULT_SIGSEGV : VM_FAULT_SIGBUS;
			goto out_err_locked;
		}
		/* already have a page vmap-ed */
		goto out;
	}

	if (arena->map.map_flags & BPF_F_SEGV_ON_FAULT) {
		/*
		 * User space requested to segfault when page is not allocated
		 * by bpf prog
		 */
		fault_ret = VM_FAULT_SIGSEGV;
		goto out_err_locked;
	}

	if (is_range_tree_set(&arena->raw.rt, vmf->pgoff, 1)) {
		/* Allocated without a page: reserved or being freed */
		fault_ret = VM_FAULT_SIGBUS;
		goto out_err_locked;
	}

	bpf_map_memcg_enter(&arena->map, &old_memcg, &new_memcg);

	if (!new_page) {
		/*
		 * The probed page was freed meanwhile or preallocation failed;
		 * try the non-blocking allocator, we cannot sleep here.
		 */
		new_page = bpf_alloc_page(map->numa_node, false);
		if (!new_page) {
			fault_ret = VM_FAULT_SIGBUS;
			goto out_err_locked_memcg;
		}
	}

	ret = range_tree_clear(&arena->raw.rt, vmf->pgoff, 1);
	if (ret) {
		fault_ret = VM_FAULT_SIGBUS;
		goto out_err_locked_memcg;
	}
	llist_add(&new_page->pcp_llist, &pages);
	data.base = &arena->raw;
	data.can_flush = false;
	data.pages = &pages;
	data.i = 0;

	ret = arena_install_pages(&data, kaddr, 1);
	if (ret) {
		llist_del_first(&pages);
		range_tree_set(&arena->raw.rt, vmf->pgoff, 1);
		fault_ret = VM_FAULT_SIGBUS;
		goto out_err_locked_memcg;
	}
	bpf_map_memcg_exit(old_memcg, new_memcg);
	/* new_page was consumed */
	page = new_page;
	new_page = NULL;
out:
	page_ref_add(page, 1);
	raw_res_spin_unlock_irqrestore(&arena->raw.spinlock, flags);
	if (new_page)
		free_pages_nolock(new_page, 0);

	/*
	 * A free clears the kernel pte and then takes the page lock before it
	 * zaps user vma-s. Either it waits for this fault and zaps its pte, or
	 * the page is gone from here.
	 */
	lock_page(page);
	if (vmalloc_to_page((void *)kaddr) == page && !PageHWPoison(page)) {
		vmf->page = page;
		return VM_FAULT_LOCKED;
	}
	/* The page was freed meanwhile. Let the fault start over. */
	fault_ret = PageHWPoison(page) ? VM_FAULT_HWPOISON : VM_FAULT_NOPAGE;
	unlock_page(page);
	put_page(page);
	return fault_ret;

out_err_locked_memcg:
	bpf_map_memcg_exit(old_memcg, new_memcg);
out_err_locked:
	raw_res_spin_unlock_irqrestore(&arena->raw.spinlock, flags);
	if (new_page)
		free_pages_nolock(new_page, 0);
	return fault_ret;
}

static const struct vm_operations_struct arena_vm_ops = {
	.open		= arena_vm_open,
	.may_split	= arena_vm_may_split,
	.mremap		= arena_vm_mremap,
	.close		= arena_vm_close,
	.fault          = arena_vm_fault,
};

static unsigned long arena_get_unmapped_area(struct file *filp, unsigned long addr,
					     unsigned long len, unsigned long pgoff,
					     unsigned long flags)
{
	struct bpf_map *map = filp->private_data;
	struct bpf_arena *arena = container_of(map, struct bpf_arena, map);
	unsigned long ret;

	if (pgoff)
		return -EINVAL;
	if (len > (u64)map->max_entries * PAGE_SIZE)
		return -E2BIG;
	/* each page in the range tree needs an address */
	if (len < (u64)map->max_entries * PAGE_SIZE)
		return -EINVAL;

	/* if user_vm_start was specified at arena creation time */
	if (arena->user_vm_start && addr != arena->user_vm_start)
		return -EINVAL;

	/*
	 * Without MAP_FIXED the mm finds a free range. Ask for twice the
	 * length, so that there is room for round_up(). With MAP_FIXED the mm
	 * does no search, and the caller wants this address. Thus the range
	 * cannot move.
	 */
	ret = mm_get_unmapped_area(filp, addr, flags & MAP_FIXED ? len : len * 2, 0, flags);
	if (IS_ERR_VALUE(ret))
		return ret;
	if (!ret)
		/* user_vm_start == 0 means that the user range is not set yet */
		return -EINVAL;
	if ((ret >> 32) == ((ret + len - 1) >> 32))
		return ret;
	if (flags & MAP_FIXED)
		return -EINVAL;
	return round_up(ret, SZ_4G);
}

static int arena_map_mmap(struct bpf_map *map, struct vm_area_struct *vma)
{
	struct bpf_arena *arena = container_of(map, struct bpf_arena, map);

	guard(mutex)(&arena->lock);
	if (arena->user_vm_start && arena->user_vm_start != vma->vm_start)
		/*
		 * If map_extra was not specified at arena creation time then
		 * 1st user process can do mmap(NULL, ...) to pick user_vm_start
		 * 2nd user process must pass the same addr to mmap(addr, MAP_FIXED..);
		 *   or
		 * specify addr in map_extra and
		 * use the same addr later with mmap(addr, MAP_FIXED..);
		 */
		return -EBUSY;

	if (arena->user_vm_end && arena->user_vm_end != vma->vm_end)
		/* all user processes must have the same size of mmap-ed region */
		return -EBUSY;

	/* Earlier checks should prevent this */
	if (WARN_ON_ONCE(vma_pages(vma) > map->max_entries || vma->vm_pgoff))
		return -EFAULT;

	if (remember_vma(arena, vma))
		return -ENOMEM;

	arena->user_vm_start = vma->vm_start;
	arena->user_vm_end = vma->vm_end;
	/*
	 * bpf_map_mmap() checks that it's being mmaped as VM_SHARED and
	 * clears VM_MAYEXEC. Set VM_DONTEXPAND to avoid potential change
	 * of user_vm_start. Set VM_DONTCOPY to prevent arena VMA from
	 * being copied into the child process on fork.
	 * This is a kernel page so set VM_MIXEDMAP.
	 */
	vm_flags_set(vma, VM_MIXEDMAP | VM_DONTEXPAND | VM_DONTCOPY);
	vma->vm_ops = &arena_vm_ops;
	return 0;
}

static int arena_map_direct_value_addr(const struct bpf_map *map, u64 *imm, u32 off)
{
	struct bpf_arena *arena = container_of(map, struct bpf_arena, map);

	if ((u64)off >= arena->user_vm_end - arena->user_vm_start)
		return -ERANGE;
	*imm = (unsigned long)arena->user_vm_start;
	return 0;
}

BTF_ID_LIST_SINGLE(bpf_arena_map_btf_ids, struct, bpf_arena)

static void arena_release_uref(struct bpf_map *map);

const struct bpf_map_ops arena_map_ops = {
	.map_release_uref = arena_release_uref,
	.map_meta_equal = bpf_map_meta_equal,
	.map_alloc = arena_map_alloc,
	.map_free = arena_map_free,
	.map_direct_value_addr = arena_map_direct_value_addr,
	.map_mmap = arena_map_mmap,
	.map_get_unmapped_area = arena_get_unmapped_area,
	.map_get_next_key = arena_map_get_next_key,
	.map_push_elem = arena_map_push_elem,
	.map_peek_elem = arena_map_peek_elem,
	.map_pop_elem = arena_map_pop_elem,
	.map_lookup_elem = arena_map_lookup_elem,
	.map_update_elem = arena_map_update_elem,
	.map_delete_elem = arena_map_delete_elem,
	.map_check_btf = arena_map_check_btf,
	.map_mem_usage = arena_map_mem_usage,
	.map_btf_id = &bpf_arena_map_btf_ids[0],
};

static u64 clear_lo32(u64 val)
{
	return val & ~(u64)~0U;
}

static int arena_adjust_tree(struct arena_base *base, bool fixed, long count, long *first)
{
	int ret;

	/* Special case where user is requesting specific range. */
	if (fixed) {
		ret = is_range_tree_set(&base->rt, *first, count);
		if (ret)
			return ret;
		return range_tree_clear(&base->rt, *first, count);
	}

	ret = range_tree_find(&base->rt, count);
	if (ret < 0)
		return ret;

	*first = ret;

	return range_tree_clear(&base->rt, *first, count);
}

/*
 * Allocate pages and vmap them into kernel vmalloc area.
 * Later the pages will be mmaped into user space vma.
 */
static long arena_alloc_pages(struct bpf_arena *arena, long uaddr, long page_cnt, int node_id,
			      bool sleepable)
{
	/* user_vm_end/start are fixed before bpf prog runs */
	long page_cnt_max = (arena->user_vm_end - arena->user_vm_start) >> PAGE_SHIFT;
	u64 kern_vm_start = bpf_arena_get_kern_vm_start(arena);
	struct mem_cgroup *new_memcg, *old_memcg;
	struct apply_range_data data;
	LLIST_HEAD(pages);
	long mapped = 0;
	unsigned long flags;
	long pgoff = 0;
	u32 uaddr32;
	long addr = 0;
	int ret;

	if (node_id != NUMA_NO_NODE &&
	    ((unsigned int)node_id >= nr_node_ids || !node_online(node_id)))
		return 0;

	if (page_cnt > page_cnt_max)
		return 0;

	if (uaddr) {
		if (uaddr & ~PAGE_MASK)
			return 0;
		pgoff = compute_pgoff(arena, uaddr);
		if (pgoff > page_cnt_max - page_cnt)
			/* requested address will be outside of user VMA */
			return 0;
	}
	bpf_map_memcg_enter(&arena->map, &old_memcg, &new_memcg);

	ret = bpf_alloc_pages(node_id, page_cnt, &pages, sleepable);
	if (ret)
		goto out_memcg;

	data.base = &arena->raw;
	data.can_flush = sleepable;
	data.flush = false;
	data.pages = &pages;
	data.i = 0;

	if (raw_res_spin_lock_irqsave(&arena->raw.spinlock, flags))
		goto out_free_pages;

	ret = arena_adjust_tree(&arena->raw, uaddr != 0, page_cnt, &pgoff);
	if (ret) {
		raw_res_spin_unlock_irqrestore(&arena->raw.spinlock, flags);
		goto out_free_pages;
	}

	uaddr32 = (u32)(arena->user_vm_start + pgoff * PAGE_SIZE);

	/*
	 * Earlier checks made sure that uaddr32 + page_cnt * PAGE_SIZE - 1
	 * will not overflow 32-bit. Lower 32-bit need to represent
	 * contiguous user address range.
	 * Map these pages at kern_vm_start base.
	 * kern_vm_start + uaddr32 + page_cnt * PAGE_SIZE - 1 can overflow
	 * lower 32-bit and it's ok.
	 */
	ret = arena_install_pages(&data, kern_vm_start + uaddr32, page_cnt);
	mapped = data.i;
	if (ret)
		goto out_unmap;

	raw_res_spin_unlock_irqrestore(&arena->raw.spinlock, flags);
	if (data.flush)
		flush_tlb_kernel_range(kern_vm_start + uaddr32,
				       kern_vm_start + uaddr32 + (mapped << PAGE_SHIFT));

	addr = clear_lo32(arena->user_vm_start) + uaddr32;
	goto out_memcg;

out_unmap:
	/* Error handling: Undo partial mappings, unmap the scratch page. */
	raw_res_spin_unlock_irqrestore(&arena->raw.spinlock, flags);
	arena_free_pages(arena, uaddr32, page_cnt, sleepable);

out_free_pages:
	/* Error handling: Free back any unmapped pages. */
	bpf_free_pages(&pages);

out_memcg:
	bpf_map_memcg_exit(old_memcg, new_memcg);

	return addr;
}

/*
 * If page is present in vmalloc area, unmap it from vmalloc area,
 * unmap it from all user space vma-s,
 * and free it.
 */
static void zap_pages(struct bpf_arena *arena, long uaddr, long page_cnt)
{
	unsigned long size = (unsigned long)page_cnt << PAGE_SHIFT;
	struct vm_area_struct *vma;
	struct mm_struct *mm;
	struct vma_list *vml;
	unsigned long vm_start;
	u64 my_gen;

	/*
	 * Taking mmap_read_lock() under arena->lock would deadlock against
	 * arena_vm_close(), which runs with mmap_write_lock held and then
	 * acquires arena->lock. Drop arena->lock for mmap_read_lock().
	 *
	 * Use per-call my_gen, recorded in vml->zap_gen, to remember which
	 * vmls this invocation has already processed across the lock drop.
	 * Hold zap_mutex around the whole walk so concurrent zap_pages()
	 * callers cannot overwrite each other's marks on shared vmls --
	 * otherwise call B's mark would make call A skip a vml that A has
	 * not yet zapped for A's uaddr range.
	 */
	lockdep_assert_held(&arena->zap_mutex);
	mutex_lock(&arena->lock);
	my_gen = ++arena->zap_gen;
	for (;;) {
		mm = NULL;
		list_for_each_entry(vml, &arena->vma_list, head) {
			if (vml->zap_gen >= my_gen)
				continue;
			vml->zap_gen = my_gen;
			if (!mmget_not_zero(vml->vma->vm_mm))
				continue;
			mm = vml->vma->vm_mm;
			vm_start = vml->vma->vm_start;
			break;
		}
		if (!mm)
			break;
		mutex_unlock(&arena->lock);

		mmap_read_lock(mm);
		/*
		 * Re-resolve: while we waited the VMA could have been unmapped
		 * and a different mapping installed at the same address.
		 */
		vma = find_vma(mm, vm_start);
		if (vma && vma->vm_start == vm_start &&
		    vma->vm_file && vma->vm_file->private_data == &arena->map)
			zap_vma_range(vma, uaddr, size);
		mmap_read_unlock(mm);
		mmput(mm);

		mutex_lock(&arena->lock);
	}
	mutex_unlock(&arena->lock);
}

/*
 * The range stays allocated in the range tree until the pages are unmapped
 * from vmalloc area and from all user space vma-s, so that nobody can
 * populate it while stale TLB entries or user ptes are still around.
 */
static int arena_free_range(struct bpf_arena *arena, long uaddr, long page_cnt)
{
	u64 full_uaddr = clear_lo32(arena->user_vm_start) + uaddr;
	long kaddr = bpf_arena_get_kern_vm_start(arena) + uaddr;
	long pgoff = compute_pgoff(arena, uaddr);
	struct llist_node *pos, *t;
	LLIST_HEAD(free_pages);
	unsigned long flags;
	struct page *page;
	int ret;

	/* An overlapping free must not release the range before this one is done */
	guard(mutex)(&arena->zap_mutex);

	ret = raw_res_spin_lock_irqsave(&arena->raw.spinlock, flags);
	if (ret)
		return ret;

	/*
	 * Take the free pages of the range too. It allocates, and can fail,
	 * only when the whole range is free. Then there is nothing to do.
	 */
	if (range_tree_clear(&arena->raw.rt, pgoff, page_cnt)) {
		raw_res_spin_unlock_irqrestore(&arena->raw.spinlock, flags);
		return 0;
	}

	arena_remove_pages(&arena->raw, kaddr, page_cnt, &free_pages);

	/* drop the lock to do the tlb flush and zap pages */
	raw_res_spin_unlock_irqrestore(&arena->raw.spinlock, flags);

	/* wait for arena_vm_fault() that found the page before its pte was cleared */
	llist_for_each_entry(page, free_pages.first, pcp_llist) {
		lock_page(page);
		unlock_page(page);
	}

	/* ensure no stale TLB entries */
	flush_tlb_kernel_range(kaddr, kaddr + (page_cnt * PAGE_SIZE));

	if (page_cnt > 1)
		/* bulk zap if multiple pages being freed */
		zap_pages(arena, full_uaddr, page_cnt);

	llist_for_each_safe(pos, t, __llist_del_all(&free_pages)) {
		page = llist_entry(pos, struct page, pcp_llist);
		if (page_cnt == 1 && page_ref_count(page) > 1) /* maybe mapped by user space */
			/* Optimization for the common case of page_cnt==1:
			 * If page wasn't mapped into some user vma there
			 * is no need to call zap_pages which is slow. When
			 * page_cnt is big it's faster to do the batched zap.
			 */
			zap_pages(arena, full_uaddr, 1);
		__free_page(page);
	}

	/* The callers hold no other rqspinlock, so this one can only time out */
	while (raw_res_spin_lock_irqsave(&arena->raw.spinlock, flags))
		cond_resched();
	range_tree_set(&arena->raw.rt, pgoff, page_cnt);
	raw_res_spin_unlock_irqrestore(&arena->raw.spinlock, flags);
	return 0;
}

static void arena_defer_free(struct arena_base *base, struct llist_node *node)
{
	llist_add(node, &base->free_spans);
	irq_work_queue(&base->free_irq);
}

static void arena_free_pages(struct bpf_arena *arena, long uaddr, long page_cnt, bool sleepable)
{
	/* The first mmap() may be setting the user range right now */
	u64 user_vm_start = READ_ONCE(arena->user_vm_start);
	struct mem_cgroup *new_memcg, *old_memcg;
	u64 full_uaddr, uaddr_end;
	struct arena_free_span *s;

	/* only aligned lower 32-bit are relevant */
	uaddr = (u32)uaddr;
	uaddr &= PAGE_MASK;
	full_uaddr = clear_lo32(user_vm_start) + uaddr;
	if (!user_vm_start || full_uaddr < user_vm_start)
		return;
	uaddr_end = min(arena->user_vm_end, full_uaddr + (page_cnt << PAGE_SHIFT));
	if (full_uaddr >= uaddr_end)
		return;

	page_cnt = (uaddr_end - full_uaddr) >> PAGE_SHIFT;
	bpf_map_memcg_enter(&arena->map, &old_memcg, &new_memcg);

	/* Can't proceed without holding the spinlock so defer the free */
	if (!sleepable || arena_free_range(arena, uaddr, page_cnt))
		goto defer;

	bpf_map_memcg_exit(old_memcg, new_memcg);
	return;

defer:
	s = kmalloc_nolock(sizeof(struct arena_free_span), __GFP_ACCOUNT, -1);
	bpf_map_memcg_exit(old_memcg, new_memcg);
	if (!s)
		/*
		 * If allocation fails in non-sleepable context, pages are intentionally left
		 * inaccessible (leaked) until the arena is destroyed. Cleanup or retries are not
		 * possible here, so we intentionally omit them for safety.
		 */
		return;

	s->page_cnt = page_cnt;
	s->addr = uaddr;
	arena_defer_free(&arena->raw, &s->node);
}

/* Called when a program that uses BPF_REG_ARENA_SP is loaded */
int bpf_arena_stack_init(struct bpf_arena *arena)
{
	struct arena_stacks __percpu *stacks;

	if (READ_ONCE(arena->stacks))
		return 0;
	stacks = bpf_map_alloc_percpu(&arena->map, sizeof(*stacks), __alignof__(*stacks),
				      GFP_USER | __GFP_NOWARN);
	if (!stacks)
		return -ENOMEM;
	if (cmpxchg(&arena->stacks, NULL, stacks))
		free_percpu(stacks);
	return 0;
}

void __percpu *bpf_arena_stack_percpu(struct bpf_arena *arena)
{
	return arena->stacks;
}

/*
 * Called at the start of the main program or of a callback, in any context. When
 * @busy is 0 the program has taken the stack of the cpu and it's too small.
 * Returns the low 32 bits of r12 with bit 32 set, or 0 when there is no memory.
 * The program doesn't run then.
 */
u64 bpf_arena_stack_get(struct bpf_prog_aux *aux, u64 busy)
{
	struct arena_stacks *stacks = this_cpu_ptr(aux->arena->stacks);
	struct bpf_arena_cpu_stack *cpu = &stacks->cpu;
	struct bpf_arena *arena = aux->arena;
	u32 size = aux->arena_stack_size;
	struct arena_stack *st = NULL, old;
	struct bpf_stream_stage ss;
	long addr;
	int i;

	if (!busy) {
		/* It's not there yet, or programs that used it needed less */
		addr = arena_alloc_pages(arena, 0, size >> PAGE_SHIFT, NUMA_NO_NODE, false);
		if (!addr) {
			WRITE_ONCE(cpu->busy, 0);
			goto err;
		}
		old = (struct arena_stack){ cpu->base, cpu->size };
		/* r12 is not 0: neither at the start of the stack nor at the end */
		cpu->base = addr + 32;
		cpu->size = size - 64;
		if (old.size)
			arena_free_pages(arena, old.base, (old.size + 64) >> PAGE_SHIFT, false);
		return BIT_ULL(32) | cpu->base;
	}

	while ((i = ffz(READ_ONCE(stacks->busy))) < ARENA_STACK_SLOTS) {
		if (test_and_set_bit(i, &stacks->busy))
			continue;
		st = &stacks->slot[i];
		if (st->size >= size)
			return BIT_ULL(32) | st->base;
		break;
	}

	/*
	 * It's the first use of the slot, or programs that used it needed less,
	 * or all slots are busy and bpf_arena_stack_put() is going to free the pages.
	 */
	addr = arena_alloc_pages(arena, 0, size >> PAGE_SHIFT, NUMA_NO_NODE, false);
	if (!addr) {
		if (st)
			clear_bit(i, &stacks->busy);
		goto err;
	}
	if (!st)
		return BIT_ULL(32) | (u32)(addr + BPF_ARENA_STACK_SLOW);

	/*
	 * bpf_arena_stack_put() finds a slot by its base. No slot may name pages that
	 * another run can get.
	 */
	old = *st;
	st->base = addr + BPF_ARENA_STACK_SLOW;
	st->size = size;
	if (old.size)
		arena_free_pages(arena, old.base, old.size >> PAGE_SHIFT, false);
	return BIT_ULL(32) | st->base;

err:
	bpf_prog_inc_misses_counter(aux->prog);
	bpf_stream_stage(ss, aux->prog, BPF_STDERR, ({
		bpf_stream_printk(ss, "ERROR: No memory for the stack in arena. The program didn't run\n");
	}));
	bpf_may_goto_clear_cnt(aux->prog);
	return 0;
}

/*
 * Called before the main program or a callback exits with a stack that is not
 * the stack of the cpu: BPF_ARENA_STACK_SLOW is set in @base.
 */
void bpf_arena_stack_put(struct bpf_prog_aux *aux, u32 base)
{
	struct arena_stacks *stacks = this_cpu_ptr(aux->arena->stacks);
	u32 size = aux->arena_stack_size;
	int i;

	for (i = 0; i < ARENA_STACK_SLOTS; i++) {
		if (stacks->slot[i].base != base || !stacks->slot[i].size)
			continue;
		clear_bit(i, &stacks->busy);
		return;
	}
	arena_free_pages(aux->arena, base, size >> PAGE_SHIFT, false);
}

/*
 * Reserve an arena virtual address range without populating it. This call stops
 * bpf_arena_alloc_pages from adding pages to this range.
 */
static int arena_reserve_pages(struct bpf_arena *arena, long uaddr, u32 page_cnt)
{
	long page_cnt_max = (arena->user_vm_end - arena->user_vm_start) >> PAGE_SHIFT;
	struct mem_cgroup *new_memcg, *old_memcg;
	unsigned long flags;
	long pgoff;
	int ret;

	if (uaddr & ~PAGE_MASK)
		return 0;

	pgoff = compute_pgoff(arena, uaddr);
	if (pgoff + page_cnt > page_cnt_max)
		return -EINVAL;

	if (raw_res_spin_lock_irqsave(&arena->raw.spinlock, flags))
		return -EBUSY;

	/* Cannot guard already allocated pages. */
	ret = is_range_tree_set(&arena->raw.rt, pgoff, page_cnt);
	if (ret) {
		ret = -EBUSY;
		goto out;
	}

	/* "Allocate" the region to prevent it from being allocated. */
	bpf_map_memcg_enter(&arena->map, &old_memcg, &new_memcg);
	ret = range_tree_clear(&arena->raw.rt, pgoff, page_cnt);
	bpf_map_memcg_exit(old_memcg, new_memcg);
out:
	raw_res_spin_unlock_irqrestore(&arena->raw.spinlock, flags);
	return ret;
}

/*
 * The typed arena of @map that holds @ptr, or NULL. Only a typed arena that the
 * map keeps is returned: it stays until @map is freed, and the program that
 * called the helper or kfunc holds @map. A typed arena used only by loads in
 * progress can be destroyed as soon as the RCU read lock is dropped.
 */
static struct typed_region *typed_region_of(struct bpf_map *map, const void *ptr)
{
	struct arena_base *base;
	struct typed_region *r;

	guard(rcu)();
	base = arena_find((unsigned long)ptr);
	r = base ? arena_typed(base) : NULL;
	if (!r || &base->arena->map != map || !READ_ONCE(r->kept))
		return NULL;
	return r;
}

/* The start of the object in a typed arena of @map that holds @ptr. */
void *bpf_typed_arena_obj(struct bpf_map *map, const void *ptr)
{
	struct typed_region *r = typed_region_of(map, ptr);

	/* The verifier passes only pointers into typed arena objects. */
	if (WARN_ON_ONCE(!r))
		return NULL;
	return (void *)round_down((unsigned long)ptr, bpf_typed_arena_slot(&r->ta));
}

/*
 * Is the object at @obj in a typed arena of @map allocated? The helpers of
 * timers, workqueues and task work call this in an RCU or RCU Tasks Trace
 * read-side section. A free can clear the bit right after the test. The object
 * then stays mapped until the free worker's grace period has waited for the
 * caller, and the worker cancels whatever the caller set up in it.
 */
bool bpf_typed_arena_allocated(struct bpf_map *map, const void *obj)
{
	struct typed_region *r = typed_region_of(map, obj);

	return r && test_bit((obj - r->ta.base) >> r->ta.chunk_shift, r->allocated);
}

static bool typed_has_async(struct typed_region *r)
{
	return btf_record_has_field(r->ta.record, BPF_TIMER | BPF_WORKQUEUE | BPF_TASK_WORK);
}

/*
 * Cancel the timers, workqueues and task work of all allocated objects when the
 * last user reference goes away, as other maps do: a callback holds its program
 * and the program holds the arena, so the arena would never be freed. The
 * helpers set up nothing new once usercnt is zero.
 */
static void arena_release_uref(struct bpf_map *map)
{
	struct bpf_arena *arena = container_of(map, struct bpf_arena, map);
	unsigned long chunk, nr;
	struct typed_region *r;
	void *obj, *end;

	guard(mutex)(&arena->lock);
	list_for_each_entry(r, &arena->typed_arenas, node) {
		if (!typed_has_async(r))
			continue;
		nr = typed_nr_chunks(r);
		for (chunk = 0; ; chunk++) {
			/* An outdated answer is fine, test_bit() below decides. */
			chunk = data_race(find_next_bit(r->allocated, nr, chunk));
			if (chunk >= nr)
				break;
			/*
			 * A free that clears the bit after the test leaves the chunk
			 * mapped until its worker's grace period has waited for us.
			 */
			rcu_read_lock();
			if (test_bit(chunk, r->allocated)) {
				obj = r->ta.base + (chunk << r->ta.chunk_shift);
				for (end = obj + bpf_typed_arena_chunk(&r->ta); obj < end;
				     obj += bpf_typed_arena_slot(&r->ta))
					bpf_obj_free_internal_structs(r->ta.record, obj);
			}
			rcu_read_unlock();
			cond_resched();
		}
	}
}

static void typed_queue_free(struct typed_region *r, struct arena_free_span *span,
			     unsigned long start, u32 pages)
{
	span->addr = start;
	span->page_cnt = pages;
	arena_defer_free(&r->base, &span->node);
}

/*
 * Reserve @count chunks, at @addr if it is not 0, map @pages there and mark the
 * chunks allocated. Return the address of the first chunk, or 0.
 */
static unsigned long typed_map_pages(struct typed_region *r, unsigned long addr,
				     long count, struct llist_head *pages)
{
	struct arena_base *base = &r->base;
	struct apply_range_data data = { .base = base, .pages = pages };
	long first = (addr - base->start) >> r->ta.chunk_shift;
	unsigned int chunk_pages = typed_chunk_pages(r);
	struct arena_free_span *span;
	unsigned long start, flags;
	long i, done;
	int err;

	if (raw_res_spin_lock_irqsave(&base->spinlock, flags))
		return 0;
	if (arena_adjust_tree(base, addr != 0, count, &first)) {
		raw_res_spin_unlock_irqrestore(&base->spinlock, flags);
		return 0;
	}

	start = base->start + (first << r->ta.chunk_shift);
	err = arena_install_pages(&data, start, count * chunk_pages);
	if (!err) {
		for (i = first; i < first + count; i++)
			set_bit(i, r->allocated);
		raw_res_spin_unlock_irqrestore(&base->spinlock, flags);
		return start;
	}

	/*
	 * Mapping stopped at page data.i, whose PTE already maps a scratch page:
	 * kernel code touched that address while it was not allocated, and the
	 * arena page fault handler mapped the scratch page there without the lock.
	 * For example, with four chunks of two pages asked for and the scratch
	 * page at page 1 of chunk 2:
	 *
	 *   chunk 0    chunk 1    chunk 2                 chunk 3
	 *   mapped     mapped     page 0 mapped,          not mapped
	 *                         page 1 scratch
	 *   freed through the     kept out of the tree    back to the tree
	 *   free worker
	 *
	 * The scratch page stays until the region is destroyed, so chunk 2 is never
	 * allocated, and its page mapped before the scratch page stays with it. A
	 * program can already reach chunks 0 and 1 through a cast, so they cannot
	 * be unmapped here: mark them allocated and queue them for the free worker,
	 * which waits for the programs that run. If there is no memory to queue
	 * them, they stay until the map is destroyed or a free covers them.
	 */
	done = data.i / chunk_pages;
	if (done + 1 < count)
		range_tree_set(&base->rt, first + done + 1, count - done - 1);
	if (done && (span = kmalloc_nolock(sizeof(*span), __GFP_ACCOUNT, NUMA_NO_NODE))) {
		for (i = first; i < first + done; i++)
			set_bit(i, r->allocated);
		typed_queue_free(r, span, start, done * chunk_pages);
	}
	raw_res_spin_unlock_irqrestore(&base->spinlock, flags);
	return 0;
}

/*
 * A chunk of a typed arena is in one of three states, which change only under
 * base->spinlock:
 *
 *   free         in the range tree, its bit in r->allocated clear
 *   allocated    its bit set, all its pages mapped
 *   being freed  neither, from typed_claim_range() to typed_free_range()
 *
 * A chunk that typed_map_pages() keeps out because it holds scratch looks like
 * one being freed. A free that covers it frees the pages before scratch and
 * gives the chunk back to the tree, where it keeps its scratch.
 *
 * The free worker frees a range in three steps:
 *
 * 1. typed_claim_range() clears the bits of the range, so that the helpers set
 *    up nothing new in its chunks. Free chunks stay in the tree.
 * 2. arena_free_worker() waits for the programs that may still use the chunks.
 * 3. typed_free_range() unmaps the chunks of the range that are being freed,
 *    frees their pages and special fields, and gives them back to the tree. A
 *    chunk that another free in the same batch gave back first, or that was
 *    allocated again since, is not being freed, so no chunk is freed twice.
 *    It gives back only the chunks it unmapped, so a chunk that
 *    typed_map_pages() keeps out while it frees the pages stays out until a
 *    later free covers it, like any chunk that typed_map_pages() keeps out.
 */
static void typed_claim_range(struct typed_region *r, struct arena_free_span *span)
{
	struct arena_base *base = &r->base;
	unsigned long first = (span->addr - base->start) >> r->ta.chunk_shift;
	unsigned long i, flags, count = span->page_cnt / typed_chunk_pages(r);

	while (raw_res_spin_lock_irqsave(&base->spinlock, flags))
		cond_resched();
	for (i = first; i < first + count; i++)
		clear_bit(i, r->allocated);
	raw_res_spin_unlock_irqrestore(&base->spinlock, flags);
}

static bool typed_chunk_being_freed(struct typed_region *r, unsigned long chunk)
{
	return !test_bit(chunk, r->allocated) && is_range_tree_set(&r->base.rt, chunk, 1);
}

static void typed_free_range(struct typed_region *r, struct arena_free_span *span)
{
	struct arena_base *base = &r->base;
	unsigned long first = (span->addr - base->start) >> r->ta.chunk_shift;
	unsigned long count = span->page_cnt / typed_chunk_pages(r);
	unsigned long start = span->addr, flags, i;
	unsigned long end = start + ((unsigned long)span->page_cnt << PAGE_SHIFT);
	LLIST_HEAD(pages);

	flush_cache_vunmap(start, end);
	while (raw_res_spin_lock_irqsave(&base->spinlock, flags))
		cond_resched();
	for (i = first; i < first + count; i++) {
		if (!typed_chunk_being_freed(r, i))
			continue;
		__set_bit(i, r->unmapped);
		arena_remove_pages(base, base->start + (i << r->ta.chunk_shift),
				   typed_chunk_pages(r), &pages);
	}
	raw_res_spin_unlock_irqrestore(&base->spinlock, flags);
	flush_tlb_kernel_range(start, end);
	typed_free_pages(r, pages.first);

	/* Give back the chunks unmapped above. */
	while (raw_res_spin_lock_irqsave(&base->spinlock, flags))
		cond_resched();
	for (i = first; i < first + count; i++) {
		if (__test_and_clear_bit(i, r->unmapped))
			range_tree_set(&base->rt, i, 1);
	}
	raw_res_spin_unlock_irqrestore(&base->spinlock, flags);
}

static void arena_free_worker(struct work_struct *work)
{
	struct arena_base *base = container_of(work, struct arena_base, free_work);
	struct bpf_arena *arena = base->arena;
	struct mem_cgroup *new_memcg, *old_memcg;
	struct typed_region *r = arena_typed(base);
	struct llist_node *pos, *t, *batch;
	struct arena_free_span *s;

	batch = llist_del_all(&base->free_spans);
	if (!batch)
		return;
	if (r) {
		llist_for_each_entry(s, batch, node)
			typed_claim_range(r, s);
		/*
		 * Wait for the programs that started before typed_claim_range(),
		 * sleepable ones too. They can still use the chunks, and a helper
		 * they called may have found a chunk allocated and still be setting
		 * up a timer, workqueue or task work in it. Once they finish,
		 * typed_free_range() cancels what they set up.
		 */
		synchronize_rcu_mult(call_rcu_hurry, call_rcu_tasks_trace);
	}

	bpf_map_memcg_enter(&arena->map, &old_memcg, &new_memcg);
	llist_for_each_safe(pos, t, batch) {
		s = llist_entry(pos, struct arena_free_span, node);
		if (r)
			typed_free_range(r, s);
		else
			while (arena_free_range(arena, s->addr, s->page_cnt))
				cond_resched();
		kfree_nolock(s);
	}

	bpf_map_memcg_exit(old_memcg, new_memcg);
}

static void arena_free_irq(struct irq_work *iw)
{
	struct arena_base *base = container_of(iw, struct arena_base, free_irq);

	schedule_work(&base->free_work);
}

/*
 * The number of chunks that @pages pages cover from the start of the chunk that
 * holds @addr, or 0 if @addr is outside the region or the chunks do not fit.
 */
static unsigned long typed_chunk_count(struct typed_region *r, unsigned long addr, u32 pages)
{
	unsigned long count = DIV_ROUND_UP((unsigned long)pages, typed_chunk_pages(r));
	unsigned long off = addr - (unsigned long)r->ta.base;

	if (!pages || off >= bpf_typed_arena_size(&r->ta) ||
	    count > typed_nr_chunks(r) - (off >> r->ta.chunk_shift))
		return 0;
	return count;
}

__bpf_kfunc_start_defs();

/*
 * Allocate @page_cnt pages, rounded up to whole chunks, at the chunk that holds
 * @addr__ign, or anywhere if it is NULL. Return the first object, or NULL. The
 * verifier replaces local_type_id__k, the program's BTF ID of the struct, with
 * its typed arena.
 */
__bpf_kfunc void *bpf_typed_arena_alloc_pages(void *p__map, u64 local_type_id__k, void *addr__ign,
					      u32 page_cnt, int node_id)
{
	struct bpf_typed_arena *ta = (struct bpf_typed_arena *)local_type_id__k;
	struct typed_region *r = container_of(ta, struct typed_region, ta);
	struct mem_cgroup *old_memcg, *new_memcg;
	unsigned long count, start = 0;
	LLIST_HEAD(pages);

	if (&r->base.arena->map != p__map)
		return NULL;
	if (node_id != NUMA_NO_NODE &&
	    ((unsigned int)node_id >= nr_node_ids || !node_online(node_id)))
		return NULL;
	count = typed_chunk_count(r, (unsigned long)(addr__ign ?: ta->base), page_cnt);
	if (!count)
		return NULL;
	bpf_map_memcg_enter(&r->base.arena->map, &old_memcg, &new_memcg);
	if (bpf_alloc_pages(node_id, count * typed_chunk_pages(r), &pages, false))
		goto out;
	start = typed_map_pages(r, (unsigned long)addr__ign, count, &pages);
	bpf_free_pages(&pages);
out:
	bpf_map_memcg_exit(old_memcg, new_memcg);
	return (void *)start;
}

/*
 * Free the chunks that @page_cnt pages cover from the start of the chunk that
 * holds @ptr__ign, an address in a typed arena of @p__map. The free worker
 * frees them, see typed_claim_range(). Like bpf_arena_free_pages(), ignore any
 * other address or a range past the end, and do nothing if there is no memory
 * to queue the request.
 */
__bpf_kfunc void bpf_typed_arena_free_pages(void *p__map, void *ptr__ign, u32 page_cnt)
{
	unsigned long count, addr = (unsigned long)ptr__ign;
	struct mem_cgroup *old_memcg, *new_memcg;
	struct arena_free_span *span;
	struct typed_region *r;

	r = typed_region_of(p__map, ptr__ign);
	if (!r)
		return;
	count = typed_chunk_count(r, addr, page_cnt);
	if (!count)
		return;
	bpf_map_memcg_enter(p__map, &old_memcg, &new_memcg);
	span = kmalloc_nolock(sizeof(*span), __GFP_ACCOUNT, NUMA_NO_NODE);
	bpf_map_memcg_exit(old_memcg, new_memcg);
	if (!span)
		return;
	typed_queue_free(r, span, round_down(addr, bpf_typed_arena_chunk(&r->ta)),
			 count * typed_chunk_pages(r));
}

__bpf_kfunc void *bpf_arena_alloc_pages(void *p__map, void *addr__ign, u32 page_cnt,
					int node_id, u64 flags)
{
	struct bpf_map *map = p__map;
	struct bpf_arena *arena = container_of(map, struct bpf_arena, map);

	if (map->map_type != BPF_MAP_TYPE_ARENA || flags || !page_cnt)
		return NULL;

	return (void *)arena_alloc_pages(arena, (long)addr__ign, page_cnt, node_id, true);
}

void *bpf_arena_alloc_pages_non_sleepable(void *p__map, void *addr__ign, u32 page_cnt,
					  int node_id, u64 flags)
{
	struct bpf_map *map = p__map;
	struct bpf_arena *arena = container_of(map, struct bpf_arena, map);

	if (map->map_type != BPF_MAP_TYPE_ARENA || flags || !page_cnt)
		return NULL;

	return (void *)arena_alloc_pages(arena, (long)addr__ign, page_cnt, node_id, false);
}

void *bpf_arena_alloc_pages_sleepable(void *p__map, void *addr__ign, u32 page_cnt,
				      int node_id, u64 flags)
{
	struct bpf_map *map = p__map;
	struct bpf_arena *arena = container_of(map, struct bpf_arena, map);

	if (map->map_type != BPF_MAP_TYPE_ARENA || flags || !page_cnt)
		return NULL;

	return (void *)arena_alloc_pages(arena, (long)addr__ign, page_cnt, node_id, true);
}

__bpf_kfunc void bpf_arena_free_pages(void *p__map, void *ptr__ign, u32 page_cnt)
{
	struct bpf_map *map = p__map;
	struct bpf_arena *arena = container_of(map, struct bpf_arena, map);

	if (map->map_type != BPF_MAP_TYPE_ARENA || !page_cnt || !ptr__ign)
		return;
	arena_free_pages(arena, (long)ptr__ign, page_cnt, true);
}

void bpf_arena_free_pages_non_sleepable(void *p__map, void *ptr__ign, u32 page_cnt)
{
	struct bpf_map *map = p__map;
	struct bpf_arena *arena = container_of(map, struct bpf_arena, map);

	if (map->map_type != BPF_MAP_TYPE_ARENA || !page_cnt || !ptr__ign)
		return;
	arena_free_pages(arena, (long)ptr__ign, page_cnt, false);
}

__bpf_kfunc int bpf_arena_reserve_pages(void *p__map, void *ptr__ign, u32 page_cnt)
{
	struct bpf_map *map = p__map;
	struct bpf_arena *arena = container_of(map, struct bpf_arena, map);

	if (map->map_type != BPF_MAP_TYPE_ARENA)
		return -EINVAL;

	if (!page_cnt)
		return 0;

	return arena_reserve_pages(arena, (long)ptr__ign, page_cnt);
}
__bpf_kfunc_end_defs();

BTF_KFUNCS_START(arena_kfuncs)
BTF_ID_FLAGS(func, bpf_arena_alloc_pages,
	     KF_ARENA_RET | KF_ARENA_ARG2 | KF_SPINLOCK_SAFE | KF_PERFMON)
BTF_ID_FLAGS(func, bpf_arena_free_pages, KF_ARENA_ARG2 | KF_SPINLOCK_SAFE | KF_PERFMON)
BTF_ID_FLAGS(func, bpf_arena_reserve_pages, KF_ARENA_ARG2 | KF_SPINLOCK_SAFE | KF_PERFMON)
BTF_ID_FLAGS(func, bpf_typed_arena_alloc_pages, KF_RET_NULL | KF_SPINLOCK_SAFE | KF_PERFMON)
BTF_ID_FLAGS(func, bpf_typed_arena_free_pages, KF_SPINLOCK_SAFE | KF_PERFMON)
BTF_KFUNCS_END(arena_kfuncs)

static const struct btf_kfunc_id_set common_kfunc_set = {
	.owner = THIS_MODULE,
	.set   = &arena_kfuncs,
};

static int __init kfunc_init(void)
{
	return register_btf_kfunc_id_set(BPF_PROG_TYPE_UNSPEC, &common_kfunc_set);
}
late_initcall(kfunc_init);

/* The name of the struct of the typed arena @r, or "" for the raw arena. */
static const char *typed_struct_name(const struct typed_region *r)
{
	if (!r)
		return "";
	return btf_name_by_offset(r->ta.btf, btf_type_by_id(r->ta.btf, r->ta.btf_id)->name_off);
}

/*
 * @addr is the offset of the access in @r, or in the raw arena when @r is
 * NULL. The program knows an address in the raw arena as a user address.
 */
static void __bpf_prog_report_arena_violation(struct bpf_prog *prog, struct typed_region *r,
					      bool write, unsigned long addr,
					      unsigned long fault_ip, bool unwound)
{
	struct bpf_stream_stage ss;
	const char *name = typed_struct_name(r);

	/* Use main prog for stream access */
	prog = bpf_prog_find_main(prog);

	if (!r)
		addr += clear_lo32(bpf_arena_get_user_vm_start(prog->aux->arena));

	bpf_stream_stage(ss, prog, BPF_STDERR, ({
		bpf_stream_printk(ss, "ERROR: Arena %s access%s%s at unmapped %s 0x%lx%s\n",
				  write ? "WRITE" : "READ", r ? " to struct " : "", name,
				  r ? "offset" : "address", addr,
				  unwound ? ". The program is unwound" : "");
		bpf_stream_dump_stack(ss);
	}));
}

bool bpf_arena_handle_page_fault(unsigned long addr, bool is_write, unsigned long fault_ip)
{
	static DEFINE_RATELIMIT_STATE(rs, DEFAULT_RATELIMIT_INTERVAL,
				     DEFAULT_RATELIMIT_BURST);
	struct arena_base *base;
	struct bpf_arena *arena;
	struct bpf_prog *prog;
	unsigned long kbase;
	unsigned long page_addr = addr & PAGE_MASK;
	bool handled = false, unwound;

	/*
	 * Recovery covers the 4 GiB mappable band plus the upper half-guard.
	 * Lower guard is unreachable from kfuncs; an address there indicates
	 * a different bug class - leave it to the regular kernel oops path.
	 */
	rcu_read_lock();
	prog = bpf_prog_find_from_stack();
	arena = prog ? prog->aux->arena : NULL;
	base = arena ? &arena->raw : NULL;
	if (!base || arena_tree_comp((void *)page_addr, &base->tnode)) {
		base = arena_find(page_addr);
		if (!base)
			goto out;
	}
	arena = base->arena;
	kbase = base->start;

	apply_to_page_range(&init_mm, page_addr, PAGE_SIZE,
			    apply_range_set_scratch_cb, base);
	flush_vmap_cache(page_addr, PAGE_SIZE);

	/*
	 * Kernel code now works on scratch memory. Cancel the program that it
	 * runs for when the code returns, if the program can be cancelled there.
	 */
	prog = bpf_prog_find_arena_caller(arena, &unwound);
	if (prog)
		__bpf_prog_report_arena_violation(prog, arena_typed(base), is_write,
						  page_addr - kbase, fault_ip, unwound);
	else if (__ratelimit(&rs))
		printk_deferred(KERN_ERR "BPF arena %u: %s fault at offset 0x%lx%s%s, IP %pS\n",
				arena->map.id, is_write ? "WRITE" : "READ", page_addr - kbase,
				arena_typed(base) ? " in the typed arena of struct " : "",
				typed_struct_name(arena_typed(base)), (void *)fault_ip);
	handled = true;
out:
	rcu_read_unlock();
	return handled;
}

/*
 * JITed code faulted at @fault_ip in an access to arena at @addr. Report the fault and return where
 * the program continues: at prog->aux->fault_pad if @unwinds, else at the landing pad of the
 * unwind_goto after the access. Without either, the access is skipped and the program continues at
 * @end, where the code of the insn ends.
 */
unsigned long bpf_arena_fault(bool write, unsigned long addr, unsigned long fault_ip,
			      unsigned long end, bool unwinds)
{
	unsigned long pad = unwinds ? end : bpf_fault_unwind_target(end);
	struct typed_region *r = NULL;
	struct arena_base *base;
	struct bpf_prog *prog;

	/*
	 * The RCU read lock is held to safely traverse the latch trees, but we
	 * don't need its protection when accessing the prog or a region of its
	 * arena, since they will not disappear while we are handling the fault.
	 */
	rcu_read_lock();
	prog = bpf_prog_ksym_find(fault_ip);
	/*
	 * A typed arena pointer is a kernel address in its region. An address
	 * in the raw arena has the low 32 bits, and is in no region.
	 */
	base = arena_find(addr);
	rcu_read_unlock();
	if (base) {
		r = arena_typed(base);
		addr -= base->start;
	}
	if (prog && unwinds)
		pad = prog->aux->fault_pad;
	if (prog)
		__bpf_prog_report_arena_violation(prog, r, write, addr, fault_ip, pad != end);
	return pad;
}
