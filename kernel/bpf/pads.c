// SPDX-License-Identifier: GPL-2.0-only
/*
 * Landing pads that the verifier generates.
 *
 * The kernel can cancel a BPF program: it ends the program before the program's own code returns. A
 * SITE is an insn at which that can happen:
 *   - a may_goto of the verifier or of the program, when the time of the program is up
 *     (BPF_SITE_GUARD, BPF_SITE_MAY_GOTO)
 *   - the stack check at the start of a recursive function (BPF_SITE_RECURSION)
 *   - an access to arena that faults (BPF_SITE_FAULT)
 *   - a call of bpf_throw() (BPF_SITE_THROW)
 *   - a call whose callee was cancelled (BPF_SITE_CANCEL_CALL)
 * A LANDING PAD is code that the verifier generates for a site. It releases what the frame holds at
 * the site and leaves the frame. Here the loop gets a may_goto, which jumps to the pad when the
 * time is up, and the program ends without reading '*p'. '+' marks what the verifier adds:
 *
 *	bpf_rcu_read_lock();				   call bpf_rcu_read_lock
 *	do {						1: ...
 *		p = bpf_map_lookup_elem(&map, &key);	   call bpf_map_lookup_elem
 *	} while (!p);				   +	   may_goto pad
 *	v = *p;						   if r0 == 0 goto 1b
 *	bpf_rcu_read_unlock();				   ...
 *	return v;					   exit
 *						   + pad:  call bpf_rcu_read_unlock
 *						   +	   r0 = 0; exit
 *
 * The verifier does not verify a landing pad, and no insn stands for it in the main pass:
 *   1. In the main pass, a state that reaches a site is cancelled there. bpf_pad_visit() adds what
 *      its frame holds to the record of the site (struct bpf_pad_plan). unwind_frame() in
 *      verifier.c does to the state what the pad will do, and the state continues in the caller,
 *      whose call is a site in turn.
 *   2. When a pass ends without an error, bpf_pads_settle() decides for each site that the program
 *      keeps whether one pad serves all states that reached it. If none does, that is an error of
 *      the pass, like an insn that the pass could not prove: a later pass that keeps more states
 *      apart may not have it, and if it stays, the program is rejected.
 *   3. After the main pass, bpf_insert_sites() in fixups.c emits the pads after the last insn of
 *      their function, with the insns that bpf_pad_insns() makes from the record.
 * A pad is a fixed list of calls, so it has to be right for every state at its site, also for a
 * state that was pruned or joined on the way and never got there. It is, because a record uses only
 * what the verifier compares before it lets one state stand for another: the numbers of sections,
 * the references, and the registers and stack slots that are live at the site.
 *
 * A pad releases what its own frame holds and nothing of the callers. For RCU and preempt sections
 * the record has a count. Every other resource is one release of the record (struct bpf_pad_ent): a
 * call, and for each argument a LOCATION (struct bpf_pad_place). A location is a register or a
 * stack slot of the program that holds the pointer at the site, plus a constant offset. For a frame
 * that keeps a task in R6 the pad is 'r1 = r6; call bpf_task_release; r0 = 0; exit'. A pointer into
 * a map value is a location for the lock in that value, and R10 is one for an object in the stack
 * of the frame. A location has to be live at the site, because later passes reuse dead registers
 * and remove dead stores, see find_cands(). The type of a pointer says which function releases it,
 * see ref_release().
 *
 * All states at a site have to share a location for each release, and the pad has to know whether
 * the resource is held. If all states hold it, the pad releases it without a test. If a location is
 * 0 in all states that do not hold it, the pad tests the location first, as a program tests a
 * pointer for NULL before it releases it. Otherwise the function gets hidden slots.
 *
 * A HIDDEN SLOT is a stack slot that the verifier adds below the stack of a function, where no
 * access of the program reaches. Stores on the normal path record in the slot what the frame holds,
 * and the pad releases what it finds there. Here only the program knows what 'own' means, and
 * wait() can be cancelled:
 *
 *	t = bpf_task_from_pid(pid);		   +	   *(u64 *)(r10 - 8) = 0
 *	own = !!t;					   call bpf_task_from_pid
 *	if (!t)					   +	   *(u64 *)(r10 - 8) = r0
 *		t = bpf_get_current_task_btf();		   ...
 *	v = wait(t);					   call wait
 *	if (own)				   +	   cancel_goto pad
 *		bpf_task_release(t);			   ...
 *						   +	   ax = *(u64 *)(r10 - 8)
 *						   +	   if ax != r1 goto +1
 *						   +	   *(u64 *)(r10 - 8) = 0
 *							   call bpf_task_release
 *						   + pad:  r1 = *(u64 *)(r10 - 8)
 *						   +	   if r1 == 0 goto +1
 *						   +	   call bpf_task_release
 *						   +	   r0 = 0; exit
 *
 * Each call that acquires has a slot of its own, and a release finds its slot by comparing at run
 * time. The stores follow from what the main pass records at each call (struct bpf_pad_note), see
 * bpf_pad_note_acquire(). They never follow from the states at a site, because the verifier does
 * not compare which insn acquired a reference when it merges two states. Slots go by group (enum
 * bpf_pad_group): RCU sections, preempt sections, locks and irq flags, references. A function gets
 * slots for a group only if one of its sites cannot do without them, see settle_slots(). All its
 * pads then release that group through the slots alone.
 *
 * The frames of a program are cancelled one at a time. The pad of a function that the program calls
 * ends in cancel_exit. That returns to the cancel_goto after the call, which leads to the pad of
 * the caller. Like unwind_goto, cancel_goto is an exception table entry and no code:
 *
 *       wait:                                   main:
 *         1: ...                                        call bpf_rcu_read_lock
 *    +       may_goto pad ------.                       call wait
 *            if r0 == 0 goto 1b |          .---> +      cancel_goto pad -----------.
 *            ...                |          |            ...                        |
 *            exit               |          |            exit                       |
 *    + pad:  r0 = 0; r2 = 0 <---'          |     + pad: call bpf_rcu_read_unlock <-'
 *    +       cancel_exit ------------------'     +      r0 = 0; exit
 *
 * A helper that calls a callback is a C frame between the callback and its caller. It passes a
 * cancellation on from its unwind label to the cancel_goto after its own call, see bpf_call_cb().
 * The frame that the kernel called leaves with exit, and the program returns the value of the
 * cancellation: bpf_cancelled_retval(), which goes by the program type, or the argument of
 * bpf_throw(). In a program with bpf_throw() the pad after a call passes on the R0 that it is
 * entered with, and keeps it over its calls in a hidden word, the value word.
 *
 * A program has its own insns for unwinding, in C++ or Rust: unwind_exit returns to the unwind_goto
 * after the call, where the program has a landing pad of its own. cancel_exit never returns to an
 * unwind_goto, so no landing pad of the program can catch a cancellation and continue running.
 * Where a callee leaves with unwind_exit and the call has no unwind_goto (BPF_SITE_CALL), the
 * verifier adds one, with a pad that leaves with unwind_exit in turn.
 *
 * A landing pad of the program is a CLEANUP PAD if it can only clean up and continue unwinding,
 * like a C++ destructor or Rust drop glue, see bpf_find_cleanup_pads(). A cancellation runs the
 * cleanup pads of the frames that it leaves. The frame remembers in a hidden word, the "cancelled"
 * word, whether the kernel cancels it or the program unwinds it:
 *
 *	what the program has	    what the verifier makes of it
 *	  call foo		      call foo
 *	  unwind_goto pad	      unwind_goto stub
 *	  ...			      cancel_goto entry
 *	  pad: call dtor	      ...
 *	       unwind_exit	      pad:   call dtor
 *					     gotol rest
 *				      stub:  cancelled = 0	<- foo left with unwind_exit
 *					     gotol pad
 *				      entry: cancelled = 1	<- foo was cancelled
 *					     r0 = 0
 *					     gotol pad
 *				      rest:  if cancelled == 0 goto +N
 *					     release what the frame still holds
 *					     cancel_exit
 *					     unwind_exit
 *
 * In the main pass, enter_cleanup_pad() in verifier.c marks the frame as cancelled and verifies the
 * cleanup pad a second time for it, with 0 in R0. A cancelled frame never returns to its caller. It
 * leaves at the unwind_exit of the pad, through the remainder at 'rest' (BPF_SITE_REMAINDER), or at
 * a site inside the pad, where its states have a record and a pad of their own
 * (BPF_SITE_CANCELLED). Only R0 is live at the unwind_exit, so the entry (BPF_SITE_CANCEL_ENTRY)
 * copies the pointers that the frame holds into hidden words, the save words, see visit_saves(). A
 * cleanup pad that a cancellation can reach is entered, or the program is rejected.
 *
 * Only the stub and the entry write the "cancelled" word, and only pad code reads it, see
 * find_pad_code(). A call in pad code can be made by a frame that is cancelled already, so its
 * unwind_goto gets no stub, and its entry tests the word before it stores. A mixed function, in
 * which an insn is pad code and on the normal path as well, clears the word at its first insn.
 *
 * A frame can be in fewer sections than it was called in. Its pad enters the sections that the
 * frame left, so that the caller is in the sections of its call wherever the callee is cancelled.
 * Here grow() is called with preemption disabled, and its load from arena can fault. The fault
 * handler finds the pad through the unwind_goto after the load:
 *
 *	static void *grow(struct pool *pool)		grow:
 *	{						   call bpf_preempt_enable
 *		unlock(pool);				   ...
 *		p = bpf_arena_alloc_pages(...);		   r1 = *(u64 *)(r0 + 0)
 *		v = *p;				   +	   unwind_goto pad
 *		lock(pool);				   call bpf_preempt_disable
 *		return p;				   exit
 *	}					   + pad:  call bpf_preempt_disable
 *						   +	   r0 = 0; r2 = 0; cancel_exit
 *
 * A subprog can acquire or release for its caller, as lock() and unlock() functions do. Where the
 * caller has hidden slots, the call stands for what the subprog does, like the call of a kfunc. The
 * stores are in the caller, after the call, see bpf_pad_note_return().
 *
 * A call can also HAND a reference OVER: the callee owns it from its entry, as long as the call
 * lasts, and the pads of the callee release it. This serves a caller that passes a pointer to a
 * subprog which releases it, and keeps no copy. Take 'consume(t)', where consume() waits in a loop
 * and then calls bpf_task_release(t): the pad of the loop in consume() releases t, and the pad
 * after the call of consume() releases nothing. A hand-over is tried only where the program would
 * be rejected without it, see bpf_pad_handed_ref() and try_more() in verifier.c.
 */
#include <linux/bpf.h>
#include <linux/bpf_verifier.h>
#include <linux/btf_ids.h>
#include <linux/filter.h>

#define verbose(env, fmt, args...) bpf_verifier_log_write(env, fmt, ##args)

/* The kfuncs that release a resource, indexed by enum bpf_pad_class */
BTF_ID_LIST(pad_kfuncs)
BTF_ID(func, bpf_rcu_read_unlock)
BTF_ID(func, bpf_preempt_enable)
BTF_ID(func, bpf_local_irq_restore)
BTF_ID(func, bpf_res_spin_unlock)
BTF_ID(func, bpf_res_spin_unlock_irqrestore)

/* The kfuncs that enter a section, indexed by enum bpf_pad_class */
BTF_ID_LIST(pad_enter_kfuncs)
BTF_ID(func, bpf_rcu_read_lock)
BTF_ID(func, bpf_preempt_disable)

BTF_ID_LIST(pad_obj_drop)
BTF_ID(func, bpf_obj_drop)
BTF_ID(func, bpf_percpu_obj_drop)

/* Releases the dynptr of bpf_dynptr_from_file() */
BTF_ID_LIST_SINGLE(pad_file_discard, func, bpf_dynptr_file_discard)

static struct bpf_insn helper_call(enum bpf_func_id func_id)
{
	return BPF_RAW_INSN(BPF_JMP | BPF_CALL, 0, 0, 0, func_id);
}

/* The call that releases a section, a lock or irq flags of @class */
static struct bpf_insn release_call(enum bpf_pad_class class)
{
	if (class == BPF_PAD_SPIN_LOCK)
		return helper_call(BPF_FUNC_spin_unlock);
	return BPF_CALL_KFUNC(0, pad_kfuncs[class]);
}

static struct bpf_insn enter_call(enum bpf_pad_class class)
{
	return BPF_CALL_KFUNC(0, pad_enter_kfuncs[class]);
}

static bool is_obj_drop(const struct bpf_insn *insn)
{
	return bpf_pseudo_kfunc_call(insn) && !insn->off &&
	       (insn->imm == pad_obj_drop[0] || insn->imm == pad_obj_drop[1]);
}

/* Does the helper that @insn calls take flags as its second argument? */
static bool takes_flags(const struct bpf_insn *insn)
{
	if (!bpf_helper_call(insn))
		return false;
	switch (insn->imm) {
	case BPF_FUNC_ringbuf_discard:
	case BPF_FUNC_ringbuf_discard_dynptr:
		return true;
	}
	return false;
}

/*
 * Returns the BTF id of bpf_iter_<type>_destroy() for the iterator whose first slot is @iter, or a
 * negative errno. For a type of a module, *@off gets the index of its BTF in fd_array. It is taken
 * from @insn, which has to be a call of a kfunc of the same BTF.
 */
static s32 iter_destroy_kfunc(struct bpf_verifier_env *env, const struct bpf_reg_state *iter,
			      const struct bpf_insn *insn, s16 *off)
{
	const struct btf *btf = iter->iter.btf;
	const struct btf_type *t = btf_type_by_id(btf, iter->iter.btf_id);
	struct bpf_call_arg_meta meta;
	char name[128];

	*off = 0;
	if (btf_is_module(btf)) {
		if (!bpf_pseudo_kfunc_call(insn) || !insn->imm ||
		    bpf_fetch_kfunc_arg_meta(env, insn->imm, insn->off, &meta) || meta.btf != btf)
			return -ENOENT;
		*off = insn->off;
	}
	snprintf(name, sizeof(name), "%s_destroy", btf_name_by_offset(btf, t->name_off));
	return btf_find_by_name_kind(btf, name, BTF_KIND_FUNC);
}

/* Does bpf_sk_release() take @reg: a socket, or what a helper has cast a socket to? */
static bool reg_is_sock(const struct bpf_reg_state *reg)
{
	if (type_is_sk_pointer(base_type(reg->type)))
		return true;
#ifdef CONFIG_NET
	if (base_type(reg->type) == PTR_TO_BTF_ID && btf_is_vmlinux(reg->btf))
		for (int i = 0; i < MAX_BTF_SOCK_TYPE; i++)
			if (reg->btf_id == btf_sock_ids[i])
				return true;
#endif
	return false;
}

/*
 * Set *@release to the call that releases the pointer in @reg, by its type alone: an object of the
 * program is freed, and for a kernel object btf_find_release_kfunc() finds the kfunc, in the BTF of
 * a module before that of vmlinux. @off is the index in fd_array of the BTF of the module whose
 * kfunc returned the pointer, or 0. Returns 0, or a negative errno if nothing releases the pointer.
 */
static int type_release(struct bpf_verifier_env *env, const struct bpf_reg_state *reg, s16 off,
			struct bpf_insn *release)
{
	const struct btf *btf = reg->btf;
	s32 id = -ENOENT;

	if (base_type(reg->type) != PTR_TO_BTF_ID)
		return -ENOENT;
	if (!btf_is_kernel(btf)) {
		*release = BPF_CALL_KFUNC(0, pad_obj_drop[!!(reg->type & MEM_PERCPU)]);
		return 0;
	}
	if (btf_is_module(btf)) {
		id = btf_find_release_kfunc(btf, reg->btf_id, env->prog);
		/* the module has the kfunc, and nothing says where its BTF is in fd_array */
		if (id >= 0 && !off)
			return -ENOENT;
		if (id < 0) {
			btf = btf_base_btf(btf);
			off = 0;
		}
	}
	if (id < 0)
		id = btf_find_release_kfunc(btf, reg->btf_id, env->prog);
	*release = BPF_CALL_KFUNC(off, id);
	return min(id, 0);
}

/*
 * Set *@release to the call that releases the reference @ref, whose pointer is in @reg. For an
 * object in the stack @reg is its first slot, and @iter says that it is an iterator. Returns 0, or
 * a negative errno if nothing releases it.
 *
 * The choice depends only on what the verifier compares before it merges two states: the type in
 * @reg, the kind of the object, and whether @ref is a __ref argument of struct_ops. The insn that
 * acquired @ref is not compared. It only says which helper made a socket or a record of a ring
 * buffer, which is believed only if @reg has the type that the helper returns, and where the BTF of
 * a module is in fd_array. get_release() looks a kfunc up there like any call of the program.
 */
static int ref_release(struct bpf_verifier_env *env, const struct bpf_reference_state *ref,
		       const struct bpf_reg_state *reg, bool iter, struct bpf_insn *release)
{
	const struct bpf_insn *insn = &env->prog->insnsi[ref->insn_idx];
	s16 off;
	s32 id;

	if (iter) {
		id = iter_destroy_kfunc(env, reg, insn, &off);
		*release = BPF_CALL_KFUNC(off, id);
		return min(id, 0);
	}
	if (reg->type == CONST_PTR_TO_DYNPTR) {
		if (reg->dynptr.type == BPF_DYNPTR_TYPE_FILE)
			*release = BPF_CALL_KFUNC(0, pad_file_discard[0]);
		else if (reg->dynptr.type == BPF_DYNPTR_TYPE_RINGBUF)
			*release = helper_call(BPF_FUNC_ringbuf_discard_dynptr);
		else
			return -ENOENT;
		return 0;
	}
	/* no insn acquired a __ref argument of struct_ops */
	if (ref->ctx_arg)
		return type_release(env, reg, 0, release);
	if (bpf_pseudo_kfunc_call(insn))
		return type_release(env, reg, insn->off, release);
	if (!bpf_helper_call(insn))
		return type_release(env, reg, 0, release);
	switch (insn->imm) {
	case BPF_FUNC_sk_lookup_tcp:
	case BPF_FUNC_sk_lookup_udp:
	case BPF_FUNC_skc_lookup_tcp:
	case BPF_FUNC_map_lookup_elem:
		if (!reg_is_sock(reg))
			break;
		*release = helper_call(BPF_FUNC_sk_release);
		return 0;
	case BPF_FUNC_ringbuf_reserve:
		if (base_type(reg->type) != PTR_TO_MEM || !(reg->type & MEM_RINGBUF))
			break;
		*release = helper_call(BPF_FUNC_ringbuf_discard);
		return 0;
	case BPF_FUNC_kptr_xchg:
		return type_release(env, reg, 0, release);
	}
	return -ENOENT;
}

/*
 * Check that the program may call what @insn calls, and add the kfunc descriptor that the passes
 * after the emission look up. Returns 0, BPF_CONFLICT_NO_RELEASE or -ENOMEM.
 */
static int get_release(struct bpf_verifier_env *env, const struct bpf_insn *insn)
{
	const struct bpf_func_proto *fn;
	u32 log_level = env->log.level;
	struct bpf_call_arg_meta meta;
	int err;

	if (bpf_helper_call(insn))
		return bpf_get_helper_proto(env, insn->imm, &fn) ? BPF_CONFLICT_NO_RELEASE : 0;
	env->log.level = 0;
	err = bpf_add_kfunc_call(env, insn->imm, insn->off);
	err = err ?: bpf_fetch_kfunc_arg_meta(env, insn->imm, insn->off, &meta);
	env->log.level = log_level;
	if (err == -ENOMEM)
		return err;
	return err ? BPF_CONFLICT_NO_RELEASE : 0;
}

static bool call_sleeps(struct bpf_verifier_env *env, const struct bpf_insn *insn)
{
	const struct bpf_func_proto *fn;
	struct bpf_call_arg_meta meta;

	if (bpf_helper_call(insn))
		return !bpf_get_helper_proto(env, insn->imm, &fn) && fn->might_sleep;
	return !bpf_fetch_kfunc_arg_meta(env, insn->imm, insn->off, &meta) &&
	       bpf_is_kfunc_sleepable(&meta);
}

struct bpf_pad_plan *bpf_pad_plan(const struct bpf_insn_aux_data *aux, enum bpf_site_kind kind)
{
	struct bpf_pad_plan *plan;

	for (plan = aux->pad_plans; plan; plan = plan->next)
		if (plan->kind == kind)
			return plan;
	return NULL;
}

/* Charge the memory of @plan to env->mem. Call it again when @plan has grown. */
static void charge_plan(struct bpf_verifier_env *env, struct bpf_pad_plan *plan)
{
	u32 bytes = sizeof(*plan);

	if (plan->ents)
		bytes += BPF_PAD_MAX_ENTS * sizeof(*plan->ents);
	if (plan->nr_callees)
		bytes += roundup_pow_of_two(plan->nr_callees) * sizeof(*plan->callee);
	env->mem += bytes - (s64)plan->bytes;
	plan->bytes = bytes;
}

/* Add @callee, which came back to the call at @call_idx, to the sorted list of @plan */
static int plan_add_callee(struct bpf_verifier_env *env, struct bpf_pad_plan *plan, int call_idx,
			   u32 callee)
{
	u32 n = plan->nr_callees, mid, lo = 0, hi = n, *list;

	while (lo < hi) {
		mid = (lo + hi) / 2;
		if (plan->callee[mid] < callee)
			lo = mid + 1;
		else
			hi = mid;
	}
	if (lo < n && plan->callee[lo] == callee)
		return 0;
	/* the list has room for the next power of two */
	if (!(n & (n - 1))) {
		list = krealloc_array(plan->callee, n ? 2 * n : 1, sizeof(*list), BPF_VERIFIER_GFP);
		if (!list)
			return -ENOMEM;
		plan->callee = list;
	}
	/* callx can have many callees, and each new one moves those above it */
	bpf_add_cost(env, (n - lo) * sizeof(*list) / 64, BPF_COST_SCAN);
	memmove(&plan->callee[lo + 1], &plan->callee[lo], (n - lo) * sizeof(*list));
	plan->callee[lo] = callee;
	plan->nr_callees++;
	/* what bpf_pad_skip_faults() found below the function of the call is no longer all */
	if (bpf_find_containing_subprog(env, call_idx)->skip_gen)
		env->pad_skip_gen++;
	charge_plan(env, plan);
	return 0;
}

/* Returns the record of the site, which is allocated empty if there is none, or NULL */
struct bpf_pad_plan *bpf_pad_plan_get(struct bpf_verifier_env *env, int insn_idx,
				      enum bpf_site_kind kind)
{
	struct bpf_insn_aux_data *aux = &env->insn_aux_data[insn_idx];
	struct bpf_pad_plan *plan = bpf_pad_plan(aux, kind);

	if (plan)
		return plan;
	plan = kzalloc_obj(*plan, BPF_VERIFIER_GFP);
	if (!plan)
		return NULL;
	plan->kind = kind;
	plan->nulls.regs = U16_MAX;
	plan->nulls.unsaved = U16_MAX;
	bitmap_fill(plan->nulls.slots, MAX_BPF_STACK_SLOTS);
	plan->next = aux->pad_plans;
	aux->pad_plans = plan;
	charge_plan(env, plan);
	return plan;
}

/* Record that @callee came back to the call at @call_idx, a site of @kind, without returning */
int bpf_pad_note_callee(struct bpf_verifier_env *env, int call_idx, int callee,
			enum bpf_site_kind kind)
{
	struct bpf_pad_plan *plan = bpf_pad_plan_get(env, call_idx, kind);

	if (!plan)
		return -ENOMEM;
	return plan_add_callee(env, plan, call_idx, callee);
}

/* Free a list of records. Returns the bytes that they had charged to env->mem. */
static size_t free_plans(struct bpf_pad_plan *plan)
{
	struct bpf_pad_plan *next;
	size_t bytes = 0;

	for (; plan; plan = next) {
		next = plan->next;
		bytes += plan->bytes;
		kfree(plan->ents);
		kfree(plan->callee);
		kfree(plan);
	}
	return bytes;
}

/* Free the records of an insn. Returns the bytes that they had charged to env->mem. */
size_t bpf_pad_plans_free(struct bpf_insn_aux_data *aux)
{
	size_t bytes = free_plans(aux->pad_plans);

	aux->pad_plans = NULL;
	return bytes;
}

/* Free the notes of an insn. Returns the bytes that they had charged to env->mem. */
size_t bpf_pad_note_free(struct bpf_pad_note *note)
{
	struct bpf_pad_note *next;
	size_t bytes = 0;

	for (; note; note = next) {
		next = note->next;
		bytes += sizeof(*note);
		kfree(note);
	}
	return bytes;
}

/* A pass or a path-sensitive run begins */
void bpf_pads_new_round(struct bpf_verifier_env *env)
{
	struct bpf_insn_aux_data *aux = env->insn_aux_data;
	int i;

	env->pads_late = false;
	env->pad_skip_gen++;
	for (i = 0; i < env->prog->len; i++, aux++) {
		env->mem -= bpf_pad_plans_free(aux);
		env->mem -= bpf_pad_note_free(aux->pad_note);
		aux->pad_note = NULL;
	}
}

/*
 * The records and the notes are results of a pass, so they move with the snapshot of the pass, see
 * copy_snapshot(): to @moved, which has an element per insn, if @save, and back otherwise. What was
 * at the destination is freed.
 */
void bpf_pads_move(struct bpf_verifier_env *env, struct bpf_pads_moved *moved, bool save)
{
	struct bpf_insn_aux_data *aux = env->insn_aux_data;
	int i;

	env->pad_skip_gen++;
	for (i = 0; i < env->prog->len; i++, aux++, moved++) {
		if (save) {
			env->mem -= free_plans(moved->plans);
			env->mem -= bpf_pad_note_free(moved->note);
			moved->plans = aux->pad_plans;
			moved->note = aux->pad_note;
			aux->pad_plans = NULL;
			aux->pad_note = NULL;
		} else {
			env->mem -= free_plans(aux->pad_plans);
			env->mem -= bpf_pad_note_free(aux->pad_note);
			aux->pad_plans = moved->plans;
			aux->pad_note = moved->note;
			moved->plans = NULL;
			moved->note = NULL;
		}
	}
}

/* Free what a snapshot keeps in @moved for @cnt insns. Returns the bytes charged to env->mem. */
size_t bpf_pads_free_moved(struct bpf_pads_moved *moved, u32 cnt)
{
	size_t bytes = 0;
	u32 i;

	for (i = 0; i < cnt; i++) {
		bytes += free_plans(moved[i].plans);
		bytes += bpf_pad_note_free(moved[i].note);
	}
	return bytes;
}

/*
 * Returns how many sections of @class the current frame of @st is in beyond those of its call. The
 * number is negative if the frame has left sections of its callers.
 */
static int frame_sections(const struct bpf_verifier_state *st, enum bpf_pad_class class)
{
	const struct bpf_func_state *frame = st->frame[st->curframe];

	if (class == BPF_PAD_RCU)
		return st->active_rcu_locks - frame->call_rcu_locks;
	return st->active_preempt_locks - frame->call_preempt_locks;
}

/*
 * Returns how many sections of @class of its callers the current frame of @st is still in. Its pad
 * is in that many when it releases pointers.
 */
static int caller_sections(const struct bpf_verifier_state *st, enum bpf_pad_class class)
{
	const struct bpf_func_state *frame = st->frame[st->curframe];

	if (class == BPF_PAD_RCU)
		return min(st->active_rcu_locks, frame->call_rcu_locks);
	return min(st->active_preempt_locks, frame->call_preempt_locks);
}

/*
 * Can the pad of the current frame of @st call a function that may sleep, when it releases
 * pointers? It has released the locks of the frame and left its sections by then. So the program
 * has to be sleepable, and the callers must hold no lock or irq flags and be in no section. With
 * @leaves the pad leaves the sections of the callers too, see bpf_pad_visit(). It may do that only
 * if the frame has left each of them since its call: entry_rcu_locks and entry_preempt_locks are 0.
 */
static bool pad_can_sleep(const struct bpf_verifier_state *st, bool leaves)
{
	const struct bpf_func_state *frame = st->frame[st->curframe];
	int i;

	if (!st->in_sleepable || frame->entry_rcu_locks || frame->entry_preempt_locks)
		return false;
	for (i = 0; i <= st->curframe; i++)
		if (st->frame[i]->in_rcu_callback_fn)
			return false;
	for (i = 0; i < frame->entry_refs; i++)
		if (st->refs[i].type != REF_TYPE_PTR)
			return false;
	return leaves || (!caller_sections(st, BPF_PAD_RCU) && !caller_sections(st, BPF_PAD_PREEMPT));
}

static int ref_class(const struct bpf_reference_state *ref)
{
	switch (ref->type) {
	case REF_TYPE_PTR:
		return BPF_PAD_REF;
	case REF_TYPE_IRQ:
		return BPF_PAD_IRQ;
	case REF_TYPE_LOCK:
		return BPF_PAD_SPIN_LOCK;
	case REF_TYPE_RES_LOCK:
		return BPF_PAD_RES_LOCK;
	case REF_TYPE_RES_LOCK_IRQ:
		return BPF_PAD_RES_LOCK_IRQ;
	default:
		return -ENOENT;
	}
}

/* Returns the offset of the lock of @class in the type that @rec describes, or -ENOENT */
static int lock_off(const struct btf_record *rec, enum bpf_pad_class class)
{
	if (class == BPF_PAD_SPIN_LOCK)
		return btf_record_has_field(rec, BPF_SPIN_LOCK) ? rec->spin_lock_off : -ENOENT;
	return btf_record_has_field(rec, BPF_RES_SPIN_LOCK) ? rec->res_spin_lock_off : -ENOENT;
}

/*
 * Add (@loc, @at) to @cand if @reg, which is there, points at a constant offset into the map value
 * or the object that the lock @ref is in, as process_spin_lock() asks of an unlock.
 */
static void add_lock_cand(struct bpf_pad_place *cand, int *nr, const struct bpf_reg_state *reg,
			  const struct bpf_reference_state *ref, enum bpf_place_loc loc, int at)
{
	const struct btf_struct_meta *meta;
	const struct btf_record *rec;
	s64 delta;
	int off;

	if (*nr == BPF_PAD_MAX_CANDS || reg->id != ref->id || !tnum_is_const(reg->var_off))
		return;
	if (reg->type == PTR_TO_MAP_VALUE && reg->map_ptr == ref->ptr) {
		rec = reg->map_ptr->record;
	} else if (reg->type == (PTR_TO_BTF_ID | MEM_ALLOC) && reg->btf == ref->ptr) {
		meta = btf_find_struct_meta(reg->btf, reg->btf_id);
		rec = meta ? meta->record : NULL;
	} else {
		return;
	}
	off = lock_off(rec, ref_class(ref));
	delta = (s64)reg->var_off.value - off;
	if (off < 0 || delta < -S32_MAX || delta > S32_MAX)
		return;
	cand[(*nr)++] = (struct bpf_pad_place){ .loc = loc, .at = at, .delta = delta };
}

/*
 * Add (@loc, @at) to @cand if @reg, which is there, is the pointer of @ref plus a constant: a copy,
 * a pointer to a node in the object, a socket that a helper has cast. The result of
 * bpf_skc_to_mptcp_sock() does not count: it has the id of the socket and is another socket.
 */
static void add_ref_cand(struct bpf_pad_place *cand, int *nr, const struct bpf_reg_state *reg,
			 const struct bpf_reference_state *ref, enum bpf_place_loc loc, int at)
{
	s64 delta = reg->var_off.value;

	if (*nr == BPF_PAD_MAX_CANDS || reg->id != ref->id || reg->type == SCALAR_VALUE ||
	    reg->type == NOT_INIT || !tnum_is_const(reg->var_off) ||
	    delta < -S32_MAX || delta > S32_MAX)
		return;
#ifdef CONFIG_NET
	if (base_type(reg->type) == PTR_TO_BTF_ID && btf_is_vmlinux(reg->btf) &&
	    reg->btf_id == btf_sock_ids[BTF_SOCK_TYPE_MPTCP])
		return;
#endif
	cand[(*nr)++] = (struct bpf_pad_place){ .loc = loc, .at = at, .delta = delta,
						.maybe_null = type_may_be_null(reg->type) };
}

/* Add (@loc, @at) to @cand if @reg points to the stack of the frame of @obj at a constant offset */
static void add_obj_cand(struct bpf_pad_place *cand, int *nr, const struct bpf_reg_state *reg,
			 const struct bpf_reg_state *obj, enum bpf_place_loc loc, int at)
{
	s64 delta = reg->var_off.value - obj->var_off.value;

	if (*nr == BPF_PAD_MAX_CANDS || reg->type != PTR_TO_STACK || reg->frameno != obj->frameno ||
	    !tnum_is_const(reg->var_off) || delta < -S32_MAX || delta > S32_MAX)
		return;
	cand[(*nr)++] = (struct bpf_pad_place){ .loc = loc, .at = at, .delta = delta };
}

static void add_cand(struct bpf_pad_place *cand, int *nr, const struct bpf_reg_state *reg,
		     const struct bpf_reference_state *ref, const struct bpf_reg_state *obj,
		     enum bpf_place_loc loc, int at)
{
	if (obj)
		add_obj_cand(cand, nr, reg, obj, loc, at);
	else if (ref->type == REF_TYPE_PTR)
		add_ref_cand(cand, nr, reg, ref, loc, at);
	else
		add_lock_cand(cand, nr, reg, ref, loc, at);
}

/*
 * Find the locations in the current frame of @st that hold the pointer of @ref at @insn_idx: R6-R9
 * and stack slots, then R0-R5, which a call clobbers. @obj is the address of @ref if that is an
 * object in the stack of a caller. Returns the number of candidates in @cand.
 *
 * A register or a stack slot that is not live at @insn_idx is no location: later passes reuse such
 * a register and remove the store to such a slot. Nor is a register of which only the lower half is
 * live: the pad reads 64 bits, and 'w6 = 0' is zero extended only if the program reads the upper
 * half, see zext_dst. Nor is the slot of a bpf_fastcall spill, which is removed unless the main
 * pass sees another access to it.
 */
static int find_cands(struct bpf_verifier_env *env, const struct bpf_verifier_state *st,
		      int insn_idx, const struct bpf_reference_state *ref,
		      const struct bpf_reg_state *obj, struct bpf_pad_place *cand)
{
	const struct bpf_insn_aux_data *aux = &env->insn_aux_data[insn_idx];
	const struct bpf_func_state *frame = st->frame[st->curframe];
	int fastcall_off = env->subprog_info[frame->subprogno].fastcall_stack_off;
	const struct bpf_stack_state *slot;
	int i, off, nr = 0;

	for (i = BPF_REG_6; i < BPF_REG_FP; i++)
		if (aux->live_hi32_before & BIT(i))
			add_cand(cand, &nr, &frame->regs[i], ref, obj, BPF_PLACE_REG, i);
	for (i = 0; i < bpf_stack_nr_slots(frame); i++) {
		slot = bpf_stack_slot(frame, i);
		off = -(i + 1) * BPF_REG_SIZE;
		if (test_bit(i, aux->live_stack_before) && bpf_spill_size(slot) == BPF_REG_SIZE &&
		    off >= fastcall_off)
			add_cand(cand, &nr, &slot->spilled_ptr, ref, obj, BPF_PLACE_SPILL, off);
	}
	for (i = BPF_REG_0; i < BPF_REG_6; i++)
		if (aux->live_hi32_before & BIT(i))
			add_cand(cand, &nr, &frame->regs[i], ref, obj, BPF_PLACE_REG, i);
	return nr;
}

/* The candidates for the address of the lock @ref: a constant address, then find_cands() */
static int find_lock_cands(struct bpf_verifier_env *env, const struct bpf_verifier_state *st,
			   int insn_idx, const struct bpf_reference_state *ref,
			   struct bpf_pad_place *cand)
{
	struct bpf_pad_place kept[BPF_PAD_MAX_CANDS];
	const struct bpf_map *map;
	int i, off, nr = 0, nr_kept;
	u64 addr;

	/* a lock in a global variable has no id: the only value of an array, a constant address */
	for (i = 0; !ref->id && i < env->used_map_cnt; i++) {
		map = env->used_maps[i];
		off = lock_off(map->record, ref_class(ref));
		if (map != ref->ptr || map->map_type != BPF_MAP_TYPE_ARRAY || off < 0 ||
		    map->ops->map_direct_value_addr(map, &addr, off))
			continue;
		cand[nr++] = (struct bpf_pad_place){ .loc = BPF_PLACE_MAP_VALUE, .at = i,
						     .delta = -off };
	}
	/* one insn may take one of several such locks: the program keeps the address to unlock */
	nr_kept = min(find_cands(env, st, insn_idx, ref, NULL, kept), BPF_PAD_MAX_CANDS - nr);
	memcpy(&cand[nr], kept, nr_kept * sizeof(*cand));
	return nr + nr_kept;
}

/*
 * Returns a register of the current frame of @st, spilled or not, live or not, that holds the
 * pointer of @ref: it tells the type. R0-R5 are tried last. NULL if there is none.
 */
static const struct bpf_reg_state *ref_reg(const struct bpf_verifier_state *st,
					   const struct bpf_reference_state *ref)
{
	const struct bpf_func_state *frame = st->frame[st->curframe];
	const struct bpf_stack_state *slot;
	int i;

	for (i = 0; i < bpf_stack_nr_slots(frame); i++) {
		slot = bpf_stack_slot(frame, i);
		if (bpf_is_spilled_reg(slot) && slot->spilled_ptr.id == ref->id)
			return &slot->spilled_ptr;
	}
	for (i = BPF_REG_9; i >= BPF_REG_0; i--)
		if (frame->regs[i].type != NOT_INIT && frame->regs[i].id == ref->id)
			return &frame->regs[i];
	return NULL;
}

/*
 * Slot @spi of @frame is the first slot of an iterator. Does its destructor accept it? Not if the
 * program wrote to another of its slots, or left what protects an iterator that RCU protects.
 */
static bool iter_is_valid(const struct bpf_func_state *frame, int spi)
{
	const struct bpf_reg_state *reg = &bpf_stack_slot(frame, spi)->spilled_ptr;
	const struct btf_type *t = btf_type_by_id(reg->iter.btf, reg->iter.btf_id);

	return !bpf_iter_slots_valid_init(frame, spi, reg->iter.btf, reg->iter.btf_id,
					  t->size / BPF_REG_SIZE);
}

/*
 * Is slot @spi of @frame the first slot of the object @ref: irq flags, an iterator or a dynptr? A
 * store to a slot of irq flags or of a dynptr leaves nothing of them.
 */
static bool slot_is_obj(const struct bpf_func_state *frame, int spi,
			const struct bpf_reference_state *ref)
{
	const struct bpf_reg_state *reg = &bpf_stack_slot(frame, spi)->spilled_ptr;

	switch (bpf_stack_slot(frame, spi)->slot_type[BPF_REG_SIZE - 1]) {
	case STACK_IRQ_FLAG:
		return reg->id == ref->id;
	case STACK_ITER:
		return reg->id == ref->id && iter_is_valid(frame, spi);
	case STACK_DYNPTR:
		/* any other dynptr is made from a pointer, and @ref is that pointer */
		return reg->dynptr.first_slot && reg->parent_id == ref->id &&
		       (reg->dynptr.type == BPF_DYNPTR_TYPE_RINGBUF ||
			reg->dynptr.type == BPF_DYNPTR_TYPE_FILE);
	}
	return false;
}

/*
 * If @ref is an object in the stack, find the locations of its address at @insn_idx and set *@obj
 * to its first slot. The location is R10 if the current frame of @st has the object. If a caller
 * has it, the function got a pointer to it, like the constructor of a guard, which find_cands()
 * finds. A clone of a dynptr is one more location. Returns the number of candidates in @cand.
 */
static int find_obj_cands(struct bpf_verifier_env *env, const struct bpf_verifier_state *st,
			  int insn_idx, const struct bpf_reference_state *ref,
			  struct bpf_pad_place *cand, const struct bpf_stack_state **obj)
{
	const struct bpf_func_state *frame;
	struct bpf_reg_state addr;
	int f, i, nr = 0;

	for (f = st->curframe; f >= 0 && !nr; f--) {
		frame = st->frame[f];
		for (i = 0; i < bpf_stack_nr_slots(frame) && nr < BPF_PAD_MAX_CANDS; i++) {
			if (!slot_is_obj(frame, i, ref))
				continue;
			*obj = nr ? *obj : bpf_stack_slot(frame, i);
			if (f == st->curframe) {
				cand[nr++] = (struct bpf_pad_place){ .loc = BPF_PLACE_REG,
								     .at = BPF_REG_FP,
								     .delta = (i + 1) * BPF_REG_SIZE };
				continue;
			}
			addr = frame->regs[BPF_REG_FP];
			addr.var_off = tnum_const(-(i + 1) * BPF_REG_SIZE);
			return find_cands(env, st, insn_idx, ref, &addr, cand);
		}
	}
	return nr;
}

static bool reg_is_null(const struct bpf_reg_state *reg)
{
	return reg->type == SCALAR_VALUE && tnum_equals_const(reg->var_off, 0);
}

static void find_nulls(const struct bpf_func_state *frame, struct bpf_pad_nulls *nulls)
{
	const struct bpf_stack_state *slot;
	int i, j;

	memset(nulls, 0, sizeof(*nulls));
	nulls->unsaved = ~frame->saved_mask;
	for (i = BPF_REG_0; i < BPF_REG_FP; i++)
		if (reg_is_null(&frame->regs[i]))
			nulls->regs |= BIT(i);
	for (i = 0; i < bpf_stack_nr_slots(frame); i++) {
		slot = bpf_stack_slot(frame, i);
		for (j = 0; j < BPF_REG_SIZE && slot->slot_type[j] == STACK_ZERO; j++)
			;
		if (j == BPF_REG_SIZE ||
		    (bpf_spill_size(slot) == BPF_REG_SIZE && reg_is_null(&slot->spilled_ptr)))
			__set_bit(i, nulls->slots);
	}
}

/*
 * Is @place 0 in the frame that @nulls describes? An address in the stack or of a map value never
 * is. A save word is 0 only if the entry stored nothing there: the word keeps its pointer when the
 * cleanup pad releases the object.
 */
static bool place_is_null(const struct bpf_pad_nulls *nulls, const struct bpf_pad_place *place)
{
	if (place->loc == BPF_PLACE_SAVED)
		return nulls->unsaved & BIT(place->at);
	if (place->loc == BPF_PLACE_REG)
		return nulls->regs & BIT(place->at);
	return place->loc == BPF_PLACE_SPILL &&
	       test_bit(-place->at / BPF_REG_SIZE - 1, nulls->slots);
}

/* Copy the candidates for argument @arg that @ent and @new share to @cand. Returns their number. */
static int common_cands(const struct bpf_pad_ent *ent, const struct bpf_pad_ent *new, int arg,
			struct bpf_pad_place *cand)
{
	const struct bpf_pad_place *old = ent->cand[arg], *place = new->cand[arg];
	int i, j, n = 0;

	for (i = 0; i < ent->nr_cands[arg]; i++) {
		for (j = 0; j < new->nr_cands[arg]; j++) {
			if (old[i].loc != place[j].loc || old[i].at != place[j].at ||
			    old[i].delta != place[j].delta)
				continue;
			cand[n] = old[i];
			cand[n++].maybe_null |= place[j].maybe_null;
			break;
		}
	}
	return n;
}

/*
 * Can a pad free an object of type @btf_id of the program with the call @release? The free runs the
 * destructors of the fields. A program that may run in NMI context must not do that to fields that
 * are not NMI safe, see check_kfunc_call(). And bpf_fixup_kfunc_call() takes bpf_percpu_obj_drop()
 * of a type with special fields for a verifier bug.
 */
static bool can_free_obj(struct bpf_verifier_env *env, const struct bpf_insn *release, u32 btf_id)
{
	const struct btf *btf = env->prog->aux->btf;
	const struct btf_struct_meta *meta = btf_find_struct_meta(btf, btf_id);

	if (meta && release->imm == pad_obj_drop[1])
		return false;
	if (meta && bpf_prog_may_run_in_nmi(env) && btf_record_has_nmi_unsafe_fields(meta->record))
		return false;
	return true;
}

/*
 * Can a pad of @frame make the call of @ent, which releases a pointer, an iterator or a dynptr,
 * under the locks that are held then? The pad has released the locks of its own frame, so those are
 * the locks of the callers, in the first entry_refs of refs[] of @st. An iterator that RCU protects
 * is destroyed first, see enum pad_turn, so every lock in refs[] counts for it. Under a lock a pad
 * calls what the program may call there, a kfunc that is KF_SPINLOCK_SAFE. It also frees an object
 * of the program if that runs no destructor of a field and only gives the memory back, see
 * bpf_obj_free_runs_dtor().
 */
static bool can_release_under_lock(struct bpf_verifier_env *env,
				   const struct bpf_verifier_state *st,
				   const struct bpf_func_state *frame, const struct bpf_pad_ent *ent)
{
	u32 i, nr = ent->rcu ? st->acquired_refs : frame->entry_refs;
	struct bpf_call_arg_meta meta;

	if (ent->class < BPF_PAD_REF)
		return true;
	for (i = 0; i < nr && !(st->refs[i].type & REF_TYPE_LOCK_MASK); i++)
		;
	if (i == nr)
		return true;
	if (is_obj_drop(&ent->release))
		return !bpf_obj_free_runs_dtor(env->prog->aux->btf, ent->obj_type);
	return bpf_pseudo_kfunc_call(&ent->release) &&
	       !bpf_fetch_kfunc_arg_meta(env, ent->release.imm, ent->release.off, &meta) &&
	       (meta.kfunc_flags & KF_SPINLOCK_SAFE);
}

/*
 * Set what the release of @ent needs beside the pointer, which is in @reg: 0 for the flags of a
 * helper, and for a free of an object of the program the BTF id of its type. The type is aux data
 * of the call, see kptr_struct_meta, so one call of a pad frees one type. Returns 0 or why the pad
 * cannot be generated.
 */
static int ent_imm(struct bpf_verifier_env *env, struct bpf_pad_ent *ent,
		   const struct bpf_reg_state *reg)
{
	if (is_obj_drop(&ent->release)) {
		if (reg->btf != env->prog->aux->btf)
			return BPF_CONFLICT_NO_PLACE;
		if (!can_free_obj(env, &ent->release, reg->btf_id))
			return BPF_CONFLICT_NO_RELEASE;
		ent->obj_type = reg->btf_id;
	}
	if (takes_flags(&ent->release))
		ent->cand[1][ent->nr_cands[1]++] = (struct bpf_pad_place){ .loc = BPF_PLACE_IMM };
	return 0;
}

/* The part of ref_ent() for @ref that is a pointer */
static int ptr_ent(struct bpf_verifier_env *env, struct bpf_pad_ent *ent,
		   const struct bpf_verifier_state *st, int insn_idx,
		   const struct bpf_reference_state *ref)
{
	const struct bpf_reg_state *regs = st->frame[st->curframe]->regs, *reg = ref_reg(st, ref);

	if (!reg)
		return BPF_CONFLICT_NO_PLACE;
	if (ref_release(env, ref, reg, false, &ent->release))
		return BPF_CONFLICT_NO_RELEASE;
	ent->nr_cands[0] = find_cands(env, st, insn_idx, ref, NULL, ent->cand[0]);
	if (!ent->nr_cands[0] && reg >= &regs[BPF_REG_0] && reg <= &regs[BPF_REG_5])
		return BPF_CONFLICT_CALLER_SAVED;
	return ent_imm(env, ent, reg);
}

/* Does @ent release the kind of object that save word @word of @sub is for? See visit_saves(). */
static bool ent_is_saved_kind(const struct bpf_subprog_info *sub, int word,
			      const struct bpf_pad_ent *ent)
{
	const struct bpf_pad_save *save = &sub->saves[word];

	return save->set && ent->class == BPF_PAD_REF && !ent->rcu &&
	       ent->obj_type == save->obj_type &&
	       !memcmp(&ent->release, &save->release, sizeof(ent->release));
}

/*
 * The part of ref_ent() for a pointer @ref that the entry of the cleanup pad stored in a save word.
 * The word is one more location, which is good wherever the frame leaves. @err is what ptr_ent()
 * made of the registers. If no register but R0-R5 holds the pointer any more, the word is the only
 * location, and the kind of object that the function keeps in the word says what releases it, see
 * visit_saves(). A register that holds the pointer has to agree with that kind.
 */
static int saved_ptr_ent(struct bpf_verifier_env *env, struct bpf_pad_ent *ent,
			 const struct bpf_verifier_state *st, const struct bpf_reference_state *ref,
			 int err)
{
	const struct bpf_func_state *frame = st->frame[st->curframe];
	const struct bpf_subprog_info *sub = &env->subprog_info[frame->subprogno];
	const struct bpf_pad_save *save = &sub->saves[ref->saved - 1];
	struct bpf_pad_place *cand = ent->cand[0];
	int i, n = ent->nr_cands[0];

	if (verifier_bug_if(!save->set, env, "save word %d of func#%d has no pointer",
			    ref->saved - 1, frame->subprogno))
		return -EFAULT;
	if (err == BPF_CONFLICT_NO_PLACE || err == BPF_CONFLICT_CALLER_SAVED) {
		ent->release = save->release;
		if (is_obj_drop(&ent->release)) {
			if (!can_free_obj(env, &ent->release, save->obj_type))
				return BPF_CONFLICT_NO_RELEASE;
			ent->obj_type = save->obj_type;
		}
		if (takes_flags(&ent->release))
			ent->cand[1][ent->nr_cands[1]++] =
				(struct bpf_pad_place){ .loc = BPF_PLACE_IMM };
	} else if (err) {
		return err;
	} else if (!ent_is_saved_kind(sub, ref->saved - 1, ent)) {
		return BPF_CONFLICT_SAVES_DIFFER;
	}
	if (n == BPF_PAD_MAX_CANDS)
		return 0;
	/*
	 * The word goes before R0-R5, which serve the first call of a pad only: settle_ent() takes
	 * the first candidate that will do.
	 */
	for (i = 0; i < n && !(cand[i].loc == BPF_PLACE_REG && cand[i].at < BPF_REG_6); i++)
		;
	memmove(&cand[i + 1], &cand[i], (n - i) * sizeof(*cand));
	cand[i] = (struct bpf_pad_place){ .loc = BPF_PLACE_SAVED, .at = ref->saved - 1,
					  .maybe_null = true };
	ent->nr_cands[0]++;
	return 0;
}

/* The part of ref_ent() for @ref that is an iterator or a dynptr. @slot is its first slot. */
static int obj_ent(struct bpf_verifier_env *env, struct bpf_pad_ent *ent,
		   const struct bpf_reference_state *ref, const struct bpf_stack_state *slot)
{
	if (ref_release(env, ref, &slot->spilled_ptr, slot->slot_type[0] == STACK_ITER, &ent->release))
		return BPF_CONFLICT_NO_RELEASE;
	if (slot->slot_type[0] == STACK_ITER) {
		ent->class = BPF_PAD_ITER;
		ent->rcu = slot->spilled_ptr.type & MEM_RCU;
	} else {
		ent->class = BPF_PAD_DYNPTR;
	}
	return ent_imm(env, ent, &slot->spilled_ptr);
}

/*
 * Fill @ent with the release of @ref, one of refs[] of @st, for a pad at @insn_idx: the call that
 * releases it, and the candidate locations of its arguments in the current frame. Returns 0, the
 * enum bpf_pad_conflict that says why the pad cannot be generated, or a negative errno.
 */
static int ref_ent(struct bpf_verifier_env *env, struct bpf_pad_ent *ent,
		   const struct bpf_verifier_state *st, int insn_idx,
		   const struct bpf_reference_state *ref)
{
	const struct bpf_stack_state *obj = NULL;
	int class = ref_class(ref), err = 0;

	if (verifier_bug_if(class < 0, env, "no landing pad releases reference type %d", ref->type))
		return -EFAULT;
	memset(ent, 0, sizeof(*ent));
	ent->origin = ref->origin;
	ent->class = class;
	if (class != BPF_PAD_REF)
		ent->release = release_call(class);
	if (class == BPF_PAD_REF || class == BPF_PAD_IRQ)
		ent->nr_cands[0] = find_obj_cands(env, st, insn_idx, ref, ent->cand[0], &obj);
	else
		ent->nr_cands[0] = find_lock_cands(env, st, insn_idx, ref, ent->cand[0]);
	if (class == BPF_PAD_REF && obj)
		err = obj_ent(env, ent, ref, obj);
	else if (class == BPF_PAD_REF)
		err = ptr_ent(env, ent, st, insn_idx, ref);
	/* only a pointer has a save word, see visit_saves() */
	if (class == BPF_PAD_REF && !obj && ref->saved)
		err = saved_ptr_ent(env, ent, st, ref, err);
	if (class == BPF_PAD_RES_LOCK_IRQ) {
		/* the same insn saved irq flags, the next of refs[]: the second argument */
		if (verifier_bug_if(ref + 1 == st->refs + st->acquired_refs ||
				    ref[1].type != REF_TYPE_IRQ || ref[1].insn_idx != ref->insn_idx,
				    env, "no irq flags after the lock of insn %d", ref->insn_idx))
			return -EFAULT;
		ent->nr_cands[1] = find_obj_cands(env, st, insn_idx, ref + 1, ent->cand[1], &obj);
		if (!ent->nr_cands[1])
			return BPF_CONFLICT_NO_PLACE;
	}
	if (!err && !can_release_under_lock(env, st, st->frame[st->curframe], ent))
		return BPF_CONFLICT_NO_RELEASE;
	if (!err && !ent->nr_cands[0])
		return BPF_CONFLICT_NO_PLACE;
	return err;
}

/*
 * Is @ref irq flags in the stack of a caller of the current frame of @st? The function got their
 * address in an argument and saved the flags there, like a function that takes a lock for its
 * caller. The compiler keeps the argument no longer than the function reads it, so a later site has
 * no location for the address, and a hidden slot has to provide it, see bpf_pad_note_acquire(). The
 * flags are still there when the pad runs: states are merged only if the same stack slots hold irq
 * flags.
 */
static bool irq_in_caller(const struct bpf_verifier_state *st, const struct bpf_reference_state *ref)
{
	int f, i;

	if (ref->type != REF_TYPE_IRQ)
		return false;
	for (f = st->curframe - 1; f >= 0; f--)
		for (i = 0; i < bpf_stack_nr_slots(st->frame[f]); i++)
			if (slot_is_obj(st->frame[f], i, ref))
				return true;
	return false;
}

/* Returns the release of @plan that refs[@ref] of the current state was matched with, or NULL */
static struct bpf_pad_ent *held_ent(const struct bpf_pad_plan *plan, int ref)
{
	int i;

	for (i = 0; i < plan->nr_ents; i++)
		if (plan->ents[i].ref == ref)
			return &plan->ents[i];
	return NULL;
}

/*
 * Returns a release of @plan that can stand for @new too, or NULL: no other reference of the
 * current state is matched with it, the same call releases both, and they share a candidate for
 * each argument. With @origin the same insn brought both to the frame.
 */
static struct bpf_pad_ent *match_ent(const struct bpf_pad_plan *plan, const struct bpf_pad_ent *new,
				     bool origin)
{
	struct bpf_pad_place cand[BPF_PAD_MAX_CANDS];
	struct bpf_pad_ent *ent;
	int i, arg;

	for (i = 0; i < plan->nr_ents; i++) {
		ent = &plan->ents[i];
		if (ent->ref >= 0 || (origin && ent->origin != new->origin) ||
		    memcmp(&ent->release, &new->release, sizeof(ent->release)) ||
		    ent->obj_type != new->obj_type || ent->rcu != new->rcu)
			continue;
		for (arg = 0; arg < BPF_PAD_MAX_ARGS; arg++)
			if (new->nr_cands[arg] && !common_cands(ent, new, arg, cand))
				break;
		if (arg == BPF_PAD_MAX_ARGS)
			return ent;
	}
	return NULL;
}

/*
 * Insert @new into the releases of @plan at @pos. No state that reached the site before held it.
 * Returns the new release, or NULL if there is no memory.
 */
static struct bpf_pad_ent *add_ent(struct bpf_pad_plan *plan, const struct bpf_pad_ent *new,
				   int pos)
{
	struct bpf_pad_ent *ent;
	int i;

	if (!plan->ents)
		plan->ents = kzalloc_objs(*plan->ents, BPF_PAD_MAX_ENTS, BPF_VERIFIER_GFP);
	if (!plan->ents)
		return NULL;
	ent = &plan->ents[pos];
	memmove(ent + 1, ent, (plan->nr_ents++ - pos) * sizeof(*ent));
	*ent = *new;
	ent->always = !plan->visited;
	/* the address of an object in the stack does not tell whether the object is set up */
	if (ent->class == BPF_PAD_IRQ || ent->class >= BPF_PAD_ITER)
		return ent;
	for (i = 0; i < ent->nr_cands[0]; i++)
		ent->cand[0][i].null = place_is_null(&plan->nulls, &ent->cand[0][i]);
	return ent;
}

/*
 * A state holds the releases @a and @b of @plan and needs @b released before @a. Record that @a
 * stands before @b. Returns false if another state needs the opposite, directly or through other
 * releases: no order suits both.
 */
static bool put_before(struct bpf_pad_plan *plan, int a, int b)
{
	int i;

	if (plan->before[b] & BIT(a))
		return false;
	for (i = 0; i < plan->nr_ents; i++)
		if (i == a || (plan->before[i] & BIT(a)))
			plan->before[i] |= BIT(b) | plan->before[b];
	return true;
}

/* Is @place one of R0-R5, which the calls of a pad clobber? */
static bool place_is_caller_saved(const struct bpf_pad_place *place)
{
	return place->loc == BPF_PLACE_REG && place->at < BPF_REG_6;
}

/* Is the candidate that settle_ent() is going to take for @ent one of R0-R5? */
static bool ent_is_clobbered(const struct bpf_pad_ent *ent)
{
	int i;

	for (i = 0; i < ent->nr_cands[0] && !ent->always && !ent->cand[0][i].null; i++)
		;
	return i < ent->nr_cands[0] && place_is_caller_saved(&ent->cand[0][i]);
}

/*
 * Does @a stand before @b where no state orders the two? The pad releases the last one first, and
 * that has to be the one whose pointer is in R0-R5, see released_first(). Otherwise the one that
 * came to the frame at the lower insn stands first.
 */
static bool ent_stands_before(const struct bpf_pad_ent *a, const struct bpf_pad_ent *b)
{
	bool a_clobbered = ent_is_clobbered(a), b_clobbered = ent_is_clobbered(b);

	return a_clobbered != b_clobbered ? b_clobbered : a->origin < b->origin;
}

/*
 * All states have reached the site of @plan: sort its releases into an order that suits each state,
 * see visit_refs(). One exists, because put_before() refused what would close a cycle. Where the
 * states leave a choice, ent_stands_before() decides, whichever state came first.
 */
static int order_ents(struct bpf_verifier_env *env, struct bpf_pad_plan *plan)
{
	int i, j, k, n = plan->nr_ents, next;
	u8 row, bit;

	/* the record of an entry of a cleanup pad releases nothing, so it has no order */
	if (plan->ordered || plan->kind == BPF_SITE_CANCEL_ENTRY)
		return 0;
	plan->ordered = true;
	for (k = 0; k < n; k++) {
		next = -1;
		for (i = k; i < n; i++) {
			for (j = k; j < n; j++)
				if (plan->before[j] & BIT(i))
					break;
			if (j == n && (next < 0 ||
				       ent_stands_before(&plan->ents[i], &plan->ents[next])))
				next = i;
		}
		/* put_before() keeps cycles out */
		if (verifier_bug_if(next < 0, env, "the entries of a landing pad have no order"))
			return -EFAULT;
		if (next == k)
			continue;
		/* swap the two releases, and their rows and columns in 'before' */
		swap(plan->ents[k], plan->ents[next]);
		swap(plan->before[k], plan->before[next]);
		for (i = 0; i < n; i++) {
			row = plan->before[i];
			bit = (!!(row & BIT(k)) << next) | (!!(row & BIT(next)) << k);
			plan->before[i] = (row & ~(BIT(k) | BIT(next))) | bit;
		}
	}
	return 0;
}

/* Was refs[@child] of @st made from the pointer refs[@parent]? See invalidate_reference(). */
static bool ref_is_child(const struct bpf_verifier_state *st, int child, int parent)
{
	return st->refs[child].type == REF_TYPE_PTR && st->refs[parent].type == REF_TYPE_PTR &&
	       st->refs[child].parent_id == st->refs[parent].id;
}

/*
 * Add to @plan what the current frame of @st holds at @insn_idx beside its sections: refs[] from
 * entry_refs on. Returns 0, the enum bpf_pad_conflict that says why the pad cannot be generated, or
 * a negative errno.
 *
 * Each reference is matched with a release of @plan. Two references are one release if the same
 * call releases them and they share a location, whichever insn acquired them: an iterator that is
 * destroyed and created again is one release, two nodes that one insn in a loop took off a list are
 * two. A release need not be held in all states, see settle_ent().
 *
 * The pad releases locks and irq flags in the reverse of the order in which a state took them, and
 * what was made from a pointer before the pointer. Each state records the order of the releases
 * that it holds, see put_before(), and order_ents() sorts them when all states have been here.
 */
static int visit_refs(struct bpf_verifier_env *env, struct bpf_pad_plan *plan,
		      const struct bpf_verifier_state *st, int insn_idx)
{
	const struct bpf_reference_state *ref;
	struct bpf_pad_ent new, *ent, *prev;
	struct bpf_pad_nulls nulls;
	int i, j, arg, pass, pos, err;

	/* the pad of a call runs after it: its locations are what is live at the next insn */
	insn_idx += bpf_site_is_call(plan->kind);
	for (i = 0; i < plan->nr_ents; i++)
		plan->ents[i].ref = -1;
	/*
	 * Each reference needs a release of its own, also a pointer without a location, which takes
	 * a hidden slot. A loop that acquires in each trip and has no exit but this site is
	 * rejected here: no state of it reaches an exit, where a leak is found.
	 */
	for (i = st->frame[st->curframe]->entry_refs, pos = 0; i < st->acquired_refs; i++)
		pos += !i || st->refs[i - 1].type != REF_TYPE_RES_LOCK_IRQ;
	if (pos > BPF_PAD_MAX_ENTS)
		return BPF_CONFLICT_TOO_MUCH;
	for (pass = 0; pass < 2; pass++) {
		for (i = st->frame[st->curframe]->entry_refs; i < st->acquired_refs; i++) {
			ref = &st->refs[i];
			/* irq flags that a lock saved are an argument of its release */
			if (i && ref[-1].type == REF_TYPE_RES_LOCK_IRQ)
				continue;
			if (held_ent(plan, i))
				continue;
			err = ref_ent(env, &new, st, insn_idx, ref);
			/* no location: a hidden slot may hold it, see plan_needs_slots() */
			if (ref->type == REF_TYPE_PTR &&
			    (err == BPF_CONFLICT_NO_PLACE || err == BPF_CONFLICT_CALLER_SAVED)) {
				plan->no_place = err;
				/* nothing here says what releases it: see settle_plan() */
				plan->no_place_atomic |= !pad_can_sleep(st, false);
				continue;
			}
			/* the same for irq flags that a caller has, see irq_in_caller() */
			if (err == BPF_CONFLICT_NO_PLACE && irq_in_caller(st, ref)) {
				plan->no_irq_place = err;
				continue;
			}
			if (err)
				return err;
			ent = match_ent(plan, &new, !pass);
			if (!ent && !pass)
				continue;
			/* the states together need more releases than a pad has */
			if (!ent && plan->nr_ents == BPF_PAD_MAX_ENTS)
				return BPF_CONFLICT_PLAN_FULL;
			if (!ent)
				ent = add_ent(plan, &new, plan->nr_ents);
			if (!ent)
				return -ENOMEM;
			ent->ref = i;
			/* the lowest insn that brought it to the frame, in whichever state */
			ent->origin = min(ent->origin, new.origin);
			for (arg = 0; arg < BPF_PAD_MAX_ARGS; arg++)
				ent->nr_cands[arg] = common_cands(ent, &new, arg, ent->cand[arg]);
		}
	}
	prev = NULL;
	for (i = st->frame[st->curframe]->entry_refs; i < st->acquired_refs; i++) {
		ent = held_ent(plan, i);
		if (!ent || ent->class >= BPF_PAD_REF)
			continue;
		if (prev && !put_before(plan, prev - plan->ents, ent - plan->ents))
			return BPF_CONFLICT_ORDER_DIFFERS;
		prev = ent;
	}
	for (i = 0; i < plan->nr_ents; i++)
		for (j = 0; j < plan->nr_ents; j++)
			if (plan->ents[i].ref >= 0 && plan->ents[j].ref >= 0 &&
			    ref_is_child(st, plan->ents[j].ref, plan->ents[i].ref) &&
			    !put_before(plan, i, j))
				return BPF_CONFLICT_ORDER_DIFFERS;
	find_nulls(st->frame[st->curframe], &nulls);
	for (i = 0; i < plan->nr_ents; i++) {
		ent = &plan->ents[i];
		if (ent->ref >= 0)
			continue;
		ent->always = false;
		for (j = 0; j < ent->nr_cands[0]; j++)
			ent->cand[0][j].null &= place_is_null(&nulls, &ent->cand[0][j]);
	}
	plan->nulls.regs &= nulls.regs;
	plan->nulls.unsaved &= nulls.unsaved;
	bitmap_and(plan->nulls.slots, plan->nulls.slots, nulls.slots, MAX_BPF_STACK_SLOTS);
	return 0;
}

/*
 * Does @st have a cancelled frame, or does it run a function that a cancelled frame called and that
 * is verified separately? See 'cancelled' of struct bpf_func_state.
 */
static bool state_is_in_cleanup_pad(const struct bpf_verifier_state *st)
{
	int i;

	for (i = 0; i <= st->curframe && st->frame[i]; i++)
		if (st->frame[i]->cancelled)
			return true;
	return false;
}

/*
 * @sub gets no hidden slots for @groups because of what @st did. If @st is in a cleanup pad, record
 * that for the log, see bpf_pad_log().
 */
static void sub_no_slots(struct bpf_subprog_info *sub, const struct bpf_verifier_state *st,
			 u8 groups)
{
	sub->no_slots |= groups;
	if (state_is_in_cleanup_pad(st))
		sub->no_slots_cleanup_pad |= groups;
}

/*
 * A frame of @st has released locks of the frames in @took and leaves without a return to the
 * stores after its call, see took_lock_of_caller(). The hidden slots of those frames would keep the
 * addresses, so their functions get no hidden slots for locks.
 */
static void took_locks_no_slots(struct bpf_verifier_env *env, const struct bpf_verifier_state *st,
				u32 took)
{
	int f;

	for (f = 0; took; f++, took >>= 1)
		if (took & 1)
			sub_no_slots(&env->subprog_info[st->frame[f]->subprogno], st,
				     BIT(BPF_PAD_GROUP_LOCKS));
}

/*
 * The verifier is about to let one of @a and @b stand for both. It does not compare what their
 * frames recorded about the arguments of their calls and about the references that they released
 * for their callers, and the stores after a call rely on both, see took_ref_of_caller(). Where
 * 'took_arg' differs, the function of the caller gets no hidden slots for references. Where the
 * arguments differ, no call of that function can clear a slot for what its callee releases
 * ('arg_refs_differ'). bpf_state_subsumes() also calls this where no state is dropped, which only
 * costs slots.
 */
void bpf_pad_states_meet(struct bpf_verifier_env *env, const struct bpf_verifier_state *a,
			 const struct bpf_verifier_state *b)
{
	const struct bpf_func_state *fa, *fb;
	struct bpf_subprog_info *sub;
	int j;

	for (j = 1; j <= a->curframe; j++) {
		fa = a->frame[j];
		fb = b->frame[j];
		sub = &env->subprog_info[a->frame[j - 1]->subprogno];
		if (fa->took_arg != fb->took_arg)
			sub_no_slots(sub, a, BIT(BPF_PAD_GROUP_REFS));
		if (fa->args_off != fb->args_off ||
		    memcmp(fa->arg_refs, fb->arg_refs, sizeof(fa->arg_refs)))
			sub->arg_refs_differ = true;
	}
}

/*
 * The current frame of @st is about to be cancelled at the site of @kind at @insn_idx. Add what it
 * holds to the record of the site, also if it holds nothing. Returns the record, whose 'conflict'
 * says why the pad cannot be generated, or an ERR_PTR().
 *
 * The pad leaves as many sections as the frame has entered and enters as many as the frame has left
 * of its callers, see frame_sections(). These calls are code of the pad, so the number has to be
 * the same in all states, or the function needs hidden slots. If a release may sleep while the
 * frame is back in a section of a caller, the pad leaves the sections of the callers too before it
 * releases pointers, and enters them again afterwards ('outside' of the record). pad_can_sleep()
 * says whether it may.
 */
struct bpf_pad_plan *bpf_pad_visit(struct bpf_verifier_env *env,
				   const struct bpf_verifier_state *st, int insn_idx,
				   enum bpf_site_kind kind)
{
	const struct bpf_pad_ent *ent;
	struct bpf_pad_plan *plan;
	int i, class, nr, out, err;
	bool sleeps = false;

	plan = bpf_pad_plan_get(env, insn_idx, kind);
	if (!plan)
		return ERR_PTR(-ENOMEM);
	/* the frame is cancelled before it returns to the stores after its call */
	took_locks_no_slots(env, st, st->frame[st->curframe]->took_locks);
	/* for the log of a rejection, see bpf_pad_log() */
	if (state_is_in_cleanup_pad(st))
		plan->from_cleanup_pad = true;
	else
		plan->from_normal = true;
	if (plan->conflict)
		return plan;
	err = visit_refs(env, plan, st, insn_idx);
	charge_plan(env, plan);
	if (err < 0)
		return ERR_PTR(err);
	plan->conflict = err;
	for (i = 0; !err && i < plan->nr_ents; i++) {
		ent = &plan->ents[i];
		if (ent->ref < 0 || ent->class < BPF_PAD_REF || !call_sleeps(env, &ent->release))
			continue;
		sleeps = true;
		/* an iterator that RCU protects is destroyed first, where the pad cannot sleep */
		if (ent->rcu || !pad_can_sleep(st, true))
			plan->conflict = BPF_CONFLICT_NO_RELEASE;
	}
	for (class = 0; class < BPF_PAD_NR_SECTIONS; class++) {
		nr = frame_sections(st, class);
		out = sleeps ? caller_sections(st, class) : 0;
		if (abs(nr) + 2 * out > BPF_PAD_MAX_SECTIONS)
			plan->conflict = BPF_CONFLICT_TOO_MUCH;
		else if (plan->visited && plan->sections[class] != nr)
			plan->sections_differ |= BIT(class);
		/* no hidden slot tells how many sections of its callers a frame is in */
		if (plan->visited && plan->outside[class] != out && !plan->conflict)
			plan->conflict = BPF_CONFLICT_SECTIONS_DIFFER;
		plan->sections[class] = nr;
		plan->outside[class] = out;
	}
	plan->visited = true;
	return plan;
}

static bool same_release(const struct bpf_pad_ent *a, const struct bpf_pad_ent *b)
{
	return a->class == b->class && a->rcu == b->rcu && a->obj_type == b->obj_type &&
	       !memcmp(&a->release, &b->release, sizeof(a->release));
}

/*
 * Keep the candidates of @ent that the entry of a cleanup pad saves from: R6-R9 and stack slots.
 * None if @err says that there is no location, or if @ent is no pointer, see visit_saves().
 */
static void save_cands(struct bpf_pad_ent *ent, int err)
{
	struct bpf_pad_place *cand = ent->cand[0];
	int i, n = 0;

	for (i = 0; !err && ent->class == BPF_PAD_REF && i < ent->nr_cands[0]; i++)
		if (cand[i].loc == BPF_PLACE_SPILL ||
		    (cand[i].loc == BPF_PLACE_REG && cand[i].at >= BPF_REG_6 &&
		     cand[i].at < BPF_REG_FP))
			cand[n++] = cand[i];
	ent->nr_cands[0] = n;
}

/*
 * Decide what the entry of the cleanup pad after the call at @call_idx saves for the current frame
 * of @st, which the kernel starts to cancel there. A generated pad releases what the frame still
 * holds where it leaves, but at the unwind_exit of the cleanup pad only R0 is live. So the entry
 * copies the pointers that the frame holds in R6-R9 or in a stack slot into SAVE WORDS, hidden
 * words of the frame. With a task in R6:
 *
 *	entry: cancelled = 1		    rest: ax = cancelled
 *	       r0 = r6				  if ax == 0 goto +6
 *	       *(u64 *)(r10 - 16) = r0		  r1 = *(u64 *)(r10 - 16)
 *	       r0 = 0				  if r1 == 0 goto +1
 *	       gotol pad			  call bpf_task_release
 *						  r0 = V; r2 = 0
 *						  cancel_exit
 *						  unwind_exit
 *
 *   - Only a pointer is saved. The address of an object in the stack of a caller is not, because
 *     the cleanup pad can write to its slots, nor the address of a lock that only a register has.
 *     The cleanup pad has to release those itself, unless they have a location where the frame
 *     leaves.
 *   - Word j is for the j-th reference that the frame holds at the call ('saved' of the
 *     reference). A word keeps its pointer when the cleanup pad releases the object: the state
 *     says what is still held.
 *   - A word holds one kind of object in all frames of a function: the type of a pointer says
 *     what releases it, and no register need hold the pointer where the frame leaves.
 *   - If the states at the call do not agree on what the frame holds, the entry saves nothing and
 *     the pass is repeated, see settle_entries().
 *
 * Returns 0, the enum bpf_pad_conflict that says why the entry cannot save, or a negative errno.
 */
static int visit_saves(struct bpf_verifier_env *env, struct bpf_pad_plan *plan,
		       const struct bpf_verifier_state *st, int call_idx)
{
	const struct bpf_func_state *frame = st->frame[st->curframe];
	struct bpf_subprog_info *sub = &env->subprog_info[frame->subprogno];
	int i, j, n, err, nr = st->acquired_refs - frame->entry_refs;
	struct bpf_pad_place cand[BPF_PAD_MAX_CANDS];
	struct bpf_pad_ent new, *ent;
	struct bpf_pad_save *save;

	if (nr > BPF_PAD_MAX_SAVES)
		return BPF_CONFLICT_TOO_MUCH;
	if (plan->saves && plan->nr_ents != nr)
		return BPF_CONFLICT_SAVES_DIFFER;
	if (!plan->ents)
		plan->ents = kzalloc_objs(*plan->ents, BPF_PAD_MAX_ENTS, BPF_VERIFIER_GFP);
	if (!plan->ents)
		return -ENOMEM;
	for (j = 0; j < nr; j++) {
		i = frame->entry_refs + j;
		ent = &plan->ents[j];
		memset(&new, 0, sizeof(new));
		/* what is no pointer has no word, but it has a position */
		if (st->refs[i].type == REF_TYPE_PTR) {
			err = ref_ent(env, &new, st, call_idx + 1, &st->refs[i]);
			if (err < 0)
				return err;
			save_cands(&new, err);
		}
		if (!plan->saves) {
			*ent = new;
			ent->always = true;
		} else if (!ent->nr_cands[0] != !new.nr_cands[0]) {
			return BPF_CONFLICT_SAVES_DIFFER;
		} else if (new.nr_cands[0]) {
			n = common_cands(ent, &new, 0, cand);
			if (!n || !same_release(ent, &new))
				return BPF_CONFLICT_SAVES_DIFFER;
			memcpy(ent->cand[0], cand, n * sizeof(*cand));
			ent->nr_cands[0] = n;
		}
		if (!ent->nr_cands[0])
			continue;
		ent->word = j + 1;
		save = &sub->saves[j];
		if (!save->set)
			*save = (struct bpf_pad_save){ .release = ent->release,
						       .obj_type = ent->obj_type, .set = true };
		if (!ent_is_saved_kind(sub, j, ent))
			return BPF_CONFLICT_SAVES_DIFFER;
	}
	plan->nr_ents = nr;
	plan->saves = true;
	return 0;
}

/*
 * The callee of the call at @call_idx was cancelled, and the current frame of @st continues in the
 * cleanup pad after the call, see enter_cleanup_pad() in verifier.c. Record at the entry
 * (BPF_SITE_CANCEL_ENTRY) what it saves, see visit_saves(), and mark the references of @st that get
 * a save word. A frame that is cancelled already keeps what it has: nothing is recorded for it.
 * Returns the record or an ERR_PTR(). If 'conflict' of the record is set, the state ends here, and
 * bpf_pads_settle() has the pass repeated with an entry that saves nothing, or rejects the program.
 */
struct bpf_pad_plan *bpf_pad_enter(struct bpf_verifier_env *env, struct bpf_verifier_state *st,
				   int call_idx)
{
	struct bpf_func_state *frame = st->frame[st->curframe];
	struct bpf_pad_plan *plan;
	int j, word, err;

	plan = bpf_pad_plan_get(env, call_idx, BPF_SITE_CANCEL_ENTRY);
	if (!plan)
		return ERR_PTR(-ENOMEM);
	plan->visited = true;
	/* the frame is cancelled already, so the entry has to test: collect_pads() checks */
	plan->cancelled_visit |= bpf_frame_is_cancelled(frame);
	if (plan->conflict || bpf_frame_is_cancelled(frame))
		return plan;
	if (env->has_throw && frame->regs[BPF_REG_0].type != SCALAR_VALUE) {
		plan->conflict = BPF_CONFLICT_NO_VALUE;
		return plan;
	}
	if (!plan->no_saves) {
		err = visit_saves(env, plan, st, call_idx);
		charge_plan(env, plan);
		if (err < 0)
			return ERR_PTR(err);
		plan->no_saves = err;
	}
	if (env->insn_aux_data[call_idx + 1].entry_saves_nothing)
		return plan;
	err = plan->conflict = plan->no_saves;
	/* release j of the record is the j-th reference of the frame: nothing sorts this record */
	for (j = 0; !err && j < plan->nr_ents; j++) {
		word = plan->ents[j].word;
		if (!word)
			continue;
		st->refs[frame->entry_refs + j].saved = word;
		frame->saved_mask |= BIT(word - 1);
	}
	return plan;
}

static int class_group(int class)
{
	if (class < BPF_PAD_NR_SECTIONS)
		return class;
	return class < BPF_PAD_REF ? BPF_PAD_GROUP_LOCKS : BPF_PAD_GROUP_REFS;
}

/* Returns how many of refs[@from] to refs[@to - 1] of @st are of @group */
static int count_refs(const struct bpf_verifier_state *st, int from, int to, int group)
{
	int i, n = 0;

	for (i = from; i < to; i++)
		n += class_group(ref_class(&st->refs[i])) == group;
	return n;
}

/* Returns the note of the insn, which is allocated if there is none, or NULL */
static struct bpf_pad_note *pad_note_get(struct bpf_verifier_env *env, int insn_idx)
{
	struct bpf_insn_aux_data *aux = &env->insn_aux_data[insn_idx];

	if (!aux->pad_note) {
		aux->pad_note = kzalloc_obj(*aux->pad_note, BPF_VERIFIER_GFP);
		if (aux->pad_note)
			env->mem += sizeof(*aux->pad_note);
	}
	return aux->pad_note;
}

/* One more note for the insn of @head. NULL if there is no memory. */
static struct bpf_pad_note *chain_note(struct bpf_verifier_env *env, struct bpf_pad_note *head)
{
	struct bpf_pad_note *note = kzalloc_obj(*note, BPF_VERIFIER_GFP);

	if (!note)
		return NULL;
	env->mem += sizeof(*note);
	note->next = head->next;
	head->next = note;
	return note;
}

/*
 * Returns the note of the insn at @insn_idx for what it acquires of @group, or NULL if there is no
 * memory. An insn has one note. With @chain, for the call of a subprog, it has one per group: the
 * subprog can return in a section and with irq flags, and each has slots of its own.
 */
static struct bpf_pad_note *acquire_note_get(struct bpf_verifier_env *env, int insn_idx, int group,
					     bool chain)
{
	struct bpf_pad_note *head = pad_note_get(env, insn_idx), *note;

	if (!head || !chain)
		return head;
	for (note = head; note; note = note->next)
		if (!note->entry && (!note->acquires || class_group(note->ent.class) == group))
			return note;
	return chain_note(env, head);
}

/* Does the insn of @aux acquire something of @group, itself or through its callee? */
static bool insn_acquires(const struct bpf_insn_aux_data *aux, int group)
{
	const struct bpf_pad_note *note;

	for (note = aux->pad_note; note; note = note->next)
		if (note->acquires && !note->entry && class_group(note->ent.class) == group)
			return true;
	return false;
}

/*
 * The current insn changes a resource of @group that a caller of its frame holds, and no store in
 * the caller can follow that. Another frame may hold the same object as well. So no function on the
 * stack gets hidden slots for @group.
 */
void bpf_pad_no_slots(struct bpf_verifier_env *env, enum bpf_pad_group group)
{
	const struct bpf_verifier_state *st = env->cur_state;
	int f;

	for (f = 0; f <= st->curframe; f++)
		env->subprog_info[st->frame[f]->subprogno].no_slots |= BIT(group);
}

/*
 * The current insn releases a reference of a caller, and no call clears a hidden slot for it, see
 * bpf_pad_no_slots(). If the state is in a cleanup pad, record that for the log, see bpf_pad_log().
 */
static void released_of_caller(struct bpf_verifier_env *env, enum bpf_pad_group group)
{
	const struct bpf_verifier_state *st = env->cur_state;
	int f;

	bpf_pad_no_slots(env, group);
	if (!state_is_in_cleanup_pad(st))
		return;
	for (f = 0; f <= st->curframe; f++)
		env->subprog_info[st->frame[f]->subprogno].no_slots_cleanup_pad |= BIT(group);
}

/*
 * The current insn releases refs[@idx], a reference that a caller of its frame holds. Record in
 * 'releases_args' each function, from the callee of that caller down to this frame, that got the
 * pointer in an argument which its call could hand over, see bpf_pad_handed_ref(). Such a function
 * can own the argument from the next pass on, see note_causes(). A function that got the pointer in
 * another way ends the walk.
 */
static void released_arg_of_caller(struct bpf_verifier_env *env, int idx)
{
	const struct bpf_verifier_state *st = env->cur_state;
	const struct bpf_func_state *frame;
	int f, k;

	for (f = st->curframe; f >= 0 && st->frame[f]->entry_refs > idx; f--)
		;
	/* the function is verified separately: no frame of the state holds the reference */
	if (f < 0)
		return;
	for (f++; f <= st->curframe; f++) {
		frame = st->frame[f];
		for (k = 0; k < MAX_BPF_FUNC_REG_ARGS && frame->arg_refs[k] != idx + 1; k++)
			;
		if (k == MAX_BPF_FUNC_REG_ARGS)
			return;
		env->subprog_info[frame->subprogno].releases_args |= BIT(k);
	}
}

/*
 * The current insn leaves a section of @class that a caller of its frame entered. From here on the
 * function is in one section less than it was called in, which no hidden slot can say, so it gets
 * none for the class. Its callers keep theirs: if the frame is cancelled, its pad enters the
 * section again, and if it returns, the call stands for the release, see bpf_pad_note_return().
 */
static void left_of_caller(struct bpf_verifier_env *env, enum bpf_pad_class class)
{
	const struct bpf_verifier_state *st = env->cur_state;

	sub_no_slots(&env->subprog_info[st->frame[st->curframe]->subprogno], st, BIT(class));
}

/*
 * The current insn releases refs[@idx], a lock or irq flags that a caller of its frame acquired. A
 * hidden slot of that caller may hold the address, and the store that clears it is in the caller,
 * after the call. So every frame between the two is marked ('took_locks'), and
 * bpf_pad_note_return() looks at the mark of the frame that returns to the caller. If a marked
 * frame is cancelled instead, the slot is not cleared, see bpf_pad_visit().
 */
static void took_lock_of_caller(struct bpf_verifier_env *env, int idx)
{
	struct bpf_verifier_state *st = env->cur_state;
	int f, j;

	for (f = st->curframe - 1; f > 0 && st->frame[f]->entry_refs > idx; f--)
		;
	/*
	 * The function is verified separately, and no frame of this state holds the lock. The
	 * frames are marked when the call is verified again in the frames of its caller.
	 */
	if (f < 0 || st->frame[f]->entry_refs > idx)
		return;
	for (j = f + 1; j <= st->curframe; j++)
		st->frame[j]->took_locks |= BIT(f);
}

/* Does @reg hold the pointer of @ref at offset 0, as a hidden slot does? See add_ref_cand(). */
bool bpf_pad_reg_is_handle(const struct bpf_reg_state *reg, const struct bpf_reference_state *ref)
{
	struct bpf_pad_place place;
	int nr = 0;

	add_ref_cand(&place, &nr, reg, ref, BPF_PLACE_REG, 0);
	return nr && !place.delta;
}

/*
 * The current insn releases refs[@idx], a pointer that a caller of its frame holds. If the call of
 * that caller had the pointer in an argument register, the call can clear the hidden slot of the
 * caller when the callee returns, as it does for a lock: the callee records the register in
 * 'took_arg', see bpf_pad_note_return().
 *
 * Returns false if the call cannot do that: no frame of this state holds the reference, the state
 * is in a cleanup pad, no argument had the pointer at offset 0, the callee has released another
 * argument, or a callback is in between. Also false until try_more() in verifier.c turns this on
 * ('takes_refs'): these are stores on the normal path, and a hand-over needs none.
 */
static bool took_ref_of_caller(struct bpf_verifier_env *env, int idx)
{
	struct bpf_verifier_state *st = env->cur_state;
	struct bpf_func_state *callee;
	int f, j, k;

	for (f = st->curframe - 1; f > 0 && st->frame[f]->entry_refs > idx; f--)
		;
	if (f < 0 || st->frame[f]->entry_refs > idx || state_is_in_cleanup_pad(st))
		return false;
	callee = st->frame[f + 1];
	for (k = 0; k < MAX_BPF_FUNC_REG_ARGS && callee->arg_refs[k] != idx + 1; k++)
		;
	if (k == MAX_BPF_FUNC_REG_ARGS || (callee->args_off & BIT(k)) || callee->took_arg)
		return false;
	for (j = f + 1; j <= st->curframe; j++)
		if (st->frame[j]->in_callback_fn)
			return false;
	/* try_more() has something to turn on, if a landing pad turns out to need it */
	env->could_take_refs = true;
	if (!env->takes_refs)
		return false;
	callee->took_arg = BPF_REG_1 + k;
	return true;
}

/*
 * Fill @ent with the release of @ref, one of refs[] of @st, through a hidden slot. The slot gets
 * what is in @reg: the pointer that the release takes, plus a constant. @by_type: no insn of the
 * function acquired @ref, so its type alone says what releases it. Returns false if nothing does.
 */
static bool slot_ent(struct bpf_verifier_env *env, struct bpf_pad_ent *ent,
		     const struct bpf_verifier_state *st, const struct bpf_reference_state *ref,
		     const struct bpf_reg_state *reg, bool by_type)
{
	s64 off = reg->var_off.value;
	int err = 0;

	if (!tnum_is_const(reg->var_off))
		return false;
	memset(ent, 0, sizeof(*ent));
	ent->ref = -1;
	ent->class = ref_class(ref);
	ent->nr_cands[0] = 1;
	ent->cand[0][0] = (struct bpf_pad_place){ .loc = BPF_PLACE_SPILL, .null = true };
	if (ent->class == BPF_PAD_RES_LOCK_IRQ)
		ent->cand[1][ent->nr_cands[1]++] = ent->cand[0][0];
	if (ent->class != BPF_PAD_REF) {
		ent->release = release_call(ent->class);
	} else if (reg->type == PTR_TO_STACK) {
		err = obj_ent(env, ent, ref, bpf_stack_slot(st->frame[reg->frameno],
							    -off / BPF_REG_SIZE - 1));
	} else {
		ent->cand[0][0].delta = off;
		err = by_type ? type_release(env, reg, 0, &ent->release) :
				ref_release(env, ref, reg, false, &ent->release);
		err = err ?: ent_imm(env, ent, reg);
		err = err ?: off != (s16)off;
	}
	return !err;
}

/*
 * Record in @note that the insn at @insn_idx, in @sub, acquires @ent while the frame holds @held of
 * the same group, with the pointer in R@src. The stores are code, so all states at the insn have to
 * agree on them, or @sub gets no hidden slots for the group. It gets none for locks either if a
 * frame can hold two of them at once: slots do not record the order of release.
 */
static void note_fill(struct bpf_subprog_info *sub, struct bpf_pad_note *note, int insn_idx,
		      const struct bpf_pad_ent *ent, int src, int held, bool by_callee)
{
	int group = class_group(ent->class);

	if (!note) {
		sub->no_slots |= BIT(group);
		return;
	}
	if (!note->acquires) {
		note->acquires = true;
		note->by_callee = by_callee;
		note->src = src;
		note->ent = *ent;
		note->ent.origin = insn_idx;
	}
	if (note->src != src || note->by_callee != by_callee ||
	    note->ent.class != ent->class || note->ent.rcu != ent->rcu ||
	    memcmp(&note->ent.release, &ent->release, sizeof(ent->release)) ||
	    note->ent.obj_type != ent->obj_type ||
	    note->ent.cand[0][0].delta != ent->cand[0][0].delta ||
	    held >= BPF_PAD_MAX_ENTS || (held && group == BPF_PAD_GROUP_LOCKS))
		sub->no_slots |= BIT(group) | BIT(class_group(note->ent.class));
	else
		note->held = max_t(int, note->held, held);
}

static void note_acquire(struct bpf_verifier_env *env, struct bpf_subprog_info *sub, int insn_idx,
			 const struct bpf_pad_ent *ent, int src, int held, bool chain, bool by_callee)
{
	note_fill(sub, acquire_note_get(env, insn_idx, class_group(ent->class), chain), insn_idx,
		  ent, src, held, by_callee);
}

/*
 * The call that created the current frame of @st hands refs[@idx] over in R@regno, see
 * hand_over_refs() in verifier.c. No insn of the function acquires that reference. If the function
 * has hidden slots for references, its first insns fill a slot from the register, and its pads
 * release the pointer by its type. The store runs however the function is entered, so every call
 * has to hand the argument over, or the function gets no such slots, see enter_empty_handed() in
 * verifier.c.
 */
void bpf_pad_note_entry(struct bpf_verifier_env *env, const struct bpf_verifier_state *st,
			int regno, int idx)
{
	const struct bpf_func_state *callee = st->frame[st->curframe];
	struct bpf_subprog_info *sub = &env->subprog_info[callee->subprogno];
	const struct bpf_reg_state *reg = &st->frame[st->curframe - 1]->regs[regno];
	struct bpf_pad_note *head = pad_note_get(env, sub->start), *note;
	struct bpf_pad_place place;
	struct bpf_pad_ent ent;
	int nr = 0;

	for (note = head; note && !(note->entry && note->src == regno); note = note->next)
		;
	if (head && !note) {
		note = chain_note(env, head);
		if (note) {
			note->entry = true;
			note->src = regno;
		}
	}
	/* not another socket with the id of the reference, see add_ref_cand() */
	add_ref_cand(&place, &nr, reg, &st->refs[idx], BPF_PLACE_REG, regno);
	if (!nr || !slot_ent(env, &ent, st, &st->refs[idx], reg, true) ||
	    !can_release_under_lock(env, st, callee, &ent))
		sub->no_slots |= BIT(BPF_PAD_GROUP_REFS);
	else
		note_fill(sub, note, sub->start, &ent, regno, 0, false);
}

/*
 * The current insn acquired the youngest of refs[]. Record it for the hidden slots. @reg holds the
 * pointer that the release takes: R0, or the argument with the address of the lock or of the object
 * in the stack. The function gets no slots for the group if the argument is in the stack, if the
 * reference was made from another one, which has to be released after it, or if the insn calls
 * bpf_map_lookup_elem(), which acquires only if the map has sockets.
 */
void bpf_pad_note_acquire(struct bpf_verifier_env *env, const struct bpf_reg_state *reg)
{
	const struct bpf_insn *insn = &env->prog->insnsi[env->insn_idx];
	const struct bpf_verifier_state *st = env->cur_state;
	const struct bpf_func_state *frame = st->frame[st->curframe];
	const struct bpf_reference_state *ref = &st->refs[st->acquired_refs - 1];
	struct bpf_subprog_info *sub = &env->subprog_info[frame->subprogno];
	int group = class_group(ref_class(ref));
	struct bpf_pad_ent ent;

	if (reg < &frame->regs[BPF_REG_0] || reg > &frame->regs[BPF_REG_5] ||
	    (ref->type == REF_TYPE_PTR && ref->parent_id) ||
	    (bpf_helper_call(insn) && insn->imm == BPF_FUNC_map_lookup_elem) ||
	    !slot_ent(env, &ent, st, ref, reg, false) ||
	    !can_release_under_lock(env, st, frame, &ent))
		sub->no_slots |= BIT(group);
	else
		note_acquire(env, sub, env->insn_idx, &ent, reg - frame->regs,
			     count_refs(st, frame->entry_refs, st->acquired_refs - 1, group),
			     false, false);
}

/* If @ref is an object in the stack: its first slot, with its address in *@addr. Else NULL. */
static const struct bpf_stack_state *find_obj(const struct bpf_verifier_state *st,
					      const struct bpf_reference_state *ref,
					      struct bpf_reg_state *addr)
{
	int f, i;

	for (f = st->curframe; f >= 0 && !(ref->type & REF_TYPE_LOCK_MASK); f--) {
		for (i = 0; i < bpf_stack_nr_slots(st->frame[f]); i++) {
			if (!slot_is_obj(st->frame[f], i, ref))
				continue;
			*addr = st->frame[f]->regs[BPF_REG_FP];
			addr->var_off = tnum_const(-(i + 1) * BPF_REG_SIZE);
			return bpf_stack_slot(st->frame[f], i);
		}
	}
	return NULL;
}

/* Record that the current insn releases a resource of @group whose pointer is R@reg - @delta */
static void note_release(struct bpf_verifier_env *env, struct bpf_subprog_info *sub, int group,
			 int reg, int delta)
{
	struct bpf_pad_note *note = pad_note_get(env, env->insn_idx);

	if (!note) {
		sub->no_slots |= BIT(group);
		return;
	}
	if (!note->releases) {
		note->releases = true;
		note->group = group;
		note->reg = reg;
		note->delta = delta;
	}
	/* the search for the slot is code: it would run for the reference of a caller too */
	if (note->group != group || note->reg != reg || note->delta != delta || note->for_caller)
		sub->no_slots |= BIT(group) | BIT(note->group);
}

/*
 * The current insn releases refs[@idx] of the current state. Record for the hidden slots which of
 * R1-R5 holds the pointer, so that the insns before the call can find the slot at run time. Only a
 * register that the insn reads counts: a dead one can hold anything in a state that was pruned.
 *
 * A resource of a caller is in no slot of this frame. The call of that caller clears the slot, see
 * took_lock_of_caller() and took_ref_of_caller(), or no function on the stack gets slots for the
 * group. That includes a function that is verified separately, see call_func_on_its_own() in
 * verifier.c: what it releases for its caller belongs to no frame.
 */
void bpf_pad_note_release(struct bpf_verifier_env *env, int idx)
{
	const struct bpf_verifier_state *st = env->cur_state;
	const struct bpf_func_state *frame = st->frame[st->curframe];
	const struct bpf_reference_state *ref = &st->refs[idx];
	struct bpf_subprog_info *sub = &env->subprog_info[frame->subprogno];
	int r, nr = 0, group = class_group(ref_class(ref));
	const struct bpf_stack_state *obj;
	struct bpf_pad_place place = {};
	struct bpf_pad_note *note;
	struct bpf_reg_state addr;

	if (env->pad_releases)
		return;
	if (idx < frame->entry_refs && group == BPF_PAD_GROUP_LOCKS) {
		took_lock_of_caller(env, idx);
		return;
	}
	if (idx < frame->entry_refs) {
		if (took_ref_of_caller(env, idx)) {
			/* no slot of this frame is cleared: it may hold the same object itself */
			note = pad_note_get(env, env->insn_idx);
			if (!note || note->releases)
				sub->no_slots |= BIT(group);
			if (note)
				note->for_caller = true;
		} else {
			released_of_caller(env, group);
		}
		released_arg_of_caller(env, idx);
		return;
	}
	obj = find_obj(st, ref, &addr);
	/* irq flags that a lock saved are the second word of its slot */
	if (ref->type == REF_TYPE_IRQ && obj && obj->spilled_ptr.irq.kfunc_class == IRQ_LOCK_KFUNC)
		return;
	for (r = BPF_REG_1; r <= BPF_REG_5 && !nr; r++)
		if (env->insn_aux_data[env->insn_idx].live_regs_before & BIT(r))
			add_cand(&place, &nr, &frame->regs[r], ref, obj ? &addr : NULL,
				 BPF_PLACE_REG, r);
	if (!nr || place.delta != (s16)place.delta)
		sub->no_slots |= BIT(group);
	else
		note_release(env, sub, group, place.at, place.delta);
}

/* The current insn enters a section of @class, or leaves one. It has not changed the state yet. */
void bpf_pad_note_section(struct bpf_verifier_env *env, enum bpf_pad_class class, bool enter)
{
	const struct bpf_verifier_state *st = env->cur_state;
	struct bpf_subprog_info *sub = &env->subprog_info[st->frame[st->curframe]->subprogno];
	struct bpf_pad_ent ent = {
		.ref = -1,
		.class = class,
		.release = release_call(class),
		.nr_cands[0] = 1,
		.cand[0][0] = { .loc = BPF_PLACE_SPILL, .null = true },
	};

	if (enter)
		note_acquire(env, sub, env->insn_idx, &ent, 0, max(frame_sections(st, class), 0),
			     false, false);
	else if (frame_sections(st, class) > 0)
		note_release(env, sub, class, 0, 0);
	else
		left_of_caller(env, class);
}

/*
 * Record in @callee what R1-R5 of @caller hold at the call, as far as bpf_pad_note_return() needs
 * it: a pointer to the stack at a constant offset can be the address of irq flags that the callee
 * saves for its caller. The verifier compares this before it merges two states of the callee: the
 * callee stops reading an argument long before it returns, and a state that had something else in
 * the register must not stand for one that had the address. @caller is NULL for a function that is
 * verified separately.
 */
void bpf_pad_note_args(struct bpf_func_state *callee, const struct bpf_func_state *caller)
{
	const struct bpf_reg_state *reg;
	struct bpf_pad_arg *arg;
	int i;

	memset(callee->call_args, 0, sizeof(callee->call_args));
	for (i = 0; caller && i < MAX_BPF_FUNC_REG_ARGS; i++) {
		reg = &caller->regs[BPF_REG_1 + i];
		arg = &callee->call_args[i];
		if (reg->type != PTR_TO_STACK || !tnum_is_const(reg->var_off) ||
		    (s64)reg->var_off.value != (s16)reg->var_off.value)
			continue;
		arg->stack = true;
		arg->frame = reg->frameno;
		arg->off = reg->var_off.value;
	}
}

/*
 * A call of @subprog from @caller, a frame of @st, has a pointer in R@regno. Returns the index in
 * refs[] of the reference that the call can hand over with it, see the comment at the top of this
 * file, or -1. A call does not hand over:
 *   - a pointer that the callee does not read, or that can be NULL
 *   - an object in the stack, a reference that was made from another one, or one that another
 *     one was made from: these are released in the order of refs[]
 *   - a reference that has a save word, or any reference of a state that is in a cleanup pad
 *   - anything to a recursive @subprog: check_recursion_guard() in verifier.c takes a frame that
 *     holds something at the first insn for one that got there by a jump
 */
int bpf_pad_handed_ref(struct bpf_verifier_env *env, const struct bpf_verifier_state *st,
		       const struct bpf_func_state *caller, int subprog, int regno)
{
	const struct bpf_subprog_info *sub = &env->subprog_info[subprog];
	const struct bpf_reg_state *reg = &caller->regs[regno];
	u32 i, idx, end = st->acquired_refs;
	struct bpf_reg_state addr;

	if (!(env->insn_aux_data[sub->start].live_regs_before & BIT(regno)) || sub->recursive ||
	    state_is_in_cleanup_pad(st) || !reg->id || reg->type == SCALAR_VALUE ||
	    type_may_be_null(reg->type))
		return -1;
	/* @caller cannot hand over what a frame below it acquired */
	if (caller->frameno < st->curframe)
		end = st->frame[caller->frameno + 1]->entry_refs;
	for (idx = caller->entry_refs; idx < end; idx++)
		if (st->refs[idx].type == REF_TYPE_PTR && st->refs[idx].id == reg->id)
			break;
	if (idx >= end || st->refs[idx].parent_id || st->refs[idx].saved ||
	    find_obj(st, &st->refs[idx], &addr))
		return -1;
	for (i = 0; i < st->acquired_refs; i++)
		if (ref_is_child(st, i, idx))
			return -1;
	return idx;
}

/* What is known about the lower half of R0 at a return: BPF_RET_ZERO, NONZERO or UNKNOWN */
static u8 ret_class(const struct bpf_reg_state *r0)
{
	if (r0->type != SCALAR_VALUE)
		return BPF_RET_UNKNOWN;
	if (tnum_subreg_is_const(r0->var_off) && !tnum_subreg(r0->var_off).value)
		return BPF_RET_ZERO;
	if (reg_u32_min(r0) > 0 || reg_s32_max(r0) < 0 || reg_s32_min(r0) > 0)
		return BPF_RET_NONZERO;
	return BPF_RET_UNKNOWN;
}

/* The release of a section of @class through a hidden slot, without the offset of the slot */
static void section_ent(struct bpf_pad_ent *ent, enum bpf_pad_class class)
{
	*ent = (struct bpf_pad_ent){
		.ref = -1,
		.class = class,
		.release = release_call(class),
		.nr_cands[0] = 1,
		.cand[0][0] = { .loc = BPF_PLACE_SPILL, .null = true },
	};
}

/*
 * The frame @callee of @st returns with the irq flags @ref, which it saved for its caller. Returns
 * the argument register that had their address at the call, with what it had beyond the address in
 * *@delta, or -1. An argument that had the address itself is preferred to one that pointed
 * elsewhere into the same frame, like the address of a guard that contains the flags. Every state
 * that this one stands for had the same in that register, see bpf_pad_note_args().
 */
static int irq_arg(const struct bpf_verifier_state *st, const struct bpf_func_state *callee,
		   const struct bpf_reference_state *ref, int *delta)
{
	const struct bpf_stack_state *obj;
	const struct bpf_pad_arg *arg;
	struct bpf_reg_state addr;
	int k, pass;

	if (ref->type != REF_TYPE_IRQ)
		return -1;
	obj = find_obj(st, ref, &addr);
	if (!obj || obj->spilled_ptr.irq.kfunc_class != IRQ_NATIVE_KFUNC ||
	    addr.frameno >= callee->frameno)
		return -1;
	for (pass = 0; pass < 2; pass++) {
		for (k = 0; k < MAX_BPF_FUNC_REG_ARGS; k++) {
			arg = &callee->call_args[k];
			if (!arg->stack || arg->frame != addr.frameno)
				continue;
			*delta = arg->off - (int)addr.var_off.value;
			if (*delta != (s16)*delta || (!pass && *delta))
				continue;
			return BPF_REG_1 + k;
		}
	}
	return -1;
}

/*
 * The current frame of @st returns to the call at @call_idx in @caller with what it acquired and
 * did not release. @plain: it returns with exit and is no callback. For the hidden slots of the
 * caller the call stands for what the subprog does, like the call of a kfunc. The stores are in the
 * caller, after the call, where only a normal return gets. Here lock(l, &flags) returns 0 with irq
 * flags saved and preemption disabled, or -EBUSY:
 *
 *	*(u64 *)(r10 - 32) = r2		r2 is &flags: the pending word
 *	call lock
 *	if w0 != 0 goto +1
 *	*(u64 *)(r10 - 16) = 1		the slot of the section
 *	if w0 != 0 goto +2
 *	r1 = *(u64 *)(r10 - 32)
 *	*(u64 *)(r10 - 24) = r1		the slot of the irq flags
 *
 * A slot is filled if the subprog returns with one pointer in R0, in one section more, or with irq
 * flags that it saved where an argument of the call points, see irq_arg(). A slot is cleared if the
 * subprog has left a section of the frame, or has released the lock or the irq flags of the frame,
 * or a pointer of the frame that an argument register of the call had, see took_ref_of_caller(). An
 * argument register is dead after the call, so what it had waits over the call in a hidden word of
 * the function, the PENDING WORD.
 *
 * A subprog that returns with something, or releases a pointer, on some returns only has to tell by
 * R0: its lower half is 0 on all returns of one kind and not 0 on all others. Each return is
 * recorded here, and subprog_take_slots() decides when all are known. What a call cannot stand for
 * costs the function its slots for the group: two pointers, an iterator, a lock, or a lock or a
 * section that is released on some returns only.
 */
void bpf_pad_note_return(struct bpf_verifier_env *env, const struct bpf_verifier_state *st,
			 const struct bpf_func_state *caller, int call_idx, bool plain)
{
	const struct bpf_func_state *callee = st->frame[st->curframe];
	const struct bpf_reference_state *ref = &st->refs[callee->entry_refs], *lock = NULL, *ptr = NULL;
	struct bpf_subprog_info *sub = &env->subprog_info[caller->subprogno];
	struct bpf_insn_aux_data *aux = &env->insn_aux_data[call_idx];
	const struct bpf_reg_state *r0 = &callee->regs[BPF_REG_0];
	int i, d, before, delta, arg, nr = st->acquired_refs - callee->entry_refs, in_r0 = 0;
	int nr_locks = 0, nr_refs = 0;
	u8 brings = 0, takes = 0, keeps = 0, cls;
	struct bpf_pad_note *head;
	struct bpf_pad_place place;
	struct bpf_pad_ent ent;

	head = plain ? pad_note_get(env, call_idx) : NULL;
	/*
	 * No store follows this return: the frame is a callback, which returns to its helper, it
	 * left with unwind_exit, or there is no memory for the note. The caller gets no slots for
	 * what the frame returns with, nor for a lock that the frame has released for it.
	 */
	if (!head) {
		for (i = 0; i < BPF_PAD_NR_SECTIONS; i++)
			if (frame_sections(st, i))
				sub_no_slots(sub, st, BIT(i));
		for (i = 0; i < nr; i++)
			sub_no_slots(sub, st, BIT(class_group(ref_class(&ref[i]))));
		took_locks_no_slots(env, st, callee->took_locks & BIT(caller->frameno));
		/* the same for a reference that the frame has released for the caller */
		if (callee->took_arg)
			sub_no_slots(sub, st, BIT(BPF_PAD_GROUP_REFS));
		goto out;
	}
	for (i = 0; i < nr; i++) {
		if (class_group(ref_class(&ref[i])) == BPF_PAD_GROUP_LOCKS) {
			lock = &ref[i];
			nr_locks++;
		} else {
			ptr = &ref[i];
			nr_refs++;
		}
	}

	for (i = 0; i < BPF_PAD_NR_SECTIONS; i++) {
		/* the change of the number of sections, and how many the caller had entered */
		d = frame_sections(st, i);
		before = i == BPF_PAD_RCU ? callee->call_rcu_locks - caller->call_rcu_locks :
					    callee->call_preempt_locks - caller->call_preempt_locks;
		if (d == -1 && before > 0) {
			takes |= BIT(i);
			continue;
		}
		keeps |= BIT(i);
		if (d == 1) {
			brings |= BIT(i);
			section_ent(&ent, i);
			note_acquire(env, sub, call_idx, &ent, 0, max(before, 0), true, true);
		} else if (d) {
			sub_no_slots(sub, st, BIT(i));
		}
	}

	arg = nr_locks == 1 ? irq_arg(st, callee, lock, &delta) : -1;
	if (arg >= 0) {
		brings |= BIT(BPF_PAD_GROUP_LOCKS);
		section_ent(&ent, BPF_PAD_IRQ);
		ent.cand[0][0].delta = delta;
		note_acquire(env, sub, call_idx, &ent, arg,
			     count_refs(st, caller->entry_refs, callee->entry_refs,
					BPF_PAD_GROUP_LOCKS), true, true);
	} else if (nr_locks) {
		sub_no_slots(sub, st, BIT(BPF_PAD_GROUP_LOCKS));
	}
	if (callee->took_locks & BIT(caller->frameno))
		takes |= BIT(BPF_PAD_GROUP_LOCKS);
	else
		keeps |= BIT(BPF_PAD_GROUP_LOCKS);
	if (callee->took_arg) {
		takes |= BIT(BPF_PAD_GROUP_REFS);
		/* one register goes to the pending word */
		if (head->take_arg && head->take_arg != callee->took_arg)
			sub->no_slots |= BIT(BPF_PAD_GROUP_REFS);
		head->take_arg = callee->took_arg;
	} else {
		keeps |= BIT(BPF_PAD_GROUP_REFS);
	}

	if (nr_refs == 1 && ptr->type == REF_TYPE_PTR && !ptr->parent_id)
		add_ref_cand(&place, &in_r0, r0, ptr, BPF_PLACE_REG, BPF_REG_0);
	if (in_r0 && slot_ent(env, &ent, st, ptr, r0, true) &&
	    can_release_under_lock(env, st, caller, &ent)) {
		note_acquire(env, sub, call_idx, &ent, BPF_REG_0,
			     count_refs(st, caller->entry_refs, callee->entry_refs,
					BPF_PAD_GROUP_REFS), true, false);
	} else {
		if (nr_refs)
			sub->no_slots |= BIT(BPF_PAD_GROUP_REFS);
		aux->call_brings_nothing |= !reg_is_null(r0);
	}

	cls = ret_class(r0);
	for (i = 0; i < BPF_PAD_NR_GROUPS; i++) {
		if (brings & BIT(i))
			head->hold_r0[i] |= cls;
		else
			head->nohold_r0[i] |= cls;
	}
	/* two bits: one that is not known is both */
	if (cls == BPF_RET_UNKNOWN)
		cls = BPF_RET_ZERO | BPF_RET_NONZERO;
	if (takes & BIT(BPF_PAD_GROUP_REFS))
		head->take_r0 |= cls;
	else
		head->keep_r0 |= cls;
	head->takes |= takes;
	head->keeps |= keeps;
out:
	if (aux->call_brings_nothing && insn_acquires(aux, BPF_PAD_GROUP_REFS))
		sub->no_slots |= BIT(BPF_PAD_GROUP_REFS);
}

/* Does the pad test the location of @ent for 0 before the release? */
static bool ent_is_tested(const struct bpf_pad_ent *ent)
{
	return !ent->always || ent->cand[0][0].maybe_null;
}

/*
 * Emit the insns that load into R@reg the pointer that is at @place. With @test the second insn is
 * a jump that is taken if the location has 0, and the caller sets its offset. The test comes before
 * the constant offset of the location is subtracted. Returns the number of insns.
 */
static int load_handle(struct bpf_verifier_env *env, struct bpf_insn *buf,
		       struct bpf_insn_aux_data *aux, int reg, const struct bpf_pad_place *place,
		       bool test)
{
	const struct bpf_map *map;
	u64 addr = 0;
	int n = 0;

	switch (place->loc) {
	case BPF_PLACE_REG:
		buf[n++] = BPF_MOV64_REG(reg, place->at);
		break;
	case BPF_PLACE_SPILL:
		buf[n++] = BPF_LDX_MEM(BPF_DW, reg, BPF_REG_FP, place->at);
		break;
	case BPF_PLACE_MAP_VALUE:
		/* what check_and_resolve_insns() makes of such an insn */
		map = env->used_maps[place->at];
		map->ops->map_direct_value_addr(map, &addr, -place->delta);
		addr -= place->delta;
		aux[n].map_index = place->at;
		aux[n].map_off = -place->delta;
		buf[n++] = BPF_RAW_INSN(BPF_LD | BPF_DW | BPF_IMM, reg, BPF_PSEUDO_MAP_VALUE, 0,
					(u32)addr);
		buf[n++] = BPF_RAW_INSN(0, 0, 0, 0, addr >> 32);
		return n;
	case BPF_PLACE_IMM:
		buf[n++] = BPF_MOV64_IMM(reg, place->delta);
		return n;
	}
	if (test)
		buf[n++] = BPF_JMP_IMM(BPF_JEQ, reg, 0, 0);
	if (place->delta)
		buf[n++] = BPF_ALU64_IMM(BPF_ADD, reg, -place->delta);
	return n;
}

/*
 * The order of the releases in a pad. Few functions may be called under a lock, and a release may
 * sleep. So locks and irq flags go first, then the pad leaves the sections, and pointers and
 * objects go last. An iterator that RCU protects goes before all of them, under the locks of the
 * frame: a section or irq flags may be all that protects it, see in_rcu_cs().
 */
enum pad_turn {
	/* the sections of the callers that the frame left are entered after all three */
	PAD_TURN_RCU_ITERS,
	PAD_TURN_LOCKS,
	PAD_TURN_POINTERS,
};

static enum pad_turn release_turn(const struct bpf_pad_ent *ent)
{
	if (ent->rcu)
		return PAD_TURN_RCU_ITERS;
	return ent->class < BPF_PAD_REF ? PAD_TURN_LOCKS : PAD_TURN_POINTERS;
}

/*
 * Returns how many sections of @class the pad of @plan leaves before it releases pointers: those
 * that the frame entered, and those of its callers if a release may sleep
 */
static int pad_leaves(const struct bpf_pad_plan *plan, enum bpf_pad_class class)
{
	return max(plan->sections[class], 0) + plan->outside[class];
}

/*
 * Returns how many sections of @class the pad of @plan enters after the pointers: those of its
 * callers that the frame left, and those that the pad left for a release that may sleep
 */
static int pad_enters(const struct bpf_pad_plan *plan, enum bpf_pad_class class)
{
	return max(-plan->sections[class], 0) + plan->outside[class];
}

/* Emit the releases of @plan whose turn it is, the last one first. Returns the number of insns. */
static int release_ents(struct bpf_verifier_env *env, const struct bpf_pad_plan *plan,
			enum pad_turn turn, struct bpf_insn *buf, struct bpf_insn_aux_data *aux)
{
	const struct bpf_pad_ent *ent;
	int i, arg, first, n = 0;

	for (i = plan->nr_ents - 1; i >= 0; i--) {
		ent = &plan->ents[i];
		if (release_turn(ent) != turn)
			continue;
		first = n;
		for (arg = 0; arg < BPF_PAD_MAX_ARGS && ent->nr_cands[arg]; arg++)
			n += load_handle(env, &buf[n], &aux[n], BPF_REG_1 + arg, &ent->cand[arg][0],
					 !arg && ent_is_tested(ent));
		if (is_obj_drop(&ent->release))
			aux[n].kptr_struct_meta = btf_find_struct_meta(env->prog->aux->btf,
								       ent->obj_type);
		buf[n++] = ent->release;
		if (ent_is_tested(ent))
			buf[first + 1].off = n - first - 2;
	}
	return n;
}

/*
 * The kernel called @subprog, and its pads end the invocation with exit: the main program, whose
 * unwind_exit is exit to the JITs as well, see bpf_prog_can_unwind(), and an async callback that
 * cannot leave unwound, see unwind_exit_insn(). They tell a struct_ops that wants to know, see
 * bpf_prog_report_cancelled().
 * An async callback that can leave unwound has callers in the program, or is expected to. It has
 * one pad for all its frames, which ends in cancel_exit, or in unwind_exit for what the program
 * unwinds, and cannot tell who called. Such a pad tells nobody.
 * A pad that ends the invocation tells whatever its site is: also the pad of a call without
 * unwind_goto to which unwind_exit of a callee came back, which is an unwind of the program's own.
 * That tells about more than the kernel has stopped, and it misses nothing that the kernel has: such
 * a pad of the main program calls the exception callback, which the kernel can unwind in turn, and
 * the pads of that callback tell nobody.
 * The exception callback is called by a pad of the main program, which has told already.
 */
static bool pad_reports(const struct bpf_verifier_env *env, int subprog)
{
	const struct bpf_struct_ops *st_ops = env->prog->aux->st_ops;
	const struct bpf_subprog_info *sub = &env->subprog_info[subprog];

	if (!st_ops || !st_ops->cancelled || sub->is_exception_cb)
		return false;
	return !subprog || (sub->is_async_cb && !sub->bail_unwinds);
}

/*
 * Does the pad of a site of @kind in @subprog pass R2 on with R0, see bpf_pad_passes_on()? Only in
 * a subprog that returns two registers. Its other pads leave with 0 in R2.
 */
bool bpf_pad_passes_r2(struct bpf_verifier_env *env, int subprog, enum bpf_site_kind kind)
{
	return bpf_pad_passes_on(env, subprog, kind) && bpf_ret_reg_pair(env, subprog);
}

/* Does the pad of @plan keep the value in the value word, because its calls clobber R0? */
static bool plan_saves_value(struct bpf_verifier_env *env, const struct bpf_pad_plan *plan,
			     int subprog)
{
	return (bpf_site_has_value(env, subprog, plan->kind) ||
		bpf_pad_passes_on(env, subprog, plan->kind)) &&
	       (plan->nr_ents || plan->sections[BPF_PAD_RCU] || plan->sections[BPF_PAD_PREEMPT] ||
		pad_reports(env, subprog));
}


/*
 * Emit the insns of the pad of @plan, a site in @subprog, except the last one, which leaves the
 * frame. The main pass does not see these insns, so the aux data that later passes look up for them
 * goes to @aux, one element per insn. Returns the number of insns, at most BPF_PAD_MAX_INSNS.
 */
int bpf_pad_insns(struct bpf_verifier_env *env, const struct bpf_pad_plan *plan, int subprog,
		  struct bpf_insn *buf, struct bpf_insn_aux_data *aux)
{
	struct bpf_insn ld_aux[2] = { BPF_LD_IMM64(BPF_REG_1, (long)env->prog->aux) };
	int value_off = env->subprog_info[subprog].value_off;
	int src = bpf_site_value_reg(plan->kind), dst = BPF_REG_0;
	bool passes_on = bpf_pad_passes_on(env, subprog, plan->kind);
	bool pair = bpf_pad_passes_r2(env, subprog, plan->kind);
	int class, i, n = 0;

	/* the main program hands the value to the exception callback */
	if (!subprog && env->exception_callback_subprog)
		dst = BPF_REG_1;
	if (plan_saves_value(env, plan, subprog)) {
		buf[n++] = BPF_STX_MEM(BPF_DW, BPF_REG_FP, src, value_off);
		if (pair)
			buf[n++] = BPF_STX_MEM(BPF_DW, BPF_REG_FP, BPF_REG_2,
					       value_off + BPF_REG_SIZE);
	}
	n += release_ents(env, plan, PAD_TURN_RCU_ITERS, &buf[n], &aux[n]);
	n += release_ents(env, plan, PAD_TURN_LOCKS, &buf[n], &aux[n]);
	for (class = 0; class < BPF_PAD_NR_SECTIONS; class++)
		for (i = 0; i < pad_leaves(plan, class); i++)
			buf[n++] = release_call(class);
	n += release_ents(env, plan, PAD_TURN_POINTERS, &buf[n], &aux[n]);
	/* the sections of the callers: last, a release of a pointer may sleep */
	for (class = 0; class < BPF_PAD_NR_SECTIONS; class++)
		for (i = 0; i < pad_enters(plan, class); i++)
			buf[n++] = enter_call(class);
	if (pad_reports(env, subprog)) {
		buf[n++] = ld_aux[0];
		buf[n++] = ld_aux[1];
		buf[n++] = BPF_EMIT_KERNEL_CALL(bpf_prog_report_cancelled);
	}
	if (bpf_site_is_cancelled(plan->kind) && env->has_throw) {
		/* the value of the first cancellation, which the entry of the cleanup pad stored */
		buf[n++] = BPF_LDX_MEM(BPF_DW, dst, BPF_REG_FP, value_off);
	} else if (plan_saves_value(env, plan, subprog)) {
		buf[n++] = BPF_LDX_MEM(BPF_DW, dst, BPF_REG_FP, value_off);
		if (pair)
			buf[n++] = BPF_LDX_MEM(BPF_DW, BPF_REG_2, BPF_REG_FP,
					       value_off + BPF_REG_SIZE);
	} else if (passes_on) {
		/* no call: R0 and R2 are what unwind_exit left */
	} else if (!bpf_site_has_value(env, subprog, plan->kind)) {
		buf[n++] = BPF_MOV64_IMM(dst, bpf_cancelled_retval(env));
	} else if (src != dst) {
		buf[n++] = BPF_MOV64_REG(dst, src);
	}
	/*
	 * R2 is 0 at every cancel_exit, so that the code after a cancel_goto reads nothing of the
	 * cancelled frame. Every other pad of a subprog that returns two registers also clears R2,
	 * unless it passes R2 on.
	 */
	if (bpf_pad_cancel_exits(env, subprog, plan->kind) ||
	    (!pair && bpf_ret_reg_pair(env, subprog)))
		buf[n++] = BPF_MOV64_IMM(BPF_REG_2, 0);
	return n;
}

/* Is the release of @ent the first call of the pad of @plan? See bpf_pad_insns(). */
static bool released_first(const struct bpf_pad_plan *plan, const struct bpf_pad_ent *ent)
{
	const struct bpf_pad_ent *other;
	int i;

	for (i = 0; i < plan->nr_ents; i++) {
		other = &plan->ents[i];
		if (release_turn(other) < release_turn(ent) ||
		    (release_turn(other) == release_turn(ent) && other > ent))
			return false;
	}
	/* the pad leaves sections before it releases pointers, and enters sections after them */
	return release_turn(ent) != PAD_TURN_POINTERS ||
	       (!pad_leaves(plan, BPF_PAD_RCU) && !pad_leaves(plan, BPF_PAD_PREEMPT));
}

/*
 * Decide how the pad of @plan tells whether @ent is held, see the comment at the top of this file,
 * and put the candidate that the pad uses first. Returns 0 or why the pad cannot be generated.
 */
static int settle_ent(struct bpf_verifier_env *env, const struct bpf_pad_plan *plan,
		      struct bpf_pad_ent *ent)
{
	struct bpf_pad_place *cand = ent->cand[0];
	int i;

	for (i = 0; i < ent->nr_cands[0] && !ent->always && !cand[i].null; i++)
		;
	if (i == ent->nr_cands[0])
		return BPF_CONFLICT_NOT_ALWAYS_HELD;
	swap(cand[0], cand[i]);
	if (place_is_caller_saved(&cand[0]) && !released_first(plan, ent))
		return BPF_CONFLICT_CALLER_SAVED;
	/* R1 is loaded first */
	if (ent->nr_cands[1] && place_is_caller_saved(&ent->cand[1][0]))
		return BPF_CONFLICT_CALLER_SAVED;
	return get_release(env, &ent->release);
}

/* All states have reached the site of @plan. Returns 0 or why its pad cannot be generated. */
static int settle_plan(struct bpf_verifier_env *env, struct bpf_pad_plan *plan)
{
	struct bpf_insn release;
	int i, class, err = plan->conflict;

	if (!err && plan->sections_differ)
		err = BPF_CONFLICT_SECTIONS_DIFFER;
	err = err ?: plan->no_place;
	err = err ?: plan->no_irq_place;
	for (i = 0; !err && i < plan->nr_ents; i++)
		err = settle_ent(env, plan, &plan->ents[i]);
	/*
	 * A pointer that had no location is released through its hidden slot. In a state that had
	 * such a pointer the pad could not sleep, so no release of the pad may sleep.
	 */
	for (i = 0; !err && plan->no_place_atomic && i < plan->nr_ents; i++)
		if (plan->ents[i].class >= BPF_PAD_REF && call_sleeps(env, &plan->ents[i].release))
			err = BPF_CONFLICT_NO_RELEASE;
	for (class = 0; !err && class < BPF_PAD_NR_SECTIONS; class++) {
		release = release_call(class);
		if (pad_leaves(plan, class))
			err = get_release(env, &release);
		release = enter_call(class);
		if (!err && pad_enters(plan, class))
			err = get_release(env, &release);
	}
	return err;
}

/*
 * Is the pad the only way to continue at the site of @plan? It is not at an access to arena, which
 * can be skipped when it faults, nor at a may_goto of the program, which can jump where the program
 * says. That is what they do in a function whose frames cannot be cancelled, which is marked
 * 'stuck': for example the callback of a helper that has no unwind label. A call has another way
 * too if its callees were cancelled at such insns only.
 */
bool bpf_pad_must_unwind(struct bpf_verifier_env *env, const struct bpf_pad_plan *plan)
{
	const struct bpf_subprog_info *sub;
	int s;

	/*
	 * The frame was cancelled already when it got to the site. The answer is that of the call
	 * at which the cancellation entered the cleanup pad, BPF_SITE_CANCEL_ENTRY.
	 */
	if (bpf_site_is_cancelled(plan->kind))
		return false;
	if (!bpf_site_is_call(plan->kind))
		return plan->kind != BPF_SITE_FAULT && plan->kind != BPF_SITE_MAY_GOTO;
	/* the callees came back cancelled or with unwind_exit, by the kind of the site */
	bpf_pad_for_each_callee(plan, s) {
		sub = &env->subprog_info[s];
		if (bpf_site_is_cancel(plan->kind) ? sub->must_cancel : sub->must_unwind)
			return true;
	}
	return false;
}

/*
 * Compute 'must_unwind' and 'must_cancel' of the subprogs again from the records of their calls:
 * the main pass can find a site in a callee after it has cancelled the callers. Callees come first,
 * and callx and a cycle of calls need more rounds.
 */
int bpf_pads_must_unwind(struct bpf_verifier_env *env)
{
	struct bpf_subprog_info *sub;
	const struct bpf_pad_plan *plan;
	bool changed, must, must_cancel;
	int i, k, err;

	do {
		changed = false;
		err = bpf_add_cost_and_check(env, env->prog->len, BPF_COST_SCAN);
		if (err)
			return err;
		for (k = 0; k < env->subprog_cnt; k++) {
			sub = &env->subprog_info[env->subprog_topo_order[k]];
			must = sub->must_unwind;
			must_cancel = sub->must_cancel;
			for (i = sub->start; i < sub[1].start && !(must && must_cancel); i++) {
				for (plan = env->insn_aux_data[i].pad_plans; plan; plan = plan->next) {
					if (!bpf_site_is_call(plan->kind) ||
					    !bpf_pad_must_unwind(env, plan))
						continue;
					if (bpf_site_is_cancel(plan->kind))
						must_cancel = true;
					else
						must = true;
				}
			}
			changed |= must != sub->must_unwind || must_cancel != sub->must_cancel;
			sub->must_unwind = must;
			sub->must_cancel = must_cancel;
		}
	} while (changed);
	return 0;
}

static const char * const site_kind[] = {
	[BPF_SITE_GUARD]		= "may_goto",
	[BPF_SITE_RECURSION]		= "recursion check",
	[BPF_SITE_CALL]			= "call",
	[BPF_SITE_FAULT]		= "arena access",
	[BPF_SITE_THROW]		= "bpf_throw",
	[BPF_SITE_MAY_GOTO]		= "may_goto of the program",
	[BPF_SITE_CANCEL_CALL]		= "call",
	[BPF_SITE_CANCEL_ENTRY]		= "call",
	[BPF_SITE_REMAINDER]		= "unwind_exit",
};

/* A bit of 'left_at' that is no kind of site: the subprog has an unwind_exit of the program */
#define LEFT_AT_UNWIND_EXIT	BIT(15)

/*
 * Returns the bits of @kinds, 'left_at' of a callee, that count at the call of @plan: the sites of
 * a cancellation, or LEFT_AT_UNWIND_EXIT if the record is for the program's own unwinding
 */
static u16 kinds_of_plan(const struct bpf_pad_plan *plan, u16 kinds)
{
	return bpf_site_is_cancel(bpf_site_base(plan->kind)) ? kinds & ~LEFT_AT_UNWIND_EXIT
							     : kinds & LEFT_AT_UNWIND_EXIT;
}

/*
 * Compute 'left_at' of each subprog: the kinds of site at which the program leaves it, in the
 * subprog itself and in the callees that come back to its calls, as bits by enum bpf_site_kind. The
 * main pass records them as states leave, see bpf_pad_note_left(). This computes them again from
 * the sites that the program keeps. Callees come first, as in bpf_pads_must_unwind().
 */
static int sites_of_subprogs(struct bpf_verifier_env *env)
{
	const struct bpf_insn_aux_data *aux = env->insn_aux_data;
	const struct bpf_pad_plan *plan;
	struct bpf_subprog_info *sub;
	int i, k, s, c, err;
	bool changed;
	u16 kinds;

	for (s = 0; s < env->subprog_cnt; s++) {
		sub = &env->subprog_info[s];
		sub->left_at = sub->can_unwind && s ? LEFT_AT_UNWIND_EXIT : 0;
	}
	do {
		changed = false;
		err = bpf_add_cost_and_check(env, env->prog->len, BPF_COST_SCAN);
		if (err)
			return err;
		for (k = 0; k < env->subprog_cnt; k++) {
			sub = &env->subprog_info[env->subprog_topo_order[k]];
			kinds = sub->left_at;
			for (i = sub->start; i < sub[1].start; i++) {
				if (aux[i].loop_guard)
					kinds |= BIT(BPF_SITE_GUARD);
				if (aux[i].fault_empty && !aux[i].fault_skips)
					kinds |= BIT(BPF_SITE_FAULT);
				for (plan = aux[i].pad_plans; plan; plan = plan->next) {
					/* the frame does not leave at the entry of a cleanup pad */
					if (!plan->used || plan->kind == BPF_SITE_CANCEL_ENTRY)
						continue;
					/* a cancelled frame, wherever it leaves */
					if (bpf_site_is_cancelled(plan->kind)) {
						kinds |= BIT(BPF_SITE_REMAINDER);
						continue;
					}
					if (!bpf_site_is_call(plan->kind)) {
						kinds |= BIT(plan->kind);
						continue;
					}
					bpf_pad_for_each_callee(plan, c)
						kinds |= kinds_of_plan(plan,
								       env->subprog_info[c].left_at);
				}
			}
			changed |= kinds != sub->left_at;
			sub->left_at = kinds;
		}
	} while (changed);
	return 0;
}

/*
 * Returns the kinds of site at which the callees that came back to the call of @plan leave. The
 * main pass asks before sites_of_subprogs() has run, so the program's unwind_exit is added here.
 */
static u16 sites_below(struct bpf_verifier_env *env, const struct bpf_pad_plan *plan)
{
	u16 kinds = 0;
	int s;

	bpf_pad_for_each_callee(plan, s) {
		kinds |= env->subprog_info[s].left_at;
		if (env->subprog_info[s].can_unwind)
			kinds |= LEFT_AT_UNWIND_EXIT;
	}
	return kinds_of_plan(plan, kinds);
}

/*
 * Log why the call of @plan at insn @i is a site: the kinds of site at which its callees leave. The
 * line goes before the line of the error, which ends the log.
 */
static void print_sites_below(struct bpf_verifier_env *env, int i, const struct bpf_pad_plan *plan)
{
	u16 kinds;
	int k;

	if (!bpf_site_is_call(plan->kind))
		return;
	kinds = sites_below(env, plan);
	verbose(env, "what the call at %d calls is left at:", i);
	for (k = 0; k <= BPF_SITE_MAY_GOTO; k++)
		if (kinds & BIT(k))
			verbose(env, " %s%s", site_kind[k], kinds >> (k + 1) ? "," : "");
	if (kinds & BIT(BPF_SITE_REMAINDER))
		verbose(env, " a landing pad of the program");
	if (kinds & LEFT_AT_UNWIND_EXIT)
		verbose(env, " unwind_exit");
	verbose(env, "\n");
}

/* The frame at the site of @plan cannot be cancelled, so there is no pad to generate */
static bool plan_is_stuck(const struct bpf_pad_plan *plan)
{
	return plan->conflict == BPF_CONFLICT_CANNOT_UNWIND ||
	       plan->conflict == BPF_CONFLICT_NO_EXIT;
}

/*
 * Does @plan reject the program? A site without a pad is an error: a program that continues after a
 * loop that ran out of time, or after an access that faulted, was not verified. The exception is a
 * frame that cannot be cancelled, at a site that has another way to continue, see
 * bpf_pad_must_unwind(). A cancelled frame and the entry of a cleanup pad have no other way: the
 * cleanup pad is entered, or the program is rejected.
 */
static bool plan_rejects(struct bpf_verifier_env *env, const struct bpf_pad_plan *plan)
{
	if (plan->kind == BPF_SITE_CANCEL_ENTRY || bpf_site_is_cancelled(plan->kind))
		return plan->conflict;
	return plan->conflict && (bpf_pad_must_unwind(env, plan) || !plan_is_stuck(plan));
}

/*
 * Does an insn of @sub acquire an iterator or a dynptr? If none does, a reference of its frame that
 * has no location is always a pointer, and the hidden slot of the call that returned it holds it.
 * Otherwise it can stand for an object in the stack that the program has overwritten.
 */
static bool acquires_stack_obj(struct bpf_verifier_env *env, const struct bpf_subprog_info *sub)
{
	const struct bpf_pad_note *note;
	int i;

	for (i = sub->start; i < sub[1].start; i++)
		for (note = env->insn_aux_data[i].pad_note; note; note = note->next)
			if (note->acquires && note->ent.class > BPF_PAD_REF)
				return true;
	return false;
}

/*
 * Returns the groups for which the pad of @plan needs hidden slots: it cannot tell whether a
 * resource is held, or it has no location for it. Slots are stores on the normal path, so a site
 * that the program does not keep asks for none. @all_ptrs: see acquires_stack_obj().
 */
static u8 plan_needs_slots(struct bpf_verifier_env *env, const struct bpf_pad_plan *plan,
			   bool all_ptrs)
{
	u8 groups = plan->sections_differ;
	int i, err;

	if (!plan->used || plan->conflict)
		return 0;
	/*
	 * A cancelled frame asks for none either: a path that only a cancellation takes must not
	 * cost the normal path a store. Its pads do use the slots that the function has for another
	 * site, see plan_take_slots().
	 */
	if (bpf_site_is_cancelled(plan->kind) || plan->kind == BPF_SITE_CANCEL_ENTRY)
		return 0;
	if (plan->no_place && all_ptrs)
		groups |= BIT(BPF_PAD_GROUP_REFS);
	if (plan->no_irq_place)
		groups |= BIT(BPF_PAD_GROUP_LOCKS);
	for (i = 0; i < plan->nr_ents; i++) {
		err = settle_ent(env, plan, &plan->ents[i]);
		if (err == BPF_CONFLICT_NOT_ALWAYS_HELD || err == BPF_CONFLICT_CALLER_SAVED)
			groups |= BIT(class_group(plan->ents[i].class));
	}
	return groups;
}

/*
 * Returns the groups whose hidden slots would have made the pad of @plan possible: the groups that
 * its 'conflict' is about, of those that it asked for in settle_slots() and did not get
 */
static u8 conflict_groups(struct bpf_verifier_env *env, const struct bpf_pad_plan *plan)
{
	u8 groups = 0;
	int i;

	switch (plan->conflict) {
	case BPF_CONFLICT_SECTIONS_DIFFER:
		groups = plan->sections_differ;
		break;
	case BPF_CONFLICT_NO_PLACE:
		groups = BIT(BPF_PAD_GROUP_REFS);
		if (plan->no_irq_place)
			groups |= BIT(BPF_PAD_GROUP_LOCKS);
		break;
	case BPF_CONFLICT_NOT_ALWAYS_HELD:
	case BPF_CONFLICT_CALLER_SAVED:
		for (i = 0; i < plan->nr_ents; i++)
			if (settle_ent(env, plan, &plan->ents[i]) == plan->conflict)
				groups |= BIT(class_group(plan->ents[i].class));
		/* 'no_place' of the record can be the same reason, see settle_plan() */
		if (plan->no_place)
			groups |= BIT(BPF_PAD_GROUP_REFS);
		break;
	default:
		break;
	}
	return groups & plan->asked_slots;
}

/*
 * Is the pad of @plan impossible because of a reference, BPF_PAD_GROUP_REFS: no location holds the
 * pointer, or nothing tells whether it is held? 'no_place' is always about a pointer. Otherwise the
 * reason is that of the first release at which settle_plan() stopped.
 */
static bool conflict_of_ref(struct bpf_verifier_env *env, const struct bpf_pad_plan *plan)
{
	int i;

	switch (plan->conflict) {
	case BPF_CONFLICT_NO_PLACE:
		return plan->no_place;
	case BPF_CONFLICT_CALLER_SAVED:
		if (plan->no_place)
			return true;
		fallthrough;
	case BPF_CONFLICT_NOT_ALWAYS_HELD:
		for (i = 0; i < plan->nr_ents; i++)
			if (settle_ent(env, plan, &plan->ents[i]) == plan->conflict)
				return class_group(plan->ents[i].class) == BPF_PAD_GROUP_REFS;
		return false;
	default:
		return false;
	}
}

/* The slot of bpf_res_spin_lock_irqsave() has a second word, for the irq flags */
static int slot_words(const struct bpf_pad_note *note)
{
	return note->ent.class == BPF_PAD_RES_LOCK_IRQ ? 2 : 1;
}

/* Does the pad of @plan run in a frame that has set up its hidden slots? */
static bool plan_has_slots(const struct bpf_pad_plan *plan)
{
	return bpf_site_base(plan->kind) != BPF_SITE_RECURSION &&
	       plan->kind != BPF_SITE_CANCEL_ENTRY && !plan->conflict;
}

/* Does @plan have room for @slots releases instead of those that it has of @group? */
static bool plan_has_room(const struct bpf_pad_plan *plan, int group, int slots)
{
	int i;

	for (i = 0; i < plan->nr_ents; i++)
		slots += class_group(plan->ents[i].class) != group;
	return slots <= BPF_PAD_MAX_ENTS;
}

/*
 * Make the pad of @plan release what the frame holds of @group through the hidden slots of the @nr
 * calls in @notes, and in no other way. Each slot becomes a release that is tested for 0. To fit
 * the order of enum pad_turn, the slots of sections go before all other releases, those of
 * references after them, and those of locks and irq flags last. @all_ptrs: the slots hold every
 * reference of the frame. Returns 0 or -ENOMEM.
 */
static int plan_take_slots(struct bpf_pad_plan *plan, int group, struct bpf_pad_note **notes,
			   int nr, bool all_ptrs)
{
	struct bpf_pad_ent new, *ent;
	int i, k, pos = 0;

	for (i = 0, k = 0; i < plan->nr_ents; i++)
		if (class_group(plan->ents[i].class) != group)
			plan->ents[k++] = plan->ents[i];
	plan->nr_ents = k;
	if (group < BPF_PAD_NR_SECTIONS) {
		plan->sections[group] = 0;
		plan->sections_differ &= ~BIT(group);
	}
	if (all_ptrs)
		plan->no_place = 0;
	if (group == BPF_PAD_GROUP_LOCKS) {
		plan->no_irq_place = 0;
		pos = plan->nr_ents;
	}
	while (group == BPF_PAD_GROUP_REFS && pos < plan->nr_ents &&
	       plan->ents[pos].class < BPF_PAD_NR_SECTIONS)
		pos++;
	for (i = 0; i < nr; i++) {
		for (k = 0; k < notes[i]->nr_slots; k++) {
			new = notes[i]->ent;
			new.cand[0][0].at = notes[i]->off - k * BPF_REG_SIZE;
			if (slot_words(notes[i]) == 2)
				new.cand[1][0].at = notes[i]->off - BPF_REG_SIZE;
			ent = add_ent(plan, &new, pos++);
			if (!ent)
				return -ENOMEM;
			ent->always = false;
			ent->cand[0][0].null = true;
		}
	}
	return 0;
}

/*
 * Can the calls of @a and @b share a hidden slot? A frame with slots for locks holds one lock or
 * one set of irq flags at a time, see note_fill(), so two calls that acquire the same kind never
 * need a slot at the same time. The same holds for the sections of a class if no call enters one
 * while the frame is in one. A function that takes a lock at sixteen calls has one slot for it.
 */
static bool notes_share_slot(const struct bpf_pad_note *a, const struct bpf_pad_note *b)
{
	int group = class_group(a->ent.class);

	if (group == BPF_PAD_GROUP_REFS || a->held || b->held)
		return false;
	return same_release(&a->ent, &b->ent) &&
	       a->ent.cand[0][0].delta == b->ent.cand[0][0].delta;
}

/*
 * Give subprog @s hidden slots for all that it acquires of @group. A call outside of a loop gets
 * one slot. A call in a loop can run again while the frame holds what it acquired before, so it
 * gets one slot more than the frame holds of the group when it gets there. Returns 1, 0 if the
 * subprog cannot have the slots, or a negative errno.
 */
static int subprog_take_slots(struct bpf_verifier_env *env, int s, int group)
{
	struct bpf_subprog_info *sub = &env->subprog_info[s];
	struct bpf_insn_aux_data *aux = env->insn_aux_data;
	struct bpf_pad_note *head, *note, *notes[BPF_PAD_MAX_ENTS];
	bool all_ptrs = group == BPF_PAD_GROUP_REFS && !acquires_stack_obj(env, sub);
	int i, k, err, nr = 0, slots = 0, words = 0, pend_off = 0;
	struct bpf_pad_plan *plan;
	u8 hold, nohold;

	for (i = sub->start; i < sub[1].start; i++) {
		head = aux[i].pad_note;
		/* a lock or section was released on some returns only: no store fits all returns */
		if (head && (head->takes & head->keeps & BIT(group)) && group != BPF_PAD_GROUP_REFS)
			return 0;
		/* a pointer that the call had in a register: R0 has to tell */
		if (head && (head->takes & BIT(group)) && group == BPF_PAD_GROUP_REFS) {
			if (sub->arg_refs_differ)
				return 0;
			if (!(head->keeps & BIT(group)))
				head->take_cond = BPF_PAD_ALWAYS;
			else if (head->take_r0 == BPF_RET_ZERO && head->keep_r0 == BPF_RET_NONZERO)
				head->take_cond = BPF_PAD_IF_ZERO;
			else if (head->take_r0 == BPF_RET_NONZERO && head->keep_r0 == BPF_RET_ZERO)
				head->take_cond = BPF_PAD_IF_NONZERO;
			else
				return 0;
			/* the pending word has the address of the irq flags over this call */
			for (note = head; note; note = note->next)
				if (note->by_callee && note->ent.class == BPF_PAD_IRQ)
					return 0;
			pend_off = -1;
		}
		for (note = head; note; note = note->next) {
			if (!note->acquires || class_group(note->ent.class) != group)
				continue;
			err = get_release(env, &note->ent.release);
			if (err)
				return min(err, 0);
			/* when does the subprog return with it? See bpf_pad_note_return(). */
			hold = head->hold_r0[group];
			nohold = head->nohold_r0[group];
			if (!note->by_callee || !nohold)
				note->cond = BPF_PAD_ALWAYS;
			else if (hold == BPF_RET_ZERO && nohold == BPF_RET_NONZERO)
				note->cond = BPF_PAD_IF_ZERO;
			else if (hold == BPF_RET_NONZERO && nohold == BPF_RET_ZERO)
				note->cond = BPF_PAD_IF_NONZERO;
			else
				return 0;
			/* the address of irq flags waits in the pending word over the call */
			if (note->by_callee && note->ent.class == BPF_PAD_IRQ)
				pend_off = -1;
			note->nr_slots = bpf_loop_at_index(env, i) < 0 ? 1 : 1 + note->held;
			for (k = 0; k < nr && !notes_share_slot(notes[k], note); k++)
				;
			if (k < nr) {
				note->off = notes[k]->off;
				continue;
			}
			if (nr == BPF_PAD_MAX_ENTS)
				return 0;
			notes[nr++] = note;
			note->off = -(int)bpf_stack_depth_with_slots(sub) -
				    (words + 1) * BPF_REG_SIZE;
			slots += note->nr_slots;
			words += note->nr_slots * slot_words(note);
		}
	}
	if (!nr)
		return 0;
	/* one pending word per function: it is written before a call and read after it */
	if (pend_off)
		pend_off = sub->pend_off ?:
			   -(int)bpf_stack_depth_with_slots(sub) - ++words * BPF_REG_SIZE;
	/* a cancelled frame without room does not cost the function its slots, see below */
	for (i = sub->start; i < sub[1].start; i++)
		for (plan = aux[i].pad_plans; plan; plan = plan->next)
			if (plan->used && plan_has_slots(plan) &&
			    !bpf_site_is_cancelled(plan->kind) &&
			    !plan_has_room(plan, group, slots))
				return 0;
	sub->hidden_words += words;
	err = bpf_hidden_slots_fit(env);
	if (err <= 0) {
		sub->hidden_words -= words;
		return err;
	}
	if (pend_off)
		sub->pend_off = pend_off;
	for (i = sub->start; i < sub[1].start; i++) {
		for (plan = aux[i].pad_plans; plan; plan = plan->next) {
			/* not a site that the program keeps, or a cancelled frame */
			if (plan_has_slots(plan) && !plan_has_room(plan, group, slots))
				plan->conflict = BPF_CONFLICT_SLOTS_FULL;
			err = plan_has_slots(plan) ?
			      plan_take_slots(plan, group, notes, nr, all_ptrs) : 0;
			charge_plan(env, plan);
			if (err)
				return err;
		}
	}
	sub->slots |= BIT(group);
	return 1;
}

/*
 * Hidden slots are the fallback: a subprog gets them for the groups that one of its sites needs
 * them for, see plan_needs_slots(). The release of a slot can become the first call of a pad, which
 * is the only call that R0-R5 serve, so ask again after each group. A subprog that cannot have the
 * slots keeps its records as they are.
 */
static int settle_slots(struct bpf_verifier_env *env)
{
	struct bpf_insn_aux_data *aux = env->insn_aux_data;
	struct bpf_subprog_info *sub;
	struct bpf_pad_plan *plan;
	int i, s, err;
	bool all_ptrs;
	u8 need, asks;

	for (s = 0; s < env->subprog_cnt; s++) {
		env->subprog_info[s].slots = 0;
		env->subprog_info[s].hidden_words = 0;
		env->subprog_info[s].value_off = 0;
		env->subprog_info[s].no_value_word = false;
		env->subprog_info[s].cancelled_off = 0;
		env->subprog_info[s].pend_off = 0;
		env->subprog_info[s].save_off = 0;
		env->subprog_info[s].save_words = 0;
	}
	for (s = 0; s < env->subprog_cnt; s++) {
		sub = &env->subprog_info[s];
		all_ptrs = !acquires_stack_obj(env, sub);
		do {
			if (bpf_must_abort())
				return -EINTR;
			need = 0;
			for (i = sub->start; i < sub[1].start; i++) {
				for (plan = aux[i].pad_plans; plan; plan = plan->next) {
					asks = plan_needs_slots(env, plan, all_ptrs);
					/* for the log, see conflict_groups() */
					plan->asked_slots |= asks;
					need |= asks;
				}
			}
			need &= ~sub->no_slots;
			err = need ? subprog_take_slots(env, s, __ffs(need)) : 0;
			if (err < 0)
				return err;
			if (need && !err)
				sub->no_slots |= BIT(__ffs(need));
		} while (need);
	}
	return 0;
}

static bool note_has_slots(const struct bpf_subprog_info *sub, const struct bpf_pad_note *note)
{
	return note && note->acquires && (sub->slots & BIT(class_group(note->ent.class)));
}

/*
 * Collect in @notes, which has room for BPF_PAD_MAX_ENTS, the calls of subprog @s that have hidden
 * slots, one call for each slot. A slot is a release of every pad of the subprog, so there are no
 * more than that, and BPF_PAD_MAX_SLOT_INSNS is sized for as many. Returns how many there are, or
 * -EFAULT if there are more.
 */
int bpf_pad_slot_notes(struct bpf_verifier_env *env, int s, const struct bpf_pad_note **notes)
{
	const struct bpf_subprog_info *sub = &env->subprog_info[s];
	const struct bpf_pad_note *note;
	int i, k, nr = 0, slots = 0;

	for (i = sub->start; i < sub[1].start; i++) {
		for (note = env->insn_aux_data[i].pad_note; note; note = note->next) {
			if (!note_has_slots(sub, note))
				continue;
			/* only the first of the calls that share a slot, see notes_share_slot() */
			for (k = 0; k < nr && notes[k]->off != note->off; k++)
				;
			if (k < nr)
				continue;
			slots += note->nr_slots;
			if (verifier_bug_if(slots > BPF_PAD_MAX_ENTS, env,
					    "func#%d has %d hidden slots, a landing pad has %d entries",
					    s, slots, BPF_PAD_MAX_ENTS))
				return -EFAULT;
			notes[nr++] = note;
		}
	}
	return nr;
}

/*
 * Emit the stores at the start of a function. All words of its hidden slots are cleared: the frame
 * holds nothing yet, and a pad reads all slots, also at a site before the calls that fill them. The
 * slot of a reference that the call hands over takes the argument register instead. A mixed
 * function also clears its "cancelled" word here, see find_pad_code(): there code that reads the
 * word can be reached from the first insn without passing a stub or an entry. Returns the number of
 * insns.
 */
int bpf_pad_entry_insns(const struct bpf_subprog_info *sub, const struct bpf_pad_note **notes,
			int nr, struct bpf_insn *buf)
{
	int i, k, n = 0;

	for (i = 0; i < nr; i++) {
		/* what the call handed over, see bpf_pad_note_entry() */
		if (notes[i]->entry) {
			buf[n++] = BPF_STX_MEM(BPF_DW, BPF_REG_FP, notes[i]->src, notes[i]->off);
			continue;
		}
		for (k = 0; k < notes[i]->nr_slots * slot_words(notes[i]); k++)
			buf[n++] = BPF_ST_MEM(BPF_DW, BPF_REG_FP, notes[i]->off - k * BPF_REG_SIZE,
					      0);
	}
	if (bpf_subprog_clears_cancelled(sub))
		buf[n++] = BPF_ST_MEM(BPF_DW, BPF_REG_FP, sub->cancelled_off, 0);
	return n;
}

/*
 * Returns the release of @plan, the record of the entry of a cleanup pad, whose pointer goes to
 * save word @word of @sub, see visit_saves(). NULL if the entry stores 0 there.
 */
static const struct bpf_pad_ent *saved_ent(const struct bpf_subprog_info *sub,
					   const struct bpf_pad_plan *plan, int word)
{
	int j;

	/* the function has hidden slots for pointers: every pad releases through them */
	if (sub->slots & BIT(BPF_PAD_GROUP_REFS))
		return NULL;
	for (j = 0; j < plan->nr_ents; j++)
		if (plan->ents[j].word == word + 1)
			return &plan->ents[j];
	return NULL;
}

/*
 * Emit the entry of a cleanup pad, see enter_cleanup_pad() in verifier.c, except its last insn,
 * which jumps to the cleanup pad. Returns the number of insns.
 *
 *	   ax = cancelled	      only after a call in pad code and in a mixed function:
 *	   if ax != 0 goto 1f	      the frame may be cancelled already
 *	   cancelled = 1
 *	   *(u64 *)(r10 - W) = r0     in a program with bpf_throw(): the value of the cancellation
 *	   r0 = r6		      per save word of the function: the pointer, see
 *	   *(u64 *)(r10 - S) = r0     visit_saves(), or 0
 *	1: r0 = 0
 *
 * The first entry of a frame decides what the program returns. The cleanup pad gets 0 in R0, where
 * the program's own unwinding has the object that it threw. An entry without the test ('untested'
 * of @plan) must not read the word, which nothing has written on that path. A pointer goes to its
 * save word through R0: the offset of its location is a constant of the program, and a JIT blinds
 * an insn on R0 but not one on AX.
 */
int bpf_pad_cancel_entry_insns(struct bpf_verifier_env *env, const struct bpf_pad_plan *plan,
			       int subprog, struct bpf_insn *buf, struct bpf_insn_aux_data *aux)
{
	const struct bpf_subprog_info *sub = &env->subprog_info[subprog];
	const struct bpf_pad_place *place;
	const struct bpf_pad_ent *ent;
	int word, off, first, n = 0;

	if (!plan->untested) {
		buf[n++] = BPF_LDX_MEM(BPF_DW, BPF_REG_AX, BPF_REG_FP, sub->cancelled_off);
		buf[n++] = BPF_JMP_IMM(BPF_JNE, BPF_REG_AX, 0, 0);
	}
	buf[n++] = BPF_ST_MEM(BPF_DW, BPF_REG_FP, sub->cancelled_off, 1);
	if (env->has_throw)
		buf[n++] = BPF_STX_MEM(BPF_DW, BPF_REG_FP, BPF_REG_0, sub->value_off);
	for (word = 0; word < sub->save_words; word++) {
		off = sub->save_off + word * BPF_REG_SIZE;
		ent = saved_ent(sub, plan, word);
		if (!ent) {
			buf[n++] = BPF_ST_MEM(BPF_DW, BPF_REG_FP, off, 0);
			continue;
		}
		place = &ent->cand[0][0];
		first = n;
		n += load_handle(env, &buf[n], &aux[n], BPF_REG_0, place, place->delta);
		if (place->delta)
			buf[first + 1].off = 1;
		buf[n++] = BPF_STX_MEM(BPF_DW, BPF_REG_FP, BPF_REG_0, off);
	}
	if (!plan->untested)
		buf[1].off = n - 2;
	buf[n++] = BPF_MOV64_IMM(BPF_REG_0, 0);
	return n;
}

/*
 * Check the save words of subprog @s before they are emitted. An entry has to store each pointer
 * into a word that the function has, each into another word, and the pointer has to be of the kind
 * that the word is for. A pad that reads a word has to release that kind, and an entry has to store
 * into the word. Anything else would release what another reference left in the word.
 */
int bpf_pad_check_saves(struct bpf_verifier_env *env, int s)
{
	const struct bpf_subprog_info *sub = &env->subprog_info[s];
	const struct bpf_insn_aux_data *aux = env->insn_aux_data;
	const struct bpf_pad_place *place;
	const struct bpf_pad_plan *plan;
	const struct bpf_pad_ent *ent;
	u16 stored = 0, words;
	int i, j, word;

	for (i = sub->start; i < sub[1].start; i++) {
		plan = bpf_pad_plan(&aux[i], BPF_SITE_CANCEL_ENTRY);
		words = 0;
		for (j = 0; plan && j < plan->nr_ents; j++) {
			ent = &plan->ents[j];
			word = ent->word - 1;
			if (word < 0)
				continue;
			stored |= BIT(word);
			if (!plan->used || plan->conflict)
				continue;
			if (verifier_bug_if(word >= sub->save_words || (words & BIT(word)) ||
					    !ent->nr_cands[0] || !ent_is_saved_kind(sub, word, ent),
					    env, "the entry at insn %d stores into save word %d",
					    i, word))
				return -EFAULT;
			words |= BIT(word);
		}
	}
	for (i = sub->start; i < sub[1].start; i++) {
		for (plan = aux[i].pad_plans; plan; plan = plan->next) {
			if (!plan->used || plan->conflict || !bpf_site_is_cancelled(plan->kind))
				continue;
			for (j = 0; j < plan->nr_ents; j++) {
				ent = &plan->ents[j];
				/* the candidate that is emitted: a word is a stack slot by now */
				place = &ent->cand[0][0];
				/* load_handle() has no insn for any other form of it */
				if (verifier_bug_if(ent->nr_cands[0] &&
						    place->loc == BPF_PLACE_SAVED, env,
						    "a save word of the pad of insn %d is no slot",
						    i))
					return -EFAULT;
				if (!ent->nr_cands[0] || place->loc != BPF_PLACE_SPILL ||
				    place->at < sub->save_off)
					continue;
				word = (place->at - sub->save_off) / BPF_REG_SIZE;
				if (word >= sub->save_words)
					continue;
				if (verifier_bug_if(!(stored & BIT(word)) ||
						    !ent_is_saved_kind(sub, word, ent), env,
						    "the landing pad of insn %d reads save word %d",
						    i, word))
					return -EFAULT;
			}
		}
	}
	return 0;
}

/*
 * Emit the stores that fill a hidden slot of the call of @note with R@src, the pointer that the
 * release takes. The slot of a section takes 1. The store has no condition: 0 in R0 means that
 * nothing was acquired, and 0 in a slot means the same. If the call has several slots, the first
 * one that is 0 is filled. One is free, because the frame holds no more than 'held' of the group.
 */
static int set_insns(const struct bpf_pad_note *note, int src, struct bpf_insn *buf)
{
	int k, n = 0, nr = note->nr_slots, off = note->off;

	for (k = 0; k < nr; k++, off -= BPF_REG_SIZE) {
		if (nr > 1) {
			buf[n++] = BPF_LDX_MEM(BPF_DW, BPF_REG_AX, BPF_REG_FP, off);
			buf[n++] = BPF_JMP_IMM(BPF_JNE, BPF_REG_AX, 0, k == nr - 1 ? 1 : 2);
		}
		if (note->ent.class < BPF_PAD_NR_SECTIONS)
			buf[n++] = BPF_ST_MEM(BPF_DW, BPF_REG_FP, off, 1);
		else
			buf[n++] = BPF_STX_MEM(BPF_DW, BPF_REG_FP, src, off);
		if (k < nr - 1)
			buf[n++] = BPF_JMP_A((nr - 1 - k) * 4 - 1);
	}
	/* the irq flags, the next argument: the pad reads the word if the slot is not 0 */
	if (slot_words(note) == 2)
		buf[n++] = BPF_STX_MEM(BPF_DW, BPF_REG_FP, src + 1, off);
	return n;
}

/*
 * Emit the insns that clear the hidden slot of what the call of @rel releases: the slot of the
 * group that holds the same pointer, whichever call filled it. The search stops at the first match:
 * two references to one object are the same pointer in two slots, and one of them is released.
 * Without a match the call was given NULL. For a section the first slot that is not 0 is cleared.
 * @scratch is a register that is dead here.
 */
static int clear_insns(const struct bpf_pad_note **notes, int nr, const struct bpf_pad_note *rel,
		       int scratch, struct bpf_insn *buf)
{
	int i, k, n = 0, off, delta, reg;

	for (i = 0; i < nr; i++) {
		if (class_group(notes[i]->ent.class) != rel->group)
			continue;
		delta = rel->delta - notes[i]->ent.cand[0][0].delta;
		/*
		 * The offset is a constant of the program. It is added in @scratch, where a JIT
		 * blinds it like any other constant of the program. An insn on AX is not blinded.
		 */
		reg = delta ? scratch : BPF_REG_AX;
		for (k = 0; k < notes[i]->nr_slots; k++) {
			off = notes[i]->off - k * BPF_REG_SIZE;
			buf[n++] = BPF_LDX_MEM(BPF_DW, reg, BPF_REG_FP, off);
			if (delta)
				buf[n++] = BPF_ALU64_IMM(BPF_ADD, reg, delta);
			if (rel->group < BPF_PAD_NR_SECTIONS)
				buf[n++] = BPF_JMP_IMM(BPF_JEQ, reg, 0, 2);
			else
				buf[n++] = BPF_JMP_REG(BPF_JNE, reg, rel->reg, 2);
			buf[n++] = BPF_ST_MEM(BPF_DW, BPF_REG_FP, off, 0);
			buf[n++] = BPF_JMP_A(0);
		}
	}
	/* nothing follows the last slot */
	buf[--n - 2].off = 1;
	for (i = 0; i < n; i++)
		if (buf[i].code == (BPF_JMP | BPF_JA))
			buf[i].off = n - i - 1;
	return n;
}

/*
 * Emit the insns that go before the insn of @note, the first note of an insn in @sub. @notes are
 * the @nr calls that have slots. Returns the number of insns.
 */
int bpf_pad_insns_before(const struct bpf_subprog_info *sub, const struct bpf_pad_note **notes,
			 int nr, const struct bpf_pad_note *note, struct bpf_insn *buf)
{
	int n = 0;

	/* a call is about to clobber R0 */
	if (note && note->releases && (sub->slots & BIT(note->group)))
		n = clear_insns(notes, nr, note, BPF_REG_0, buf);
	/* the pointer that the callee may release waits in the pending word */
	if (note && (note->takes & sub->slots & BIT(BPF_PAD_GROUP_REFS)))
		buf[n++] = BPF_STX_MEM(BPF_DW, BPF_REG_FP, note->take_arg, sub->pend_off);
	for (; note; note = note->next) {
		if (!note_has_slots(sub, note) || note->entry)
			continue;
		/*
		 * The callee saves irq flags where the argument points. The address waits in the
		 * pending word until the callee has returned with them, see bpf_pad_insns_after().
		 */
		if (note->by_callee && note->ent.class == BPF_PAD_IRQ)
			buf[n++] = BPF_STX_MEM(BPF_DW, BPF_REG_FP, note->src, sub->pend_off);
		/* the call takes the address, and the resource is held when the call returns */
		else if (!note->by_callee && note->ent.class != BPF_PAD_REF)
			n += set_insns(note, note->src, &buf[n]);
	}
	return n;
}

/*
 * Emit the insns that go after the insn of @note, the first note of an insn in @sub. @notes are the
 * @nr calls that have slots. After the call of a subprog, see bpf_pad_note_return(), the slots of
 * what the subprog released are cleared, and then the slots of what it returned with are filled,
 * under a test of R0 where needed. R1 and R3-R5 are dead there, and R1 takes what waited in the
 * pending word. R2 can be the second half of what the subprog returns.
 */
int bpf_pad_insns_after(const struct bpf_subprog_info *sub, const struct bpf_pad_note **notes,
			int nr, const struct bpf_pad_note *note, struct bpf_insn *buf)
{
	struct bpf_pad_note rel = {};
	int g, i, k, n = 0, first;
	u8 takes;

	if (!note)
		return 0;
	takes = note->takes & sub->slots;
	for (g = 0; g < BPF_PAD_NR_SECTIONS; g++) {
		if (!(takes & BIT(g)))
			continue;
		rel.group = g;
		n += clear_insns(notes, nr, &rel, BPF_REG_3, &buf[n]);
	}
	if (takes & BIT(BPF_PAD_GROUP_REFS)) {
		first = n;
		/* the upper half of an int is not defined */
		if (note->take_cond != BPF_PAD_ALWAYS)
			buf[n++] = BPF_JMP32_IMM(note->take_cond == BPF_PAD_IF_ZERO ?
						 BPF_JNE : BPF_JEQ, BPF_REG_0, 0, 0);
		buf[n++] = BPF_LDX_MEM(BPF_DW, BPF_REG_1, BPF_REG_FP, sub->pend_off);
		rel.group = BPF_PAD_GROUP_REFS;
		rel.reg = BPF_REG_1;
		n += clear_insns(notes, nr, &rel, BPF_REG_3, &buf[n]);
		if (note->take_cond != BPF_PAD_ALWAYS)
			buf[first].off = n - first - 1;
	}
	/* the frame holds one lock or set of irq flags at a time: whichever slot had it */
	for (i = 0; (takes & BIT(BPF_PAD_GROUP_LOCKS)) && i < nr; i++) {
		if (class_group(notes[i]->ent.class) != BPF_PAD_GROUP_LOCKS)
			continue;
		for (k = 0; k < notes[i]->nr_slots * slot_words(notes[i]); k++)
			buf[n++] = BPF_ST_MEM(BPF_DW, BPF_REG_FP,
					      notes[i]->off - k * BPF_REG_SIZE, 0);
	}
	for (; note; note = note->next) {
		if (!note_has_slots(sub, note) || note->entry)
			continue;
		if (note->by_callee) {
			first = n;
			if (note->cond != BPF_PAD_ALWAYS)
				buf[n++] = BPF_JMP32_IMM(note->cond == BPF_PAD_IF_ZERO ?
							 BPF_JNE : BPF_JEQ, BPF_REG_0, 0, 0);
			if (note->ent.class == BPF_PAD_IRQ)
				buf[n++] = BPF_LDX_MEM(BPF_DW, BPF_REG_1, BPF_REG_FP, sub->pend_off);
			n += set_insns(note, BPF_REG_1, &buf[n]);
			if (note->cond != BPF_PAD_ALWAYS)
				buf[first].off = n - first - 1;
		} else if (note->ent.class == BPF_PAD_REF) {
			n += set_insns(note, note->src, &buf[n]);
		} else if (note->ent.class == BPF_PAD_RES_LOCK ||
			   note->ent.class == BPF_PAD_RES_LOCK_IRQ) {
			/* the lock was not taken if the lower half of R0 is not 0 */
			buf[n++] = BPF_JMP32_IMM(BPF_JEQ, BPF_REG_0, 0, 1);
			buf[n++] = BPF_ST_MEM(BPF_DW, BPF_REG_FP, note->off, 0);
		}
	}
	return n;
}

/*
 * Sites whose pads have the same insns share one pad. A pad that frees an object of the program is
 * not shared: the same insns free another type at another site, see ent_imm().
 */
bool bpf_pad_can_be_shared(const struct bpf_pad_plan *plan)
{
	int i;

	for (i = 0; i < plan->nr_ents; i++)
		if (is_obj_drop(&plan->ents[i].release))
			return false;
	return true;
}

/*
 * Print a release like 'spin_lock@5(r6-8)': what insn 5 brought to the frame, and the locations of
 * the arguments of its release. 'if not 0' follows if the pad tests the first one.
 */
static void print_ent(struct bpf_verifier_env *env, const struct bpf_pad_ent *ent)
{
	static const char * const class[] = {
		[BPF_PAD_RCU]			= "rcu",
		[BPF_PAD_PREEMPT]		= "preempt",
		[BPF_PAD_IRQ]			= "irq",
		[BPF_PAD_RES_LOCK]		= "res_lock",
		[BPF_PAD_RES_LOCK_IRQ]		= "res_lock_irq",
		[BPF_PAD_SPIN_LOCK]		= "spin_lock",
		[BPF_PAD_REF]			= "ref",
		[BPF_PAD_ITER]			= "iter",
		[BPF_PAD_DYNPTR]		= "dynptr",
	};
	const struct bpf_pad_place *place;
	int arg;

	verbose(env, "%s@%d(", class[ent->class], ent->origin);
	for (arg = 0; arg < BPF_PAD_MAX_ARGS && ent->nr_cands[arg]; arg++) {
		place = &ent->cand[arg][0];
		verbose(env, "%s", arg ? ", " : "");
		if (place->loc == BPF_PLACE_SPILL)
			verbose(env, "*fp%d", place->at);
		else if (place->loc == BPF_PLACE_MAP_VALUE)
			verbose(env, "map#%d", place->at);
		else if (place->loc == BPF_PLACE_IMM)
			verbose(env, "%d", place->delta);
		else if (place->loc == BPF_PLACE_SAVED)
			verbose(env, "saved#%d", place->at);
		else if (place->at == BPF_REG_FP)
			verbose(env, "fp");
		else
			verbose(env, "r%d", place->at);
		if (place->delta && place->loc != BPF_PLACE_IMM)
			verbose(env, "%+d", -place->delta);
	}
	verbose(env, ")%s ", ent_is_tested(ent) ? " if not 0" : "");
}

static const char * const conflict_why[] = {
	[BPF_CONFLICT_SECTIONS_DIFFER]	= "the number of sections differs",
	[BPF_CONFLICT_TOO_MUCH]		= "too much is held",
	[BPF_CONFLICT_PLAN_FULL]	=
		"the paths to the site hold more different things than a pad releases",
	[BPF_CONFLICT_SLOTS_FULL]	= "the function has more hidden slots than a pad has entries",
	[BPF_CONFLICT_NO_RELEASE]	= "the program can call nothing that releases a resource",
	[BPF_CONFLICT_NOT_ALWAYS_HELD]	= "a resource is held on some paths only",
	[BPF_CONFLICT_NO_PLACE]		= "no place has the handle on all paths",
	[BPF_CONFLICT_ORDER_DIFFERS]	= "the order of the releases differs",
	[BPF_CONFLICT_CANNOT_UNWIND]	=
		"the JIT or the helper that calls the function cannot unwind it",
	[BPF_CONFLICT_NO_EXIT]		= "the function has no exit",
	[BPF_CONFLICT_NO_PERFMON]	= "the program is loaded without CAP_PERFMON",
	[BPF_CONFLICT_CALLER_SAVED]	= "a handle is in R0-R5 only",
	[BPF_CONFLICT_NO_VALUE]		= "the value of unwind_exit is not a number",
	[BPF_CONFLICT_NO_ROOM]		= "no room in the stack for the value",
	[BPF_CONFLICT_SAVES_DIFFER]	= "what the frames hold at the call differs",
};

/* Print what the pad of the site at insn @i releases, or why it cannot be generated */
static void print_plan(struct bpf_verifier_env *env, int i, const struct bpf_pad_plan *plan)
{
	int j;

	/* no generated pad: the entry of a cleanup pad */
	if (plan->kind == BPF_SITE_CANCEL_ENTRY) {
		verbose(env, "landing pad of the program behind the call at %d: the kernel enters it",
			i);
		for (j = 0; j < plan->nr_ents; j++) {
			if (!plan->ents[j].nr_cands[0])
				continue;
			verbose(env, ", saves ");
			print_ent(env, &plan->ents[j]);
		}
		verbose(env, "\n");
		return;
	}
	/*
	 * A call can have a pad for a cancellation and one for the program's unwind_exit. Every
	 * site can have one more for the frames that are cancelled already.
	 */
	verbose(env, "landing pad of %s at %d%s%s: ", site_kind[bpf_site_base(plan->kind)], i,
		bpf_site_base(plan->kind) == BPF_SITE_CALL ? " for unwind_exit" : "",
		bpf_site_is_cancelled(plan->kind) ? " in a frame that the kernel unwinds" : "");
	for (j = plan->nr_ents - 1; !plan->conflict && j >= 0; j--)
		print_ent(env, &plan->ents[j]);
	if (plan->conflict)
		verbose(env, "conflict: %s\n", conflict_why[plan->conflict]);
	else if (plan->outside[BPF_PAD_RCU] || plan->outside[BPF_PAD_PREEMPT])
		verbose(env, "rcu=%d preempt=%d sleeps outside rcu=%d preempt=%d\n",
			plan->sections[BPF_PAD_RCU], plan->sections[BPF_PAD_PREEMPT],
			plan->outside[BPF_PAD_RCU], plan->outside[BPF_PAD_PREEMPT]);
	else
		verbose(env, "rcu=%d preempt=%d\n", plan->sections[BPF_PAD_RCU],
			plan->sections[BPF_PAD_PREEMPT]);
}

/*
 * Returns a bitmap of the insns from which insn @at can be reached in its function, on the control
 * flow graph, @at included. NULL if there is no memory. The walk is for the log only and is not
 * charged, so it follows each edge of the function once, backwards from @at.
 */
static unsigned long *insns_that_reach(struct bpf_verifier_env *env, int at)
{
	const struct bpf_subprog_info *sub = bpf_find_containing_subprog(env, at);
	unsigned long *reach = bitmap_zalloc(env->prog->len, BPF_VERIFIER_GFP);
	/* an edge, and 1 + the edge before it that goes to the same insn */
	struct { u32 from, prev; } *edges = NULL, *edge;
	/* per insn: 1 + the last edge that goes to it. And the insns to walk back from. */
	u32 *last, *todo;
	struct bpf_iarray *succ;
	int i, p, t, nr = 0, top = 0;

	last = kvcalloc(env->prog->len, sizeof(*last), BPF_VERIFIER_GFP);
	todo = kvmalloc_array(env->prog->len, sizeof(*todo), BPF_VERIFIER_GFP);
	if (!reach || !last || !todo)
		goto err;
	for (p = sub->postorder_start; p < sub[1].postorder_start; p++) {
		i = env->cfg.insn_postorder[p];
		succ = bpf_insn_successors(env, i);
		iarray_for_each(t, succ) {
			edge = bpf_table_next(edges, nr);
			if (!edge)
				goto err;
			*edge = (typeof(*edge)){ i, last[t] };
			last[t] = ++nr;
		}
	}
	__set_bit(at, reach);
	todo[top++] = at;
	while (top) {
		t = todo[--top];
		for (p = last[t]; p; p = edges[p - 1].prev) {
			i = edges[p - 1].from;
			if (!__test_and_set_bit(i, reach))
				todo[top++] = i;
		}
	}
out:
	kvfree(edges);
	kvfree(last);
	kvfree(todo);
	return reach;
err:
	bitmap_free(reach);
	reach = NULL;
	goto out;
}

/* Returns the first insn of the program's landing pad of the call at @call_idx */
static int pad_of_call(struct bpf_verifier_env *env, int call_idx)
{
	return call_idx + 2 + bpf_jmp_offset(&env->prog->insnsi[call_idx + 1]);
}

/*
 * Returns the first call of @sub after which a cancellation enters a cleanup pad, or -1, and sets
 * *@more to the number of other such calls. With @reach only the cleanup pads whose first insn is
 * in that bitmap count, see insns_that_reach(). When a pass is over, the entries that the program
 * keeps are known ('used'). Until then the entries that a state went through are taken.
 */
static int first_entered_pad(struct bpf_verifier_env *env, const struct bpf_subprog_info *sub,
			     const unsigned long *reach, int *more)
{
	const struct bpf_insn_aux_data *aux = env->insn_aux_data;
	const struct bpf_pad_plan *plan;
	int i, used, first = -1;

	for (used = 1; used >= 0 && first < 0; used--) {
		*more = 0;
		for (i = sub->start; sub->has_cleanup_pads && i < sub[1].start; i++) {
			plan = bpf_pad_plan(&aux[i], BPF_SITE_CANCEL_ENTRY);
			if (!plan || !(used ? plan->used : plan->visited))
				continue;
			if (reach && !test_bit(pad_of_call(env, i), reach))
				continue;
			if (first < 0)
				first = i;
			else
				(*more)++;
		}
	}
	return first;
}

/*
 * Start the log line of an error that comes from a cancellation entering a cleanup pad of @sub. It
 * names the first such cleanup pad, see first_entered_pad(). Returns false if there is none.
 */
static bool print_entered_pad(struct bpf_verifier_env *env, const struct bpf_subprog_info *sub,
			      const unsigned long *reach)
{
	int more, call = first_entered_pad(env, sub, reach, &more);

	if (call < 0)
		return false;
	verbose(env, "the kernel would enter the landing pad at %d of the call at %d",
		pad_of_call(env, call), call);
	if (more)
		verbose(env, ", and %d more of func#%d", more, (int)(sub - env->subprog_info));
	verbose(env, ": ");
	return true;
}

/*
 * Can a cleanup pad be the reason for @conflict in a frame above its own? It can if its code
 * releases a lock or leaves a section of a caller on some paths only, or writes to the stack of a
 * caller, where irq flags or an iterator are. The other reasons do not depend on a callee.
 */
static bool pad_can_cause(enum bpf_pad_conflict conflict)
{
	switch (conflict) {
	case BPF_CONFLICT_SECTIONS_DIFFER:
	case BPF_CONFLICT_PLAN_FULL:
	case BPF_CONFLICT_SLOTS_FULL:
	case BPF_CONFLICT_NOT_ALWAYS_HELD:
	case BPF_CONFLICT_NO_PLACE:
	case BPF_CONFLICT_ORDER_DIFFERS:
	case BPF_CONFLICT_CALLER_SAVED:
		return true;
	default:
		return false;
	}
}

/* Log the entries of @sub that save nothing, for the cleanup pads that start in @reach */
static void print_saves_nothing(struct bpf_verifier_env *env, const struct bpf_subprog_info *sub,
				const unsigned long *reach)
{
	const struct bpf_insn_aux_data *aux = env->insn_aux_data;
	const struct bpf_pad_plan *plan;
	int i;

	for (i = sub->start; i < sub[1].start - 1; i++) {
		plan = bpf_pad_plan(&aux[i], BPF_SITE_CANCEL_ENTRY);
		if (plan && plan->visited && aux[i + 1].entry_saves_nothing &&
		    test_bit(pad_of_call(env, i), reach))
			verbose(env, "the entry of the landing pad of the call at %d saves nothing\n",
				i);
	}
}

/*
 * The pad of @plan, a site at insn @i, cannot be generated, and that is an error. Log what a
 * cleanup pad has to do with it, before the line of the error:
 *   - @plan is the record of an entry, which has no value to keep.
 *   - The frame is cancelled and has no pad at the unwind_exit of the cleanup pad, or at a site
 *     inside it. A frame does not know which entry it came through, so the log names the first
 *     cleanup pad of the function that reaches the insn on the control flow graph.
 *   - States reached the site in a function that a cleanup pad calls.
 *   - A callee of the call left a frame below through a cleanup pad, which may have released or
 *     overwritten what the frame of the call holds. The log names the callee and says "may".
 *   - A cleanup pad released what a caller holds, which cost a function on the stack the hidden
 *     slots that the pad of @plan needed, see released_of_caller().
 */
static void print_cleanup_pad_conflict(struct bpf_verifier_env *env, int i,
				       const struct bpf_pad_plan *plan)
{
	const struct bpf_subprog_info *sub = bpf_find_containing_subprog(env, i);
	unsigned long *reach;
	int s, c = -1;

	if (!bpf_verifier_log_needed(&env->log))
		return;
	if (plan->kind == BPF_SITE_CANCEL_ENTRY) {
		verbose(env, "the kernel would enter the landing pad at %d of the call at %d: its entry has no value to keep: %s\n",
			pad_of_call(env, i), i, conflict_why[plan->conflict]);
		return;
	}
	if (bpf_site_is_cancelled(plan->kind)) {
		reach = insns_that_reach(env, i);
		if (reach && print_entered_pad(env, sub, reach)) {
			if (plan->kind == BPF_SITE_REMAINDER)
				verbose(env, "what the pad leaves at unwind_exit at %d cannot be released\n",
					i);
			else
				verbose(env, "a site in its code has no plan\n");
			print_saves_nothing(env, sub, reach);
		}
		bitmap_free(reach);
		return;
	}
	if (plan->from_cleanup_pad)
		verbose(env, "func#%d is %scalled from a landing pad of the program that the kernel would enter\n",
			(int)(sub - env->subprog_info), plan->from_normal ? "also " : "");
	if (!pad_can_cause(plan->conflict))
		return;
	if (bpf_site_is_call(plan->kind) && (sites_below(env, plan) & BIT(BPF_SITE_REMAINDER)))
		bpf_pad_for_each_callee(plan, s)
			if (c < 0 && (env->subprog_info[s].left_at & BIT(BPF_SITE_REMAINDER)))
				c = s;
	if (c >= 0)
		verbose(env, "the kernel would enter a landing pad of the program in or below func#%d: it may release or overwrite what a caller holds at the call at %d\n",
			c, i);
	else if (sub->no_slots_cleanup_pad & conflict_groups(env, plan))
		verbose(env, "the kernel would enter a landing pad of the program: what its code releases of a caller may keep func#%d from getting hidden slots\n",
			(int)(sub - env->subprog_info));
}

/*
 * Log that @subprog owns the references that its calls hand over in the argument registers @args,
 * see bpf_pad_handed_ref(). The log of an error about a reference at one of its sites says so,
 * because no insn of the function acquired what its pad has to release.
 */
void bpf_pad_log_handed_over(struct bpf_verifier_env *env, int subprog, u8 args)
{
	int k;

	for (k = 0; k < MAX_BPF_FUNC_REG_ARGS; k++)
		if (args & BIT(k))
			verbose(env, "func#%d holds the reference that its call hands over in R%d\n",
				subprog, BPF_REG_1 + k);
}

/* Log what the pad of the site of @plan at @insn_idx releases, or why it cannot be generated */
void bpf_pad_log(struct bpf_verifier_env *env, int insn_idx, const struct bpf_pad_plan *plan)
{
	const struct bpf_subprog_info *sub = bpf_find_containing_subprog(env, insn_idx);

	if (plan->conflict) {
		print_sites_below(env, insn_idx, plan);
		print_cleanup_pad_conflict(env, insn_idx, plan);
		/* a release that the pad may not make is one of a pointer or of an object */
		if (sub->owns_args && (plan->conflict == BPF_CONFLICT_NO_RELEASE ||
				       conflict_of_ref(env, plan)))
			bpf_pad_log_handed_over(env, sub - env->subprog_info, sub->owns_args);
	}
	/* the line above has said why the entry cannot be generated */
	if (plan->kind != BPF_SITE_CANCEL_ENTRY || !plan->conflict)
		print_plan(env, insn_idx, plan);
}

/*
 * A state leaves a frame of @sub at the site of @plan, which is of @kind. Record the kind in
 * 'left_at', for the callers. bpf_pads_settle() computes it again for the sites that are kept.
 */
void bpf_pad_note_left(struct bpf_verifier_env *env, struct bpf_subprog_info *sub,
		       const struct bpf_pad_plan *plan, enum bpf_site_kind kind)
{
	if (bpf_site_is_cancelled(kind))
		sub->left_at |= BIT(BPF_SITE_REMAINDER);
	else
		sub->left_at |= bpf_site_is_call(kind) ? sites_below(env, plan) : BIT(kind);
}

/* Did bpf_pad_skip_faults() walk @sub, and has no call in or below it got a new callee since? */
static bool skip_walked(const struct bpf_verifier_env *env, const struct bpf_subprog_info *sub)
{
	return sub->skip_gen && sub->skip_gen == env->pad_skip_gen;
}

/*
 * The frame of the call of @plan, at @insn_idx, cannot be cancelled, and the callees that came back
 * to the call were cancelled only at accesses to arena and at may_gotos of the program. Mark those
 * callees as stuck, see bpf_pad_must_unwind(), and the callees of their calls in turn. The main
 * pass does most of this where a call is made, see stuck_frame_calls() in verifier.c. This is for a
 * state that left its function before that. If a subprog is marked here for the first time, the
 * pass is repeated, see check_funcs().
 */
int bpf_pad_skip_faults(struct bpf_verifier_env *env, const struct bpf_pad_plan *plan,
			int insn_idx)
{
	struct bpf_insn_aux_data *aux = env->insn_aux_data;
	int i, s, c, err = 0, cnt = env->subprog_cnt;
	struct bpf_subprog_info *sub;
	unsigned long *todo, *done;
	bool walked = true;

	if (verifier_bug_if(!bpf_site_is_call(plan->kind), env,
			    "a site that is no call has a frame that cannot unwind"))
		return -EFAULT;
	/*
	 * Many states can come back to calls of the same subprogs. What was walked is not walked
	 * again while no call in it got a new callee, see plan_add_callee().
	 */
	bpf_pad_for_each_callee(plan, c)
		walked &= skip_walked(env, &env->subprog_info[c]);
	if (walked)
		return 0;
	todo = bitmap_zalloc(cnt, BPF_VERIFIER_GFP);
	done = bitmap_zalloc(cnt, BPF_VERIFIER_GFP);
	if (!todo || !done) {
		bitmap_free(todo);
		bitmap_free(done);
		return -ENOMEM;
	}
	bpf_pad_for_each_callee(plan, c)
		__set_bit(c, todo);
	while ((s = find_first_bit(todo, cnt)) < cnt) {
		__clear_bit(s, todo);
		sub = &env->subprog_info[s];
		if (skip_walked(env, sub) || __test_and_set_bit(s, done))
			continue;
		/* the search in the bitmap, and each insn of the subprog */
		err = bpf_add_cost_and_check(env, cnt / BITS_PER_LONG + sub[1].start - sub->start,
					     BPF_COST_SCAN);
		if (err)
			break;
		env->faults_late |= !sub->stuck;
		/* the log names the call at @insn_idx also for a subprog further down */
		bpf_subprog_set_stuck(sub, BPF_STUCK_CAME_BACK, insn_idx);
		for (i = sub->start; i < sub[1].start; i++)
			for (plan = aux[i].pad_plans; plan; plan = plan->next)
				if (bpf_site_is_call(plan->kind))
					bpf_pad_for_each_callee(plan, c)
						__set_bit(c, todo);
	}
	/* a walk that got to its end has all that is below what it walked */
	if (!err)
		for_each_set_bit(s, done, cnt)
			env->subprog_info[s].skip_gen = env->pad_skip_gen;
	bitmap_free(todo);
	bitmap_free(done);
	return err;
}

/*
 * Give @sub its value word: a hidden word of the frame, below the hidden slots, in which its pads
 * keep the value over their calls. A subprog whose pads pass R2 on gets a second word above it, see
 * bpf_pad_passes_r2(). Every pad that keeps the value asks, so the answer is remembered until the
 * next bpf_pads_settle(), also a 'no' ('no_value_word'). Returns 0, BPF_CONFLICT_NO_ROOM or a
 * negative errno.
 */
static int take_value_word(struct bpf_verifier_env *env, struct bpf_subprog_info *sub)
{
	int words = 1 + bpf_pad_passes_r2(env, sub - env->subprog_info, BPF_SITE_CALL);
	int err;

	if (sub->value_off)
		return 0;
	if (sub->no_value_word)
		return BPF_CONFLICT_NO_ROOM;
	sub->hidden_words += words;
	err = bpf_hidden_slots_fit(env);
	if (err <= 0) {
		sub->hidden_words -= words;
		sub->no_value_word = !err;
		return err ?: BPF_CONFLICT_NO_ROOM;
	}
	sub->value_off = -(int)bpf_stack_depth_with_slots(sub);
	return 0;
}

/*
 * Give @sub the hidden words that the entries of its cleanup pads store to, see
 * bpf_pad_cancel_entry_insns(): the "cancelled" word, the save words, and in a program with
 * bpf_throw() the value word. Returns 0, 1 if the stack has no room, or a negative errno.
 */
static int take_cancelled_words(struct bpf_verifier_env *env, struct bpf_subprog_info *sub)
{
	struct bpf_insn_aux_data *aux = env->insn_aux_data;
	struct bpf_pad_place *place;
	struct bpf_pad_plan *plan;
	int i, j, k, err, words = 0;

	/*
	 * As many save words as the entry that saves the most needs. An entry that the program does
	 * not keep counts too: the states that came through it reached sites whose pads test its
	 * words.
	 */
	for (i = sub->start; i < sub[1].start; i++) {
		plan = bpf_pad_plan(&aux[i], BPF_SITE_CANCEL_ENTRY);
		for (j = 0; plan && j < BPF_PAD_MAX_SAVES; j++)
			if (saved_ent(sub, plan, j))
				words = max(words, j + 1);
	}
	sub->hidden_words += 1 + words;
	err = bpf_hidden_slots_fit(env);
	if (err <= 0) {
		sub->hidden_words -= 1 + words;
		return err ?: 1;
	}
	sub->save_words = words;
	sub->save_off = -(int)bpf_stack_depth_with_slots(sub);
	sub->cancelled_off = sub->save_off + words * BPF_REG_SIZE;
	err = env->has_throw ? take_value_word(env, sub) : 0;
	if (err)
		return err < 0 ? err : 1;
	/* the pads of its cancelled frames read the save words: stack slots from now on */
	for (i = sub->start; i < sub[1].start; i++) {
		for (plan = aux[i].pad_plans; plan; plan = plan->next) {
			if (!bpf_site_is_cancelled(plan->kind))
				continue;
			for (j = 0; j < plan->nr_ents; j++) {
				for (k = 0; k < plan->ents[j].nr_cands[0]; k++) {
					place = &plan->ents[j].cand[0][k];
					if (place->loc != BPF_PLACE_SAVED)
						continue;
					place->loc = BPF_PLACE_SPILL;
					place->at = sub->save_off + place->at * BPF_REG_SIZE;
				}
			}
		}
	}
	return 0;
}

/*
 * Decide what the entries of the cleanup pads save, before the other records are looked at. What
 * the entry of a call saves is one answer for all states at the call, see visit_saves(), and a pass
 * has the answer from its start: 'entry_saves_nothing' of the insn after the call, as the pass
 * before left it. Where the answer changes, the pass is repeated ('saves_late'):
 *   - The entry was to save, and the states do not agree on what the frame holds. It saves
 *     nothing from now on, which is no error by itself.
 *   - The entry saved nothing, and the states agree, because this pass keeps more apart. It saves
 *     again, but not in a pass that is repeated because an answer changed ('saves_again'). So the
 *     repeats end: each takes saving away from at least one entry and gives it back to none.
 * The record of an entry that saves nothing is emptied, because the emission reads the record.
 */
static void settle_entries(struct bpf_verifier_env *env)
{
	struct bpf_insn_aux_data *aux = env->insn_aux_data;
	bool level2 = env->log.level & BPF_LOG_LEVEL2;
	struct bpf_pad_plan *plan;
	int i;

	for (i = 0; i < env->prog->len - 1; i++) {
		plan = bpf_pad_plan(&aux[i], BPF_SITE_CANCEL_ENTRY);
		if (!plan)
			continue;
		if (!aux[i + 1].entry_saves_nothing) {
			if (!plan->used || !plan->no_saves)
				continue;
			if (level2)
				verbose(env, "the entry of the landing pad of the call at %d saves nothing: %s\n",
					i, conflict_why[plan->no_saves]);
			aux[i + 1].entry_saves_nothing = true;
			env->saves_late = true;
		} else if (plan->used && plan->saves && !plan->no_saves && !plan->conflict &&
			   !env->saves_again) {
			if (level2)
				verbose(env, "the entry of the landing pad of the call at %d saves again\n",
					i);
			aux[i + 1].entry_saves_nothing = false;
			env->saves_late = true;
		} else {
			plan->nr_ents = 0;
		}
	}
}

/*
 * Give the functions in which a cancellation enters a cleanup pad their hidden words, see
 * take_cancelled_words(). They are taken after all other hidden words, so that they never take the
 * room of a word that the program needs in order to load. A function whose stack has no room for
 * them rejects the program.
 */
static int take_cleanup_pad_words(struct bpf_verifier_env *env)
{
	struct bpf_insn_aux_data *aux = env->insn_aux_data;
	struct bpf_subprog_info *sub;
	struct bpf_pad_plan *plan;
	int i, s, err;
	bool enters;

	for (s = 0; s < env->subprog_cnt; s++) {
		sub = &env->subprog_info[s];
		enters = false;
		for (i = sub->start; sub->has_cleanup_pads && !enters && i < sub[1].start; i++) {
			plan = bpf_pad_plan(&aux[i], BPF_SITE_CANCEL_ENTRY);
			enters = plan && plan->used;
		}
		err = enters ? take_cancelled_words(env, sub) : 0;
		if (err < 0)
			return err;
		if (!err)
			continue;
		print_entered_pad(env, sub, NULL);
		verbose(env, "no room in the stack for the hidden words of func#%d\n", s);
		return -EINVAL;
	}
	return 0;
}

/*
 * Mark the records of the sites that the program keeps ('used'). The main pass cancels states at
 * more sites than that: the first pass takes the edge of may_goto in every loop that nothing else
 * stops, and a loop that turns out to have a trip count gets no may_goto. The states that were
 * cancelled there went on to the callers and were recorded at the calls. Only the records that are
 * marked here are settled, and what a state found at any other site does not count.
 */
void bpf_pads_mark_used(struct bpf_verifier_env *env)
{
	struct bpf_pad_plan *plan;
	int i;

	for (i = 0; i < env->prog->len; i++)
		for (plan = env->insn_aux_data[i].pad_plans; plan; plan = plan->next)
			plan->used = bpf_site_is_used(env, i, plan);
}

/*
 * A pass ended without an error, and all its states have been recorded at the sites. For each site
 * that the program keeps, decide whether its pad can be generated, and give the functions their
 * hidden slots and hidden words. A site without a pad and without another way to continue is an
 * error of the pass, see plan_rejects(), and an unproven insn for the next pass, see
 * bpf_find_unproven_after_pass(). That holds for the records around a cleanup pad as well: a
 * cleanup pad that a cancellation can reach is entered, or the program is rejected.
 */
int bpf_pads_settle(struct bpf_verifier_env *env)
{
	const struct bpf_pad_plan *reject = NULL;
	struct bpf_subprog_info *sub;
	struct bpf_pad_plan *plan;
	int i, s, err, at = 0;
	u64 plans = 0;

	err = bpf_pads_must_unwind(env) ?: sites_of_subprogs(env);
	if (err)
		return err;
	/* sort the releases first: hidden slots are inserted into that order */
	for (i = 0; i < env->prog->len; i++) {
		for (plan = env->insn_aux_data[i].pad_plans; plan; plan = plan->next, plans++) {
			err = order_ents(env, plan);
			if (err)
				return err;
		}
	}
	/* what follows looks at each insn and at the releases of each record a few times */
	err = bpf_add_cost_and_check(env, env->prog->len + BPF_PAD_MAX_ENTS * plans, BPF_COST_XREG);
	if (err)
		return err;
	err = settle_slots(env);
	if (err)
		return err;
	/* if an answer changed, the repeated pass decides about the records */
	settle_entries(env);
	if (env->saves_late)
		return 0;
	for (i = 0; i < env->prog->len; i++) {
		if (env->insn_aux_data[i].pad_plans && bpf_must_abort())
			return -EINTR;
		for (plan = env->insn_aux_data[i].pad_plans; plan; plan = plan->next) {
			if (!plan->used)
				continue;
			sub = bpf_find_containing_subprog(env, i);
			/* the record of an entry is no record of a pad: nothing to settle */
			if (plan->kind != BPF_SITE_CANCEL_ENTRY) {
				err = settle_plan(env, plan);
				if (!err && plan_saves_value(env, plan, sub - env->subprog_info))
					err = take_value_word(env, sub);
				if (err < 0)
					return err;
				plan->conflict = err;
			}
			if (!plan->conflict)
				continue;
			if (!plan_rejects(env, plan)) {
				/*
				 * The frame cannot be cancelled, and the site has another way to
				 * continue: mark the callees as stuck. If that marked a new one,
				 * the pass is repeated. If not, the program still has the site and
				 * no pad, which is an error.
				 */
				err = bpf_pad_skip_faults(env, plan, i);
				if (err)
					return err;
				if (env->faults_late)
					continue;
			}
			/* the first one is the one that the log names */
			if (!reject)
				at = i;
			reject = reject ?: plan;
		}
	}
	/*
	 * The error is raised here, after all records: a pass can have several sites whose missing
	 * pad shows only now, and the next pass has to react to each of them, see
	 * bpf_find_unproven_after_pass() and bpf_pads_note_causes(). It also comes after the check
	 * that the hidden words fit.
	 */
	if (reject) {
		err = bpf_hidden_slots_settle(env);
		if (err)
			return min(err, 0);
		bpf_pad_log(env, at, reject);
		return -EINVAL;
	}
	if (env->faults_late)
		return 0;
	err = take_cleanup_pad_words(env);
	if (err)
		return err;
	err = bpf_hidden_slots_settle(env);
	if (err)
		return min(err, 0);
	/* all accesses of the program to its stack are known: the hidden words go below them */
	for (s = 0; s < env->subprog_cnt; s++) {
		sub = &env->subprog_info[s];
		if (sub->hidden_words)
			bpf_stack_take_hidden_words(sub);
	}
	return 0;
}

/* Does a site at the insn of @aux reject the program, see bpf_pads_settle()? */
bool bpf_pads_conflict(struct bpf_verifier_env *env, const struct bpf_insn_aux_data *aux)
{
	const struct bpf_pad_plan *plan;

	for (plan = aux->pad_plans; plan; plan = plan->next)
		if (plan->used && plan_rejects(env, plan))
			return true;
	return false;
}

static bool loop_is_in(struct bpf_verifier_env *env, int l, int h)
{
	return l == h || bpf_is_nested_loop(env, l, h);
}

/*
 * Is @n a conditional jump that leaves the loop @h? Unlike bpf_insn_leaves_loop(), this counts a
 * jump in a loop inside @h: a loop can have its only exit there.
 */
static bool jump_leaves_loop(struct bpf_verifier_env *env, int h, int n)
{
	const struct bpf_insn *insn = &env->prog->insnsi[n];

	if (!bpf_insn_is_cond_jump(insn->code) || BPF_OP(insn->code) == BPF_JCOND ||
	    !loop_is_in(env, bpf_loop_at_index(env, n), h))
		return false;
	return !loop_is_in(env, bpf_loop_at_index(env, n + insn->off + 1), h) ||
	       !loop_is_in(env, bpf_loop_at_index(env, n + 1), h);
}

/*
 * Did the pass cancel a frame at the insn of @aux, an access to arena or a may_goto of the program?
 * An access at which no frame holds anything has no record, see check_arena_site().
 */
static bool left_at_insn(const struct bpf_insn_aux_data *aux)
{
	const struct bpf_pad_plan *plan;

	if (aux->fault_skips)
		return false;
	if (aux->fault_empty)
		return true;
	for (plan = aux->pad_plans; plan; plan = plan->next)
		if (plan->visited &&
		    (plan->kind == BPF_SITE_FAULT || plan->kind == BPF_SITE_MAY_GOTO))
			return true;
	return false;
}

/*
 * The pad of @plan, the record of a site at @insn_idx, cannot be generated, and that is an error of
 * the pass. Mark what can make the next pass succeed.
 *
 * The callees that were cancelled at the call are marked for note_causes_below(). A function is
 * verified once for several of its calls, and two calls that each give a loop a trip count can be
 * joined into a state that gives it none. The loop then gets a may_goto, and the calls become
 * sites:
 *
 *	static long count(long step, long end)		count(1, 1000000);
 *	{						count(-1, -999993);
 *		long i = 0;
 *		do i += step; while (i != end);
 *		return i;
 *	}
 *
 * Kept apart, neither call is cancelled. The calls do not say what to keep apart, because their
 * arguments are constants, so the causes are recorded in the callee.
 *
 * If a reference has no location, or nothing tells whether it is held, no pass that keeps more
 * apart helps. The callees that release an argument which the call could hand over ask for it
 * ('asks_args'), see hand_over_more() in verifier.c. A cancelled frame did not leave at its call,
 * so its function is marked for ask_below_cleanup_pads().
 */
static void note_causes(struct bpf_verifier_env *env, int insn_idx, const struct bpf_pad_plan *plan)
{
	struct bpf_subprog_info *sub = env->subprog_info;
	int s;

	/* what try_more() in verifier.c is for, see 'ref_conflict' */
	env->ref_conflict |= conflict_of_ref(env, plan) ||
			     plan->conflict == BPF_CONFLICT_NO_RELEASE;
	if ((plan->kind == BPF_SITE_CALL || plan->kind == BPF_SITE_CANCEL_CALL) &&
	    conflict_of_ref(env, plan)) {
		bpf_pad_for_each_callee(plan, s)
			sub[s].asks_args |= sub[s].releases_args;
	} else if (bpf_site_is_cancelled(plan->kind) && conflict_of_ref(env, plan)) {
		bpf_find_containing_subprog(env, insn_idx)->cleanup_pad_ref_conflict = true;
	}
	if (bpf_site_base(plan->kind) != BPF_SITE_CANCEL_CALL)
		return;
	bpf_pad_for_each_callee(plan, s)
		sub[s].below_conflict = true;
}

/*
 * For each function with 'cleanup_pad_ref_conflict', see note_causes(), the callees of its calls
 * that lead to a cleanup pad ask for a hand-over. A cancelled frame does not know which entry it
 * came through, so the callees of all such calls ask.
 */
static void ask_below_cleanup_pads(struct bpf_verifier_env *env)
{
	struct bpf_subprog_info *sub = env->subprog_info;
	const struct bpf_pad_plan *entry;
	int f, i, s;

	for (f = 0; f < env->subprog_cnt; f++) {
		if (!sub[f].cleanup_pad_ref_conflict)
			continue;
		for (i = sub[f].start; i < sub[f + 1].start; i++) {
			entry = bpf_pad_plan(&env->insn_aux_data[i], BPF_SITE_CANCEL_ENTRY);
			if (!entry || !entry->visited)
				continue;
			bpf_pad_for_each_callee(entry, s)
				sub[s].asks_args |= sub[s].releases_args;
		}
	}
}

/*
 * The pass has an error, and a cancellation entered a cleanup pad in it: a state went through the
 * entry of a call, see bpf_pad_enter(). That may be so only because two calls are verified
 * together, like the calls of count() above with a cleanup pad after them. The error can then be
 * anywhere, and the pass that keeps the two calls apart has none. So after a pass with any error,
 * mark every function in which a state entered a cleanup pad, for note_causes_below(). No verdict
 * rests on the marks. Only a load that is rejected pays for them, in load time.
 */
static void note_entered(struct bpf_verifier_env *env)
{
	const struct bpf_insn_aux_data *aux = env->insn_aux_data;
	const struct bpf_pad_plan *plan;
	struct bpf_subprog_info *sub;
	int i, s;

	for (s = 0; s < env->subprog_cnt; s++) {
		sub = &env->subprog_info[s];
		if (!sub->has_cleanup_pads || sub->below_conflict)
			continue;
		bpf_add_cost(env, sub[1].start - sub->start, BPF_COST_SCAN);
		for (i = sub->start; !sub->below_conflict && i < sub[1].start; i++) {
			plan = bpf_pad_plan(&aux[i], BPF_SITE_CANCEL_ENTRY);
			sub->below_conflict = plan && plan->visited;
		}
	}
}

/*
 * Record the causes of the errors of the pass in the functions that note_causes() and
 * note_entered() marked, and in the functions that were cancelled below them: the calls, accesses
 * to arena and may_gotos of the program at which a function is cancelled, and the conditional jumps
 * that leave a loop which has a may_goto of the verifier. One walk serves all errors.
 */
static void note_causes_below(struct bpf_verifier_env *env)
{
	const struct bpf_insn_aux_data *aux = env->insn_aux_data;
	struct bpf_subprog_info *sub = env->subprog_info;
	int i, n, h, s, c, top = 0, cnt = env->subprog_cnt;
	const struct bpf_pad_plan *below;
	bool guards;
	int *stack;

	for (s = 0; s < cnt && !sub[s].below_conflict; s++)
		;
	if (s == cnt)
		return;
	/* a function is pushed once, when it gets its mark */
	stack = kvmalloc_array(cnt, sizeof(*stack), BPF_VERIFIER_GFP);
	if (!stack) {
		env->no_mem = true;
		return;
	}
	for (; s < cnt; s++)
		if (sub[s].below_conflict)
			stack[top++] = s;
	while (top) {
		s = stack[--top];
		/*
		 * A signal ends the walk. The budget of the pass does not: the pass that has the
		 * error can be over it already, and the next passes need the causes all the same.
		 */
		bpf_add_cost(env, sub[s + 1].start - sub[s].start, BPF_COST_SCAN);
		env->aborted |= bpf_must_abort();
		if (env->aborted)
			break;
		for (i = sub[s].start; i < sub[s + 1].start; i++) {
			for (below = aux[i].pad_plans; below; below = below->next) {
				if ((bpf_site_base(below->kind) != BPF_SITE_CANCEL_CALL &&
				     below->kind != BPF_SITE_CANCEL_ENTRY) || !below->visited)
					continue;
				/*
				 * The frame is cancelled at this call, or continues in the cleanup
				 * pad after it. The jumps that can skip the call are a cause,
				 * whatever cancelled the callee: the stack check of a recursion is
				 * no insn that could be recorded.
				 */
				bpf_note_controlled_cause(env, i);
				bpf_pad_for_each_callee(below, c) {
					if (sub[c].below_conflict)
						continue;
					sub[c].below_conflict = true;
					stack[top++] = c;
				}
			}
		}
	}
	kvfree(stack);
	for (s = 0; s < cnt; s++) {
		guards = false;
		for (i = sub[s].start; sub[s].below_conflict && i < sub[s + 1].start; i++) {
			if (left_at_insn(&aux[i]))
				bpf_note_controlled_cause(env, i);
			if (!aux[i].loop_guard || bpf_flow_guard_is_guess(env, i))
				continue;
			h = bpf_loop_at_index(env, i);
			aux[h].loop->guard_is_cause = guards = true;
		}
		if (!guards)
			continue;
		/* a jump is asked about the marked loops that it is in: LOOP_STACK_SIZE at most */
		bpf_add_cost(env, sub[s + 1].start - sub[s].start, BPF_COST_SCAN);
		for (n = sub[s].start; n < sub[s + 1].start; n++) {
			for (h = bpf_loop_at_index(env, n); h >= 0; h = aux[h].loop_header) {
				if (!aux[h].loop->guard_is_cause || !jump_leaves_loop(env, h, n))
					continue;
				bpf_note_unproven_cause(env, n);
				break;
			}
		}
		for (n = sub[s].start; n < sub[s + 1].start; n++)
			if (aux[n].loop)
				aux[n].loop->guard_is_cause = false;
	}
}

/*
 * The pass ended with an error. Record its causes for the next pass: for each site whose missing
 * pad is an error, whether a state found it in the pass, see unwind_frame() and check_arena_site(),
 * or bpf_pads_settle() did, and for any error if a cancellation entered a cleanup pad, see
 * note_entered().
 */
void bpf_pads_note_causes(struct bpf_verifier_env *env)
{
	const struct bpf_pad_plan *plan;
	int i, s;

	for (s = 0; s < env->subprog_cnt; s++) {
		env->subprog_info[s].below_conflict = false;
		env->subprog_info[s].cleanup_pad_ref_conflict = false;
		env->subprog_info[s].asks_args = 0;
	}
	env->ref_conflict = false;
	for (i = 0; i < env->prog->len; i++)
		for (plan = env->insn_aux_data[i].pad_plans; plan; plan = plan->next)
			if (plan->failed || (plan->used && plan_rejects(env, plan)))
				note_causes(env, i, plan);
	ask_below_cleanup_pads(env);
	note_entered(env);
	note_causes_below(env);
	/* The caller checks the limits before the next pass. This is for a load that ends here. */
	bpf_check_limits(env);
}

/*
 * Log that subprog @s cannot be cancelled, and the insn at which it was marked. The mark is kept
 * for later passes, see check_funcs(), and the pass that is loaded may not reach that insn.
 */
static void print_stuck(struct bpf_verifier_env *env, int s)
{
	const struct bpf_subprog_info *sub = &env->subprog_info[s];
	int by = bpf_find_containing_subprog(env, sub->stuck_insn) - env->subprog_info;

	verbose(env, "func#%d cannot unwind", s);
	switch (sub->stuck_by) {
	case BPF_STUCK_NO_PAD:
		verbose(env, ", the call at %u has no landing pad for it", sub->stuck_insn);
		break;
	case BPF_STUCK_CALLED:
		verbose(env, ", func#%d calls it at %u and cannot unwind", by, sub->stuck_insn);
		break;
	case BPF_STUCK_CAME_BACK:
		verbose(env, ", it came back to the call at %u in func#%d, which cannot unwind",
			sub->stuck_insn, by);
		break;
	default:
		verbose(env, " at %u", sub->stuck_insn);
		break;
	}
	verbose(env, ": its may_goto jumps, its arena accesses are skipped\n");
}

/*
 * Log at level 2 the pads of the sites that the program keeps, the functions that cannot be
 * cancelled, and the functions that have hidden slots
 */
void bpf_pads_log(struct bpf_verifier_env *env)
{
	static const char * const group[] = {
		[BPF_PAD_GROUP_RCU]	= "rcu",
		[BPF_PAD_GROUP_PREEMPT]	= "preempt",
		[BPF_PAD_GROUP_LOCKS]	= "locks",
		[BPF_PAD_GROUP_REFS]	= "refs",
	};
	const struct bpf_subprog_info *sub;
	const struct bpf_pad_plan *plan;
	int i, s, g;

	if (!(env->log.level & BPF_LOG_LEVEL2))
		return;
	for (i = 0; i < env->prog->len; i++)
		for (plan = env->insn_aux_data[i].pad_plans; plan; plan = plan->next)
			if (plan->used)
				print_plan(env, i, plan);
	for (s = 0; s < env->subprog_cnt; s++) {
		sub = &env->subprog_info[s];
		if (sub->stuck)
			print_stuck(env, s);
		if (!sub->slots)
			continue;
		verbose(env, "func#%d has hidden slots for:", s);
		for (g = 0; g < BPF_PAD_NR_GROUPS; g++)
			if (sub->slots & BIT(g))
				verbose(env, " %s", group[g]);
		verbose(env, "\n");
	}
}

/*
 * Does @insn return to the caller? exit does, and so do a tail call that is taken and an LD_ABS or
 * LD_IND that fails. unwind_exit does not: the caller is unwound in turn.
 */
static bool insn_returns(const struct bpf_insn *insn)
{
	if (insn->code == (BPF_JMP | BPF_EXIT))
		return !bpf_is_unwind_exit(insn);
	return bpf_insn_has_hidden_exit(insn);
}

/*
 * Find the code that a cancelled frame can run, in the functions that have a cleanup pad. Pad code
 * ('cleanup_pad_code') is what can be reached from the first insn of a cleanup pad: a cancelled
 * frame starts there and follows edges of the control flow graph. The normal path is what can be
 * reached from the first insn of the function without the jump of an unwind_goto. The rest is the
 * program's landing pad of a typed catch, which no cancelled frame runs:
 *
 *	   call a		   normal path
 *	   unwind_goto 1f
 *	   call b
 *	   unwind_goto 2f
 *	   exit
 *	2: if r0 != 7 goto 3f	   a typed catch
 *	   r0 = 0
 *	   exit
 *	1: call dtor		   pad code
 *	3: unwind_exit
 *
 * A function is MIXED ('cleanup_pads_mixed') if one of its insns is pad code and on the normal path
 * as well: the normal path falls or jumps into a cleanup pad, a cleanup pad jumps back before its
 * call, or the function has no exit. In any other function a frame gets from the normal path into
 * pad code in two ways only: by the jump of an unwind_goto, and through an entry.
 *
 * Two edges are not followed. One goes from a tail call, LD_ABS or LD_IND to the exit insn that
 * stands for its return, which is often the unwind_exit of the cleanup pads. The other goes from
 * the call of a subprog that does not return, see bpf_compute_might_return(), to the insn after it,
 * where a compiler often puts the cleanup pad of that call. A trap stands there if that code is
 * dead, see bpf_opt_hard_wire_dead_code_branches().
 */
static int find_pad_code(struct bpf_verifier_env *env)
{
	const struct bpf_insn *insns = env->prog->insnsi, *insn;
	struct bpf_insn_aux_data *aux = env->insn_aux_data;
	int i, p, t, s, cnt, len = env->prog->len, err = 0;
	struct bpf_subprog_info *sub;
	unsigned long *pad, *normal;
	struct bpf_iarray *succ;
	bool changed;

	pad = bitmap_zalloc(len, BPF_VERIFIER_GFP);
	normal = bitmap_zalloc(len, BPF_VERIFIER_GFP);
	if (!pad || !normal) {
		err = -ENOMEM;
		goto out;
	}
	for (s = 0; s < env->subprog_cnt; s++)
		if (env->subprog_info[s].has_cleanup_pads)
			__set_bit(env->subprog_info[s].start, normal);
	for (i = 0; i < len; i++)
		if (aux[i].cleanup_pad)
			__set_bit(i + 1 + bpf_jmp_offset(&insns[i]), pad);
	/* the successors of an insn come before it in the postorder: walk that from its end */
	do {
		changed = false;
		err = bpf_add_cost_and_check(env, env->cfg.cur_postorder, BPF_COST_SCAN);
		if (err)
			goto out;
		for (p = env->cfg.cur_postorder - 1; p >= 0; p--) {
			i = env->cfg.insn_postorder[p];
			if (!test_bit(i, pad) && !test_bit(i, normal))
				continue;
			insn = &insns[i];
			s = bpf_pseudo_call(insn) ? bpf_find_subprog(env, i + 1 + insn->imm) : -1;
			if (s >= 0 && !env->subprog_info[s].might_return) {
				/* the callee does not return: only its landing pad follows */
				t = i + 1 < len && bpf_is_unwind_goto(insn + 1) ?
				    i + 2 + bpf_jmp_offset(insn + 1) : -1;
				if (t >= 0 && test_bit(i, pad) && !__test_and_set_bit(t, pad))
					changed = true;
				continue;
			}
			succ = bpf_insn_successors(env, i);
			cnt = insn_returns(insn) ? min(succ->cnt, 1) : succ->cnt;
			for (t = 0; t < cnt; t++) {
				if (test_bit(i, pad) && !__test_and_set_bit(succ->items[t], pad))
					changed = true;
				/* the second successor of an unwind_goto is its jump */
				if (test_bit(i, normal) && !(t && bpf_is_unwind_goto(insn)) &&
				    !__test_and_set_bit(succ->items[t], normal))
					changed = true;
			}
		}
	} while (changed);
	for (s = 0; s < env->subprog_cnt; s++) {
		sub = &env->subprog_info[s];
		for (i = sub->start; sub->has_cleanup_pads && i < sub[1].start; i++) {
			aux[i].cleanup_pad_code = test_bit(i, pad);
			if (sub->cleanup_pads_mixed || !test_bit(i, pad) || !test_bit(i, normal))
				continue;
			sub->cleanup_pads_mixed = true;
			if (env->log.level & BPF_LOG_LEVEL2)
				verbose(env,
					"insn %d of func#%d is on the normal path and in a landing pad that only resumes\n",
					i, s);
		}
	}
out:
	bitmap_free(pad);
	bitmap_free(normal);
	return err;
}

/*
 * Find the cleanup pads of the program on the control flow graph, before the main pass. The landing
 * pad of an unwind_goto is a cleanup pad ('cleanup_pad' in the aux data of the unwind_goto) if,
 * from its first insn, no path in the function reaches an insn that returns to the caller, see
 * insn_returns(), and some path reaches unwind_exit:
 *
 *	   ~Guard()		   try { } catch (...)	   noexcept
 *
 *	   call foo		   call foo		   call foo
 *	   unwind_goto pad	   unwind_goto pad	   unwind_goto pad
 *	   ...			   ...			   ...
 *    pad: r6 = r0		   call begin_catch	   call terminate
 *	   call dtor		   ...			   goto -1
 *	   r0 = r6		   r0 = 0
 *	   unwind_exit		   exit
 *
 *	   a cleanup pad	   returns		   no unwind_exit
 *
 * A typed catch reaches its handler by a branch on a value, so its landing pad returns. Landing
 * pads that share their last insns are judged one by one. A cleanup pad can jump back before its
 * call, so a cancelled frame need not run cleanup code only. The verifier relies on one thing: no
 * insn that the frame can reach returns to the caller. The answer depends on the insns alone, so it
 * is the same in every pass.
 */
int bpf_find_cleanup_pads(struct bpf_verifier_env *env)
{
	const struct bpf_insn *insns = env->prog->insnsi, *insn;
	int i, p, t, pad, cnt, len = env->prog->len, err = 0;
	unsigned long *returns, *resumes;
	struct bpf_iarray *succ;
	bool changed, ret, res, found = false;

	for (i = 0; i < len && !bpf_is_unwind_goto(&insns[i]); i++)
		;
	if (i == len)
		return 0;
	returns = bitmap_zalloc(len, BPF_VERIFIER_GFP);
	resumes = bitmap_zalloc(len, BPF_VERIFIER_GFP);
	if (!returns || !resumes) {
		err = -ENOMEM;
		goto out;
	}
	for (i = 0; i < len; i++) {
		if (insn_returns(&insns[i]))
			__set_bit(i, returns);
		if (bpf_is_unwind_exit(&insns[i]))
			__set_bit(i, resumes);
	}
	/* an insn reaches what its successors reach, and those come first in the postorder */
	do {
		changed = false;
		err = bpf_add_cost_and_check(env, env->cfg.cur_postorder, BPF_COST_SCAN);
		if (err)
			goto out;
		for (p = 0; p < env->cfg.cur_postorder; p++) {
			i = env->cfg.insn_postorder[p];
			insn = &insns[i];
			ret = test_bit(i, returns);
			res = test_bit(i, resumes);
			succ = bpf_insn_successors(env, i);
			/*
			 * The edge of a tail call or LD_ABS to the exit insn that stands for its
			 * return is not followed: the insn returns, whatever that exit is.
			 */
			cnt = insn_returns(insn) ? min(succ->cnt, 1) : succ->cnt;
			for (t = 0; t < cnt; t++) {
				ret |= test_bit(succ->items[t], returns);
				res |= test_bit(succ->items[t], resumes);
			}
			if (ret && !__test_and_set_bit(i, returns))
				changed = true;
			if (res && !__test_and_set_bit(i, resumes))
				changed = true;
		}
	} while (changed);
	for (i = 0; i < len; i++) {
		insn = &insns[i];
		if (!bpf_is_unwind_goto(insn))
			continue;
		pad = i + 1 + bpf_jmp_offset(insn);
		ret = test_bit(pad, returns);
		res = test_bit(pad, resumes);
		env->insn_aux_data[i].cleanup_pad = !ret && res;
		if (!ret && res)
			bpf_find_containing_subprog(env, i)->has_cleanup_pads = found = true;
		if (!(env->log.level & BPF_LOG_LEVEL2))
			continue;
		verbose(env, "landing pad at %d of the call at %d %s\n", pad, i - 1,
			ret ? "returns" : res ? "only resumes" : "has no unwind_exit");
	}
	err = found ? find_pad_code(env) : 0;
out:
	bitmap_free(returns);
	bitmap_free(resumes);
	return err;
}
