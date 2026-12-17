/* SPDX-License-Identifier: GPL-2.0 */
/* Copyright (c) 2019 Facebook */
#ifndef _BPF_SK_STORAGE_H
#define _BPF_SK_STORAGE_H

#include <linux/rculist.h>
#include <linux/list.h>
#include <linux/hash.h>
#include <linux/types.h>
#include <linux/spinlock.h>
#include <linux/bpf.h>
#include <net/sock.h>
#include <uapi/linux/sock_diag.h>
#include <uapi/linux/btf.h>
#include <linux/bpf_local_storage.h>
#include <linux/jump_label.h>
#include <linux/percpu.h>
#include <linux/prefetch.h>

struct sock;

void bpf_sk_storage_free(struct sock *sk);

extern const struct bpf_func_proto bpf_sk_storage_get_proto;
extern const struct bpf_func_proto bpf_sk_storage_delete_proto;
extern const struct bpf_func_proto bpf_sk_storage_get_tracing_proto;
extern const struct bpf_func_proto bpf_sk_storage_delete_tracing_proto;

struct bpf_local_storage_elem;
struct bpf_sk_storage_diag;
struct sk_buff;
struct nlattr;

#ifdef CONFIG_BPF_SYSCALL
DECLARE_STATIC_KEY_FALSE(bpf_sk_storage_xmit_key);

/* Per CPU hint of the TCP transmit hooks, see net/core/bpf_sk_storage.c */
struct bpf_sk_storage_xmit {
	u16 seen;		/* Slots of cache[] looked up in this round */
	u8 round;		/* Transmits with a marked slot, wraps at 256 */
};

DECLARE_PER_CPU_ALIGNED(struct bpf_sk_storage_xmit, bpf_sk_storage_xmit);

void bpf_sk_storage_prefetch_hot(const struct sock *sk, unsigned long hot);

/*
 * Prefetch cache[] of the storage of sk before a TCP transmit, so that an
 * egress program does not wait for it. There is no RCU read lock: the storage
 * can be freed at any time, so only prefetch it and never load from it.
 * On x86-64, clang emits no instruction for prefetch(), so use prefetchw().
 */
static inline void bpf_sk_storage_prefetch_cache(const struct sock *sk)
{
	const void *storage;
	u16 seen;

	if (!static_branch_unlikely(&bpf_sk_storage_xmit_key))
		return;
	seen = this_cpu_read(bpf_sk_storage_xmit.seen);
	if (!seen)
		return;
	storage = rcu_access_pointer(sk->sk_bpf_storage);
	if (!storage)
		return;
	/*
	 * cache[] is at the start of the storage. Prefetch the second cache line
	 * only when a marked slot is in it.
	 */
	prefetchw(storage);
	if (fls(seen) * sizeof(void *) > SMP_CACHE_BYTES)
		prefetchw(storage + SMP_CACHE_BYTES);
}

/* Prefetch the values of sk in the slots seen in this round of 256 transmits */
static inline void bpf_sk_storage_prefetch_values(const struct sock *sk)
{
	u16 seen;

	if (!static_branch_unlikely(&bpf_sk_storage_xmit_key))
		return;
	seen = this_cpu_read(bpf_sk_storage_xmit.seen);
	if (!seen)
		return;
	if (unlikely(!this_cpu_inc_return(bpf_sk_storage_xmit.round)))
		this_cpu_write(bpf_sk_storage_xmit.seen, 0);
	if (rcu_access_pointer(sk->sk_bpf_storage))
		bpf_sk_storage_prefetch_hot(sk, seen);
}

int bpf_sk_storage_clone(const struct sock *sk, struct sock *newsk);
struct bpf_sk_storage_diag *
bpf_sk_storage_diag_alloc(const struct nlattr *nla_stgs);
void bpf_sk_storage_diag_free(struct bpf_sk_storage_diag *diag);
int bpf_sk_storage_diag_put(struct bpf_sk_storage_diag *diag,
			    struct sock *sk, struct sk_buff *skb,
			    int stg_array_type,
			    unsigned int *res_diag_size);
#else
static inline void bpf_sk_storage_prefetch_cache(const struct sock *sk) {}
static inline void bpf_sk_storage_prefetch_values(const struct sock *sk) {}
static inline int bpf_sk_storage_clone(const struct sock *sk,
				       struct sock *newsk)
{
	return 0;
}
static inline struct bpf_sk_storage_diag *
bpf_sk_storage_diag_alloc(const struct nlattr *nla)
{
	return NULL;
}
static inline void bpf_sk_storage_diag_free(struct bpf_sk_storage_diag *diag)
{
}
static inline int bpf_sk_storage_diag_put(struct bpf_sk_storage_diag *diag,
					  struct sock *sk, struct sk_buff *skb,
					  int stg_array_type,
					  unsigned int *res_diag_size)
{
	return 0;
}
#endif

#endif /* _BPF_SK_STORAGE_H */
