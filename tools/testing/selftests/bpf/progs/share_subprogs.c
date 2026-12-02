// SPDX-License-Identifier: GPL-2.0
#include "bpf_tracing_net.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "bpf_experimental.h"
#include "../test_kmods/bpf_testmod.h"

char _license[] SEC("license") = "GPL";

int zero, traced;

static __noinline int inc(int x)
{
	return x + 1;
}

__noinline int add(int x, int y)
{
	bpf_stream_printk(BPF_STDOUT, "%d", x);
	return inc(x) + y;
}

__noinline int throws(int x)
{
	if (x)
		bpf_throw(5);
	return 0;
}

SEC("tc")
int first(struct __sk_buff *skb)
{
	return add(1, 2);
}

SEC("tc")
int second(struct __sk_buff *skb)
{
	return inc(zero) + add(10, 20);
}

SEC("tc")
int third(struct __sk_buff *skb)
{
	return throws(inc(zero));
}

static __noinline __u64 down(__u64 n)
{
	while (n > 7) {
		n--;
		barrier_var(n);
	}
	return n;
}

__u64 buf[8];

/* It is out of bounds when may_goto ends the loop */
SEC("tc")
int bounded(struct __sk_buff *skb)
{
	return buf[down(skb->len & 0xffff)];
}

SEC("tc")
int unbounded(struct __sk_buff *skb)
{
	return down(buf[0]);
}

SEC("?fentry")
int BPF_PROG(tracer)
{
	traced++;
	return 0;
}

/* The shared function is valid for one member, and not for the other one */
#define PAIR(test, s, ops, member1, member2, func, arg)			\
	SEC("?struct_ops" s) long test##_1(__u64 *ctx)				\
	{									\
		func(arg);							\
		return 0;							\
	}									\
	SEC("?struct_ops") long test##_2(__u64 *ctx)				\
	{									\
		func(arg);							\
		return 0;							\
	}									\
	SEC("?.struct_ops") struct ops test = {					\
		.member1 = (void *)test##_1,					\
		.member2 = (void *)test##_2,					\
	}

__noinline int set_opt(struct sock *sk __arg_trusted)
{
	int one = 1;

	return bpf_setsockopt(sk, SOL_TCP, TCP_NODELAY, &one, sizeof(one));
}

void bpf_qdisc_watchdog_schedule(struct Qdisc *sch, u64 expire, u64 delta_ns) __ksym;

__noinline int watchdog(struct Qdisc *sch __arg_trusted)
{
	bpf_qdisc_watchdog_schedule(sch, 0, 0);
	return 0;
}

__noinline int pid(__u64 *ctx __arg_ctx)
{
	struct task_struct *task = (void *)ctx[1];

	return traced = task ? task->pid : 0;
}

static __noinline int sleeps(int *p)
{
	return bpf_copy_from_user(p, sizeof(*p), NULL);
}

struct {
	__uint(type, BPF_MAP_TYPE_DEVMAP);
	__uint(max_entries, 1);
	__type(key, int);
	__type(value, int);
} devmap SEC(".maps");

static __noinline int lookup(int *key)
{
	bpf_rcu_read_lock();
	traced = !bpf_map_lookup_elem(&devmap, key);
	bpf_rcu_read_unlock();
	return 0;
}

PAIR(sleep, ".s", bpf_testmod_ops3, test_2, test_1, sleeps, &traced);
PAIR(rcu, ".s", bpf_testmod_ops3, test_2, test_1, lookup, &zero);
PAIR(helper, "", tcp_congestion_ops, init, release, set_opt, (void *)ctx[0]);
PAIR(kfunc, "", Qdisc_ops, dequeue, reset, watchdog, (void *)ctx[0]);
PAIR(context, "", bpf_testmod_ops, test_maybe_null, test_2, pid, ctx);
PAIR(cookie, "", Qdisc_ops, reset, dequeue, throws, zero);
