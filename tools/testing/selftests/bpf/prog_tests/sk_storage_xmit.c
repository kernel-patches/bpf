// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Meta Platforms, Inc. and affiliates. */

#define _GNU_SOURCE
#include <sched.h>
#include <pthread.h>
#include <test_progs.h>
#include "network_helpers.h"
#include "sk_storage_xmit.skel.h"

/* Round trips in each phase: the hint needs a few rounds of 256 transmits */
#define NR_TRIPS	1000
#define TIMEOUT_NS	(10ULL * 1000 * 1000 * 1000)

struct pair {
	int cli;
	int srv;
};

static bool stop;
static int trips;
static int pp_err;

/* A round trip sends a data segment from cli and one from srv */
static bool round_trip(struct pair *p)
{
	char c = 0;

	return send(p->cli, &c, 1, 0) == 1 && recv(p->srv, &c, 1, 0) == 1 &&
	       send(p->srv, &c, 1, 0) == 1 && recv(p->cli, &c, 1, 0) == 1;
}

static void *ping_pong(void *arg)
{
	struct pair *p = arg;
	cpu_set_t set;

	/* Keep all transmits on one CPU, so that its slots become hot */
	CPU_ZERO(&set);
	CPU_SET(sched_getcpu(), &set);
	sched_setaffinity(0, sizeof(set), &set);
	while (!READ_ONCE(stop)) {
		if (!round_trip(p)) {
			WRITE_ONCE(pp_err, errno ?: EIO);
			break;
		}
		WRITE_ONCE(trips, trips + 1);
	}
	WRITE_ONCE(stop, true);
	return NULL;
}

static struct sk_storage_xmit *load(int cg)
{
	struct sk_storage_xmit *skel;

	skel = sk_storage_xmit__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		return NULL;
	skel->links.egress = bpf_program__attach_cgroup(skel->progs.egress, cg);
	if (!ASSERT_OK_PTR(skel->links.egress, "attach_cgroup")) {
		sk_storage_xmit__destroy(skel);
		return NULL;
	}
	return skel;
}

/* Delete the elements of cli for NR_TRIPS round trips, and at least once */
static void churn(struct sk_storage_xmit *skel, struct pair *p)
{
	struct bpf_map *a = skel->maps.sk_a, *b = skel->maps.sk_b;
	__u64 end = get_time_ns() + TIMEOUT_NS;
	int done = READ_ONCE(trips) + NR_TRIPS;
	int deleted = 0;

	while (!READ_ONCE(stop) && get_time_ns() < end &&
	       (READ_ONCE(trips) < done || !deleted)) {
		deleted += !bpf_map__delete_elem(a, &p->cli, sizeof(p->cli), 0);
		deleted += !bpf_map__delete_elem(b, &p->cli, sizeof(p->cli), 0);
	}
	ASSERT_GT(deleted, 0, "deleted");
}

static __u64 value_of(const struct bpf_map *map, int fd)
{
	__u64 v = 0;

	ASSERT_OK(bpf_map__lookup_elem(map, &fd, sizeof(fd), &v, sizeof(v), 0),
		  bpf_map__name(map));
	return v;
}

static void check_values(struct sk_storage_xmit *skel, struct pair *p)
{
	char c = 0;

	/* One more send makes the elements of cli again */
	ASSERT_EQ(send(p->cli, &c, 1, 0), 1, "send");
	ASSERT_EQ(recv(p->srv, &c, 1, 0), 1, "recv");
	ASSERT_GE(value_of(skel->maps.sk_a, p->cli), 1, "sk_a value");
	ASSERT_GE(value_of(skel->maps.sk_b, p->cli), 1, "sk_b value");
}

void serial_test_sk_storage_xmit(void)
{
	struct pair p = { .cli = -1, .srv = -1 };
	struct sk_storage_xmit *skel = NULL;
	pthread_t thread;
	int cg, lfd;

	WRITE_ONCE(stop, false);
	WRITE_ONCE(trips, 0);
	WRITE_ONCE(pp_err, 0);
	cg = test__join_cgroup("/sk_storage_xmit");
	if (!ASSERT_OK_FD(cg, "join_cgroup"))
		return;
	lfd = start_server(AF_INET6, SOCK_STREAM, "::1", 0, 0);
	if (!ASSERT_OK_FD(lfd, "start_server"))
		goto out;
	p.cli = connect_to_fd(lfd, 0);
	if (!ASSERT_OK_FD(p.cli, "connect_to_fd"))
		goto out;
	p.srv = accept(lfd, NULL, NULL);
	if (!ASSERT_OK_FD(p.srv, "accept"))
		goto out;
	skel = load(cg);
	if (!skel)
		goto out;
	if (!ASSERT_OK(pthread_create(&thread, NULL, ping_pong, &p),
		       "pthread_create"))
		goto out;
	churn(skel, &p);
	/* Free the maps under traffic, and load them again */
	sk_storage_xmit__destroy(skel);
	skel = load(cg);
	if (skel)
		churn(skel, &p);
	WRITE_ONCE(stop, true);
	pthread_join(thread, NULL);
	ASSERT_OK(pp_err, "ping_pong");
	ASSERT_GE(trips, 2 * NR_TRIPS, "round trips");
	if (skel)
		check_values(skel, &p);
out:
	sk_storage_xmit__destroy(skel);
	if (p.srv >= 0)
		close(p.srv);
	if (p.cli >= 0)
		close(p.cli);
	if (lfd >= 0)
		close(lfd);
	close(cg);
}
