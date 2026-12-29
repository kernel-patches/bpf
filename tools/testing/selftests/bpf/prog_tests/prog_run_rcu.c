// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include <sched.h>
#include <test_progs.h>
#include <network_helpers.h>
#include <sys/wait.h>

#include "test_prog_run_rcu.skel.h"

#define NR_RUNNERS		2 /* size of started[] in the program */
#define NR_GRACE_PERIODS	20
#define RUN_SECS		10
#define BUDGET_NS		(5 * 1000000000ULL)

/* Repeats until a signal arrives. The alarm is for the case that the parent
 * is stuck waiting for RCU.
 */
static void run_forever(int prog_fd, int cpu, int runner)
{
	struct __sk_buff skb = { .mark = runner };
	LIBBPF_OPTS(bpf_test_run_opts, topts,
		.data_in = &pkt_v4,
		.data_size_in = sizeof(pkt_v4),
		.ctx_in = &skb,
		.ctx_size_in = sizeof(skb),
		.repeat = 0xffffffff,
	);
	cpu_set_t cpus;
	sigset_t set;

	CPU_ZERO(&cpus);
	CPU_SET(cpu, &cpus);
	if (sched_setaffinity(0, sizeof(cpus), &cpus))
		_exit(1);

	signal(SIGALRM, SIG_DFL);
	sigemptyset(&set);
	sigaddset(&set, SIGALRM);
	sigprocmask(SIG_UNBLOCK, &set, NULL);
	alarm(RUN_SECS);
	bpf_prog_test_run_opts(prog_fd, &topts);
	_exit(1);
}

static pid_t reap(pid_t pid)
{
	pid_t ret;

	do {
		ret = waitpid(pid, NULL, 0);
	} while (ret < 0 && errno == EINTR);
	return ret;
}

static bool all_started(struct test_prog_run_rcu *skel)
{
	int i;

	for (i = 0; i < NR_RUNNERS; i++)
		if (!READ_ONCE(skel->bss->started[i]))
			return false;
	return true;
}

/* BPF_PROG_TEST_RUN must not hold up RCU grace periods while it repeats. Two
 * runners share a CPU, so that they preempt each other between the runs.
 */
void test_prog_run_rcu(void)
{
	struct test_prog_run_rcu *skel;
	pid_t pids[NR_RUNNERS];
	int i, cpu, err, nr = 0;
	cpu_set_t cpus;
	__u64 start;

	/* membarrier() does not wait for RCU on one CPU or with nohz_full. */
	if (!ASSERT_OK(sched_getaffinity(0, sizeof(cpus), &cpus), "getaffinity"))
		return;
	err = kern_sync_rcu();
	if (CPU_COUNT(&cpus) < 2 || (err && (errno == EINVAL || errno == ENOSYS))) {
		test__skip();
		return;
	}
	if (!ASSERT_OK(err, "kern_sync_rcu"))
		return;
	for (cpu = CPU_SETSIZE - 1; !CPU_ISSET(cpu, &cpus); cpu--)
		;

	skel = test_prog_run_rcu__open_and_load();
	if (!ASSERT_OK_PTR(skel, "open_and_load"))
		return;

	for (nr = 0; nr < NR_RUNNERS; nr++) {
		pids[nr] = fork();
		if (!ASSERT_GE(pids[nr], 0, "fork"))
			goto cleanup;
		if (!pids[nr])
			run_forever(bpf_program__fd(skel->progs.mark_started), cpu, nr);
	}

	start = get_time_ns();
	while (!all_started(skel) && get_time_ns() - start < BUDGET_NS)
		usleep(1000);
	if (!ASSERT_TRUE(all_started(skel), "runners started"))
		goto cleanup;

	start = get_time_ns();
	for (i = 0; i < NR_GRACE_PERIODS; i++) {
		if (!ASSERT_OK(kern_sync_rcu(), "kern_sync_rcu"))
			break;
		if (get_time_ns() - start > BUDGET_NS)
			break;
	}
	ASSERT_EQ(i, NR_GRACE_PERIODS, "grace periods within the time budget");

cleanup:
	while (nr--) {
		/* The result counts only if the runners were still active. */
		if (!ASSERT_EQ(waitpid(pids[nr], NULL, WNOHANG), 0, "runner active"))
			continue;
		kill(pids[nr], SIGKILL);
		ASSERT_EQ(reap(pids[nr]), pids[nr], "runner reaped");
	}
	test_prog_run_rcu__destroy(skel);
}
