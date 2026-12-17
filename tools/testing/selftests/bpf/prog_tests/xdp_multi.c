// SPDX-License-Identifier: GPL-2.0
#include <net/if.h>
#include <sched.h>
#include <linux/if_ether.h>
#include <linux/if_link.h>
#include <linux/if_packet.h>
#include <sys/socket.h>
#include <test_progs.h>
#include "test_xdp_multi.skel.h"

#define TEST_PROTO 0x88b5
#define MARK_PROTO 0x88b6
#define TEST_LEN 64
#define TX_MAC "02:00:00:00:00:01"
#define RX_MAC "02:00:00:00:00:02"

struct xdp_multi_env {
	struct test_xdp_multi *skel;
	struct netns_obj *netns;
	struct bpf_link *tc_link;
	cpu_set_t cpus;
	int tx_ifindex;
	bool pinned;
	int ifindex;
	__u32 mode;
	int sock;
};

static struct bpf_prog_info prog_info(const struct bpf_program *prog)
{
	struct bpf_prog_info info = {};
	__u32 len = sizeof(info);

	ASSERT_OK(bpf_prog_get_info_by_fd(bpf_program__fd(prog), &info, &len),
		  "prog info");
	return info;
}

static struct bpf_link *attach(struct xdp_multi_env *env,
			       struct bpf_program *prog, int ifindex,
			       __u32 flags, int relative_fd, __u64 revision)
{
	LIBBPF_OPTS(bpf_xdp_multi_opts, opts,
		    .flags = flags,
		    .relative_fd = relative_fd,
		    .mode = env->mode,
		    .expected_revision = revision);

	return bpf_program__attach_xdp_multi(prog, ifindex, &opts);
}

static int attach_fails(struct xdp_multi_env *env, struct bpf_program *prog,
			__u32 flags, int relative_fd, __u64 revision,
			const char *name)
{
	struct bpf_link *link;
	int err;

	link = attach(env, prog, env->ifindex, flags, relative_fd, revision);
	err = errno;
	if (!ASSERT_ERR_PTR(link, name)) {
		bpf_link__destroy(link);
		return 0;
	}
	return err;
}

static bool wait_for(__u64 *counter, __u64 want)
{
	int i;

	for (i = 0; i < 200; i++) {
		if (READ_ONCE(*counter) >= want)
			return true;
		usleep(5000);
	}
	return false;
}

static void send_proto(struct xdp_multi_env *env, int len, __u16 proto)
{
	unsigned char dst[ETH_ALEN] = { 0x02, 0, 0, 0, 0, 0x02 };
	unsigned char src[ETH_ALEN] = { 0x02, 0, 0, 0, 0, 0x01 };
	static unsigned char frame[ETH_MAX_MTU];
	struct sockaddr_ll addr = {
		.sll_family = AF_PACKET,
		.sll_protocol = htons(proto),
		.sll_ifindex = env->tx_ifindex,
		.sll_halen = ETH_ALEN,
	};
	int i;

	memcpy(frame, dst, ETH_ALEN);
	memcpy(frame + ETH_ALEN, src, ETH_ALEN);
	frame[12] = proto >> 8;
	frame[13] = proto & 0xff;
	for (i = ETH_HLEN; i < len; i++)
		frame[i] = i;
	ASSERT_EQ(sendto(env->sock, frame, len, 0, (void *)&addr,
			 sizeof(addr)), len, "sendto");
}

static void send_frame(struct xdp_multi_env *env, int len)
{
	send_proto(env, len, TEST_PROTO);
}

static void sync_rx(struct xdp_multi_env *env)
{
	__u64 *marks = &env->skel->bss->marks;
	__u64 want = READ_ONCE(*marks) + 1;

	send_proto(env, TEST_LEN, MARK_PROTO);
	ASSERT_TRUE(wait_for(marks, want), "rx synced");
}

static void expect_run(struct xdp_multi_env *env, int len, int last,
		       bool pass)
{
	__u64 *passed = &env->skel->bss->passed[0];
	__u64 *hits = &env->skel->bss->hits[last];
	__u64 want_hits, want_passed;

	want_hits = READ_ONCE(*hits) + 1;
	want_passed = READ_ONCE(*passed) + 1;

	send_frame(env, len);
	ASSERT_TRUE(wait_for(hits, want_hits), "last member ran");
	if (pass) {
		ASSERT_TRUE(wait_for(passed, want_passed), "passed");
		return;
	}
	sync_rx(env);
	ASSERT_EQ(READ_ONCE(*passed), want_passed - 1, "not passed");
}

static void check_query(struct xdp_multi_env *env, __u32 count,
			const __u32 *ids, __u64 *revision)
{
	__u32 prog_ids[8] = {};
	LIBBPF_OPTS(bpf_prog_query_opts, opts,
		    .prog_ids = prog_ids,
		    .count = ARRAY_SIZE(prog_ids));
	int err;
	__u32 i;

	err = bpf_prog_query_opts(env->ifindex, BPF_XDP_INGRESS, &opts);
	if (!ASSERT_OK(err, "query"))
		return;
	if (!ASSERT_EQ(opts.count, count, "query count"))
		return;
	for (i = 0; i < count; i++)
		ASSERT_EQ(prog_ids[i], ids[i], "query prog id");
	if (revision)
		*revision = opts.revision;
	if (count < 2)
		return;
	memset(prog_ids, 0, sizeof(prog_ids));
	opts.count = count - 1;
	ASSERT_EQ(bpf_prog_query_opts(env->ifindex, BPF_XDP_INGRESS, &opts),
		  -ENOSPC, "query enospc");
	ASSERT_EQ(opts.count, count, "query required count");
	for (i = 0; i < count - 1; i++)
		ASSERT_EQ(prog_ids[i], ids[i], "query prefix");
}

static int env_init(struct xdp_multi_env *env, __u32 mode)
{
	cpu_set_t cpu;
	int cpu_id;

	memset(env, 0, sizeof(*env));
	env->mode = mode;
	env->sock = -1;
	if (!ASSERT_OK(sched_getaffinity(0, sizeof(env->cpus), &env->cpus),
		       "getaffinity"))
		return -1;
	cpu_id = sched_getcpu();
	if (!ASSERT_GE(cpu_id, 0, "getcpu"))
		return -1;
	CPU_ZERO(&cpu);
	CPU_SET(cpu_id, &cpu);
	if (!ASSERT_OK(sched_setaffinity(0, sizeof(cpu), &cpu), "pin cpu"))
		return -1;
	env->pinned = true;
	env->netns = netns_new("xdp_multi_ns", true);
	if (!ASSERT_OK_PTR(env->netns, "netns_new"))
		return -1;
	SYS(fail, "sysctl -qw net.ipv6.conf.default.disable_ipv6=1");
	SYS(fail, "ip link add xdpm0 address %s type veth peer name xdpm1 address %s",
	    TX_MAC, RX_MAC);
	SYS(fail, "ip link set xdpm0 up");
	SYS(fail, "ip link set xdpm1 up");
	env->tx_ifindex = if_nametoindex("xdpm0");
	env->ifindex = if_nametoindex("xdpm1");
	if (!ASSERT_GT(env->ifindex, 0, "ifindex"))
		goto fail;
	env->sock = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
	if (!ASSERT_GE(env->sock, 0, "socket"))
		goto fail;
	env->skel = test_xdp_multi__open_and_load();
	if (!ASSERT_OK_PTR(env->skel, "skel"))
		goto fail;
	env->tc_link = bpf_program__attach_tcx(env->skel->progs.tc_count,
					       env->ifindex, NULL);
	if (!ASSERT_OK_PTR(env->tc_link, "tc_count"))
		goto fail;
	return 0;
fail:
	return -1;
}

static void env_fini(struct xdp_multi_env *env)
{
	if (env->sock >= 0)
		close(env->sock);
	bpf_link__destroy(env->tc_link);
	test_xdp_multi__destroy(env->skel);
	netns_free(env->netns);
	if (env->pinned)
		sched_setaffinity(0, sizeof(env->cpus), &env->cpus);
}

static void test_chain(struct xdp_multi_env *env)
{
	struct bpf_link *link_a = NULL, *link_b = NULL, *link_c = NULL;
	struct test_xdp_multi *skel = env->skel;
	__u64 revision = 0, cnt;
	int legacy_fd;
	int stats_fd;
	__u32 ids[3];

	legacy_fd = bpf_program__fd(skel->progs.xdp_legacy);

	skel->bss->verdict[0] = XDP_NEXT;
	skel->bss->verdict[1] = XDP_NEXT;
	skel->bss->verdict[2] = XDP_NEXT;
	skel->bss->verdict[3] = XDP_PASS;

	check_query(env, 0, NULL, &revision);
	ASSERT_EQ(revision, 1, "empty revision");

	if (!ASSERT_OK(bpf_xdp_attach(env->ifindex, legacy_fd, env->mode, NULL),
		       "legacy attach"))
		return;
	check_query(env, 0, NULL, NULL);

	link_a = attach(env, skel->progs.xdp_a, env->ifindex, 0, 0, 0);
	if (!ASSERT_OK_PTR(link_a, "link a"))
		goto out;
	ASSERT_EQ(attach_fails(env, skel->progs.xdp_legacy, 0, 0, 0,
			       "legacy prog as link"), EEXIST, "legacy errno");
	ASSERT_EQ(attach_fails(env, skel->progs.xdp_b, 0, 0, 1,
			       "stale revision"), ESTALE, "stale errno");
	link_b = attach(env, skel->progs.xdp_b, env->ifindex, 0, 0, 2);
	if (!ASSERT_OK_PTR(link_b, "link b"))
		goto out;
	link_c = attach(env, skel->progs.xdp_c, env->ifindex,
			BPF_F_BEFORE | BPF_F_LINK, bpf_link__fd(link_a), 0);
	if (!ASSERT_OK_PTR(link_c, "link c"))
		goto out;

	ids[0] = prog_info(skel->progs.xdp_c).id;
	ids[1] = prog_info(skel->progs.xdp_a).id;
	ids[2] = prog_info(skel->progs.xdp_b).id;
	check_query(env, 3, ids, &revision);
	ASSERT_EQ(revision, 4, "revision");

	expect_run(env, TEST_LEN, 3, true);
	ASSERT_EQ(skel->bss->hits[0], skel->bss->hits[3], "a ran");
	ASSERT_EQ(skel->bss->hits[2], skel->bss->hits[3], "c ran");
	ASSERT_LT(skel->bss->order[2], skel->bss->order[0], "c before a");
	ASSERT_LT(skel->bss->order[0], skel->bss->order[1], "a before b");
	ASSERT_LT(skel->bss->order[1], skel->bss->order[3], "b before legacy");

	skel->bss->verdict[1] = XDP_DROP;
	expect_run(env, TEST_LEN, 1, false);
	skel->bss->verdict[1] = XDP_NEXT;

	skel->bss->verdict[3] = XDP_NEXT;
	expect_run(env, TEST_LEN, 3, false);
	skel->bss->verdict[3] = XDP_PASS;

	ASSERT_EQ(bpf_link__update_program(link_c, skel->progs.xdp_b), -EEXIST,
		  "update to existing member");

	stats_fd = bpf_enable_stats(BPF_STATS_RUN_TIME);
	if (ASSERT_GE(stats_fd, 0, "enable stats")) {
		cnt = prog_info(skel->progs.xdp_a).run_cnt;
		expect_run(env, TEST_LEN, 3, true);
		ASSERT_GT(prog_info(skel->progs.xdp_a).run_cnt, cnt,
			  "member stats");
		close(stats_fd);
	}

	bpf_link__destroy(link_c);
	bpf_link__destroy(link_a);
	bpf_link__destroy(link_b);
	link_a = link_b = link_c = NULL;
	check_query(env, 0, NULL, &revision);
	ASSERT_EQ(revision, 1, "legacy reinstalled");
	expect_run(env, TEST_LEN, 3, true);

	ASSERT_OK(bpf_xdp_detach(env->ifindex, env->mode, NULL),
		  "legacy detach");

	link_a = attach(env, skel->progs.xdp_a, env->ifindex, 0, 0, 0);
	if (!ASSERT_OK_PTR(link_a, "link a alone"))
		goto out;
	expect_run(env, TEST_LEN, 0, true);
out:
	bpf_link__destroy(link_c);
	bpf_link__destroy(link_b);
	bpf_link__destroy(link_a);
	bpf_xdp_detach(env->ifindex, env->mode, NULL);
}

static void test_redirect(struct xdp_multi_env *env)
{
	struct bpf_link *first = NULL, *last = NULL, *tc = NULL;
	__u64 *next_hits = &env->skel->bss->next_hits;
	struct test_xdp_multi *skel = env->skel;
	__u64 *passed = &skel->bss->passed[0];
	__u64 *out = &skel->bss->passed[1];
	__u64 *hits = &skel->bss->hits[1];
	__u64 before, delivered, ran;
	int out_ifindex;
	__u64 next_ran;

	SYS(fail, "ip link add xp0 type veth peer name xp1");
	SYS(fail, "ip link set xp0 up");
	SYS(fail, "ip link set xp1 up");
	out_ifindex = if_nametoindex("xp1");
	skel->bss->out_ifindex = out_ifindex;
	skel->bss->redirect_ifindex = if_nametoindex("xp0");
	skel->bss->verdict[1] = XDP_PASS;
	skel->bss->verdict[2] = XDP_PASS;
	tc = bpf_program__attach_tcx(skel->progs.tc_count, out_ifindex, NULL);
	if (!ASSERT_OK_PTR(tc, "tc_count out"))
		goto fail;
	if (env->mode == XDP_FLAGS_DRV_MODE &&
	    !ASSERT_OK(bpf_xdp_attach(out_ifindex,
				      bpf_program__fd(skel->progs.xdp_c),
				      env->mode, NULL), "peer xdp"))
		goto fail;

	first = attach(env, skel->progs.xdp_redirect_next, env->ifindex, 0, 0,
		       0);
	last = attach(env, skel->progs.xdp_b, env->ifindex, 0, 0, 0);
	if (!ASSERT_OK_PTR(first, "first") || !ASSERT_OK_PTR(last, "last"))
		goto out;

	before = READ_ONCE(*out);
	delivered = READ_ONCE(*passed);
	next_ran = READ_ONCE(*next_hits);
	ran = READ_ONCE(*hits);
	send_frame(env, TEST_LEN);
	ASSERT_TRUE(wait_for(next_hits, next_ran + 1), "first member ran");
	ASSERT_TRUE(wait_for(hits, ran + 1), "lookup failure continues");
	ASSERT_TRUE(wait_for(passed, delivered + 1), "delivered");

	if (!ASSERT_OK(bpf_link__update_program(last, skel->progs.xdp_redirect),
		       "update last"))
		goto out;
	send_frame(env, TEST_LEN);
	ASSERT_TRUE(wait_for(out, before + 1), "redirected");
	sync_rx(env);
	ASSERT_EQ(READ_ONCE(*passed), delivered + 1, "not delivered at ingress");
out:
	bpf_link__destroy(first);
	bpf_link__destroy(last);
fail:
	bpf_link__destroy(tc);
	SYS_NOFAIL("ip link del xp0");
}

static void test_frags(struct xdp_multi_env *env)
{
	int mtu = min(2 * getpagesize(), (int)ETH_MAX_MTU);
	struct bpf_link *first = NULL, *last = NULL;
	struct test_xdp_multi *skel = env->skel;

	if (getpagesize() > 64 * 1024) {
		printf("%s:SKIP:page size %d keeps the maximum MTU linear\n",
		       __func__, getpagesize());
		test__skip();
		return;
	}
	SYS(out, "ip link set xdpm0 mtu %d", mtu);
	SYS(out, "ip link set xdpm1 mtu %d", mtu);
	skel->bss->verdict[0] = XDP_NEXT;
	skel->bss->verdict[1] = XDP_PASS;

	ASSERT_EQ(attach_fails(env, skel->progs.xdp_a, 0, 0, 0,
			       "linear member on jumbo mtu"), ERANGE,
		  "linear errno");
	first = attach(env, skel->progs.xdp_frags_a, env->ifindex, 0, 0, 0);
	if (!ASSERT_OK_PTR(first, "frags member"))
		goto out;
	ASSERT_EQ(attach_fails(env, skel->progs.xdp_a, 0, 0, 0,
			       "mismatched member"), EINVAL, "mismatched errno");
	ASSERT_EQ(bpf_link__update_program(first, skel->progs.xdp_a), -EINVAL,
		  "mismatched update");
	ASSERT_EQ(bpf_xdp_attach(env->ifindex,
				 bpf_program__fd(skel->progs.xdp_legacy),
				 env->mode, NULL), -EINVAL,
		  "mismatched legacy");
	last = attach(env, skel->progs.xdp_frags_b, env->ifindex, 0, 0, 0);
	if (!ASSERT_OK_PTR(last, "second frags member"))
		goto out;
	expect_run(env, mtu, 1, true);
	ASSERT_EQ(skel->bss->frags_len, mtu, "frags len");
	ASSERT_EQ(skel->bss->frags_last, (__u8)(mtu - 1), "frags last byte");
out:
	bpf_link__destroy(first);
	bpf_link__destroy(last);
	SYS_NOFAIL("ip link set xdpm1 mtu 1500");
	SYS_NOFAIL("ip link set xdpm0 mtu 1500");
}

static void test_unregister(struct xdp_multi_env *env)
{
	struct test_xdp_multi *skel = env->skel;
	struct bpf_link_info info = {};
	__u32 len = sizeof(info);
	struct bpf_link *link;
	int fd;

	if (!ASSERT_OK(bpf_xdp_attach(env->ifindex,
				      bpf_program__fd(skel->progs.xdp_legacy),
				      env->mode, NULL), "legacy attach"))
		return;
	link = attach(env, skel->progs.xdp_a, env->ifindex, 0, 0, 0);
	if (!ASSERT_OK_PTR(link, "link"))
		return;
	fd = bpf_link__fd(link);
	if (ASSERT_OK(bpf_link_get_info_by_fd(fd, &info, &len), "info")) {
		ASSERT_EQ(info.xdp.attach_type, BPF_XDP_INGRESS, "attach type");
		ASSERT_EQ(info.xdp.ifindex, env->ifindex, "ifindex");
		ASSERT_EQ(info.xdp.mode, env->mode, "mode");
	}
	SYS(out, "ip link del xdpm1");
	memset(&info, 0, sizeof(info));
	if (ASSERT_OK(bpf_link_get_info_by_fd(fd, &info, &len), "info gone")) {
		ASSERT_EQ(info.xdp.ifindex, 0, "ifindex gone");
		ASSERT_EQ(info.xdp.mode, 0, "mode gone");
	}
	ASSERT_EQ(bpf_link__update_program(link, skel->progs.xdp_b), -ENOLINK,
		  "update after unregister");
out:
	bpf_link__destroy(link);
}

void test_xdp_multi(void)
{
	static const __u32 modes[] = { XDP_FLAGS_SKB_MODE, XDP_FLAGS_DRV_MODE };
	static const char * const names[] = { "generic", "native" };
	struct xdp_multi_env env;
	int i;

	for (i = 0; i < ARRAY_SIZE(modes); i++) {
		if (!test__start_subtest(names[i]))
			continue;
		if (!env_init(&env, modes[i])) {
			test_chain(&env);
			test_redirect(&env);
			test_unregister(&env);
		}
		env_fini(&env);
	}
	if (test__start_subtest("native_frags")) {
		if (!env_init(&env, XDP_FLAGS_DRV_MODE))
			test_frags(&env);
		env_fini(&env);
	}
}
