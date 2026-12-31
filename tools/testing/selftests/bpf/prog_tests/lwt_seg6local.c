// SPDX-License-Identifier: GPL-2.0-only

/* Connects 6 network namespaces through veths.
 * Each NS may have different IPv6 global scope addresses :
 *
 *          NS1            NS2             NS3              NS4               NS5             NS6
 *      lo  veth1 <-> veth2 veth3 <-> veth4 veth5 <-> veth6 lo veth7 <-> veth8 veth9 <-> veth10 lo
 * fb00 ::1  ::12      ::21  ::34      ::43  ::56      ::65     ::78      ::87  ::910     ::109  ::6
 * fd00                                                                                          ::4
 * fc42                                                     ::1
 *
 * All IPv6 packets going to fb00::/16 through NS2 will be encapsulated in a
 * IPv6 header with a Segment Routing Header, with segments :
 *	fd00::1 -> fd00::2 -> fd00::3 -> fd00::4
 *
 * 3 fd00::/16 IPv6 addresses are binded to seg6local End.BPF actions :
 * - fd00::1 : add a TLV, change the flags and apply a End.X action to fc42::1
 * - fd00::2 : remove the TLV, change the flags, add a tag
 * - fd00::3 : apply an End.T action to fd00::4, through routing table 117
 *
 * fd00::4 is a simple Segment Routing node decapsulating the inner IPv6 packet.
 * In forwarding, each End.BPF action validates the previous program's SRH
 * changes, otherwise the packet is dropped.
 *
 * A UDP datagram is sent from fb00::1 to fb00::6. The forwarding test
 * receives it in NS6, while end_dt6_local receives it in NS5 via a VRF
 * local route after End.DT6 decapsulation. In local-delivery tests, fd00::3
 * runs End.DT6 instead of End.T.
 *
 * The end_dt6_ip6cb test sends an IPv6 packet with a Hop-by-Hop
 * header and an SRH from NS4, and verifies delivery of the inner
 * packet to a raw socket in NS5.
 */

#include "network_helpers.h"
#include "test_progs.h"

#include <linux/seg6.h>

#define NETNS_BASE "lwt-seg6local-"
#define BPF_FILE "test_lwt_seg6local.bpf.o"

static void cleanup(void)
{
	int ns;

	for (ns = 1; ns < 7; ns++)
		SYS_NOFAIL("ip netns del %s%d", NETNS_BASE, ns);
}

static int setup(void)
{
	int ns;

	for (ns = 1; ns < 7; ns++)
		SYS(fail, "ip netns add %s%d", NETNS_BASE, ns);

	SYS(fail, "ip -n %s6 link set dev lo up", NETNS_BASE);

	for (ns = 1; ns < 6; ns++) {
		int local_id = ns * 2 - 1;
		int peer_id = ns * 2;
		int next_ns = ns + 1;

		SYS(fail, "ip -n %s%d link add veth%d type veth peer name veth%d netns %s%d",
		    NETNS_BASE, ns, local_id, peer_id, NETNS_BASE, next_ns);

		SYS(fail, "ip -n %s%d link set dev veth%d up", NETNS_BASE, ns, local_id);
		SYS(fail, "ip -n %s%d link set dev veth%d up", NETNS_BASE, next_ns, peer_id);

		/* All link scope addresses to veths */
		SYS(fail, "ip -n %s%d -6 addr add fb00::%d%d/16 dev veth%d scope link nodad",
		    NETNS_BASE, ns, local_id, peer_id, local_id);
		SYS(fail, "ip -n %s%d -6 addr add fb00::%d%d/16 dev veth%d scope link nodad",
		    NETNS_BASE, next_ns, peer_id, local_id, peer_id);
	}


	SYS(fail, "ip -n %s5 -6 route add fb00::109 table 117 dev veth9 scope link", NETNS_BASE);

	SYS(fail, "ip -n %s1 -6 addr add fb00::1/16 dev lo", NETNS_BASE);
	SYS(fail, "ip -n %s1 -6 route add fb00::6 dev veth1 via fb00::21", NETNS_BASE);

	SYS(fail, "ip -n %s2 -6 route add fb00::6 encap bpf in obj %s sec encap_srh dev veth2",
	    NETNS_BASE, BPF_FILE);
	SYS(fail, "ip -n %s2 -6 route add fd00::1 dev veth3 via fb00::43 scope link", NETNS_BASE);

	SYS(fail, "ip -n %s3 -6 route add fc42::1 dev veth5 via fb00::65", NETNS_BASE);
	SYS(fail,
	    "ip -n %s3 -6 route add fd00::1 encap seg6local action End.BPF endpoint obj %s sec add_egr_x dev veth4",
	    NETNS_BASE, BPF_FILE);

	SYS(fail,
	    "ip -n %s4 -6 route add fd00::2 encap seg6local action End.BPF endpoint obj %s sec pop_egr dev veth6",
	    NETNS_BASE, BPF_FILE);
	SYS(fail, "ip -n %s4 -6 addr add fc42::1 dev lo", NETNS_BASE);
	SYS(fail, "ip -n %s4 -6 route add fd00::3 dev veth7 via fb00::87", NETNS_BASE);

	SYS(fail, "ip -n %s5 -6 route add fd00::4 table 117 dev veth9 via fb00::109", NETNS_BASE);
	SYS(fail,
	    "ip -n %s5 -6 route add fd00::3 encap seg6local action End.BPF endpoint obj %s sec inspect_t dev veth8",
	    NETNS_BASE, BPF_FILE);

	SYS(fail, "ip -n %s6 -6 addr add fb00::6/16 dev lo", NETNS_BASE);
	SYS(fail, "ip -n %s6 -6 addr add fd00::4/16 dev lo", NETNS_BASE);

	for (ns = 1; ns < 6; ns++)
		SYS(fail, "ip netns exec %s%d sysctl -wq net.ipv6.conf.all.forwarding=1",
		    NETNS_BASE, ns);

	SYS(fail, "ip netns exec %s6 sysctl -wq net.ipv6.conf.all.seg6_enabled=1", NETNS_BASE);
	SYS(fail, "ip netns exec %s6 sysctl -wq net.ipv6.conf.lo.seg6_enabled=1", NETNS_BASE);
	SYS(fail, "ip netns exec %s6 sysctl -wq net.ipv6.conf.veth10.seg6_enabled=1", NETNS_BASE);

	return 0;
fail:
	return -1;
}

#define SERVER_PORT 7330
#define CLIENT_PORT 2121
#define IP6CB_TEST_PROTO 253

static int bind_server_vrf(int fd, void *opts)
{
	const char *device = opts;

	return setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE,
			  device, strlen(device) + 1);
}

enum dt6_test {
	FORWARDING,
	DT6_LOCAL,
	DT6_IP6CB,
};

/* Keep the stale nhoff within the inner packet to avoid relying on KASAN. */
static int send_hbh_packet(void)
{
	struct {
		struct ipv6hdr outer;
		struct ipv6_opt_hdr hbh;
		__u8 padding[6];
		struct ipv6_sr_hdr srh;
		struct in6_addr segments[3];
		struct ipv6hdr inner;
		char payload[7];
	} pkt = {};
	struct sockaddr_in6 dst = { .sin6_family = AF_INET6 };
	size_t len = offsetof(typeof(pkt), payload) + sizeof(pkt.payload);
	struct nstoken *nstoken;
	int fd, err, ret = -1;
	ssize_t bytes;

	nstoken = open_netns(NETNS_BASE "4");
	if (!ASSERT_OK_PTR(nstoken, "open sender ns"))
		return -1;

	fd = socket(AF_INET6, SOCK_RAW, IPPROTO_RAW);
	if (!ASSERT_OK_FD(fd, "raw socket"))
		goto out;
	err = setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE,
			 "veth7", sizeof("veth7"));
	if (!ASSERT_OK(err, "bind raw device"))
		goto close_fd;

	pkt.outer.version = 6;
	pkt.outer.payload_len = htons(len - sizeof(pkt.outer));
	pkt.outer.nexthdr = IPPROTO_HOPOPTS;
	pkt.outer.hop_limit = 64;
	inet_pton(AF_INET6, "fb00::78", &pkt.outer.saddr);
	inet_pton(AF_INET6, "fb00::87", &pkt.outer.daddr);
	/* Eight-byte HBH header with six Pad1 options. */
	pkt.hbh.nexthdr = IPPROTO_ROUTING;
	pkt.srh.nexthdr = IPPROTO_IPV6;
	pkt.srh.hdrlen = (sizeof(pkt.srh) + sizeof(pkt.segments)) / 8 - 1;
	pkt.srh.type = IPV6_SRCRT_TYPE_4;
	/* Three segments, including the initial local destination. */
	pkt.srh.first_segment = ARRAY_SIZE(pkt.segments) - 1;
	pkt.srh.segments_left = pkt.srh.first_segment;
	inet_pton(AF_INET6, "fd00::4", &pkt.segments[0]);
	inet_pton(AF_INET6, "fd00::3", &pkt.segments[1]);
	pkt.segments[2] = pkt.outer.daddr;
	pkt.inner.version = 6;
	pkt.inner.payload_len = htons(sizeof(pkt.payload));
	pkt.inner.nexthdr = IP6CB_TEST_PROTO;
	pkt.inner.hop_limit = 64;
	inet_pton(AF_INET6, "fb00::1", &pkt.inner.saddr);
	inet_pton(AF_INET6, "fb00::6", &pkt.inner.daddr);
	memcpy(pkt.payload, "foobar", sizeof(pkt.payload));

	dst.sin6_addr = pkt.outer.daddr;
	bytes = sendto(fd, &pkt, len, 0, (struct sockaddr *)&dst, sizeof(dst));
	if (ASSERT_EQ(bytes, len, "send HBH packet"))
		ret = 0;
close_fd:
	close(fd);
out:
	close_netns(nstoken);
	return ret;
}

static void run_lwt_seg6local(enum dt6_test test)
{
	struct network_helper_opts server_opts = {
		.proto = test == DT6_IP6CB ? IP6CB_TEST_PROTO : 0,
		.post_socket_cb = bind_server_vrf,
		.cb_opts = "vrf-dt6",
	};
	bool local_dt6 = test != FORWARDING;
	struct sockaddr_in6 server_addr = {};
	const char *ns1 = NETNS_BASE "1";
	const char *server_ns = local_dt6 ? NETNS_BASE "5" : NETNS_BASE "6";
	struct nstoken *nstoken = NULL;
	const char foobar[] = "foobar";
	ssize_t bytes;
	int sfd, cfd = -1;
	char buf[sizeof(struct ipv6hdr) + sizeof(foobar)];

	if (!ASSERT_OK(setup(), "setup"))
		goto out;

	if (local_dt6) {
		SYS(out, "ip -n %s5 link add vrf-dt6 type vrf table 118", NETNS_BASE);
		SYS(out, "ip -n %s5 link set dev vrf-dt6 up", NETNS_BASE);
		SYS(out, "ip -n %s5 link set dev veth8 master vrf-dt6", NETNS_BASE);
		SYS(out, "ip -n %s5 -6 addr replace fb00::87/16 dev veth8 scope link nodad",
		    NETNS_BASE);
		SYS(out, "ip -n %s5 -6 addr add fb00::6/128 dev vrf-dt6 nodad", NETNS_BASE);
		SYS(out,
		    "ip -n %s5 -6 route add fd00::3 table 118 encap seg6local action End.BPF endpoint obj %s sec end_dt6 dev veth8",
		    NETNS_BASE, BPF_FILE);
		if (test == DT6_IP6CB) {
			SYS(out, "ip -n %s4 -6 route add fb00::87 dev veth7", NETNS_BASE);
			SYS(out, "ip netns exec %s5 sysctl -wq net.ipv6.conf.all.seg6_enabled=1",
			    NETNS_BASE);
			SYS(out, "ip netns exec %s5 sysctl -wq net.ipv6.conf.veth8.seg6_enabled=1",
			    NETNS_BASE);
			SYS(out,
			    "ip netns exec %s5 sysctl -wq net.ipv6.conf.vrf-dt6.seg6_enabled=1",
			    NETNS_BASE);
			SYS(out,
			    "ip -n %s5 -6 route replace fd00::3 table 118 encap seg6local action End.BPF endpoint obj %s sec end_dt6_cb dev veth8",
			    NETNS_BASE, BPF_FILE);
		}
	}

	nstoken = open_netns(server_ns);
	if (!ASSERT_OK_PTR(nstoken, "open server ns"))
		goto out;

	sfd = start_server_str(AF_INET6, test == DT6_IP6CB ? SOCK_RAW : SOCK_DGRAM,
			       "fb00::6", test == DT6_IP6CB ? 0 : SERVER_PORT,
			       local_dt6 ? &server_opts : NULL);
	if (!ASSERT_OK_FD(sfd, "start server"))
		goto close_netns;

	close_netns(nstoken);
	nstoken = NULL;

	if (test == DT6_IP6CB) {
		if (!ASSERT_OK(send_hbh_packet(), "send HBH"))
			goto close_server;
		goto receive;
	}

	nstoken = open_netns(ns1);
	if (!ASSERT_OK_PTR(nstoken, "open ns1"))
		goto close_server;

	cfd = start_server_str(AF_INET6, SOCK_DGRAM, "fb00::1", CLIENT_PORT, NULL);
	if (!ASSERT_OK_FD(cfd, "start client"))
		goto close_server;

	close_netns(nstoken);
	nstoken = NULL;

	/* Send the UDP payload through the SRH processing chain. */
	server_addr.sin6_family = AF_INET6;
	server_addr.sin6_port = htons(SERVER_PORT);
	if (!ASSERT_EQ(inet_pton(AF_INET6, "fb00::6", &server_addr.sin6_addr), 1,
		       "build target addr"))
		goto close_client;

	bytes = sendto(cfd, foobar, sizeof(foobar), 0,
		       (struct sockaddr *)&server_addr, sizeof(server_addr));
	if (!ASSERT_EQ(bytes, sizeof(foobar), "send packet"))
		goto close_client;

receive:
	/* Verify we received all expected bytes */
	bytes = read(sfd, buf, sizeof(buf));
	if (test == DT6_IP6CB) {
		/*
		 * The raw socket may also receive the IPv6 header
		 * if the transport header has not been fixed.
		 */
		if (!ASSERT_TRUE(bytes == sizeof(foobar) ||
				 bytes == sizeof(struct ipv6hdr) + sizeof(foobar),
				 "receive raw packet"))
			goto close_client;
		ASSERT_MEMEQ(buf + bytes - sizeof(foobar), foobar,
			     sizeof(foobar), "check raw payload");
	} else {
		if (!ASSERT_EQ(bytes, sizeof(foobar), "receive packet"))
			goto close_client;
		ASSERT_MEMEQ(buf, foobar, sizeof(foobar), "check udp packet");
	}

close_client:
	if (cfd >= 0)
		close(cfd);
close_server:
	close(sfd);
close_netns:
	close_netns(nstoken);

out:
	cleanup();
}

void test_lwt_seg6local(void)
{
	if (test__start_subtest("forwarding"))
		run_lwt_seg6local(FORWARDING);
	if (test__start_subtest("end_dt6_local"))
		run_lwt_seg6local(DT6_LOCAL);
	if (test__start_subtest("end_dt6_ip6cb"))
		run_lwt_seg6local(DT6_IP6CB);
}
