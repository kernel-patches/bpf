// SPDX-License-Identifier: GPL-2.0
/*
 * Send a tunnel changelink request with the given encap type/port and
 * tunnel parameters.
 *
 * Usage: tunnel_encap <dev> <kind> <encap_type> <dport> <local|-> \
 *                     <remote|-> [collect_md]
 *
 * kind is one of ip6tnl, ipip, sit, gre, gretap, erspan, ip6gre or
 * ip6gretap.  Used to verify that a failed changelink does not modify the
 * tunnel.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_link.h>
#include <linux/if_tunnel.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int addattr_l(struct nlmsghdr *n, int maxlen, int type,
		     const void *data, int alen)
{
	int len = RTA_LENGTH(alen);
	struct rtattr *rta;

	if (NLMSG_ALIGN(n->nlmsg_len) + RTA_ALIGN(len) > (unsigned int)maxlen)
		return -1;
	rta = (struct rtattr *)((char *)n + NLMSG_ALIGN(n->nlmsg_len));
	rta->rta_type = type;
	rta->rta_len = len;
	if (alen)
		memcpy(RTA_DATA(rta), data, alen);
	n->nlmsg_len = NLMSG_ALIGN(n->nlmsg_len) + RTA_ALIGN(len);
	return 0;
}

static struct rtattr *addattr_nest(struct nlmsghdr *n, int maxlen, int type)
{
	struct rtattr *nest = (struct rtattr *)((char *)n +
						NLMSG_ALIGN(n->nlmsg_len));

	addattr_l(n, maxlen, type, NULL, 0);
	return nest;
}

static void addattr_nest_end(struct nlmsghdr *n, struct rtattr *nest)
{
	nest->rta_len = (char *)n + NLMSG_ALIGN(n->nlmsg_len) - (char *)nest;
}

static unsigned int read_ifindex(const char *name)
{
	char path[256], buf[32];
	unsigned int idx = 0;
	FILE *f;

	snprintf(path, sizeof(path), "/sys/class/net/%s/ifindex", name);
	f = fopen(path, "r");
	if (!f)
		return 0;
	if (fgets(buf, sizeof(buf), f))
		idx = (unsigned int)strtoul(buf, NULL, 10);
	fclose(f);
	return idx;
}

int main(int argc, char **argv)
{
	char req[4096], resp[4096];
	struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
	struct nlmsghdr *nlh = (struct nlmsghdr *)req;
	struct ifinfomsg *ifi;
	struct rtattr *li, *data;
	struct in6_addr laddr6, raddr6;
	struct in_addr laddr4, raddr4;
	int encap_type_attr, encap_dport_attr;
	int local_attr, remote_attr, collect_md_attr;
	__be16 dport;
	int have_local, have_remote, collect_md, is_v6, is_gre;
	struct iovec iov;
	struct msghdr msg;
	const char *kind;
	unsigned int idx;
	uint16_t type;
	ssize_t len;
	int fd;

	if (argc < 7) {
		fprintf(stderr,
			"usage: %s <dev> <kind> <encap_type> <dport> <local|-> <remote|-> [collect_md]\n",
			argv[0]);
		return 2;
	}
	kind = argv[2];
	is_gre = !strcmp(kind, "gre") || !strcmp(kind, "gretap") ||
		 !strcmp(kind, "erspan") || !strcmp(kind, "ip6gre") ||
		 !strcmp(kind, "ip6gretap");
	if (strcmp(kind, "ip6tnl") && strcmp(kind, "ipip") &&
	    strcmp(kind, "sit") && !is_gre) {
		fprintf(stderr, "unsupported tunnel kind: %s\n", kind);
		return 2;
	}
	is_v6 = !strcmp(kind, "ip6tnl") || !strcmp(kind, "ip6gre") ||
		!strcmp(kind, "ip6gretap");

	if (is_gre) {
		encap_type_attr = IFLA_GRE_ENCAP_TYPE;
		encap_dport_attr = IFLA_GRE_ENCAP_DPORT;
		local_attr = IFLA_GRE_LOCAL;
		remote_attr = IFLA_GRE_REMOTE;
		collect_md_attr = IFLA_GRE_COLLECT_METADATA;
	} else {
		encap_type_attr = IFLA_IPTUN_ENCAP_TYPE;
		encap_dport_attr = IFLA_IPTUN_ENCAP_DPORT;
		local_attr = IFLA_IPTUN_LOCAL;
		remote_attr = IFLA_IPTUN_REMOTE;
		collect_md_attr = IFLA_IPTUN_COLLECT_METADATA;
	}
	idx = read_ifindex(argv[1]);
	if (!idx) {
		fprintf(stderr, "no such device: %s\n", argv[1]);
		return 2;
	}
	type = (uint16_t)strtoul(argv[3], NULL, 0);
	dport = htons((uint16_t)strtoul(argv[4], NULL, 0));
	have_local = strcmp(argv[5], "-") != 0;
	have_remote = strcmp(argv[6], "-") != 0;
	collect_md = argc > 7 && !strcmp(argv[7], "collect_md");

	if (have_local) {
		if (is_v6) {
			if (inet_pton(AF_INET6, argv[5], &laddr6) != 1) {
				fprintf(stderr, "bad local address: %s\n",
					argv[5]);
				return 2;
			}
		} else if (inet_pton(AF_INET, argv[5], &laddr4) != 1) {
			fprintf(stderr, "bad local address: %s\n", argv[5]);
			return 2;
		}
	}
	if (have_remote) {
		if (is_v6) {
			if (inet_pton(AF_INET6, argv[6], &raddr6) != 1) {
				fprintf(stderr, "bad remote address: %s\n",
					argv[6]);
				return 2;
			}
		} else if (inet_pton(AF_INET, argv[6], &raddr4) != 1) {
			fprintf(stderr, "bad remote address: %s\n", argv[6]);
			return 2;
		}
	}

	memset(req, 0, sizeof(req));
	nlh->nlmsg_len = NLMSG_LENGTH(sizeof(*ifi));
	nlh->nlmsg_type = RTM_NEWLINK;
	nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	nlh->nlmsg_seq = 1;

	ifi = NLMSG_DATA(nlh);
	ifi->ifi_family = AF_UNSPEC;
	ifi->ifi_index = idx;

	addattr_l(nlh, sizeof(req), IFLA_IFNAME, argv[1], strlen(argv[1]) + 1);
	li = addattr_nest(nlh, sizeof(req), IFLA_LINKINFO);
	addattr_l(nlh, sizeof(req), IFLA_INFO_KIND, kind, strlen(kind) + 1);
	data = addattr_nest(nlh, sizeof(req), IFLA_INFO_DATA);
	addattr_l(nlh, sizeof(req), encap_type_attr, &type, sizeof(type));
	addattr_l(nlh, sizeof(req), encap_dport_attr, &dport, sizeof(dport));
	if (have_local) {
		if (is_v6)
			addattr_l(nlh, sizeof(req), local_attr, &laddr6,
				  sizeof(laddr6));
		else
			addattr_l(nlh, sizeof(req), local_attr, &laddr4,
				  sizeof(laddr4));
	}
	if (have_remote) {
		if (is_v6)
			addattr_l(nlh, sizeof(req), remote_attr, &raddr6,
				  sizeof(raddr6));
		else
			addattr_l(nlh, sizeof(req), remote_attr, &raddr4,
				  sizeof(raddr4));
	}
	if (!strcmp(kind, "erspan")) {
		__be16 gre_flags = GRE_SEQ | GRE_KEY;
		__be32 gre_key = htonl(102);

		addattr_l(nlh, sizeof(req), IFLA_GRE_IFLAGS, &gre_flags,
			  sizeof(gre_flags));
		addattr_l(nlh, sizeof(req), IFLA_GRE_OFLAGS, &gre_flags,
			  sizeof(gre_flags));
		addattr_l(nlh, sizeof(req), IFLA_GRE_IKEY, &gre_key,
			  sizeof(gre_key));
		addattr_l(nlh, sizeof(req), IFLA_GRE_OKEY, &gre_key,
			  sizeof(gre_key));
	}
	if (collect_md)
		addattr_l(nlh, sizeof(req), collect_md_attr, NULL, 0);
	addattr_nest_end(nlh, data);
	addattr_nest_end(nlh, li);

	fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
	if (fd < 0) {
		perror("socket");
		return 2;
	}
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		perror("bind");
		return 2;
	}

	memset(&iov, 0, sizeof(iov));
	iov.iov_base = nlh;
	iov.iov_len = nlh->nlmsg_len;
	memset(&msg, 0, sizeof(msg));
	msg.msg_name = &sa;
	msg.msg_namelen = sizeof(sa);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;

	if (sendmsg(fd, &msg, 0) < 0) {
		perror("sendmsg");
		return 2;
	}
	len = recv(fd, resp, sizeof(resp), 0);
	if (len < 0) {
		perror("recv");
		return 2;
	}

	{
		struct nlmsghdr *r = (struct nlmsghdr *)resp;
		struct nlmsgerr *e = NLMSG_DATA(r);

		if (r->nlmsg_type == NLMSG_ERROR) {
			fprintf(stderr, "netlink error: %d (%s)\n", e->error,
				e->error ? strerror(-e->error) : "ack");
			return e->error ? 1 : 0;
		}
	}

	fprintf(stderr, "unexpected reply type %d\n",
		((struct nlmsghdr *)resp)->nlmsg_type);
	return 1;
}
