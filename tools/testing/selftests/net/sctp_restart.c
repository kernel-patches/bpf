// SPDX-License-Identifier: GPL-2.0
/*
 * Helper for sctp_restart.sh: restart the peer while the association is in
 * SHUTDOWN-RECEIVED state, and check if it stays up.
 *
 * Runs in the local netns, the peer's sockets are created in the other. The
 * local socket connects and doesn't listen: the peer can only connect to it
 * by restarting the association.
 */
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <linux/sctp.h>

#include "kselftest.h"

#ifndef SOL_SCTP
#define SOL_SCTP	132
#endif

#define LOCAL_ADDR	"10.0.0.1"
#define PEER_ADDR	"10.0.0.2"
#define LOCAL_PORT	5000
#define PEER_PORT	5001

static void die(const char *what)
{
	fprintf(stderr, "%s: %s\n", what, strerror(errno));
	exit(KSFT_FAIL);
}

static void set_loss(const char *ns, bool on)
{
	char cmd[256];

	if (on)
		snprintf(cmd, sizeof(cmd),
			 "tc -n %s qdisc add dev veth0 root netem loss 100%%",
			 ns);
	else
		snprintf(cmd, sizeof(cmd), "tc -n %s qdisc del dev veth0 root",
			 ns);
	if (system(cmd)) {
		fprintf(stderr, "failed: %s\n", cmd);
		exit(KSFT_FAIL);
	}
}

static int sctp_socket(int type, const char *addr, int port)
{
	struct sockaddr_in sa = {
		.sin_family = AF_INET,
		.sin_port = htons(port),
	};
	/* Don't retransmit the lost data during the test. */
	struct sctp_rtoinfo rto = {
		.srto_assoc_id = SCTP_FUTURE_ASSOC,
		.srto_initial = 30000,
		.srto_min = 30000,
		.srto_max = 60000,
	};
	struct timeval tv = { .tv_sec = 2 };
	int fd, one = 1;

	fd = socket(AF_INET, type, IPPROTO_SCTP);
	if (fd < 0)
		die("socket");
	if (setsockopt(fd, SOL_SCTP, SCTP_RTOINFO, &rto, sizeof(rto)))
		die("SCTP_RTOINFO");
	if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)))
		die("SO_REUSEADDR");
	if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)))
		die("SO_RCVTIMEO");
	inet_pton(AF_INET, addr, &sa.sin_addr);
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)))
		die("bind");
	return fd;
}

static void set_addr(struct sockaddr_in *sa, const char *addr, int port)
{
	memset(sa, 0, sizeof(*sa));
	sa->sin_family = AF_INET;
	sa->sin_port = htons(port);
	inet_pton(AF_INET, addr, &sa->sin_addr);
}

static void do_connect(int fd, const char *addr, int port)
{
	struct sockaddr_in sa;

	set_addr(&sa, addr, port);
	if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)))
		die("connect");
}

static sctp_assoc_t get_assoc_id(int fd)
{
	char buf[sizeof(struct sctp_assoc_ids) + sizeof(sctp_assoc_t)];
	struct sctp_assoc_ids *ids = (void *)buf;
	socklen_t len = sizeof(buf);

	if (getsockopt(fd, SOL_SCTP, SCTP_GET_ASSOC_ID_LIST, ids, &len))
		die("SCTP_GET_ASSOC_ID_LIST");
	if (ids->gaids_number_of_ids != 1) {
		fprintf(stderr, "%u associations instead of 1\n",
			ids->gaids_number_of_ids);
		exit(KSFT_FAIL);
	}
	return ids->gaids_assoc_id[0];
}

/* Wait up to 2 seconds for the association to be in this state. */
static bool wait_state(int fd, sctp_assoc_t id, int state)
{
	struct sctp_status st;
	socklen_t len;
	int i;

	for (i = 0; i < 200; i++) {
		memset(&st, 0, sizeof(st));
		st.sstat_assoc_id = id;
		len = sizeof(st);
		if (getsockopt(fd, SOL_SCTP, SCTP_STATUS, &st, &len))
			die("SCTP_STATUS");
		if (st.sstat_state == state)
			return true;
		usleep(10000);
	}
	fprintf(stderr, "association in state %d instead of %d\n",
		st.sstat_state, state);
	return false;
}

int main(int argc, char **argv)
{
	struct linger abort_on_close = { .l_onoff = 1 };
	const char *local, *peer, *style, *action;
	int fd, lfd, pfd, local_ns, peer_ns;
	struct sockaddr_in sa;
	sctp_assoc_t id = 0;
	bool many, want_up;
	char path[256];
	char buf[100];
	ssize_t n;

	if (argc != 6) {
		fprintf(stderr, "usage: %s <local netns> <peer netns>\n"
			"\t<one-to-one|one-to-many> <close|shutdown|open>\n"
			"\t<up|down>\n", argv[0]);
		return KSFT_FAIL;
	}
	local = argv[1];
	peer = argv[2];
	style = argv[3];
	action = argv[4];
	many = !strcmp(style, "one-to-many");
	want_up = !strcmp(argv[5], "up");

	local_ns = open("/proc/self/ns/net", O_RDONLY);
	snprintf(path, sizeof(path), "/run/netns/%s", peer);
	peer_ns = open(path, O_RDONLY);
	if (local_ns < 0 || peer_ns < 0)
		die("open netns");

	if (setns(peer_ns, CLONE_NEWNET))
		die("setns");
	lfd = sctp_socket(SOCK_STREAM, PEER_ADDR, PEER_PORT);
	if (listen(lfd, 1))
		die("listen");

	if (setns(local_ns, CLONE_NEWNET))
		die("setns");
	fd = sctp_socket(many ? SOCK_SEQPACKET : SOCK_STREAM, LOCAL_ADDR,
			 LOCAL_PORT);
	do_connect(fd, PEER_ADDR, PEER_PORT);
	if (many)
		id = get_assoc_id(fd);
	pfd = accept(lfd, NULL, NULL);
	if (pfd < 0)
		die("accept");
	close(lfd);

	/* The data is lost: the association stays in SHUTDOWN-RECEIVED. */
	set_loss(local, true);
	memset(buf, 0, sizeof(buf));
	set_addr(&sa, PEER_ADDR, PEER_PORT);
	n = sendto(fd, buf, sizeof(buf), 0,
		   many ? (struct sockaddr *)&sa : NULL, many ? sizeof(sa) : 0);
	if (n != sizeof(buf))
		die("send");
	if (shutdown(pfd, SHUT_WR))
		die("peer shutdown");
	if (!wait_state(fd, id, SCTP_SHUTDOWN_RECEIVED))
		return KSFT_FAIL;

	if (!strcmp(action, "close")) {
		if (close(fd))
			die("close");
	} else if (!strcmp(action, "shutdown")) {
		/* ENOTCONN on a one-to-many socket, it can still be used. */
		if (shutdown(fd, SHUT_WR) && !(many && errno == ENOTCONN))
			die("shutdown");
	}

	/* The ABORT is lost: the peer goes away without a notice. */
	set_loss(peer, true);
	if (setsockopt(pfd, SOL_SOCKET, SO_LINGER, &abort_on_close,
		       sizeof(abort_on_close)))
		die("SO_LINGER");
	close(pfd);
	set_loss(peer, false);
	set_loss(local, false);

	if (setns(peer_ns, CLONE_NEWNET))
		die("setns");
	pfd = sctp_socket(SOCK_STREAM, PEER_ADDR, PEER_PORT);
	do_connect(pfd, LOCAL_ADDR, LOCAL_PORT);

	/* End of file: shut down. Nothing for 2 seconds: still up. */
	n = recv(pfd, buf, sizeof(buf), 0);
	if (n > 0 || (n < 0 && errno != EAGAIN)) {
		fprintf(stderr, "peer: recv() returned %zd: %s\n", n,
			n < 0 ? strerror(errno) : "unexpected data");
		return KSFT_FAIL;
	}
	if ((n < 0) != want_up) {
		fprintf(stderr, "%s, %s: the restarted association %s\n",
			style, action, n ? "stays up" : "was shut down");
		return KSFT_FAIL;
	}
	if (want_up && !wait_state(fd, id, SCTP_ESTABLISHED))
		return KSFT_FAIL;
	return KSFT_PASS;
}
