#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
#
# SCTP association restart by the peer in SHUTDOWN-RECEIVED state.
#
# TOPO: LOCAL_NS (veth0, 10.0.0.1) <---> (veth0, 10.0.0.2) PEER_NS
#
# The checks are done by sctp_restart, see there.

source lib.sh

ALL_TESTS="
	test_closed
	test_shutdown
	test_open
	test_many_closed
	test_many_shutdown
"

setup()
{
	setup_ns LOCAL_NS PEER_NS || return
	defer cleanup_all_ns

	ip -n "$LOCAL_NS" link add veth0 type veth peer name veth0 \
		netns "$PEER_NS" || return
	ip -n "$LOCAL_NS" addr add 10.0.0.1/24 dev veth0 || return
	ip -n "$PEER_NS" addr add 10.0.0.2/24 dev veth0 || return
	ip -n "$LOCAL_NS" link set veth0 up || return
	ip -n "$PEER_NS" link set veth0 up || return

	tc -n "$LOCAL_NS" qdisc add dev veth0 root netem || return "$ksft_skip"
	tc -n "$LOCAL_NS" qdisc del dev veth0 root
}

# $1: socket style, $2: what is done with the socket,
# $3: the association after the restart, $4: description
run_helper()
{
	local rc

	RET=0
	setup
	rc=$?
	if [ "$rc" -eq "$ksft_skip" ]; then
		log_test_skip "$4" "no netns or netem"
		return
	fi
	check_err "$rc" "setup failed"
	if [ "$RET" -eq 0 ]; then
		ip netns exec "$LOCAL_NS" \
			./sctp_restart "$LOCAL_NS" "$PEER_NS" "$1" "$2" "$3"
		check_err $?
	fi
	log_test "$4"
}

test_closed()
{
	run_helper one-to-one close down \
		"restart on a closed socket is shut down"
}

test_shutdown()
{
	run_helper one-to-one shutdown down \
		"restart after shutdown(SHUT_WR) is shut down"
}

test_open()
{
	run_helper one-to-one open up "restart on an open socket stays up"
}

test_many_closed()
{
	run_helper one-to-many close down \
		"restart on a closed one-to-many socket is shut down"
}

# shutdown() does not shut down the association of a one-to-many socket
test_many_shutdown()
{
	run_helper one-to-many shutdown up \
		"restart after shutdown() on a one-to-many socket stays up"
}

require_command tc
modprobe -q sctp
if [ ! -d /proc/net/sctp ]; then
	echo "SKIP: SCTP not available"
	exit "$ksft_skip"
fi
modprobe -q sch_netem

trap defer_scopes_cleanup EXIT

tests_run

exit "$EXIT_STATUS"
