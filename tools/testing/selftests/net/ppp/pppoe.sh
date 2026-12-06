#!/bin/bash
# SPDX-License-Identifier: GPL-2.0

source ppp_common.sh

VETH_SERVER="veth-server"
VETH_CLIENT="veth-client"
PPPOE_LOG=$(mktemp /tmp/pppoe.XXXXXX)

# shellcheck disable=SC2329
cleanup() {
	cleanup_all_ns
	[ -n "$SOCAT_PID" ] && kill_process "$SOCAT_PID"
	rm -f "$PPPOE_LOG"
}

trap cleanup EXIT

require_command pppoe-server
require_command taskset
require_command jq
ppp_common_init
modprobe -q pppoe

# Try to locate pppoe.so plugin
PPPOE_PLUGIN=$(find /usr/{lib,lib64,lib32}/pppd/ -name pppoe.so -type f -print -quit)
if [ -z "$PPPOE_PLUGIN" ]; then
	log_test_skip "PPPoE: pppoe.so plugin not found"
	exit "$EXIT_STATUS"
fi

# Create the veth pair
ip link add "$VETH_SERVER" type veth peer name "$VETH_CLIENT"
ip link set "$VETH_SERVER" netns "$NS_SERVER"
ip link set "$VETH_CLIENT" netns "$NS_CLIENT"
ip -netns "$NS_SERVER" link set "$VETH_SERVER" up
ip -netns "$NS_CLIENT" link set "$VETH_CLIENT" up

# Print the client's ppp0 transmit counters, then those of the IPv4 and
# IPv6 PPPoE session frames leaving its veth. PPP control frames go to
# the channel directly and are counted by neither.
client_tx_stats() {
	local stat

	for stat in tx_packets tx_bytes; do
		ip netns exec "$NS_CLIENT" \
			cat "/sys/class/net/ppp0/statistics/$stat"
	done
	tc -n "$NS_CLIENT" -s -j filter show dev "$VETH_CLIENT" egress |
		jq '[.[].options.actions[0].stats // empty] |
		    (map(.packets) | add), (map(.bytes) | add)'
}

# A frame sent while the counters are read can be counted by only one of
# them. Read them until two reads 100 ms apart agree.
client_tx_stats_settled() {
	local prev cur i

	prev=$(client_tx_stats)
	for ((i = 0; i < 50; i++)); do
		sleep 0.1
		cur=$(client_tx_stats)
		[ "$cur" = "$prev" ] && break
		prev=$cur
	done
	echo "$cur"
}

# Send TCP streams from every CPU at once, then check that each frame
# counted by the PPP device left the Ethernet device exactly once.
ppp_test_parallel() {
	local ncpus cpu i pids=() before after d=() proto

	# PPP protocol numbers of IPv4 and IPv6
	tc -n "$NS_CLIENT" qdisc add dev "$VETH_CLIENT" clsact
	for proto in 0x0021 0x0057; do
		tc -n "$NS_CLIENT" filter add dev "$VETH_CLIENT" egress \
			protocol ppp_ses flower ppp_proto "$proto" action pass
	done

	ncpus=$(nproc)
	[ "$ncpus" -gt 8 ] && ncpus=8
	for ((cpu = 0; cpu < ncpus; cpu++)); do
		ip netns exec "$NS_SERVER" iperf3 -s -1 -D -p $((5301 + cpu))
		wait_local_port_listen "$NS_SERVER" $((5301 + cpu)) tcp
	done

	mapfile -t before < <(client_tx_stats_settled)
	for ((cpu = 0; cpu < ncpus; cpu++)); do
		ip netns exec "$NS_CLIENT" taskset -c "$cpu" \
			iperf3 -c "$IP_SERVER" -p $((5301 + cpu)) -Z -t 3 \
			> /dev/null &
		pids+=($!)
	done
	for i in "${pids[@]}"; do
		wait "$i"
		check_err $? "iperf3 client failed"
	done
	mapfile -t after < <(client_tx_stats_settled)

	# 0-1: ppp0 packets and bytes; 2-3: the same on the veth
	for i in 0 1 2 3; do
		d[i]=$((after[i] - before[i]))
	done
	echo "ppp0: ${d[0]} packets, ${d[1]} bytes; veth: ${d[2]}, ${d[3]}"

	[ "${d[0]}" -gt 0 ] && [ "${d[0]}" -eq "${d[2]}" ]
	check_err $? "PPP and Ethernet packet counts differ"

	# Ethernet (14), PPPoE (6) and PPP protocol (2) header per frame
	[ "${d[3]}" -eq $((d[1] + 22 * d[0])) ]
	check_err $? "PPP and Ethernet byte counts differ"
}

# Start socat as syslog listener
socat -v -u UNIX-RECV:/dev/log OPEN:/dev/null > "$PPPOE_LOG" 2>&1 &
SOCAT_PID=$!

# Start the PPP Server. Note that versions before 4.0 ignore -g option and
# instead use a hardcoded plugin path, so they may fail to find the plugin.
ip netns exec "$NS_SERVER" pppoe-server -I "$VETH_SERVER" \
	-L "$IP_SERVER" -R "$IP_CLIENT" -N 1 -q "$(command -v pppd)" \
	-k -O "$(pwd)/pppoe-server-options" -g "$PPPOE_PLUGIN"

# Start the PPP Client
ip netns exec "$NS_CLIENT" pppd \
	local debug updetach noipdefault noauth nodefaultroute \
	plugin "$PPPOE_PLUGIN" nic-"$VETH_CLIENT"

ppp_test_connectivity

log_test "PPPoE"

RET=0
ppp_test_parallel

log_test "PPPoE parallel transmit"

# Dump syslog messages if the test failed
if [ "$RET" -ne 0 ]; then
	while read -r _sign _date _time len _from _to
	do      len=${len##*=}
		read -n "$len" -r LINE
		echo "$LINE"
	done < "$PPPOE_LOG"
fi

exit "$EXIT_STATUS"
