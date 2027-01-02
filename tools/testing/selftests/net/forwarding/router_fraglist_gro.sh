#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
#
# With rx-gro-list on $rp1, GRO chains the UDP packets of a flow into one
# SKB_GSO_FRAGLIST packet. The router forwards it, and as $rp2 has tx-gso-list
# off, the stack segments it again on the way out. Every segment must leave
# with the TTL or hop limit that forwarding gave the packet.
#
# +--------------------+                     +----------------------+
# | H1                 |                     |                   H2 |
# |                    |                     |                      |
# |              $h1 + |                     | + $h2                |
# |     192.0.2.2/28 | |                     | | 198.51.100.2/28    |
# | 2001:db8:1::2/64 | |                     | | 2001:db8:2::2/64   |
# +------------------|-+                     +-|--------------------+
#                    |                         |
# +------------------|-------------------------|--------------------+
# | ROUTER           |                         |                    |
# |             $rp1 +                         + $rp2               |
# |     192.0.2.1/28                             198.51.100.1/28    |
# | 2001:db8:1::1/64                             2001:db8:2::1/64   |
# +-----------------------------------------------------------------+

ALL_TESTS="
	ipv4_unicast
	ipv6_unicast
	ipv4_mcast
	ipv6_mcast
"
NUM_NETIFS=4
source lib.sh
source tc_common.sh

require_command "$MCD"
require_command "$MC_CLI"
require_command dc
require_command ethtool

TTL=64
PORT=5000
PKTS=1000

# Set a feature until the defer scope ends, skip the test if that fails.
adf_feature_set()
{
	local dev=$1; shift
	local feature=$1; shift
	local val=$1; shift
	local orig

	orig=$(ethtool -k "$dev" | awk -v f="$feature:" '$1 == f { print $2 }')
	[[ $orig == "$val" ]] && return

	if ! ethtool -K "$dev" "$feature" "$val"; then
		log_test_skip "$dev: cannot turn $feature $val"
		exit "$EXIT_STATUS"
	fi
	defer ethtool -K "$dev" "$feature" "$orig"
}

router_create()
{
	local flush_timeout=/sys/class/net/$rp1/gro_flush_timeout

	adf_ip_link_set_up "$rp1"
	adf_ip_addr_add "$rp1" 192.0.2.1/28
	adf_ip_addr_add "$rp1" 2001:db8:1::1/64

	adf_ip_link_set_up "$rp2"
	adf_ip_addr_add "$rp2" 198.51.100.1/28
	adf_ip_addr_add "$rp2" 2001:db8:2::1/64

	adf_feature_set "$rp1" generic-receive-offload on
	adf_feature_set "$rp1" rx-gro-list on
	adf_feature_set "$rp2" tx-gso-list off

	# Let GRO hold packets for 1 ms after a NAPI poll: veth polls for each
	# packet that mausezahn sends.
	defer eval "echo $(< "$flush_timeout") > $flush_timeout"
	echo 1000000 > "$flush_timeout"
}

setup_prepare()
{
	h1=${NETIFS[p1]}
	rp1=${NETIFS[p2]}

	rp2=${NETIFS[p3]}
	h2=${NETIFS[p4]}

	# shellcheck disable=SC2119 # The ports of the test are enough.
	adf_mcd_start || exit "$EXIT_STATUS"

	adf_vrf_prepare
	adf_simple_if_init "$h1" 192.0.2.2/28 2001:db8:1::2/64
	adf_simple_if_init "$h2" 198.51.100.2/28 2001:db8:2::2/64
	router_create
	adf_forwarding_enable
}

fraglist_ttl_check()
{
	local proto=$1; shift
	local dip=$1; shift
	local desc=$1; shift
	local chained single good bad

	RET=0

	tc qdisc add dev "$rp2" clsact
	defer tc qdisc del dev "$rp2" clsact
	tc qdisc add dev "$h2" clsact
	defer tc qdisc del dev "$h2" clsact

	# Count what the stack sends to H2, in segments: rule 101 the packets
	# that GRO built, as only these are longer than the MTU, and rule 102
	# all others.
	tc filter add dev "$rp2" egress protocol "$proto" pref 1 \
		basic match "meta(pkt_len gt 1500)" action goto chain 1
	tc filter add dev "$rp2" egress protocol "$proto" chain 1 handle 101 \
		flower skip_hw dst_ip "$dip" ip_proto udp dst_port "$PORT" \
		action pass
	tc filter add dev "$rp2" egress protocol "$proto" pref 2 handle 102 \
		flower skip_hw dst_ip "$dip" ip_proto udp dst_port "$PORT" \
		action pass

	# Packets that reach H2 with the forwarded TTL, and all others.
	tc filter add dev "$h2" ingress protocol "$proto" pref 1 handle 103 \
		flower dst_ip "$dip" ip_proto udp dst_port "$PORT" \
		ip_ttl $((TTL - 1)) action drop
	tc filter add dev "$h2" ingress protocol "$proto" pref 2 handle 104 \
		flower dst_ip "$dip" ip_proto udp dst_port "$PORT" action drop

	"$@"
	check_err $? "Could not send the packets"
	sleep 1

	chained=$(tc_rule_handle_stats_get "dev $rp2 egress chain 1" 101)
	single=$(tc_rule_handle_stats_get "dev $rp2 egress pref 2" 102)
	good=$(tc_rule_handle_stats_get "dev $h2 ingress" 103)
	bad=$(tc_rule_handle_stats_get "dev $h2 ingress" 104)

	if ((chained + single < good + bad)); then
		log_test_skip "fraglist GRO forwarding: $desc" \
			"forwarded in hardware"
		return
	fi

	((good + bad > 0))
	check_err $? "No packet reached H2"
	((chained > 0))
	check_err $? "The router forwarded no fraglist GRO packet"
	((bad == 0))
	check_err $? "$bad of $((good + bad)) packets have the wrong TTL"

	log_test "fraglist GRO forwarding: $desc"
}

send_ipv4()
{
	local dmac=$1; shift
	local sip=$1; shift
	local dip=$1; shift

	$MZ "$h1" -c "$PKTS" -d 0 -p 1000 -a own -b "$dmac" \
		-A "$sip" -B "$dip" -t udp "ttl=$TTL,sp=4000,dp=$PORT" -q
}

# mausezahn sends IPv6 UDP packets with a checksum of 0, which GRO does not
# take, hence the UDP header and 1000 bytes of data as a payload.
send_ipv6()
{
	local dmac=$1; shift
	local sip=$1; shift
	local dip=$1; shift
	local udp len pseudohdr checksum

	len=$(u16_to_bytes 1008)
	udp="$(u16_to_bytes 4000):$(u16_to_bytes "$PORT"):$len:CHECKSUM"
	udp="$udp$(printf ':00%.0s' $(seq 1000))"
	pseudohdr="$(ipv6_to_bytes "$sip"):$(ipv6_to_bytes "$dip"):$len:00:11:"
	checksum=$(payload_template_calc_checksum "$pseudohdr$udp")

	$MZ -6 "$h1" -c "$PKTS" -d 0 -a own -b "$dmac" -A "$sip" -B "$dip" -q \
		-t ip "hop=$TTL,next=17,p=$(payload_template_expand_checksum \
					    "$udp" "$checksum")"
}

ipv4_unicast()
{
	fraglist_ttl_check ip 198.51.100.2 "IPv4 unicast" \
		send_ipv4 "$(mac_get "$rp1")" 192.0.2.2 198.51.100.2
}

ipv6_unicast()
{
	fraglist_ttl_check ipv6 2001:db8:2::2 "IPv6 unicast" \
		send_ipv6 "$(mac_get "$rp1")" 2001:db8:1::2 2001:db8:2::2
}

ipv4_mcast()
{
	mc_cli add "$rp1" 192.0.2.2 225.1.2.3 "$rp2"
	defer mc_cli remove "$rp1" 192.0.2.2 225.1.2.3 "$rp2"

	fraglist_ttl_check ip 225.1.2.3 "IPv4 multicast" \
		send_ipv4 01:00:5e:01:02:03 192.0.2.2 225.1.2.3
}

ipv6_mcast()
{
	mc_cli add "$rp1" 2001:db8:1::2 ff0e::3 "$rp2"
	defer mc_cli remove "$rp1" 2001:db8:1::2 ff0e::3 "$rp2"

	fraglist_ttl_check ipv6 ff0e::3 "IPv6 multicast" \
		send_ipv6 33:33:00:00:00:03 2001:db8:1::2 ff0e::3
}

trap cleanup EXIT

setup_prepare
setup_wait

tests_run

exit "$EXIT_STATUS"
