#!/bin/bash
# SPDX-License-Identifier: GPL-2.0

source ./hsr_common.sh

optstring="h"
usage() {
	echo "Usage: $0"
}

while getopts "$optstring" option;do
	case "$option" in
	"h")
		usage "$0"
		exit 0
		;;
	"?")
		usage "$0"
		exit 1
		;;
esac
done

# shellcheck disable=SC2154
# ns1…ns3 are set via setup_ns which is not recognized.

setup_hsr_interfaces()
{
	local HSRv="$1"

	echo "INFO: Preparing interfaces for HSRv${HSRv}."
# Three HSR nodes. Each node has one link to each of its neighbour, two links in total.

#    ns1eth1 ----- ns2eth1
#      hsr1         hsr2
#    ns1eth2       ns2eth2
#       |            |
#    ns3eth1      ns3eth2
#           \    /
#            hsr3
#
	# Interfaces
	ip link add ns1eth1 netns "$ns1" type veth peer name ns2eth1 netns "$ns2"
	ip link add ns1eth2 netns "$ns1" type veth peer name ns3eth1 netns "$ns3"
	ip link add ns3eth2 netns "$ns3" type veth peer name ns2eth2 netns "$ns2"

	# HSRv0/1
	ip -net "$ns1" link add name hsr1 type hsr slave1 ns1eth1 \
		slave2 ns1eth2 supervision 45 version "$HSRv" proto 0
	ip -net "$ns2" link add name hsr2 type hsr slave1 ns2eth1 \
		slave2 ns2eth2 supervision 45 version "$HSRv" proto 0
	ip -net "$ns3" link add name hsr3 type hsr slave1 ns3eth1 \
		slave2 ns3eth2 supervision 45 version "$HSRv" proto 0

	# IP for HSR
	ip -net "$ns1" addr add 100.64.0.1/24 dev hsr1
	ip -net "$ns1" addr add dead:beef:0::1/64 dev hsr1 nodad
	ip -net "$ns2" addr add 100.64.0.2/24 dev hsr2
	ip -net "$ns2" addr add dead:beef:0::2/64 dev hsr2 nodad
	ip -net "$ns3" addr add 100.64.0.3/24 dev hsr3
	ip -net "$ns3" addr add dead:beef:0::3/64 dev hsr3 nodad

	ip -net "$ns1" link set address 00:11:22:00:01:01 dev ns1eth1
	ip -net "$ns1" link set address 00:11:22:00:01:02 dev ns1eth2

	ip -net "$ns2" link set address 00:11:22:00:02:01 dev ns2eth1
	ip -net "$ns2" link set address 00:11:22:00:02:02 dev ns2eth2

	ip -net "$ns3" link set address 00:11:22:00:03:01 dev ns3eth1
	ip -net "$ns3" link set address 00:11:22:00:03:02 dev ns3eth2

	# All Links up
	ip -net "$ns1" link set ns1eth1 up
	ip -net "$ns1" link set ns1eth2 up
	ip -net "$ns1" link set hsr1 up

	ip -net "$ns2" link set ns2eth1 up
	ip -net "$ns2" link set ns2eth2 up
	ip -net "$ns2" link set hsr2 up

	ip -net "$ns3" link set ns3eth1 up
	ip -net "$ns3" link set ns3eth2 up
	ip -net "$ns3" link set hsr3 up

	# A safety delay to ensure the link is up
	sleep 1
}

run_ptp_hdr_tests()
{
	echo "INFO: Running PTP-header tests."

	ip netns exec "$ns1" ./hsr_ptp_test -H hsr1 -A ns1eth1 -B ns1eth2
	ret=$?
	stop_if_error "PTP header test failed (ns1)."

	ip netns exec "$ns2" ./hsr_ptp_test -H hsr2 -A ns2eth1 -B ns2eth2
	ret=$?
	stop_if_error "PTP header test failed (ns2)."

	ip netns exec "$ns3" ./hsr_ptp_test -H hsr3 -A ns3eth1 -B ns3eth2
	ret=$?
	stop_if_error "PTP header test failed (ns3)."
}

check_prerequisites
trap cleanup_all_ns EXIT

setup_ns ns1 ns2 ns3
setup_hsr_interfaces 1
run_ptp_hdr_tests

exit $ret
