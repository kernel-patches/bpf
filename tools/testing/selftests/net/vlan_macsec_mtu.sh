#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
#
# Test VLAN MTU propagation over macsec. macsec cannot offload the VLAN
# header, so a VLAN over macsec may use at most macsec_mtu - 4 bytes.
# When the underlying device MTU shrinks, the VLAN MTU must be clamped
# to that limit as well.

# shellcheck disable=SC1091,SC2034,SC2154,SC2317
source lib.sh

ALL_TESTS="
	mtu_shrink
	mtu_shrink_small
	mtu_shrink_below_vlan_hlen
	mtu_limit_no_wrap
	mtu_shrink_to_zero
"

setup_prepare()
{
	setup_ns NS || exit $?
	defer cleanup_all_ns

	if ! ip -n "$NS" link add name probe0 type dummy 2>/dev/null ||
	   ! ip -n "$NS" link add link probe0 name probe1 type macsec \
		encrypt off 2>/dev/null ||
	   ! ip -n "$NS" link add link probe0 name probe2 type vlan id 1 \
		2>/dev/null; then
		log_test_skip "dummy, macsec or 8021q support is missing"
		exit "$EXIT_STATUS"
	fi
	ip -n "$NS" link del dev probe0
}

create_stack()
{
	ip -n "$NS" link add name lower0 type dummy
	check_err $? "failed to create lower0"
	defer ip -n "$NS" link del dev lower0
	ip -n "$NS" link set dev lower0 up mtu 1500
	check_err $? "failed to bring lower0 up"

	ip -n "$NS" link add link lower0 name macsec0 type macsec encrypt off
	check_err $? "failed to create macsec0"
	defer ip -n "$NS" link del dev macsec0
	ip -n "$NS" link set dev macsec0 up
	check_err $? "failed to bring macsec0 up"

	ip -n "$NS" link add link macsec0 name vlan10 type vlan id 10
	check_err $? "failed to create vlan10"
	defer ip -n "$NS" link del dev vlan10
	ip -n "$NS" link set dev vlan10 up
	check_err $? "failed to bring vlan10 up"

	return "$RET"
}

mtu_get()
{
	ip -n "$NS" link show dev "$1" | sed -n 's/.* mtu \([0-9]*\).*/\1/p'
}

mtu_is()
{
	local dev=$1; shift
	local mtu=$1; shift

	[[ $(mtu_get "$dev") == "$mtu" ]]
}

mtu_shrink()
{
	local overhead macsec_mtu expected

	RET=0
	create_stack || {
		log_test "VLAN MTU clamped on lower device MTU shrink"
		return
	}

	overhead=$((1500 - $(mtu_get macsec0)))
	ip -n "$NS" link set dev lower0 mtu 1400
	check_err $? "failed to shrink lower0"

	# Derive the target from the intended macsec MTU and wait for it, so
	# a failed shrink cannot alias vlan10's initial MTU and pass trivially.
	macsec_mtu=$((1400 - overhead))
	busywait "$BUSYWAIT_TIMEOUT" mtu_is macsec0 "$macsec_mtu"
	check_err $? "macsec0 mtu $(mtu_get macsec0), expected $macsec_mtu"

	expected=$((macsec_mtu - 4))
	busywait "$BUSYWAIT_TIMEOUT" mtu_is vlan10 "$expected"
	check_err $? "vlan10 mtu $(mtu_get vlan10), expected $expected"

	log_test "VLAN MTU clamped on lower device MTU shrink"
}

mtu_shrink_small()
{
	local overhead macsec_mtu expected

	RET=0
	create_stack || {
		log_test "VLAN MTU clamped on small lower device MTU shrink"
		return
	}

	# A shrink by exactly VLAN_HLEN leaves the VLAN MTU equal to the
	# macsec MTU, so the propagation must be scheduled against the
	# reduced limit, not the raw lower device MTU.
	overhead=$((1500 - $(mtu_get macsec0)))
	ip -n "$NS" link set dev lower0 mtu 1496
	check_err $? "failed to shrink lower0"

	macsec_mtu=$((1496 - overhead))
	busywait "$BUSYWAIT_TIMEOUT" mtu_is macsec0 "$macsec_mtu"
	check_err $? "macsec0 mtu $(mtu_get macsec0), expected $macsec_mtu"

	expected=$((macsec_mtu - 4))
	busywait "$BUSYWAIT_TIMEOUT" mtu_is vlan10 "$expected"
	check_err $? "vlan10 mtu $(mtu_get vlan10), expected $expected"

	log_test "VLAN MTU clamped on small lower device MTU shrink"
}

mtu_shrink_below_vlan_hlen()
{
	local overhead

	RET=0
	create_stack || {
		log_test "VLAN MTU clamped to zero when macsec MTU below VLAN header size"
		return
	}

	# Shrink the lower device until the macsec MTU is below VLAN_HLEN:
	# the saturated limit is 0 and the VLAN MTU must follow it, matching
	# the MTU a newly created VLAN gets over such a macsec device.
	# Without the fix the VLAN keeps its old MTU.
	overhead=$((1500 - $(mtu_get macsec0)))
	ip -n "$NS" link set dev lower0 mtu $((overhead + 2))
	check_err $? "failed to shrink lower0"
	busywait "$BUSYWAIT_TIMEOUT" mtu_is macsec0 2
	check_err $? "macsec0 mtu $(mtu_get macsec0), expected 2"

	busywait "$BUSYWAIT_TIMEOUT" mtu_is vlan10 0
	check_err $? "vlan10 mtu $(mtu_get vlan10), expected 0"

	log_test "VLAN MTU clamped to zero when macsec MTU below VLAN header size"
}

mtu_limit_no_wrap()
{
	RET=0
	create_stack

	# macsec accepts MTUs below VLAN_HLEN (min_mtu is 0). The VLAN limit
	# must saturate at 0 instead of wrapping around, both for manual MTU
	# changes and at creation time.
	ip -n "$NS" link set dev macsec0 mtu 2
	check_err $? "failed to set macsec0 mtu 2"
	busywait "$BUSYWAIT_TIMEOUT" mtu_is macsec0 2
	check_err $? "macsec0 mtu $(mtu_get macsec0), expected 2"

	! ip -n "$NS" link set dev vlan10 mtu 9000 2>/dev/null
	check_err $? "vlan10 mtu 9000 accepted, expected rejection"

	# MTU 1 pins the limit at 0: it would be accepted both by a wrapped
	# limit and by a limit that forgot the VLAN_HLEN reduction.
	! ip -n "$NS" link set dev vlan10 mtu 1 2>/dev/null
	check_err $? "vlan10 mtu 1 accepted, expected rejection"

	ip -n "$NS" link add link macsec0 name vlan20 type vlan id 20
	check_err $? "failed to create vlan20"
	defer ip -n "$NS" link del dev vlan20

	mtu_is vlan20 0
	check_err $? "vlan20 mtu $(mtu_get vlan20), expected 0"

	log_test "VLAN MTU limit saturates when macsec MTU below VLAN header size"
}

mtu_shrink_to_zero()
{
	RET=0

	ip -n "$NS" link add name lower1 type dummy
	check_err $? "failed to create lower1"
	defer ip -n "$NS" link del dev lower1
	ip -n "$NS" link set dev lower1 up mtu 1500
	check_err $? "failed to bring lower1 up"

	ip -n "$NS" link add link lower1 name vlan30 type vlan id 30
	check_err $? "failed to create vlan30"
	defer ip -n "$NS" link del dev vlan30
	ip -n "$NS" link set dev vlan30 up
	check_err $? "failed to bring vlan30 up"

	# A lower device that does not reduce the VLAN MTU can legitimately
	# reach MTU 0; the VLAN must still follow it down to 0.
	ip -n "$NS" link set dev lower1 mtu 0
	check_err $? "failed to set lower1 mtu 0"

	busywait "$BUSYWAIT_TIMEOUT" mtu_is vlan30 0
	check_err $? "vlan30 mtu $(mtu_get vlan30), expected 0"

	log_test "VLAN MTU clamped to zero over non-macsec lower device"
}

trap defer_scopes_cleanup EXIT
setup_prepare
tests_run

exit "$EXIT_STATUS"
