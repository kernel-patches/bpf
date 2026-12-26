#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
#
# A failed tunnel encap changelink must not modify the live tunnel.
#
# Covered failure paths:
#  1. ip6_tnl_encap_setup() must not clear the encapsulation when the
#     requested encap type is invalid (not registered).
#  2. ip6_tnl_changelink(), ipip_changelink(), ipip6_changelink(),
#     ipgre_changelink(), erspan_changelink() and ip6gre_changelink()
#     must validate the new parameters before applying the encapsulation.
#
# In every case the failed request must leave the encapsulation and MTU of
# the live tunnel unchanged.

source lib.sh

RET=0
ns=""
ran=0

cleanup()
{
	cleanup_ns "$ns"
}

trap cleanup EXIT

# FOU encapsulation is provided by the fou and fou6 modules.
for m in fou fou6 ip_gre ipip ip6_gre sit ip6_tnl; do
	command -v modprobe >/dev/null 2>&1 && modprobe -q "$m" 2>/dev/null
done

if ! setup_ns ns; then
	exit $ksft_skip
fi
NSEXE="ip netns exec $ns"

encap_state()
{
	$NSEXE ip -d link show dev t0 2>/dev/null |
		sed -n 's/.*\(encap [a-z]* encap-sport [^ ]* encap-dport [^ ]*\).*/\1/p'
}

tunnel_mtu()
{
	$NSEXE ip -o link show dev t0 2>/dev/null |
		sed -n 's/.* mtu \([0-9]*\).*/\1/p'
}

# setup_tunnels <kind>
#
# Create t0 with FOU encapsulation and t1 without it.  t1 uses different
# addresses so that a changelink of t0 with t1's parameters conflicts.
setup_tunnels()
{
	local kind=$1 l r al ar
	local extra=()

	case $kind in
	ip6tnl)
		l=2001:db8::1
		r=2001:db8::2
		al=2001:db8::3
		ar=2001:db8::4
		extra=(mode ip6ip6)
		;;
	ip6gre|ip6gretap)
		l=2001:db8::1
		r=2001:db8::2
		al=2001:db8::3
		ar=2001:db8::4
		;;
	gre|gretap)
		l=192.0.2.1
		r=192.0.2.2
		al=192.0.2.3
		ar=192.0.2.4
		;;
	erspan)
		l=192.0.2.1
		r=192.0.2.2
		al=192.0.2.3
		ar=192.0.2.4
		extra=(seq key 102 erspan_ver 1 erspan 488)
		;;
	ipip|sit)
		l=192.0.2.1
		r=192.0.2.2
		al=192.0.2.3
		ar=192.0.2.4
		;;
	*)
		return 1
		;;
	esac

	$NSEXE ip link del t0 2>/dev/null
	$NSEXE ip link del t1 2>/dev/null
	$NSEXE ip link add dev t0 type "$kind" "${extra[@]}" \
		local "$l" remote "$r" \
		encap fou encap-sport 4444 encap-dport 5555 || return 1
	$NSEXE ip link add dev t1 type "$kind" "${extra[@]}" \
		local "$al" remote "$ar" || return 1
	return 0
}

# run_case <kind> <name> <expected error> <helper args...>
run_case()
{
	local kind=$1 name=$2 expect=$3 before after mtu_before mtu_after out rc

	shift 3
	if ! setup_tunnels "$kind"; then
		echo "SKIP: $kind: $name (tunnel or FOU encapsulation unavailable)"
		return
	fi
	ran=$((ran + 1))

	before=$(encap_state)
	mtu_before=$(tunnel_mtu)
	out=$($NSEXE "$net_dir/tunnel_encap" t0 "$kind" "$@" 2>&1)
	rc=$?
	after=$(encap_state)
	mtu_after=$(tunnel_mtu)

	if [ $rc -eq 0 ] || ! echo "$out" | grep -q -- "$expect"; then
		echo "FAIL: $kind: $name: unexpected result rc=$rc: $out"
		RET=1
		return
	fi
	if [ "$before" != "$after" ]; then
		echo "FAIL: $kind: $name: encapsulation changed: " \
		     "'${before:-none}' -> '${after:-none}'"
		RET=1
		return
	fi
	if [ -n "$mtu_before" ] && [ "$mtu_before" != "$mtu_after" ]; then
		echo "FAIL: $kind: $name: MTU changed: $mtu_before -> $mtu_after"
		RET=1
		return
	fi
	echo "PASS: $kind: $name"
}

# ip6tnl: ip6_tnl_encap_setup() must reject an unsupported encap type
# without clearing the current encapsulation.
run_case ip6tnl "invalid encap type" "-22" 99 5555 2001:db8::1 2001:db8::2

# ip6tnl: collect_md cannot be enabled through changelink.  Use a valid
# encap type and a different dport so that applying it before the
# validation fails is detected.
run_case ip6tnl "collect_md rejection" "-22" 1 6666 2001:db8::1 2001:db8::2 \
	 collect_md

# ip6tnl: parameters matching another tunnel are rejected with -EEXIST.
run_case ip6tnl "locate conflict" "-17" 1 6666 2001:db8::3 2001:db8::4

# ipip: dropping the remote address of a point-to-point tunnel is rejected
# before the encapsulation is applied.
run_case ipip "point-to-point mismatch" "-22" 1 6666 192.0.2.1 -

# ipip: collect_md cannot be enabled through changelink.
run_case ipip "collect_md rejection" "-22" 1 6666 192.0.2.1 192.0.2.2 \
	 collect_md

# ipip: parameters matching another tunnel are rejected with -EEXIST.
run_case ipip "locate conflict" "-17" 1 6666 192.0.2.3 192.0.2.4

# sit: dropping the remote address of a point-to-point tunnel is rejected
# before the encapsulation is applied.
run_case sit "point-to-point mismatch" "-22" 1 6666 192.0.2.1 -

# sit: parameters matching another tunnel are rejected with -EEXIST.
run_case sit "locate conflict" "-17" 1 6666 192.0.2.3 192.0.2.4

# gre: dropping the remote address of a point-to-point tunnel is rejected
# before the encapsulation is applied.
run_case gre "point-to-point mismatch" "-22" 1 6666 192.0.2.1 -

# gre: parameters matching another tunnel are rejected with -EEXIST.
run_case gre "locate conflict" "-17" 1 6666 192.0.2.3 192.0.2.4

# gretap: parameters matching another tunnel are rejected with -EEXIST.
run_case gretap "locate conflict" "-17" 1 6666 192.0.2.3 192.0.2.4

# erspan: parameters matching another tunnel are rejected with -EEXIST
# before the encapsulation is applied.
run_case erspan "locate conflict" "-17" 1 6666 192.0.2.3 192.0.2.4

# ip6gre: parameters matching another tunnel are rejected with -EEXIST
# before the encapsulation is applied.
run_case ip6gre "locate conflict" "-17" 1 6666 2001:db8::3 2001:db8::4

# ip6gretap: same as above for the L2 variant.
run_case ip6gretap "locate conflict" "-17" 1 6666 2001:db8::3 2001:db8::4

if [ $ran -eq 0 ]; then
	echo "SKIP: no tunnel encapsulation support available"
	exit $ksft_skip
fi

[ $RET -eq 0 ] && echo "PASS: failed encap changelink left the tunnel unchanged"
exit $RET
