#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
#
# Drive a card with the igb driver in BPF. Then load that driver with bugs in
# it, trigger them one by one, and load the fix after each. The kernel, the
# netdev and one TCP connection have to outlive them all.
#
# The test takes over two Intel 82576 that are wired to each other. To run it:
#
# 1. Build a kernel from defconfig and the file "config" of this directory.
# 2. Run make in this directory. It needs clang 21.
# 3. Boot the kernel with "intel_iommu=on page_poison=1 no_timer_check" in
#    qemu-system-x86_64, with
#
#    -machine q35,kernel-irqchip=split -cpu max -smp 4 -m 4G
#    -device intel-iommu,intremap=on,eim=on
#    -device pcie-root-port,id=rp1,chassis=1 -netdev hubport,id=h1,hubid=0
#    -device pcie-root-port,id=rp2,chassis=2 -netdev hubport,id=h2,hubid=0
#    -device igb,bus=rp1,netdev=h1 -device igb,bus=rp2,netdev=h2
#
#    On arm64, use -machine virt,gic-version=3,iommu=smmuv3 and no intel-iommu.
#
# 4. As root in the guest, which needs ip, ping and socat:
#
#    NIC=0000:01:00.0 PEER=0000:02:00.0 ./bpf_nic.sh

# shellcheck disable=SC2329
ALL_TESTS="test_traffic test_update test_slow_reader test_bugs test_unbind"

: "${WAIT_TIMEOUT:=60}"
DIR=$(dirname "$0")
source "$DIR"/../../../net/lib.sh

PCI=/sys/bus/pci/devices
IGB=/sys/bus/pci/drivers/igb
PEER_V4=192.0.2.2
PEER_V6=2001:db8::2

load()
{
	"$DIR/bpf_nic_$1" "$NIC" "${@:2}"
}

move_netdev()
{
	ip link set dev "$(ls "$PCI/$1/net")" netns "$2" name eth0
}

setup_netdev()
{
	local dev=$1 ns=$2 host=$3

	# udev may be renaming it
	slowwait "$WAIT_TIMEOUT" move_netdev "$dev" "$ns" 2> /dev/null
	ip -n "$ns" addr add "192.0.2.$host/24" dev eth0
	ip -n "$ns" addr add "2001:db8::$host/64" dev eth0 nodad
	ip -n "$ns" link set eth0 up
}

netdev_attr()
{
	ip netns exec "$NIC_NS" cat "/sys/class/net/eth0/$1"
}

# Wait until a counter of the netdev has grown
counted()
{
	slowwait_for_counter "$WAIT_TIMEOUT" 100 \
		netdev_attr "statistics/$1" > /dev/null
}

# Has the kernel logged the line $1 about the card since begin()?
logged()
{
	dmesg | sed -n "/$NIC_NS: $NAME\$/,\$p" |
		grep -qE "${NIC#*:}[]:]? $1\$"
}

ping_peer()
{
	ip netns exec "$NIC_NS" ping -W 1 "$@" &> /dev/null
}

pings_pass()
{
	slowwait "$WAIT_TIMEOUT" ping_peer -c 1 "$PEER_V4"
}

pings_are_lost()
{
	! ping_peer -c 3 "$PEER_V4"
}

# The second write stops the NAPI thread, and waits until it stops polling
napi_thread_stops()
{
	ip netns exec "$NIC_NS" sh -c "cd /sys/class/net/eth0 &&
		echo 1 > threaded && echo 0 > threaded"
}

# Send frames that contain an x to the card. RSS spreads the random addresses,
# so the frames fill the rx rings of all queues.
flood_with_x()
{
	ip netns exec "$PEER_NS" bash -c "
		ip route replace default via 192.0.2.1
		for i in {1..2000}; do
			printf %1400s x > /dev/udp/198.18.\$RANDOM/9
		done"
}

# Send $1 bytes to the echo server of the peer, and read the reply late:
#
#   reply is in the socket -> run "${@:2}" -> flood_with_x -> read the reply
read_after()
{
	local full=$(($(netdev_attr statistics/rx_bytes) + $1))

	{
		slowwait "$WAIT_TIMEOUT" until_counter_is ">= $full" \
			netdev_attr statistics/rx_bytes > /dev/null &&
			"${@:2}" && pings_pass && flood_with_x && echo go
	} | ip netns exec "$NIC_NS" bash -c "
		sysctl -qw net.ipv4.tcp_rmem='4096 100000000 100000000'
		exec 3<> /dev/tcp/$PEER_V4/7
		seq $1 | head -c $1 >&3 &
		read && timeout $WAIT_TIMEOUT head -c $1 <&3"
}

# The peer sends no x in its reply. Does the flood write one over it?
frames_change()
{
	read_after 100000 true | grep -q x
}

# Ping the peer in the background until finish()
keep_pinging()
{
	ip netns exec "$NIC_NS" ping -i 0.02 "$@" "$PEER_V4" &> /dev/null &
	defer kill_process $!
}

begin()
{
	RET=0
	NAME=$1
	echo "$NIC_NS: $NAME" > /dev/kmsg
	defer_scope_push
}

# This has to hold after each test
finish()
{
	local reply

	pings_pass
	check_err $? "pings are lost"

	echo "$NAME" >&"${CONN[1]}" &&
		read -r -t "$WAIT_TIMEOUT" -u "${CONN[0]}" reply
	[ "$reply" = "$NAME" ] ||
		check_err 1 "the TCP connection is lost"
	[ "$(netdev_attr ifindex)" = "$IFINDEX" ] ||
		check_err 1 "the netdev is not the same"
	[ "$(< /proc/sys/kernel/tainted)" = "$TAINTED" ] ||
		check_err 1 "the kernel has a new taint"
	dmesg | sed -n "/$NIC_NS: /,\$p" | grep -qi "call trace" &&
		check_err 1 "the kernel has logged a call trace"

	defer_scope_pop
	log_test "$NAME" "$@"
}

# A ping that fills a frame, 6M over TCP, and a datagram that needs padding
traffic()
{
	local name=$1 addr=$2 size=$3

	begin "$name"
	slowwait "$WAIT_TIMEOUT" ping_peer -c 1 -M "do" -s "$size" "$addr"
	check_err $? "pings of $size bytes are lost"

	[[ $addr = *:* ]] && addr="[$addr]"
	seq 1000000 | ip netns exec "$NIC_NS" \
		socat -t "$WAIT_TIMEOUT" -T "$WAIT_TIMEOUT" - "TCP:$addr:7" |
		cmp -s - <(seq 1000000)
	check_err $? "TCP does not echo what was sent"

	echo x | ip netns exec "$NIC_NS" \
		socat -t "$WAIT_TIMEOUT" - "UDP:$addr:7,readbytes=2" | grep -q x
	check_err $? "UDP does not echo what was sent"
	finish
}

test_traffic()
{
	traffic "IPv4" "$PEER_V4" 1472
	traffic "IPv6" "$PEER_V6" 1452
	in_all_ns ip link set eth0 mtu 9000
	traffic "MTU 9000" "$PEER_V4" 8972
	in_all_ns ip link set eth0 mtu 1500
}

test_update()
{
	begin "update under traffic"
	keep_pinging -l 32
	counted rx_packets && load igb
	check_err $? "cannot update"
	finish

	begin "update that fails, and the old driver runs again"
	! load bad_probe 2> /dev/null && logged "probe failed: -12"
	check_err $? "probe() did not fail"
	finish
}

down_up()
{
	ip -n "$NIC_NS" link set eth0 down && ip -n "$NIC_NS" link set eth0 up
}

# The frames that wait are lent, not copied. Bug early_post shows this: with it
# the flood overwrites them.
test_slow_reader()
{
	begin "frames wait in a socket over down and up"
	read_after 100000 down_up | cmp - <(seq 100000 | head -c 100000)
	check_err $? "the link stays down, or the frames have changed"
	finish

	# 6M is more than the driver can lend, so it has to copy the rest
	begin "frames wait in a socket over an update"
	read_after 6000000 load igb | cmp - <(seq 6000000 | head -c 6000000)
	check_err $? "the queue has stopped, or the frames have changed"
	finish
}

# Trigger one bug, then load the fix:
#
#   load buggy -> ping triggers bug $1 -> wait for $3 -> run "${@:4}"
#              -> load igb
#
# $3 proves that the bug has fired. It is a line of the log, or a counter if the
# kernel does not notice the bug. Each check in "${@:4}" has to pass.
bug()
{
	local nr=$1 name=$2 proof=$3 expect

	begin "bug $name"
	load buggy && pings_pass && ! logged ".* failed: .*"
	check_err $? "the driver does not work before the bug"

	# BUG_LEN + nr, less the headers
	keep_pinging -s $((1200 + nr - 42))
	if [[ $proof = rx_* ]]; then
		counted "$proof" && ! logged ".* failed: .*"
	elif [[ $proof = iommu_fault ]]; then
		# In the words of VT-d or SMMUv3
		slowwait "$WAIT_TIMEOUT" logged "(fault addr|.* iova:) .*"
	else
		slowwait "$WAIT_TIMEOUT" logged "$proof"
	fi
	check_err $? "the bug did not fire as it should"
	for expect in "${@:4}"; do
		"$expect"
		check_err $? "not true with the bug: $expect"
	done

	load igb
	check_err $? "cannot load the fix"
	finish "$proof"
}

test_bugs()
{
	# -125 is -ECANCELED
	bug 1  null_ptr   "poll failed: -125"
	bug 2  overrun    "xmit failed: -125"
	bug 3  free_ring  "poll failed: -125"
	bug 4  spin       "poll failed: -125"
	bug 5  huge_bound "poll failed: -125"
	bug 6  wait       "service failed: -125"
	bug 7  throw      "poll failed: -5"
	bug 8  lost_tx    "xmit failed: -110"
	# This bug fires only once, so the restart by the kernel is enough
	bug 9  once       "poll failed: -125" pings_pass
	bug 10 junk_rx    rx_dropped          pings_pass
	bug 11 junk_done  rx_missed_errors    pings_pass
	bug 12 wild_reg   rx_missed_errors    pings_pass
	bug 13 wild_dma   iommu_fault         pings_are_lost
	bug 14 never_idle rx_dropped          pings_are_lost napi_thread_stops
	bug 15 junk_lend  rx_dropped          pings_pass
	bug 16 wait_busy  "poll failed: -125"
	bug 17 early_post rx_missed_errors    frames_change
}

test_unbind()
{
	begin "unbind under traffic, back to the driver in C"
	keep_pinging -l 32
	counted rx_packets && load igb off && [ -e "$IGB/$NIC" ]
	check_err $? "the driver in C does not get the device"
	! load bad_probe 2> /dev/null && logged "probe failed: -12" &&
		setup_netdev "$NIC" "$NIC_NS" 1
	check_err $? "a first load that fails does not give it back"
	IFINDEX=$(netdev_attr ifindex)
	finish
}

setup()
{
	local proto

	TAINTED=$(< /proc/sys/kernel/tainted)
	setup_ns NIC_NS PEER_NS || exit
	defer cleanup_all_ns
	if ! mountpoint -q /sys/fs/bpf; then
		defer umount /sys/fs/bpf
		mount -t bpf none /sys/fs/bpf
	fi
	defer load igb off
	defer in_all_ns ip link set eth0 netns $$ name eth%d

	begin "load"
	if ! load igb; then
		echo "The driver does not start on $NIC, see dmesg"
		exit "$ksft_fail"
	fi
	setup_netdev "$NIC" "$NIC_NS" 1
	setup_netdev "$PEER" "$PEER_NS" 2
	IFINDEX=$(netdev_attr ifindex)

	for proto in TCP6 UDP6; do
		ip netns exec "$PEER_NS" socat "$proto-LISTEN:7,fork" \
			EXEC:cat,nofork 2> /dev/null &
	done
	coproc CONN {
		ip netns exec "$NIC_NS" socat - "TCP:$PEER_V4:7,forever"
	} 2> /dev/null
	finish || exit
}

if [ ! -e "$IGB/$NIC/net" ] || [ ! -e "$IGB/$PEER/net" ] ||
   [ ! -e /sys/bus/pci/drivers/bpf_nic ]; then
	log_test_skip "needs CONFIG_BPF_NIC, and two igb cards in NIC and PEER"
	exit "$EXIT_STATUS"
fi
require_command socat

trap defer_scopes_cleanup EXIT
setup
tests_run

exit "$EXIT_STATUS"
