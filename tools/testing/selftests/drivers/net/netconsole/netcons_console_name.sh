#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0

# This test creates two netconsole targets whose names start with the same
# seven characters. The console of a target is called netcons_<target name>,
# cut to the 15 characters that fit in the name of a console, so the consoles
# of these two targets get the same name and only the index that follows it
# can tell them apart.
#
# The test checks that /proc/consoles lists a different console for each of
# the two targets.
#
# Author: Chris Down <chris@chrisdown.name>

set -euo pipefail

SCRIPTDIR=$(dirname "$(readlink -e "${BASH_SOURCE[0]}")")

source "${SCRIPTDIR}"/../lib/sh/lib_netcons.sh

# The seven characters that both target names start with
PREFIX=$(mktemp -u XXXXXXX)
CONSOLE="netcons_${PREFIX}"
TARGETS=("${PREFIX}_alpha" "${PREFIX}_beta")

function cleanup() {
	local T

	for T in "${TARGETS[@]}"
	do
		cleanup_netcons "${NETCONS_CONFIGFS}/${T}"
	done
	do_cleanup
}

modprobe netdevsim 2> /dev/null || true
modprobe netconsole 2> /dev/null || true

# Check for basic system dependency and exit if not found
check_for_dependencies
# Remove the namespace, interfaces and netconsole targets on exit
trap cleanup EXIT
# Create one namespace and two interfaces
set_network

for T in "${TARGETS[@]}"
do
	create_dynamic_target "extended" "${NETCONS_CONFIGFS}/${T}"
done

# /proc/consoles starts each line with the name and the index of a console
NAMES=$(awk -v con="${CONSOLE}" 'index($1, con) == 1 { print $1 }' \
	/proc/consoles)
NR_CONSOLES=$(echo "${NAMES}" | grep -c . || true)
NR_NAMES=$(echo "${NAMES}" | sort -u | grep -c . || true)

if [ "${NR_CONSOLES}" -ne "${#TARGETS[@]}" ]
then
	echo "FAIL: found ${NR_CONSOLES} consoles called ${CONSOLE}<index>, not ${#TARGETS[@]}" >&2
	exit "${ksft_fail}"
fi

if [ "${NR_NAMES}" -ne "${NR_CONSOLES}" ]
then
	echo "FAIL: targets ${TARGETS[*]} share a console name in /proc/consoles:" >&2
	echo "${NAMES}" >&2
	exit "${ksft_fail}"
fi

exit "${ksft_pass}"
