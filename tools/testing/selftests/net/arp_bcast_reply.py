#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0

"""
Test which ARP replies confirm the reachability of a neighbour.

The host under test is a namespace with one end of a veth pair.  The other
end has no IP address: the test itself answers the ARP requests from there
with a packet socket, so that it controls the destination of the reply (link
layer unicast or broadcast) and its target hardware address.
"""

import socket
import struct
import time

from lib.py import KsftNamedVariant, NetNS, NetNSEnter
from lib.py import ip, ksft_eq, ksft_exit, ksft_not_in, ksft_run, \
    ksft_variants

HOST_IF = "veth-host"
PEER_IF = "veth-peer"
HOST_IP = "192.0.2.1"
PEER_IP = "192.0.2.2"
HOST_MAC = "02:00:00:00:00:01"
PEER_MAC = "02:00:00:00:00:02"
OTHER_MAC = "02:00:00:00:00:03"
BCAST_MAC = "ff:ff:ff:ff:ff:ff"

ETH_P_ARP = 0x0806
ARPOP_REQUEST = 1
ARPOP_REPLY = 2
ARP_FMT = "!HHBBH6s4s6s4s"
TIMEOUT = 5


def mac(addr):
    """Convert a MAC address to bytes."""
    return bytes.fromhex(addr.replace(":", ""))


class Link:
    """The host under test, and the packet socket on the other end."""

    def __init__(self):
        self.host = NetNS()
        self.peer = NetNS()

        ip(f"link add {HOST_IF} address {HOST_MAC} netns {self.host} "
           f"type veth peer name {PEER_IF} address {PEER_MAC} "
           f"netns {self.peer}")
        ip(f"addr add {HOST_IP}/24 dev {HOST_IF}", ns=self.host)
        ip(f"link set {HOST_IF} up", ns=self.host)
        ip(f"link set {PEER_IF} up", ns=self.peer)

        with NetNSEnter(self.peer):
            self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                      socket.htons(ETH_P_ARP))
        self.sock.bind((PEER_IF, ETH_P_ARP))

    def __enter__(self):
        return self

    def __exit__(self, ex_type, ex_value, ex_tb):
        self.sock.close()
        del self.peer
        del self.host

    def wait_request(self):
        """Wait for a request for PEER_IP, return its destination MAC."""
        end = time.monotonic() + TIMEOUT
        while (left := end - time.monotonic()) > 0:
            self.sock.settimeout(left)
            frame = self.sock.recv(2048)
            arp = struct.unpack_from(ARP_FMT, frame, 14)
            if arp[4] == ARPOP_REQUEST and arp[8] == socket.inet_aton(PEER_IP):
                return frame[:6]
        raise TimeoutError("no ARP request received")

    def send_reply(self, dst, tha):
        """Send the reply for PEER_IP to dst, with target MAC tha."""
        eth = mac(dst) + mac(PEER_MAC) + struct.pack("!H", ETH_P_ARP)
        arp = struct.pack(ARP_FMT, 1, 0x0800, 6, 4, ARPOP_REPLY,
                          mac(PEER_MAC), socket.inet_aton(PEER_IP),
                          mac(tha), socket.inet_aton(HOST_IP))
        self.sock.send(eth + arp)

    def resolve(self, dst, tha):
        """Make the host resolve PEER_IP and answer its request."""
        with NetNSEnter(self.host):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.sendto(b"x", (PEER_IP, 9))
        ksft_eq(self.wait_request(), mac(BCAST_MAC),
                "the first request is broadcast")
        self.send_reply(dst, tha)

    def wait_state(self, done):
        """Wait until done(state) is true, return the last state seen."""
        end = time.monotonic() + TIMEOUT
        while True:
            neigh = ip(f"neigh show {PEER_IP} dev {HOST_IF}", json=True,
                       ns=self.host)
            state = neigh[0]["state"][0] if neigh else "NONE"
            if done(state) or time.monotonic() > end:
                return state
            time.sleep(0.01)


@ksft_variants([
    KsftNamedVariant("unicast", HOST_MAC),
    KsftNamedVariant("broadcast", BCAST_MAC),
])
def resolve_confirms(dst):
    """A reply to our own request makes a new entry REACHABLE."""
    with Link() as link:
        link.resolve(dst, HOST_MAC)
        state = link.wait_state(lambda s: s not in ("NONE", "INCOMPLETE"))
        ksft_eq(state, "REACHABLE")


@ksft_variants([
    KsftNamedVariant("unicast", HOST_MAC),
    KsftNamedVariant("broadcast", BCAST_MAC),
])
def probe_confirms(dst):
    """A reply to our own unicast probe makes the entry REACHABLE again."""
    with Link() as link:
        ip(f"neigh add {PEER_IP} lladdr {PEER_MAC} dev {HOST_IF} nud probe",
           ns=link.host)
        ksft_eq(link.wait_request(), mac(PEER_MAC), "the probe is unicast")
        link.send_reply(dst, HOST_MAC)
        state = link.wait_state(lambda s: s != "PROBE")
        ksft_eq(state, "REACHABLE")


def other_host_does_not_confirm():
    """A broadcast reply to the request of another host does not confirm."""
    with Link() as link:
        link.resolve(BCAST_MAC, OTHER_MAC)
        state = link.wait_state(lambda s: s not in ("NONE", "INCOMPLETE"))
        ksft_not_in(state, ("NONE", "INCOMPLETE", "FAILED", "REACHABLE"))


if __name__ == "__main__":
    ksft_run([resolve_confirms, probe_confirms, other_host_does_not_confirm])
    ksft_exit()
