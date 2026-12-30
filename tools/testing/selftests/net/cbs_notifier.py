#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Regression test for CBS netdevice link-change notifications."""

from collections import namedtuple
import contextlib
import errno
import fcntl
import os
import queue
import select
import shutil
import socket
import struct
import threading
import time

from lib.py import CmdExitFailure, KsftNamedVariant, KsftSkipEx, NetNS
from lib.py import NetNSEnter, RtnlFamily, ethtool, ip, ksft_exit, ksft_gt
from lib.py import ksft_lt, ksft_pr, ksft_run, ksft_variants, tc

DEV, CONTROL_DEV, ETH_P_EXP1 = "cbstest0", "cbscontrol0", 0x88B5
ETH_HDR = b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x88\xb5"
IFF_TAP, IFF_NO_PI, FRAME_SIZE, FRAME_COUNT, CONTROL_COUNT = (
    0x0002, 0x1000, 1500, 400, 100)
MEASURE_TIMEOUT_S = 10.0
_SKIP_QDISC = ("Specified qdisc kind is unknown", "Unknown qdisc",
               "No such file or directory", "Operation not supported")
_SKIP_NETNS = ("Operation not permitted", "Permission denied",
               "Invalid argument", "not supported")
TapDev = namedtuple("TapDev", "name fd")


def _tunsetiff() -> int:
    """Return TUNSETIFF (_IOW('T', 202, int)) for the host architecture."""
    mach = os.uname().machine
    ioc_w = (4 << 29 if mach.startswith(
        ("alpha", "mips", "ppc", "powerpc", "sparc"))
             else 2 << 30 if mach.startswith("parisc") else 1 << 30)
    return ioc_w | (4 << 16) | (ord("T") << 8) | 202


def _check_prereqs() -> None:
    """Skip when privileges, tools, or high-res timers are absent."""
    if os.geteuid() != 0:
        raise KsftSkipEx("needs root privileges")
    for prog in ("ip", "tc", "ethtool"):
        if not shutil.which(prog):
            raise KsftSkipEx(f"missing command: {prog}")
    if time.clock_getres(time.CLOCK_MONOTONIC) > 1e-4:
        raise KsftSkipEx("high-resolution timers unavailable")


def _create_netns() -> NetNS:
    """Create a network namespace, skipping if unsupported."""
    try:
        return NetNS()
    except CmdExitFailure as exc:
        if any(msg in exc.cmd.stderr for msg in _SKIP_NETNS):
            raise KsftSkipEx("network namespaces unavailable") from exc
        raise


def _open_tap(ns: str, dev: str, stack: contextlib.ExitStack) -> TapDev:
    """Create a TAP device in ns and disable IPv6 on it."""
    with NetNSEnter(ns):
        try:
            fd = os.open("/dev/net/tun", os.O_RDWR | os.O_CLOEXEC)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENODEV,
                             errno.ENXIO, errno.EPERM):
                raise KsftSkipEx("needs /dev/net/tun") from exc
            raise
        stack.callback(os.close, fd)
        req = bytearray(struct.pack("16sH22x", dev.encode(),
                                    IFF_TAP | IFF_NO_PI))
        try:
            fcntl.ioctl(fd, _tunsetiff(), req)
        except OSError as exc:
            if exc.errno in (errno.EPERM, errno.ENODEV, errno.ENXIO):
                raise KsftSkipEx("cannot create TAP device") from exc
            raise
        try:
            with open(f"/proc/sys/net/ipv6/conf/{dev}/disable_ipv6", "w",
                      encoding="utf-8") as sysctl:
                sysctl.write("1\n")
        except OSError:
            pass
    return TapDev(dev, fd)


def _tc_add_qdisc(args: str, ns: str, kind: str) -> None:
    """Add a qdisc, skipping only if the kernel lacks it."""
    try:
        tc(f"qdisc add {args}", ns=ns)
    except CmdExitFailure as exc:
        if any(msg in exc.cmd.stderr for msg in _SKIP_QDISC):
            raise KsftSkipEx(f"needs {kind} qdisc support") from exc
        raise


def _setup_dev(ns: str, dev: str, bring_up: bool) -> None:
    """Set queue length, initial 10 Mbit/s speed, and prio root."""
    ip(f"link set dev {dev} txqueuelen 1000", ns=ns)
    ethtool(f"-s {dev} speed 10 duplex full autoneg off", ns=ns)
    if bring_up:
        ip(f"link set dev {dev} up", ns=ns)
    _tc_add_qdisc(f"dev {dev} root handle 1: prio bands 3", ns, "prio")


def _cbs_qdisc(verb: str, band: int, ns: str) -> None:
    """Add or refresh a 50 Mbit/s software CBS instance on DEV."""
    args = (f"dev {DEV} parent 1:{band} handle {band}0: cbs idleslope 50000 "
            "sendslope -50000 hicredit 750 locredit -750 offload 0")
    if verb == "add":
        _tc_add_qdisc(args, ns, "cbs")
    else:
        tc(f"qdisc {verb} {args}", ns=ns)


def _open_link_monitor(ns: str, stack: contextlib.ExitStack) -> RtnlFamily:
    """Subscribe to RTM_NEWLINK events in ns and drain stale items."""
    with NetNSEnter(ns):
        rtnl = RtnlFamily()
    stack.callback(rtnl.close)
    rtnl.ntf_subscribe("rtnlgrp-link")
    rtnl.check_ntf()
    while True:
        with contextlib.suppress(queue.Empty):
            rtnl.async_msg_queue.get_nowait()
            continue
        return rtnl


def _set_carrier(ns: str, rtnl: RtnlFamily, carrier_on: bool) -> None:
    """Toggle DEV carrier and wait for linkwatch's RTM_NEWLINK."""
    ip(f"link set dev {DEV} carrier {'on' if carrier_on else 'off'}", ns=ns)
    for msg in rtnl.poll_ntf(duration=5):
        if msg["name"] != "getlink":
            continue
        link = msg["msg"]
        if link.get("ifname") != DEV or link.get("carrier") != int(carrier_on):
            continue
        flags = link.get("ifi-flags", set())
        if "up" not in flags:
            raise AssertionError(f"{DEV} was administratively down")
        if ("running" in flags) != carrier_on:
            continue
        ksft_pr(f"carrier={int(carrier_on)} RTM_NEWLINK flags={sorted(flags)}")
        return
    raise TimeoutError(f"timed out waiting for carrier={int(carrier_on)}")


def _open_packet_sock(ns: str, tap: TapDev, band: int) -> socket.socket:
    """Open and bind an AF_PACKET raw socket for one CBS band."""
    with NetNSEnter(ns):
        try:
            tx = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                               socket.htons(ETH_P_EXP1))
        except OSError as exc:
            if exc.errno in (errno.EPERM, errno.EAFNOSUPPORT):
                raise KsftSkipEx("needs AF_PACKET raw socket") from exc
            raise
        try:
            tx.settimeout(MEASURE_TIMEOUT_S)
            tx.bind((tap.name, 0))
            tx.setsockopt(socket.SOL_SOCKET, socket.SO_PRIORITY, 0x10000 | band)
        except OSError:
            tx.close()
            raise
    return tx


def _send_loop(tx: socket.socket, frame: bytes, count: int,
               state: dict, stop: threading.Event) -> None:
    """Record t0 just before sending count frames."""
    state["t0"] = time.monotonic_ns()
    for _ in range(count):
        if stop.is_set():
            return
        try:
            sent = tx.send(frame)
        except OSError as exc:
            state["err"].append(exc)
            return
        if sent != len(frame):
            state["err"].append(OSError(errno.EIO, f"short send: {sent}"))
            return


def _raise_if_error(state: dict) -> None:
    """Re-raise the first transmit error recorded by the sender thread."""
    if state["err"]:
        raise state["err"][0]


def _measure(ns: str, tap: TapDev, band: int, phase: str,
             count: int = FRAME_COUNT) -> float:
    """Measure shaped throughput in Mbit/s for one CBS band."""
    poller = select.poll()
    poller.register(tap.fd, select.POLLIN)
    while poller.poll(0):
        os.read(tap.fd, 65536)
    frame = ETH_HDR + bytes([band]) * (FRAME_SIZE - len(ETH_HDR))
    state = {"t0": 0, "err": []}
    stop = threading.Event()
    with _open_packet_sock(ns, tap, band) as tx:
        sender = threading.Thread(target=_send_loop, daemon=True,
                                  args=(tx, frame, count, state, stop))
        deadline, received, t1 = time.monotonic() + MEASURE_TIMEOUT_S, 0, 0
        sender.start()
        try:
            while received < count:
                _raise_if_error(state)
                if time.monotonic() >= deadline:
                    raise TimeoutError(
                        f"TAP timeout after {received}/{count} frames")
                if poller.poll(200) and os.read(tap.fd, 65536) == frame:
                    t1 = time.monotonic_ns()
                    received += 1
        finally:
            stop.set()
            sender.join(timeout=2.0)
        _raise_if_error(state)
    mbps = (count - 1) * FRAME_SIZE * 8 * 1e3 / (t1 - state["t0"])
    ksft_pr(f"phase={phase} dev={tap.name} band={band} frames={received} "
            f"seconds={(t1 - state['t0']) / 1e9:.6f} mbps={mbps:.3f}")
    return mbps


def _measure_dev(ns: str, tap: TapDev, band: int, phase: str,
                 slow: bool) -> float:
    """Measure DEV throughput; retry once on slow-machine dips."""
    rate = _measure(ns, tap, band, phase)
    if slow and rate < 15.0:
        ksft_pr(f"retrying slow sample: phase={phase} band={band}")
        rate = max(rate, _measure(ns, tap, band, f"{phase}_retry"))
    return rate


def _check_rates(notified: list[float], refreshed: list[float],
                 control: tuple[float, float], slow: bool) -> None:
    """Validate absolute and relative target and control rates."""
    min_rate, ratio, min_ctrl = (15.0, 0.5, 2.0) if slow else (20.0, 0.6, 3.0)
    for band, (n_rate, r_rate) in enumerate(zip(notified, refreshed), 1):
        ksft_gt(r_rate, min_rate, f"band {band} refreshed too slow")
        ksft_lt(r_rate, 60.0, f"band {band} refreshed too fast")
        ksft_gt(n_rate, min_rate, f"band {band} notified too slow")
        ksft_lt(n_rate, 60.0, f"band {band} notified too fast")
        ksft_gt(n_rate, r_rate * ratio, f"band {band} notified below ratio")
        ksft_lt(n_rate, r_rate / ratio, f"band {band} notified above ratio")
    for label, rate in zip(("before", "after"), control):
        ksft_gt(rate, min_ctrl, f"unrelated {label} too slow")
        ksft_lt(rate, 7.0, f"unrelated {label} too fast")


@ksft_variants([
    KsftNamedVariant("netdev_up", False),
    KsftNamedVariant("netdev_change", True),
])
def test_cbs_notifier(change: bool) -> None:
    """Verify NETDEV_UP or NETDEV_CHANGE updates all CBS instances."""
    _check_prereqs()
    slow = os.environ.get("KSFT_MACHINE_SLOW") == "yes"
    event = "NETDEV_CHANGE" if change else "NETDEV_UP"
    ksft_pr(f"event={event} slow={int(slow)}")
    with _create_netns() as netns, contextlib.ExitStack() as stack:
        ns = str(netns)
        tap = _open_tap(ns, DEV, stack)
        _setup_dev(ns, DEV, bring_up=change)
        # Create control between band 1 and band 2 so head-inserted cbs_list
        # is band2 -> control -> band1, exercising skips after a match.
        _cbs_qdisc("add", 1, ns)
        ctrl = _open_tap(ns, CONTROL_DEV, stack)
        _setup_dev(ns, CONTROL_DEV, bring_up=True)
        _tc_add_qdisc(f"dev {CONTROL_DEV} parent 1:1 handle 10: cbs "
                      "idleslope 5000 sendslope -5000 "
                      "hicredit 750 locredit -750 offload 0", ns, "cbs")
        _cbs_qdisc("add", 2, ns)
        ctrl_before = _measure(ns, ctrl, 1, "unrelated_before", CONTROL_COUNT)
        rtnl = _open_link_monitor(ns, stack) if change else None
        if change:
            _set_carrier(ns, rtnl, False)
        ethtool(f"-s {DEV} speed 100 duplex full autoneg off", ns=ns)
        if change:
            _set_carrier(ns, rtnl, True)
        else:
            ip(f"link set dev {DEV} up", ns=ns)
        notified = [_measure_dev(ns, tap, b, f"after_{event}", slow)
                    for b in (1, 2)]
        ctrl_after = _measure(ns, ctrl, 1, "unrelated_after", CONTROL_COUNT)
        for band in (1, 2):
            _cbs_qdisc("change", band, ns)
        refreshed = [_measure_dev(ns, tap, b, "after_tc_change", slow)
                     for b in (1, 2)]
    _check_rates(notified, refreshed, (ctrl_before, ctrl_after), slow)


def main() -> None:
    """Run CBS link-change notifier regression tests."""
    ksft_run([test_cbs_notifier])
    ksft_exit()


if __name__ == "__main__":
    main()
