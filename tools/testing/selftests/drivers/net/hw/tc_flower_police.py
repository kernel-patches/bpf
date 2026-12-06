#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Test HW offload of tc-flower rules with a police action on ingress."""

import ipaddress
import json
import random
import subprocess
import tempfile
import time
from lib.py import ksft_run, ksft_exit, ksft_pr
from lib.py import ksft_eq, ksft_ge
from lib.py import ksft_disruptive, ksft_variants, KsftNamedVariant
from lib.py import CmdExitFailure, KsftSkipEx, KsftXfailEx, KsftFailEx, NlError
from lib.py import Iperf3Runner, NetDrvEpEnv, NetdevFamily, EthtoolFamily
from lib.py import set_ethtool_feat
from lib.py import cmd, ctl_file_write, defer, ethtool, ip, tc
from lib.py import rand_port, rand_ports, wait_file


RATE_MBIT = 100
TOLERANCE = 0.10
OFFERED_MBIT = 2 * RATE_MBIT
MEASURE_SEC = 5
UDP_PAYLOAD = 1200
IP6_PKT_LEN = UDP_PAYLOAD + 8 + 40


def _setup_clsact(cfg):
    feats = ethtool(f"-k {cfg.ifname}", json=True)[0]
    try:
        set_ethtool_feat(cfg.ifname, feats, {"hw-tc-offload": True})
    except CmdExitFailure as ex:
        raise KsftXfailEx("Cannot turn hw-tc-offload on") from ex
    res = cmd(f"tc qdisc add dev {cfg.ifname} clsact", fail=False)
    if res.ret:
        raise KsftSkipEx(f"Cannot add clsact qdisc: {res.stderr.strip()}")
    defer(tc, f"qdisc del dev {cfg.ifname} clsact")


def _local_prefix(cfg):
    cfg.require_ipver("6")
    prefix = cfg.env.get("LOCAL_PREFIX_V6")
    if not prefix:
        raise KsftSkipEx("LOCAL_PREFIX_V6 required")
    net = ipaddress.IPv6Network(prefix, strict=False)
    if ipaddress.ip_address(cfg.addr_v["6"]) in net:
        raise KsftSkipEx("LOCAL_V6 must not fall within LOCAL_PREFIX_V6")
    return net


def _dev_addrs(cfg):
    addrs = ip(f"-6 addr show dev {cfg.ifname}", json=True)[0]
    return {a["local"] for a in addrs.get("addr_info", [])}


def _add_secondary_addr(cfg, want=None):
    net = _local_prefix(cfg)

    taken = _dev_addrs(cfg)
    hosts = range(1, min(net.num_addresses, 1 << 16))
    for i in random.sample(hosts, len(hosts)):
        addr = str(net[i])
        if addr not in taken and (want is None or want(addr)):
            break
    else:
        raise KsftSkipEx("No free address in LOCAL_PREFIX_V6")
    ip(f"-6 addr add {addr}/128 dev {cfg.ifname} nodad")
    defer(ip, f"-6 addr del {addr}/128 dev {cfg.ifname}")
    return addr


def _police(rate_mbit, extra="", exceed="drop"):
    return (f"action police rate {rate_mbit}mbit burst 1m "
            f"conform-exceed {exceed}/ok {extra}")


def _try_filter(cfg, rule, action, pref):
    res = cmd(f"tc filter add dev {cfg.ifname} ingress pref {pref} handle 1 "
              f"{rule} skip_sw {action}", fail=False)
    if res.ret == 0:
        defer(cmd, f"tc filter del dev {cfg.ifname} ingress pref {pref}",
              fail=False)
    return res.ret == 0, res.stderr.strip()


def _add_filter(cfg, rule, action, pref, dst=None):
    added, err = _try_filter(cfg, rule, action, pref)
    if not added:
        raise KsftSkipEx(f"Rule not offloaded: {err}")
    if dst is None:
        return
    got = _iperf3(cfg, dst, OFFERED_MBIT)
    if not _check_rate(got, RATE_MBIT, f"rule at pref {pref}"):
        raise KsftFailEx(f"Police rule at pref {pref} not at the "
                         "expected rate")


def _filter_info(cfg, pref):
    data = tc(f"filter show dev {cfg.ifname} ingress pref {pref}", json=True)
    for entry in data:
        if "options" in entry:
            return entry["options"]
    return None


def _check_in_hw(cfg, pref, expect=True):
    info = _filter_info(cfg, pref)
    if info is None:
        raise KsftFailEx(f"No filter at pref {pref}")
    ksft_eq(bool(info.get("in_hw")), expect, f"in_hw for pref {pref}: {info}")


def _ctrl_rule(cfg, i=0):
    # The rule sees no traffic, so its address is not added
    net = _local_prefix(cfg)
    if i + 1 >= net.num_addresses:
        raise KsftSkipEx("LOCAL_PREFIX_V6 too small for the control rules")
    return f"protocol ipv6 flower dst_ip {net[i + 1]}"


def _payload_mbit(mbit):
    # iperf3 rates only count the UDP payload
    return round(mbit * UDP_PAYLOAD / IP6_PKT_LEN, 3)


def _iperf3(cfg, dst_addr, bw_mbit):
    runner = Iperf3Runner(cfg, port=rand_port(), server_ip=dst_addr)
    server = runner.start_server(json=True)
    done = False
    try:
        runner.start_client(duration=MEASURE_SEC, omit=1,
                            udp_mbit=_payload_mbit(bw_mbit),
                            length=UDP_PAYLOAD)
        done = True
    except CmdExitFailure as ex:
        out = f"{ex.cmd.stderr} {ex.cmd.stdout}"
        raise KsftFailEx(f"iperf3 failed: {out}") from ex
    finally:
        server.process(terminate=not done, fail=False, timeout=5)
    return _rx_mbit(server.stdout)


def _rx_ivals(out):
    try:
        res = json.loads(out)
        if "error" in res:
            raise KsftFailEx(f"iperf3 server: {res['error']}")
        return [(i["sum"]["seconds"],
                 i["sum"]["bytes"] * IP6_PKT_LEN / UDP_PAYLOAD)
                for i in res["intervals"]
                if not i["sum"].get("omitted")]
    except (ValueError, KeyError) as ex:
        raise KsftFailEx(f"iperf3 server output: {out}") from ex


def _rx_mbit(out):
    ivals = _rx_ivals(out)
    secs = sum(secs for secs, _ in ivals)
    rx_bytes = sum(rx_bytes for _, rx_bytes in ivals)
    return rx_bytes * 8 / secs / 1e6 if secs else 0


def _check_rate(got, expect, what):
    low, high = expect * (1 - TOLERANCE), expect * (1 + TOLERANCE)
    ksft_ge(high, got, f"{what} above the expected {expect:.0f} Mbit/s")
    ksft_ge(got, low, f"{what} below the expected {expect:.0f} Mbit/s")
    return low <= got <= high


def _check_unpoliced(got, rate_mbit, what):
    ksft_ge(got, rate_mbit * (1 + TOLERANCE), f"{what} looks policed")


def _get_baseline(cfg):
    if cfg.baseline is None:
        cfg.require_ipver("6")
        cfg.require_cmd("iperf3", local=True, remote=True)
        cfg.baseline = _iperf3(cfg, cfg.addr_v["6"], OFFERED_MBIT)
        ksft_pr(f"Unpoliced UDP rate {cfg.baseline:.0f} Mbit/s")
    return cfg.baseline


def _check_baseline_rate(cfg):
    want = OFFERED_MBIT * (1 - TOLERANCE)
    baseline = _get_baseline(cfg)
    if baseline < want:
        raise KsftSkipEx(f"Baseline rate {baseline:.0f} Mbit/s too low, "
                         f"need {want:.0f} Mbit/s")


def _dst_ip_rule(cfg):
    dst = _add_secondary_addr(cfg)
    return f"protocol ipv6 flower dst_ip {dst}", dst


def offload_flags(cfg):
    """
    Check that a skip_sw police rule is offloaded and reported in_hw, and
    that a skip_hw rule is not.
    """
    _setup_clsact(cfg)
    _add_filter(cfg, _ctrl_rule(cfg, 0), _police(100), pref=10)
    _check_in_hw(cfg, 10)
    # A software-only rule only needs flower and act_police
    tc(f"filter add dev {cfg.ifname} ingress pref 11 {_ctrl_rule(cfg, 1)} "
       f"skip_hw {_police(100)}")
    _check_in_hw(cfg, 11, expect=False)


def _count_filters(cfg):
    data = tc(f"filter show dev {cfg.ifname} ingress", json=True)
    return sum(1 for entry in data if "options" in entry)


def _scale_fill(cfg, count, force=False):
    with tempfile.NamedTemporaryFile("w") as tmp:
        for i in range(count):
            tmp.write(f"filter add dev {cfg.ifname} ingress pref 100 "
                      f"handle {i + 1} {_ctrl_rule(cfg, i)} skip_sw "
                      f"{_police(100)}\n")
        tmp.flush()
        res = cmd(f"tc {'-force ' if force else ''}-batch {tmp.name}",
                  fail=False)
    if res.ret and "Command failed" not in res.stderr:
        raise KsftFailEx(f"tc -batch failed: {res.stderr.strip()}")
    return _count_filters(cfg)


def _wait_police_freed():
    for _ in range(50):
        if not tc("actions list action police", json=True):
            return True
        time.sleep(0.1)
    return False


def police_no_leak(cfg):
    """
    Fill the device with police rules, flush them, and check that it then
    takes exactly as many rules again.
    """
    _setup_clsact(cfg)

    limit = 1025
    # Each rule uses its own address, starting with the second one
    if _local_prefix(cfg).num_addresses <= limit:
        raise KsftSkipEx(f"LOCAL_PREFIX_V6 too small, need {limit + 1} "
                         "addresses")
    defer(cmd, f"tc filter del dev {cfg.ifname} ingress", fail=False)
    if not _wait_police_freed():
        raise KsftSkipEx("Police actions present before the test")
    full = _scale_fill(cfg, limit)
    if not full:
        raise KsftSkipEx("Rule not offloaded")
    if full == limit:
        raise KsftSkipEx(f"Device accepted all {limit} rules, cannot fill it")
    ksft_pr(f"Device full after {full} rules")

    cmd(f"tc filter del dev {cfg.ifname} ingress")
    left = _count_filters(cfg)
    if left:
        raise KsftFailEx(f"{left} rules left after the flush")
    if not _wait_police_freed():
        raise KsftFailEx("Police actions still present after 5 s")
    refill = _scale_fill(cfg, full + 1, force=True)
    ksft_eq(refill, full, "Rules taken after the flush")


def link_baseline(cfg):
    """
    Measure the unpoliced UDP rate, so that the policing tests can skip if
    the link is too slow to tell policed traffic from unpoliced.
    """
    if not _get_baseline(cfg):
        raise KsftFailEx("No UDP traffic received")


def police_rate(cfg):
    """
    Check that UDP sent at twice the police rate to the destination IP of
    a rule is limited to that rate.
    """
    _setup_clsact(cfg)
    rule, dst = _dst_ip_rule(cfg)

    _check_baseline_rate(cfg)
    _add_filter(cfg, rule, _police(RATE_MBIT), pref=10)
    _check_in_hw(cfg, 10)

    got = _iperf3(cfg, dst, OFFERED_MBIT)
    _check_rate(got, RATE_MBIT, "matching flow")


def police_isolation(cfg):
    """
    Check that traffic to another address of the device is not policed.
    """
    _setup_clsact(cfg)
    rule, _ = _dst_ip_rule(cfg)

    _check_baseline_rate(cfg)
    _add_filter(cfg, rule, _police(RATE_MBIT), pref=10)

    got = _iperf3(cfg, cfg.addr_v["6"], OFFERED_MBIT)
    _check_unpoliced(got, RATE_MBIT, "other address")


def police_dst_prefix(cfg):
    """
    Check that a destination prefix rule polices traffic to an address in
    the prefix and leaves traffic to an address outside it alone.
    """
    _setup_clsact(cfg)
    if _local_prefix(cfg).prefixlen > 120:
        raise KsftSkipEx("LOCAL_PREFIX_V6 longer than /120")
    dst = _add_secondary_addr(cfg,
                              lambda a: int(ipaddress.IPv6Address(a)) & 0x80)
    rule = f"protocol ipv6 flower dst_ip {dst}/120"

    _check_baseline_rate(cfg)
    _add_filter(cfg, rule, _police(RATE_MBIT), pref=10)
    _check_in_hw(cfg, 10)

    got = _iperf3(cfg, dst, OFFERED_MBIT)
    _check_rate(got, RATE_MBIT, "matching flow")
    got = _iperf3(cfg, cfg.addr_v["6"], OFFERED_MBIT)
    _check_unpoliced(got, RATE_MBIT, "address outside the prefix")
    if _local_prefix(cfg).prefixlen < 120:
        # Just outside the /120, for a device that uses a shorter mask
        near = ipaddress.IPv6Address(int(ipaddress.IPv6Address(dst)) ^ 0x100)
        if str(near) not in _dev_addrs(cfg):
            ip(f"-6 addr add {near}/128 dev {cfg.ifname} nodad")
            defer(ip, f"-6 addr del {near}/128 dev {cfg.ifname}")
        got = _iperf3(cfg, near, OFFERED_MBIT)
        _check_unpoliced(got, RATE_MBIT, "address next to the prefix")
    else:
        ksft_pr("LOCAL_PREFIX_V6 is a /120, shorter masks not checked")


@ksft_variants([
    KsftNamedVariant("exceed_pipe",
                     f"{_police(RATE_MBIT, exceed='pipe')} "
                     f"{_police(RATE_MBIT // 2)}",
                     RATE_MBIT + RATE_MBIT // 2),
    KsftNamedVariant("peakrate",
                     _police(OFFERED_MBIT * 2,
                             extra=f"peakrate {RATE_MBIT}mbit mtu 65535"),
                     RATE_MBIT),
    KsftNamedVariant("overhead",
                     _police(RATE_MBIT, extra=f"overhead {UDP_PAYLOAD}"),
                     RATE_MBIT * IP6_PKT_LEN / (IP6_PKT_LEN + UDP_PAYLOAD)),
    KsftNamedVariant("pkts_rate",
                     "action police pkts_rate 1000 pkts_burst 100 "
                     "conform-exceed drop/ok", 1000 * IP6_PKT_LEN * 8 / 1e6),
])
def police_params(cfg, action, expect):
    """
    Check police parameters beyond the rate and burst. A device that
    offloads the rule must limit the traffic as configured. A device may
    reject it, and a plain police rule must then still limit the traffic,
    after which the case is skipped.
    """
    _setup_clsact(cfg)
    rule, dst = _dst_ip_rule(cfg)

    _check_baseline_rate(cfg)
    added, err = _try_filter(cfg, rule, action, pref=10)
    if added:
        got = _iperf3(cfg, dst, OFFERED_MBIT)
        _check_rate(got, expect, "policed flow")
        return

    if _filter_info(cfg, 10) is not None:
        raise KsftFailEx(f"Rejected filter left behind: {err}")
    _add_filter(cfg, rule, _police(RATE_MBIT), pref=10, dst=dst)
    reason = err.partition("\n")[0]
    raise KsftSkipEx(f"Not offloaded: {reason}")


def _iperf3_flows(cfg, dsts, bw_mbit):
    runners = [Iperf3Runner(cfg, port=port, server_ip=dst)
               for dst, port in zip(dsts, rand_ports(len(dsts)))]
    servers, clients = [], []
    try:
        for runner in runners:
            servers.append(runner.start_server(json=True))
        for runner in runners:
            clients.append(runner.start_client(background=True,
                                               duration=MEASURE_SEC, omit=1,
                                               udp_mbit=_payload_mbit(bw_mbit),
                                               length=UDP_PAYLOAD))
        for proc in clients:
            proc.process(terminate=False, timeout=MEASURE_SEC + 15)
        for proc in servers:
            proc.process(terminate=False, fail=False, timeout=5)
    except CmdExitFailure as ex:
        out = f"{ex.cmd.stderr} {ex.cmd.stdout}"
        raise KsftFailEx(f"iperf3 failed: {out}") from ex
    finally:
        for proc in clients + servers:
            if proc.ret is None:
                try:
                    proc.process(terminate=True, fail=False, timeout=5)
                except subprocess.TimeoutExpired:
                    proc.proc.kill()
    return [_rx_mbit(server.stdout) for server in servers]


def police_independent(cfg):
    """
    Check that two rules with their own police actions each enforce their
    own rate.
    """
    _setup_clsact(cfg)
    rule1, dst1 = _dst_ip_rule(cfg)
    rule2, dst2 = _dst_ip_rule(cfg)

    _check_baseline_rate(cfg)
    _add_filter(cfg, rule1, _police(RATE_MBIT // 4), pref=10)
    _add_filter(cfg, rule2, _police(RATE_MBIT // 2), pref=11)

    got1, got2 = _iperf3_flows(cfg, [dst1, dst2], OFFERED_MBIT // 2)
    _check_rate(got1, RATE_MBIT // 4, "first filter")
    _check_rate(got2, RATE_MBIT // 2, "second filter")


def _skip_rejected(cfg, err, pref, what):
    if _filter_info(cfg, pref) is not None:
        raise KsftFailEx(f"Rejected {what} left behind")
    ksft_pr(err)
    raise KsftSkipEx(f"{what} not offloaded")


def police_shared_action(cfg):
    """
    Check that two rules sharing a police action index are limited together
    to a single rate.
    """
    _setup_clsact(cfg)
    rule1, dst1 = _dst_ip_rule(cfg)
    rule2, dst2 = _dst_ip_rule(cfg)
    while True:
        index = random.randint(1000, 60000)
        if cmd(f"tc actions get action police index {index}",
               fail=False).ret:
            break

    _check_baseline_rate(cfg)
    _add_filter(cfg, rule1, _police(RATE_MBIT, extra=f"index {index}"),
                pref=10)
    added, err = _try_filter(cfg, rule2, f"action police index {index}",
                             pref=11)
    if not added:
        _skip_rejected(cfg, err, 11, "Shared police action")

    total = sum(_iperf3_flows(cfg, [dst1, dst2], OFFERED_MBIT // 2))
    _check_rate(total, RATE_MBIT, "aggregate of shared action")


@ksft_variants([
    KsftNamedVariant("slow_first", 10, 20, RATE_MBIT // 2),
    KsftNamedVariant("fast_first", 20, 10, RATE_MBIT),
])
def police_priority(cfg, slow_pref, fast_pref, expect):
    """
    Check that of two rules with the same match, the one with the lower
    priority value decides, whichever of them is installed first.
    """
    _setup_clsact(cfg)
    rule, dst = _dst_ip_rule(cfg)
    _check_baseline_rate(cfg)

    _add_filter(cfg, rule, _police(RATE_MBIT // 2), pref=slow_pref)
    added, err = _try_filter(cfg, rule, _police(RATE_MBIT), pref=fast_pref)
    if not added:
        _skip_rejected(cfg, err, fast_pref, "Second rule with the same match")

    got = _iperf3(cfg, dst, OFFERED_MBIT)
    _check_rate(got, expect, "rule with the lower pref")


def police_delete(cfg):
    """
    Check that deleting a rule removes the limit in hardware.
    """
    _setup_clsact(cfg)
    rule, dst = _dst_ip_rule(cfg)

    _check_baseline_rate(cfg)
    _add_filter(cfg, rule, _police(RATE_MBIT), pref=10, dst=dst)

    tc(f"filter del dev {cfg.ifname} ingress pref 10")
    got = _iperf3(cfg, dst, OFFERED_MBIT)
    _check_unpoliced(got, RATE_MBIT, "after delete")


def police_channels(cfg):
    """
    Check that a police rule keeps working after the channel count changes.
    """
    _setup_clsact(cfg)
    ehdr = {"header": {"dev-index": cfg.ifindex}}
    try:
        channels = cfg.ethnl.channels_get(ehdr)
    except NlError as ex:
        raise KsftSkipEx("channel-get not supported by device") from ex
    cnt = channels.get("combined-count", 0)
    if not cnt:
        raise KsftSkipEx("Device does not use combined channels")
    if cnt > 1:
        new = cnt - 1
    elif channels.get("combined-max", 0) > 1:
        new = 2
    else:
        raise KsftSkipEx("Cannot change channel count")

    rule, dst = _dst_ip_rule(cfg)
    _check_baseline_rate(cfg)
    _add_filter(cfg, rule, _police(RATE_MBIT), pref=10, dst=dst)
    defer(wait_file, f"/sys/class/net/{cfg.ifname}/carrier",
          lambda x: x.strip() == "1", deadline=30)
    defer(cfg.ethnl.channels_set, ehdr | {"combined-count": cnt})
    try:
        cfg.ethnl.channels_set(ehdr | {"combined-count": new})
    except NlError as ex:
        raise KsftSkipEx(f"Cannot change the channel count to {new}: "
                         f"{ex}") from ex
    wait_file(f"/sys/class/net/{cfg.ifname}/carrier",
              lambda x: x.strip() == "1", deadline=30)
    ksft_eq(cfg.ethnl.channels_get(ehdr)["combined-count"], new,
            "Combined channel count")
    got = _iperf3(cfg, dst, OFFERED_MBIT)
    _check_rate(got, RATE_MBIT, "after channel change")


def police_ring_size(cfg):
    """
    Check that a police rule keeps working after the RX ring size changes.
    """
    _setup_clsact(cfg)
    ehdr = {"header": {"dev-index": cfg.ifindex}}
    try:
        rings = cfg.ethnl.rings_get(ehdr)
    except NlError as ex:
        raise KsftSkipEx("ring-get not supported by device") from ex
    if "rx" not in rings or "rx-max" not in rings:
        raise KsftSkipEx("Device does not report its RX ring size")
    cur = rings["rx"]
    new = cur * 2 if cur * 2 <= rings["rx-max"] else cur // 2
    if not new:
        raise KsftSkipEx("Cannot change the RX ring size")

    rule, dst = _dst_ip_rule(cfg)
    _check_baseline_rate(cfg)
    _add_filter(cfg, rule, _police(RATE_MBIT), pref=10, dst=dst)
    defer(wait_file, f"/sys/class/net/{cfg.ifname}/carrier",
          lambda x: x.strip() == "1", deadline=30)
    defer(cfg.ethnl.rings_set, ehdr | {"rx": cur})
    try:
        cfg.ethnl.rings_set(ehdr | {"rx": new})
    except NlError as ex:
        raise KsftSkipEx(f"Cannot change the RX ring size to {new}: "
                         f"{ex}") from ex
    wait_file(f"/sys/class/net/{cfg.ifname}/carrier",
              lambda x: x.strip() == "1", deadline=30)
    ksft_eq(cfg.ethnl.rings_get(ehdr)["rx"], new, "RX ring size")
    got = _iperf3(cfg, dst, OFFERED_MBIT)
    _check_rate(got, RATE_MBIT, "after ring resize")


def _set_rss_indir(cfg, ehdr, indir):
    try:
        cfg.ethnl.rss_set(ehdr | {"indir": indir})
    except NlError as ex:
        raise KsftSkipEx("Cannot change the RSS indirection table") from ex
    defer(cfg.ethnl.rss_set, ehdr | {"indir": None})


def _require_ntuple(cfg):
    feat = ethtool(f"-k {cfg.ifname}", json=True)[0]["ntuple-filters"]
    if not feat["active"]:
        if feat["fixed"]:
            raise KsftSkipEx("Device does not support ntuple-filters")
        defer(ethtool, f"-K {cfg.ifname} ntuple-filters off")
        cmd(f"ethtool -K {cfg.ifname} ntuple-filters on", fail=False)
        feat = ethtool(f"-k {cfg.ifname}", json=True)[0]["ntuple-filters"]
        if not feat["active"]:
            raise KsftSkipEx("Cannot turn ntuple-filters on")


def _rx_queue_pkts(cfg):
    cfg.wait_hw_stats_settle()
    try:
        stats = cfg.netdevnl.qstats_get({"ifindex": cfg.ifindex,
                                         "scope": ["queue"]}, dump=True)
    except NlError as ex:
        raise KsftSkipEx("Device does not report queue stats") from ex
    pkts = {s["queue-id"]: s["rx-packets"] for s in stats
            if s["queue-type"] == "rx" and "rx-packets" in s}
    if not pkts:
        raise KsftSkipEx("Device does not report RX packets per queue")
    return pkts


def _expected_pkts(mbit):
    # The client sends for -t plus the -O second
    return mbit * 1e6 * (MEASURE_SEC + 1) / 8 / IP6_PKT_LEN


def _add_ntuple(cfg, flow):
    res = cmd(f"ethtool -N {cfg.ifname} {flow}", fail=False)
    if res.ret:
        ksft_pr(res.stderr.strip())
        raise KsftSkipEx("ntuple rule rejected")
    defer(ethtool, f"-N {cfg.ifname} delete {int(res.stdout.split()[-1])}")


@ksft_variants([
    KsftNamedVariant("ntuple_first", True),
    KsftNamedVariant("police_first", False),
])
def police_with_ntuple(cfg, ntuple_first):
    """
    Check that an ntuple rule and a police rule for the same flow both take
    effect, whichever is installed first: the flow is policed and lands on
    the ntuple queue only.
    """
    _setup_clsact(cfg)
    rule, dst = _dst_ip_rule(cfg)
    _require_ntuple(cfg)
    _rx_queue_pkts(cfg)

    ehdr = {"header": {"dev-index": cfg.ifindex}}
    try:
        channels = cfg.ethnl.channels_get(ehdr)
    except NlError as ex:
        raise KsftSkipEx("channel-get not supported by device") from ex
    cnt = channels.get("combined-count", 0)
    if cnt < 2:
        if channels.get("combined-max", 0) < 2:
            raise KsftSkipEx("Need at least 2 combined channels")
        defer(wait_file, f"/sys/class/net/{cfg.ifname}/carrier",
              lambda x: x.strip() == "1", deadline=30)
        defer(cfg.ethnl.channels_set, ehdr | {"combined-count": cnt})
        try:
            cfg.ethnl.channels_set(ehdr | {"combined-count": 2})
        except NlError as ex:
            raise KsftSkipEx("Cannot set 2 combined channels") from ex
        wait_file(f"/sys/class/net/{cfg.ifname}/carrier",
                  lambda x: x.strip() == "1", deadline=30)
        cnt = 2
    queue = cnt - 1
    _set_rss_indir(cfg, ehdr, [0])

    _check_baseline_rate(cfg)
    flow = f"flow-type udp6 dst-ip {dst} action {queue}"
    if ntuple_first:
        _add_ntuple(cfg, flow)
        added, err = _try_filter(cfg, rule, _police(RATE_MBIT), pref=10)
        if not added:
            _skip_rejected(cfg, err, 10, "Policer next to the ntuple rule")
    else:
        _add_filter(cfg, rule, _police(RATE_MBIT), pref=10)
        try:
            _add_ntuple(cfg, flow)
        except KsftSkipEx:
            # Rejecting the ntuple rule must not break the policer
            got = _iperf3(cfg, dst, OFFERED_MBIT)
            if _check_rate(got, RATE_MBIT, "policer after ntuple rejection"):
                raise
            return

    before = _rx_queue_pkts(cfg)
    got = _iperf3(cfg, dst, OFFERED_MBIT)
    after = _rx_queue_pkts(cfg)
    _check_rate(got, RATE_MBIT, "ntuple steered flow")

    delta = {q: after[q] - before.get(q, 0) for q in after}
    ksft_ge(delta.get(queue, 0), _expected_pkts(got) * 0.9,
            f"Policed flow not on ntuple queue {queue}: {delta}")
    idle = sum(delta.values()) - delta.get(0, 0) - delta.get(queue, 0)
    ksft_eq(idle, 0, f"Traffic on queues other than 0 and {queue}: {delta}")


def police_rss_ctx(cfg):
    """
    Check policing of flows steered to RSS contexts: each flow is limited
    to its own rate and stays on the queues of its context.
    """
    _setup_clsact(cfg)
    _require_ntuple(cfg)
    _rx_queue_pkts(cfg)

    ehdr = {"header": {"dev-index": cfg.ifindex}}
    try:
        channels = cfg.ethnl.channels_get(ehdr)
    except NlError as ex:
        raise KsftSkipEx("channel-get not supported by device") from ex
    cnt = channels.get("combined-count", 0)
    if cnt < 6:
        if channels.get("combined-max", 0) < 6:
            raise KsftSkipEx("Need 6 combined channels")
        defer(wait_file, f"/sys/class/net/{cfg.ifname}/carrier",
              lambda x: x.strip() == "1", deadline=30)
        defer(cfg.ethnl.channels_set, ehdr | {"combined-count": cnt})
        try:
            cfg.ethnl.channels_set(ehdr | {"combined-count": 6})
        except NlError as ex:
            raise KsftSkipEx("Cannot set 6 combined channels") from ex
        wait_file(f"/sys/class/net/{cfg.ifname}/carrier",
                  lambda x: x.strip() == "1", deadline=30)

    # Steer all other traffic to the default queues 0 and 1
    _set_rss_indir(cfg, ehdr, [0, 1])
    flows = []
    for i in range(2):
        queues = [2 + 2 * i, 3 + 2 * i]
        try:
            ctx = cfg.ethnl.rss_create_act(ehdr | {"indir": queues})["context"]
        except NlError as ex:
            raise KsftSkipEx("RSS context not created") from ex
        defer(cfg.ethnl.rss_delete_act, ehdr | {"context": ctx})

        dst = _add_secondary_addr(cfg)
        _add_ntuple(cfg, f"flow-type ip6 dst-ip {dst} context {ctx}")

        rule = f"protocol ipv6 flower dst_ip {dst}"
        limit = RATE_MBIT // 2 * (i + 1)
        flows.append((rule, dst, limit, queues))

    _check_baseline_rate(cfg)
    for i, (rule, _, limit, _) in enumerate(flows):
        _add_filter(cfg, rule, _police(limit), pref=10 + i)

    for i, (_, dst, limit, queues) in enumerate(flows):
        other = flows[1 - i][3]
        before = _rx_queue_pkts(cfg)
        got = _iperf3(cfg, dst, OFFERED_MBIT)
        after = _rx_queue_pkts(cfg)
        delta = {q: after[q] - before.get(q, 0) for q in after}
        expected = _expected_pkts(got)
        _check_rate(got, limit, f"context {i}")
        ksft_ge(sum(delta.get(q, 0) for q in queues), expected * 0.9,
                f"Context {i} traffic not on queues {queues}: {delta}")
        ksft_eq(sum(delta.get(q, 0) for q in other), 0,
                f"Context {i} traffic on the other context: {delta}")


def _link_down(cfg):
    ctl_file_write("/proc/sys/net/ipv6/conf/all/keep_addr_on_down", 1)
    ip(f"link set dev {cfg.ifname} down")
    defer(wait_file, f"/sys/class/net/{cfg.ifname}/carrier",
          lambda x: x.strip() == "1", deadline=30)
    defer(ip, f"link set dev {cfg.ifname} up")


def _link_up(cfg):
    ip(f"link set dev {cfg.ifname} up")
    wait_file(f"/sys/class/net/{cfg.ifname}/carrier",
              lambda x: x.strip() == "1", deadline=30)
    if cmd(f"ping -c 1 -w 10 {cfg.remote_addr_v['6']}", fail=False).ret:
        raise KsftFailEx("Cannot reach the remote after the link flap")


@ksft_disruptive
def police_link_flap(cfg):
    """
    Check that a police rule survives the link going down and up.
    """
    _setup_clsact(cfg)
    rule, dst = _dst_ip_rule(cfg)
    _check_baseline_rate(cfg)
    _add_filter(cfg, rule, _police(RATE_MBIT), pref=10, dst=dst)
    _link_down(cfg)
    _link_up(cfg)
    got = _iperf3(cfg, dst, OFFERED_MBIT)
    _check_rate(got, RATE_MBIT, "after link flap")


@ksft_disruptive
def police_add_while_down(cfg):
    """
    Check that a police rule added while the link is down takes effect once
    the link is up.
    """
    _setup_clsact(cfg)
    rule, dst = _dst_ip_rule(cfg)
    _check_baseline_rate(cfg)
    _link_down(cfg)
    added, err = _try_filter(cfg, rule, _police(RATE_MBIT), pref=10)
    _link_up(cfg)
    if not added:
        if _filter_info(cfg, 10) is not None:
            raise KsftFailEx("Rule rejected while the link was down left "
                             "behind")
        if not _try_filter(cfg, rule, _police(RATE_MBIT), pref=10)[0]:
            raise KsftSkipEx(f"Rule not offloaded: {err}")
        raise KsftFailEx(f"Rule rejected while the link was down: {err}")
    _check_in_hw(cfg, 10)
    got = _iperf3(cfg, dst, OFFERED_MBIT)
    _check_rate(got, RATE_MBIT, "added while down")


def main() -> None:
    """Ksft boilerplate main."""
    with NetDrvEpEnv(__file__, nsim_test=False) as cfg:
        cfg.ethnl = EthtoolFamily()
        cfg.netdevnl = NetdevFamily()
        cfg.baseline = None
        ksft_run([offload_flags,
                  police_no_leak,
                  link_baseline,
                  police_rate,
                  police_isolation,
                  police_dst_prefix,
                  police_params,
                  police_independent,
                  police_shared_action,
                  police_priority,
                  police_delete,
                  police_channels,
                  police_ring_size,
                  police_with_ntuple,
                  police_rss_ctx,
                  police_link_flap,
                  police_add_while_down],
                 args=(cfg,))
    ksft_exit()


if __name__ == "__main__":
    main()
