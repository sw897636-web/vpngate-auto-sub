#!/usr/bin/env python3
"""v2 subscription builder: wider, TCP-first VPN Gate pools for Mihomo.

Why v2 (2026-12-13, user field test): the v1 pool (JP8+KR8 picked by Score)
mostly failed/timed out from a China mobile network, and the nodes that did
connect showed 1.5-4s url-test delay. v2 changes:
  - JP pool widened to 20, KR spare pool 6: url-test gets more chances.
  - TCP first, port 443 (JP) / 995 (KR) first: those ports survive carrier
    filtering far better than random high ports or UDP.
  - Within a tier, rank by capped Speed then Score; drop slow/high-ping
    nodes when the pool has enough material.
  - url-test timeout raised to 8000ms: OpenVPN handshake through a filtered
    network is slow; the 5s default marked slow-but-alive nodes as dead.
YAML structure and group names are identical to build_clash.py output
(节点选择 / 自动切换 / 自动切换-JP / 自动切换-KR), so clients can swap the
subscription URL without relearning anything.

Node liveness cannot be probed from the build host (egress middlebox answers
TCP SYNs locally), so ranking uses only VPN Gate list signals + the ip-api
hosting check shared with build_clash.py.
"""
import argparse, csv, io, json, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build_clash as bc

JP_N = 20
KR_N = 6
SPEED_CAP = 600_000_000  # self-reported Speed is inflated; cap its influence


def tier(proto, port):
    if proto.startswith("tcp") and port == 443:
        return 0
    if proto.startswith("tcp") and port == 995:
        return 1
    if proto.startswith("tcp"):
        return 2
    return 3  # udp last: often throttled/blocked on mobile networks


def collect(raw, country):
    lines = [l for l in raw.splitlines() if l and not l.startswith("*")]
    lines = [l[1:] if l.startswith("#") else l for l in lines]
    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    best_by_ip = {}
    for r in reader:
        if r.get("CountryShort") != country:
            continue
        try:
            score = int(r["Score"]); speed = int(r["Speed"])
            sess = int(r["NumVpnSessions"]); ping = int(r["Ping"])
        except Exception:
            continue
        try:
            o = bc.parse_ovpn(r["OpenVPN_ConfigData_Base64"])
        except Exception:
            continue
        if not o["server"] or not o["ca"]:
            continue
        if not all(bc.safe_token(o[k]) for k in ("server", "cipher", "auth")):
            continue
        item = {"r": r, "o": o, "score": score, "speed": speed,
                "sess": sess, "ping": ping, "tier": tier(o["proto"], o["port"])}
        ip = r.get("IP")
        if ip not in best_by_ip or score > best_by_ip[ip]["score"]:
            best_by_ip[ip] = item
    return list(best_by_ip.values())


def rank_pool(items, want, min_speed_mbps):
    """Order: tier, then capped speed, then score. Prefer nodes passing the
    speed/ping floor; backfill from the rest only if the pool is short.
    Hosting-flagged (datacenter) nodes go last, marked as spares."""
    verdicts, degraded, _ = bc.ip_check([x["r"]["IP"] for x in items])

    def hosting(x):
        v = verdicts.get(x["r"]["IP"])
        return bool(v and v["hosting"])

    def key(x):
        return (x["tier"], -min(x["speed"], SPEED_CAP), -x["score"])

    clean = [x for x in items if not hosting(x)]
    flagged = [x for x in items if hosting(x)]
    good = [x for x in clean
            if x["speed"] >= min_speed_mbps * 1_000_000 and x["ping"] <= 80]
    rest = [x for x in clean if x not in good]
    ordered = sorted(good, key=key) + sorted(rest, key=key)
    pool = ordered[:want]
    spares = []
    if len(pool) < want:
        spares = sorted(flagged, key=key)[: want - len(pool)]
    for x in spares:
        x["spare"] = True
    return pool + spares, degraded


def proxy_block(country, idx, x):
    r, o = x["r"], x["o"]
    name = "%s-%02d-%s%s" % (
        country, idx, bc.node_name(country, r)[len(country) + 1:],
        "·备胎-已标记" if x.get("spare") else "")
    p = ['  - name: "%s"' % name,
         "    type: openvpn",
         "    server: %s" % o["server"],
         "    port: %d" % o["port"],
         "    proto: %s" % o["proto"],
         "    udp: %s" % ("true" if o["proto"] == "udp" else "false"),
         '    username: "vpn"',
         '    password: "vpn"',
         "    cipher: %s" % o["cipher"],
         # node's own cipher only; see build_clash.py note (GCM-first blackholes)
         "    data-ciphers: [%s]" % o["cipher"],
         "    data-ciphers-fallback: %s" % o["cipher"],
         "    auth: %s" % o["auth"],
         '    comp-lzo: "no"',
         "    ca: |",
         bc.yq(o["ca"], 6)]
    if o["cert"]:
        p.append("    cert: |"); p.append(bc.yq(o["cert"], 6))
    if o["key"]:
        p.append("    key: |"); p.append(bc.yq(o["key"], 6))
    return name, "\n".join(p)


def main():
    ap = argparse.ArgumentParser(description="Build v2 TCP-first VPN Gate subscription.")
    ap.add_argument("--csv", default=None, help="local VPN Gate CSV snapshot")
    ap.add_argument("--out", default="vpngate-jp-v2.yaml")
    ap.add_argument("--jp-n", type=int, default=JP_N)
    ap.add_argument("--kr-n", type=int, default=KR_N)
    args = ap.parse_args()

    raw = bc.fetch_csv_text(args.csv)
    pools = {}
    report = []
    for country, want, min_speed in (("JP", args.jp_n, 80), ("KR", args.kr_n, 40)):
        items = collect(raw, country)
        pool, degraded = rank_pool(items, want, min_speed)
        pools[country] = pool
        print("country %s: %d candidates -> %d nodes (ip_check degraded=%s)"
              % (country, len(items), len(pool), degraded), file=sys.stderr)
        for x in pool:
            report.append({
                "country": country, "host": x["r"]["HostName"],
                "proto": x["o"]["proto"], "port": x["o"]["port"],
                "speed_mbps": round(x["speed"] / 1e6), "ping": x["ping"],
                "sessions": x["sess"], "score": x["score"],
                "spare": bool(x.get("spare"))})

    if not pools["JP"] and not pools["KR"]:
        print("ERROR: no usable nodes; keeping previous %s untouched" % args.out,
              file=sys.stderr)
        return 1

    all_proxies, per_country = [], {}
    for country in ("JP", "KR"):
        names = []
        for i, x in enumerate(pools[country], 1):
            name, block = proxy_block(country, i, x)
            names.append(name); all_proxies.append(block)
        per_country[country] = names

    def group_list(names):
        return "\n".join('      - "%s"' % n for n in names)

    groups, auto_names = [], []
    for country in ("JP", "KR"):
        names = per_country[country]
        if not names:
            continue
        gname = "自动切换-%s" % country
        auto_names.append(gname)
        groups.append("""  - name: "%s"
    type: url-test
    url: "https://1.1.1.1/cdn-cgi/trace"
    expected-status: 200
    interval: 300
    tolerance: 100
    timeout: 8000
    lazy: false
    proxies:
%s""" % (gname, group_list(names)))
    if len(auto_names) > 1:
        groups.append("""  - name: "自动切换"
    type: fallback
    url: "https://1.1.1.1/cdn-cgi/trace"
    expected-status: 200
    interval: 300
    timeout: 8000
    lazy: false
    proxies:
%s
      - REJECT""" % group_list(auto_names))
    elif auto_names:
        groups[0] = groups[0].replace('name: "%s"' % auto_names[0],
                                      'name: "自动切换"', 1)
        auto_names = ["自动切换"]
    all_names = per_country["JP"] + per_country["KR"]
    sel = ["自动切换"] + [g for g in auto_names if g != "自动切换"]
    groups.append("""  - name: "节点选择"
    type: select
    proxies:
%s
%s""" % (group_list(sel), group_list(all_names)))

    yaml = """mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
ipv6: false
dns:
  enable: true
  listen: 127.0.0.1:1053
  ipv6: false
  enhanced-mode: redir-host
  nameserver:
    - https://8.8.8.8/dns-query#自动切换
    - https://1.1.1.1/dns-query#自动切换
  proxy-server-nameserver:
    - 223.5.5.5
    - 8.8.8.8
  default-nameserver:
    - 223.5.5.5

proxies:
%s

proxy-groups:
%s

rules:
  - MATCH,节点选择
""" % ("\n".join(all_proxies), "\n".join(groups))

    tmp_out = "%s.tmp.%d" % (args.out, os.getpid())
    try:
        with open(tmp_out, "w") as f:
            f.write(yaml)
        os.replace(tmp_out, args.out)
    except Exception:
        try:
            os.unlink(tmp_out)
        except OSError:
            pass
        raise

    print(json.dumps(report, ensure_ascii=False), file=sys.stderr)
    summary = {
        "out": args.out,
        "per_country": {c: len(per_country[c]) for c in per_country},
        "tcp": sum(1 for x in report if x["proto"].startswith("tcp")),
        "udp": sum(1 for x in report if x["proto"].startswith("udp")),
        "port_443": sum(1 for x in report if x["port"] == 443),
        "port_995": sum(1 for x in report if x["port"] == 995),
        "spares": sum(1 for x in report if x["spare"]),
    }
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
