#!/usr/bin/env python3
"""Download, decode and compare rule sets; generate approved domain exceptions."""
import argparse
import collections
import concurrent.futures
import csv
import hashlib
import ipaddress
import json
import pathlib
import re
import subprocess
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent
MAX_BYTES = 64 * 1024 * 1024
DOMAIN = re.compile(r"(?:\+\.)?[\w.-]+", re.UNICODE)

def download(url, target):
    for attempt in range(3):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "BrainFix-Mihomo-Rule-Audit/0.1"})
            with urllib.request.urlopen(request, timeout=90) as response:
                data = response.read(MAX_BYTES + 1)
            if not data or len(data) > MAX_BYTES:
                raise ValueError("invalid download size")
            target.write_bytes(data)
            return hashlib.sha256(data).hexdigest()
        except Exception:
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)

def convert(core, behavior, fmt, src, dst):
    subprocess.run([str(core), "convert-ruleset", behavior, fmt, str(src), str(dst)],
                   check=True, timeout=120)
    if not dst.is_file() or not dst.stat().st_size:
        raise ValueError(f"empty conversion: {src}")

def load_lines(path):
    return [s.strip() for s in path.read_text(encoding="utf-8-sig").splitlines()
            if s.strip() and not s.lstrip().startswith("#")]

def parse_domain(rule):
    if not DOMAIN.fullmatch(rule):
        raise ValueError(f"unsupported domain syntax: {rule}")
    return rule.removeprefix("+.").lower().rstrip("."), rule.startswith("+.")

def intersection(a, b):
    # Return the more specific rule; equal names intersect at the exact name
    # unless both rules are suffixes.
    x, xs = a
    y, ys = b
    if x == y:
        return x, xs and ys
    if xs and y.endswith("." + x):
        return b
    if ys and x.endswith("." + y):
        return a
    return None

TECHNICAL_FALLBACK = "www.ru"

def decision_pattern(item):
    if item["type"] not in ("DOMAIN", "DOMAIN-SUFFIX"):
        raise ValueError(f"Invalid decision type: {item}")
    return parse_domain(("+." if item["type"] == "DOMAIN-SUFFIX" else "") + item["value"])

def decision_lifecycle(adlist, approved, rejected):
    """The decision registries are permanent; activity is derived from the full Adlist."""
    blocked = {parse_domain(rule) for rule in adlist}
    result = {"approved": {"active": [], "archived": []},
              "rejected": {"active": [], "archived": []}}
    for kind, entries in (("approved", approved), ("rejected", rejected)):
        for item in entries:
            pattern = decision_pattern(item)
            state = "active" if any(intersection(pattern, rule) is not None
                                    for rule in blocked) else "archived"
            result[kind][state].append(item)
    result["technical_fallback"] = not result["approved"]["active"]
    return result

def publication_values(lifecycle):
    return {("+." if item["type"] == "DOMAIN-SUFFIX" else "") + item["value"]
            for item in lifecycle["approved"]["active"]} or {TECHNICAL_FALLBACK}

def domain_pairs(data, order):
    index = collections.defaultdict(list)
    for name in order:
        for raw in sorted(set(data.get(name, []))):
            host, suffix = parse_domain(raw)
            index[host].append((name, raw, suffix))
    rank = {name: i for i, name in enumerate(order)}
    for host in sorted(index):
        here = index[host]
        for i, (a, ar, _) in enumerate(here):
            for b, br, _ in here[i+1:]:
                if a != b:
                    yield (a, ar, b, br) if rank[a] < rank[b] else (b, br, a, ar)
        labels = host.split(".")
        for i in range(1, len(labels)):
            parent = ".".join(labels[i:])
            for a, ar, suffix in index.get(parent, ()):
                if suffix:
                    for b, br, _ in here:
                        if a != b:
                            yield (a, ar, b, br) if rank[a] < rank[b] else (b, br, a, ar)

def ip_pairs(data, order):
    rank = {n: i for i, n in enumerate(order)}
    for version in (4, 6):
        intervals = []
        for name, rules in data.items():
            for network in set(ipaddress.ip_network(s, strict=False) for s in rules):
                if network.version == version:
                    intervals.append((int(network.network_address), int(network.broadcast_address), name, str(network)))
        active = []
        for start, end, name, net in sorted(intervals):
            active = [p for p in active if p[0] >= start]
            for _, other, other_net in active:
                if name != other:
                    yield (other, other_net, name, net) if rank[other] < rank[name] else (name, net, other, other_net)
            active.append((end, name, net))

def approved_status(a, ar, b, br, allowlist, routes):
    if a != "adlist@domain":
        return "same-group" if routes[a] == routes[b] else "routing-overlap"
    overlap = intersection(parse_domain(ar), parse_domain(br))
    partial = False
    for item in allowlist:
        allowed = (item["value"].lower(), item["type"] == "DOMAIN-SUFFIX")
        common = intersection(overlap, allowed)
        if common == overlap:
            return "approved-exception"
        if common:
            partial = True
    return "partially-excepted" if partial else "review-adlist"

def selftest():
    assert intersection(("example.com", True), ("api.example.com", False)) == ("api.example.com", False)
    assert intersection(("example.com", False), ("api.example.com", False)) is None
    assert intersection(("example.com", True), ("example.com", False)) == ("example.com", False)
    assert intersection(("example.com", True), ("notexample.com", False)) is None
    pairs = list(domain_pairs({"a": ["+.example.com"], "b": ["api.example.com", "notexample.com"]}, ["a","b"]))
    assert pairs == [("a", "+.example.com", "b", "api.example.com")]
    assert list(ip_pairs({"a":["10.0.0.0/8"],"b":["10.1.0.0/16","192.0.2.0/24"]}, ["a","b"])) == [("a","10.0.0.0/8","b","10.1.0.0/16")]
    assert list(ip_pairs({"a":["2001:db8::/32"],"b":["2001:db8:1::/48"]}, ["a","b"])) == [("a","2001:db8::/32","b","2001:db8:1::/48")]

def run(args):
    cfg = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
    order = [n for n, _ in cfg["priority"]]
    routes = dict(cfg["priority"])
    if len(order) != len(set(order)) or set(order) != set(cfg["sources"]):
        raise ValueError("source / priority mismatch")
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=True)
    raw = out / "raw"
    decoded = out / "decoded"
    generated = out / "generated"
    for folder in (raw, decoded, generated):
        folder.mkdir(exist_ok=True)
    core = args.mihomo.resolve() if args.mihomo else None
    def load(item):
        name, spec = item
        dst = decoded / (name + ".txt")
        if args.decoded:
            src = args.decoded / (name + ".txt")
            dst.write_bytes(src.read_bytes())
            digest = None
        else:
            src = raw / (name + (".mrs" if spec["format"] == "mrs" else ".list"))
            digest = download(spec["url"], src)
            if spec["format"] == "mrs":
                convert(core, spec["behavior"], "mrs", src, dst)
            else:
                dst.write_bytes(src.read_bytes())
        lines = load_lines(dst)
        if len(lines) < cfg["minimum_entries"].get(name, 1):
            raise ValueError(f"{name}: entry count below safety minimum: {len(lines)}")
        return name, lines, {"url": spec["url"], "sha256": digest, "entries": len(lines)}
    all_data, manifest = {}, {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        for name, lines, info in pool.map(load, cfg["sources"].items()):
            all_data[name], manifest[name] = lines, info
    domains = {n: v for n, v in all_data.items() if cfg["sources"][n]["behavior"] == "domain"}
    ips = {n: v for n, v in all_data.items() if cfg["sources"][n]["behavior"] == "ipcidr"}
    decisions = json.loads((ROOT / "decisions.json").read_text(encoding="utf-8"))
    lifecycle = decision_lifecycle(domains["adlist@domain"], cfg["allowlist"], decisions["rejected"])
    (out / "lifecycle.json").write_text(json.dumps(lifecycle, ensure_ascii=False, indent=2)+"\n", encoding="utf-8")
    counts = collections.Counter()
    with (out / "domain-overlaps.tsv").open("w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file, delimiter="\t")
        writer.writerow(["earlier_source","earlier_rule","later_source","later_rule","earlier_group","later_group","status"])
        for a, ar, b, br in domain_pairs(domains, order):
            status = approved_status(a, ar, b, br, lifecycle["approved"]["active"], routes)
            counts[("domain", a, b, status)] += 1
            writer.writerow([a, ar, b, br, routes[a], routes[b], status])
    with (out / "ip-overlaps.tsv").open("w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file, delimiter="\t")
        writer.writerow(["earlier_source","earlier_rule","later_source","later_rule","earlier_group","later_group"])
        for a, ar, b, br in ip_pairs(ips, order):
            status = "same-group" if routes[a] == routes[b] else "routing-overlap"
            counts[("ip", a, b, status)] += 1
            writer.writerow([a, ar, b, br, routes[a], routes[b]])
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False, sort_keys=True), encoding="utf-8")
    exceptions = publication_values(lifecycle)
    src, dst = generated / "allowlist.list", generated / "allowlist.mrs"
    src.write_text("\n".join(sorted(exceptions)) + "\n", encoding="utf-8")
    if core:
        convert(core, "domain", "text", src, dst)
        roundtrip = generated / "allowlist.roundtrip.txt"
        convert(core, "domain", "mrs", dst, roundtrip)
        if set(load_lines(roundtrip)) != exceptions:
            raise ValueError("Universal allowlist roundtrip mismatch")
    lines = ["# Mihomo rule audit", "", f"Sources: {len(all_data)} / {len(order)}",
             f"Domain entries: {sum(map(len, domains.values()))}", f"IP entries: {sum(map(len, ips.values()))}",
             f"Domain overlap pairs: {sum(v for k,v in counts.items() if k[0]=='domain')}",
             f"IP overlap pairs: {sum(v for k,v in counts.items() if k[0]=='ip')}", "",
             "Only active approved exceptions are published; www.ru is the technical fallback when none are active.",
             f"Approved decisions: {len(lifecycle['approved']['active'])} active, {len(lifecycle['approved']['archived'])} archived.",
             f"Rejected decisions: {len(lifecycle['rejected']['active'])} active, {len(lifecycle['rejected']['archived'])} archived.",
             "Runtime selector state, PASS, QUIC and classical predicates are not simulated.", "",
             "| Kind | Earlier | Later | Status | Pairs |", "|---|---|---|---|---:|"]
    for (kind,a,b,status), count in sorted(counts.items()):
        lines.append(f"| {kind} | {a} | {b} | {status} | {count} |")
    (out / "report.md").write_text("\n".join(lines)+"\n", encoding="utf-8")
    print("\n".join(lines[:10]))

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--mihomo", type=pathlib.Path)
    p.add_argument("--decoded", type=pathlib.Path, help="Reuse offline decoded lists")
    p.add_argument("--output", type=pathlib.Path, default=pathlib.Path("audit-output"))
    p.add_argument("--selftest", action="store_true")
    args = p.parse_args()
    selftest()
    if not args.selftest:
        if not args.decoded and not args.mihomo:
            p.error("--mihomo required for downloads")
        run(args)
