#!/usr/bin/env python3
"""Rank potential conflicts, without making automatic allowlist decisions."""
import argparse
import csv
import json
from pathlib import Path
from audit import parse_domain, intersection

ROOT = Path(__file__).resolve().parent
REVIEW_POLICY_VERSION = "2"
POLICY_MARKER = "review-policy-version"
INFRA = {"CDN", "Заблок. сервисы"}
KNOWN = {("AI", "Google"), ("AI", "GitHub"), ("AI", "Meta"), ("AI", "Twitter"),
         ("YouTube", "Google"), ("BrainFix", "Google")}
NOISY = {"ad", "ads", "advertising", "analytics", "metrics", "metric", "telemetry",
         "beacon", "beacons", "tracking", "tracker", "track", "logs", "log", "pixel",
         "doubleclick", "adservice", "crashlytics", "adserver"}
FUNCTIONAL = {"auth", "login", "signin", "account", "accounts", "notification",
              "notifications", "push", "api", "oauth", "oauth2", "payments", "update",
              "updates", "messaging", "fcm", "identity"}

def rows(folder, name):
    with (folder / name).open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f, delimiter="\t"))

def covered(pattern, decisions):
    for i in decisions:
        other = (i["value"].lower(), i["type"] == "DOMAIN-SUFFIX")
        if intersection(pattern, other) == pattern:
            return True
    return False

def classify(row, rejected):
    a, b = row["earlier_group"], row["later_group"]
    if row["earlier_source"] == "adlist@domain":
        if row["status"] == "approved-exception":
            return None
        effective = intersection(parse_domain(row["earlier_rule"]), parse_domain(row["later_rule"]))
        if effective is None or covered(effective, rejected):
            return None
        name, suffix = effective
        pattern = ("+." if suffix else "") + name
        labels = set(name.split("."))
        noisy = any(label in NOISY or label.startswith(("beacons", "adservice", "telemetry")) for label in labels)
        functional = any(label in FUNCTIONAL or label.startswith(("notifications-", "auth-", "login-", "api-")) for label in labels)
        if row.get("later_source") == "brainfix@domain":
            if effective == parse_domain(row["later_rule"]) or functional:
                severity, reason = "high", "Personal rule fully blocked or possible functional endpoint; not verified"
            else:
                severity, reason = "medium", "Personal rule partially blocked; telemetry-like names do not lower priority"
        elif b in INFRA:
            severity, reason = "low", "Shared infrastructure or generic routing list"
        elif noisy:
            severity, reason = "low", "Advertising/telemetry-like name; heuristic only"
        elif functional or (suffix and row["earlier_rule"] == row["later_rule"]):
            severity, reason = "high", "Possible functional endpoint or whole service zone; not verified"
        else:
            severity, reason = "medium", "Service-specific Adlist overlap; not verified"
        return {"kind":"adlist","pattern":pattern,"group":b,"severity":severity,"reason":reason}
    if a == b or a == "BrainFix" or b in INFRA or (a,b) in KNOWN:
        return None
    if row.get("status") == "same-group":
        return None
    if "status" in row:
        common = intersection(parse_domain(row["earlier_rule"]), parse_domain(row["later_rule"]))
        if common is None:
            return None
        pattern = ("+." if common[1] else "") + common[0]
    else:
        import ipaddress
        n1, n2 = (ipaddress.ip_network(row[k], strict=False) for k in ("earlier_rule","later_rule"))
        pattern = str(n1 if n1.prefixlen >= n2.prefixlen else n2)
    return {"kind":"routing","pattern":pattern,"group":a+" → "+b,
            "severity":"medium","reason":"Different service groups; verify first-match priority"}

def key(item):
    return (item["kind"], item["pattern"], item["group"])

def collect(folder, rejected):
    result = {}
    for filename in ("domain-overlaps.tsv", "ip-overlaps.tsv"):
        for row in rows(folder, filename):
            item = classify(row, rejected)
            if item:
                result[key(item)] = item
    return result

def validate_decisions(cfg, log):
    approved = cfg["allowlist"]
    rejected = log["rejected"]
    for entry in approved + rejected:
        if entry["type"] not in ("DOMAIN", "DOMAIN-SUFFIX") or not entry.get("reason"):
            raise ValueError(f"Invalid decision: {entry}")
        parse_domain(("+." if entry["type"] == "DOMAIN-SUFFIX" else "") + entry["value"])
    for entry in rejected:
        p = (entry["value"].lower(), entry["type"] == "DOMAIN-SUFFIX")
        if any(intersection(p, (a["value"].lower(), a["type"] == "DOMAIN-SUFFIX")) for a in approved):
            raise ValueError("Approved and rejected decisions overlap; resolve manually.")
    return rejected

def run(current, previous):
    cfg = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
    log = json.loads((ROOT / "decisions.json").read_text(encoding="utf-8"))
    rejected = validate_decisions(cfg, log)
    all_items = collect(current, rejected)
    prior = collect(previous, rejected) if previous and (previous / "domain-overlaps.tsv").is_file() else all_items
    level = {"low":0,"medium":1,"high":2}
    marker = previous / POLICY_MARKER if previous else None
    migrating = not (marker and marker.is_file() and marker.read_text(encoding="utf-8").strip() == REVIEW_POLICY_VERSION)
    # Previous raw overlaps are reclassified with the current code. Explicitly
    # surface existing unresolved personal conflicts once when upgrading policy.
    new = [v for k,v in all_items.items() if k not in prior or level[v["severity"]] > level[prior[k]["severity"]]
           or (migrating and v["kind"] == "adlist" and v["group"] == "BrainFix")]
    ordered = lambda values: sorted(values, key=lambda x:(-level[x["severity"]],key(x)))
    alerts = ordered(v for v in new if v["severity"] != "low")
    full = ordered(all_items.values())
    (current / "review.json").write_text(json.dumps({"all":full,"new":ordered(new),"alerts":alerts}, ensure_ascii=False, indent=2)+"\n", encoding="utf-8")
    (current / "review.md").write_text("# Review (heuristics, not confirmed failures)\n\n"+
        "\n".join(f"- {s}: {sum(i['severity']==s for i in full)} total; {sum(i['severity']==s for i in new)} new" for s in ("high","medium","low"))+
        f"\n- New notification candidates: {len(alerts)}\n- Approved exceptions: {len(cfg['allowlist'])}; rejected decisions: {len(rejected)}\n",
        encoding="utf-8")
    (current / POLICY_MARKER).write_text(REVIEW_POLICY_VERSION+"\n", encoding="utf-8")
    print(f"Review: {len(full)} candidates, {len(new)} new, {len(alerts)} notification candidates.")

if __name__ == "__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--current",type=Path,required=True)
    p.add_argument("--previous",type=Path)
    a=p.parse_args()
    run(a.current,a.previous)
