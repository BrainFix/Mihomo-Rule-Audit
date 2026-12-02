#!/usr/bin/env python3
"""Stage only explicitly approved exception files; validate before publication."""
import argparse
import hashlib
import json
import re
import shutil
import subprocess
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BASE = "https://raw.githubusercontent.com/BrainFix/Mihomo-Rule-Audit/main/published"
REQUIRED_GROUPS = {"Google", "AI", "Spotify"}

def run(core, output):
    output = output.resolve()
    core = core.resolve()
    config = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
    expected = defaultdict(set)
    for item in config["allowlist"]:
        group = item["group"]
        if not re.fullmatch(r"[A-Za-z0-9_-]+", group):
            raise ValueError(f"Unsupported publication group: {group}")
        if item["type"] not in ("DOMAIN", "DOMAIN-SUFFIX"):
            raise ValueError(f"Unsupported rule type: {item}")
        expected[group].add(("+." if item["type"] == "DOMAIN-SUFFIX" else "") + item["value"])
    if not REQUIRED_GROUPS <= expected.keys():
        raise ValueError("A deployed exception group would be missing; manual migration required.")
    stage = output / "publish"
    stage.mkdir(exist_ok=False)
    providers = {}
    rules = ["AND,((DST-PORT,443),(NETWORK,UDP)),REJECT"]
    provider_snippet = ["# Merge these entries into the existing rule-providers section.", "rule-providers:"]
    rule_snippet = ["# Insert immediately after QUIC, before Adlist.", "rules:"]
    for group, values in expected.items():
        name = "allow-" + group
        source = output / "generated" / (name + ".mrs")
        target = stage / source.name
        shutil.copyfile(source, target)
        check = output / "generated" / (name + ".publication-check.txt")
        subprocess.run([str(core), "convert-ruleset", "domain", "mrs", str(target), str(check)], check=True, timeout=120)
        actual = set(check.read_text(encoding="utf-8").splitlines())
        if actual != values:
            raise ValueError(f"Published MRS content differs from approved exceptions: {group}")
        (stage / (name + ".list")).write_text("\n".join(sorted(values)) + "\n", encoding="utf-8")
        providers[name] = {"type":"file", "behavior":"domain", "format":"mrs", "path":str(target)}
        rule = f"RULE-SET,{name},{group}"
        rules.append(rule)
        provider_snippet.append(f"  {name}: {{type: http, behavior: domain, format: mrs, interval: 21600, url: {BASE}/{name}.mrs}}")
        rule_snippet.append("  - " + rule)
    # Test the actual published binary providers, together with the original Adlist.
    providers["adlist"] = {"type":"file","behavior":"domain","format":"mrs",
                          "path":str(output / "raw" / "adlist@domain.mrs")}
    test = {"mode":"rule", "proxy-groups":[{"name":g,"type":"select","proxies":["DIRECT"]} for g in expected],
            "rule-providers":providers, "rules":rules+["RULE-SET,adlist,REJECT","MATCH,DIRECT"]}
    testfile = output / "publication-test.json"
    testfile.write_text(json.dumps(test, ensure_ascii=False), encoding="utf-8")
    subprocess.run([str(core), "-t", "-d", str(output), "-f", str(testfile)], check=True, timeout=90)
    (stage / "integration.yaml").write_text("\n".join(provider_snippet+[""]+rule_snippet)+"\n", encoding="utf-8")
    hashes = [f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}" for p in sorted(stage.glob("*.mrs"))]
    (stage / "SHA256SUMS").write_text("\n".join(hashes)+"\n", encoding="utf-8")
    print(f"Publication validated: {len(expected)} groups; {sum(map(len, expected.values()))} approved exceptions.")

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--mihomo", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    run(args.mihomo, args.output)
