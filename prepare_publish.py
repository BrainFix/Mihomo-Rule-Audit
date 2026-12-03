#!/usr/bin/env python3
"""Stage and test one universal, routing-independent allowlist."""
import argparse
import hashlib
import http.server
import json
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path
from audit import decision_lifecycle, publication_values, load_lines

ROOT = Path(__file__).resolve().parent
BASE = "https://raw.githubusercontent.com/BrainFix/Mihomo-Rule-Audit/main/published"
BLOCK = "AND,((RULE-SET,adlist@domain),(NOT,((RULE-SET,allowlist@domain)))),REJECT"
QUIC = "AND,((DST-PORT,443),(NETWORK,UDP)),REJECT"

def convert(core, fmt, src, dst):
    subprocess.run([str(core), "convert-ruleset", "domain", fmt, str(src), str(dst)], check=True, timeout=120)

def provider(path):
    return {"type":"file","behavior":"domain","format":"mrs","path":str(path)}

def verify_config(core, directory, config, name):
    f = directory / name
    f.write_text(json.dumps(config, ensure_ascii=False), encoding="utf-8")
    subprocess.run([str(core), "-t", "-d", str(directory), "-f", str(f)], check=True, timeout=90)
    return f

def runtime_test(core, directory, values):
    """No external connections: use synthetic hosts and a local HTTP origin."""
    directory.mkdir()
    new_service = "service-independent.audit.invalid"
    blocked = "blocked.audit.invalid"
    sibling = "sibling.audit.invalid"
    clean = "clean.audit.invalid"
    exact_parent = "exact.audit.invalid"
    suffix_parent = "suffix.audit.invalid"
    exact_child = "child." + exact_parent
    suffix_child = "child." + suffix_parent
    extra = {new_service, exact_parent, "+." + suffix_parent}
    synthetic_allow = directory / "allow.list"
    synthetic_allow.write_text("\n".join(sorted(values | extra)) + "\n", encoding="utf-8")
    allow_mrs = directory / "allow.mrs"
    convert(core, "text", synthetic_allow, allow_mrs)
    names = {v.removeprefix("+.") for v in values}
    names |= {"child." + v[2:] for v in values if v.startswith("+.")}
    allowed = names | {new_service, exact_parent, suffix_parent, suffix_child, clean}
    denied = {blocked, sibling, exact_child}
    ad_src = directory / "ad.list"
    ad_src.write_text("\n".join(sorted((allowed - {clean}) | denied)) + "\n", encoding="utf-8")
    ad_mrs = directory / "ad.mrs"
    convert(core, "text", ad_src, ad_mrs)
    marker = b"mihomo-audit-local-origin"
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", str(len(marker)))
            self.end_headers()
            self.wfile.write(marker)
        def log_message(self, *_):
            pass
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    hosts = {name:"127.0.0.1" for name in allowed | denied}
    cfg = {"mode":"rule","mixed-port":port,"bind-address":"127.0.0.1","allow-lan":False,
           "log-level":"info","hosts":hosts,
           "rule-providers":{"adlist@domain":provider(ad_mrs),"allowlist@domain":provider(allow_mrs)},
           "rules":[QUIC, BLOCK, "MATCH,DIRECT"]}
    f = verify_config(core, directory, cfg, "runtime.json")
    log = directory / "runtime.log"
    try:
        with log.open("w", encoding="utf-8") as log_file:
            proc = subprocess.Popen([str(core), "-d", str(directory), "-f", str(f)], stdout=log_file, stderr=subprocess.STDOUT)
            try:
                def request(name, timeout=5):
                    result = b""
                    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as conn:
                        conn.settimeout(timeout)
                        dest = f"{name}:{server.server_port}"
                        conn.sendall(f"CONNECT {dest} HTTP/1.1\r\nHost: {dest}\r\n\r\n".encode())
                        headers = b""
                        while b"\r\n\r\n" not in headers and len(headers) < 65536:
                            chunk = conn.recv(4096)
                            if not chunk:
                                break
                            headers += chunk
                        if headers.startswith(b"HTTP/1.1 200") or headers.startswith(b"HTTP/1.0 200"):
                            conn.sendall(f"GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode())
                            while True:
                                chunk = conn.recv(4096)
                                if not chunk:
                                    break
                                result += chunk
                                if marker in result:
                                    break
                    return marker in result

                # Listening does not prove that providers and local routing are
                # initialized. Require an actual allowed HTTP request before tests.
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        raise RuntimeError("Mihomo exited during runtime test")
                    try:
                        if request(clean, timeout=1):
                            break
                    except (OSError, TimeoutError):
                        pass
                    time.sleep(.1)
                else:
                    raise RuntimeError("Mihomo did not serve the local readiness request")
                print("Runtime readiness: local HTTP origin reached.")
                for name in sorted(allowed | denied):
                    try:
                        passed = request(name)
                    except (OSError, TimeoutError):
                        if name in allowed:
                            raise
                        passed = False
                    if passed != (name in allowed):
                        raise AssertionError(f"Unexpected proxy result: {name}, allowed={passed}")
                    print(f"Runtime: {name}: {'PASS' if passed else 'REJECT'}")
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
        log_text = log.read_text(encoding="utf-8", errors="replace")
        for name in denied:
            if not any(name in line and "REJECT" in line for line in log_text.splitlines()):
                raise AssertionError(f"No REJECT routing evidence for {name}")
    finally:
        server.shutdown()
        server.server_close()
    print(f"Runtime test passed: {len(allowed)} allowed, {len(denied)} rejected.")

def run(core, output):
    output, core = output.resolve(), core.resolve()
    config = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
    decisions = json.loads((ROOT / "decisions.json").read_text(encoding="utf-8"))
    # Decode the actual input MRS again and independently verify the activity snapshot.
    ad_check = output / "generated" / "publication-adlist-check.txt"
    convert(core, "mrs", output / "raw" / "adlist@domain.mrs", ad_check)
    lifecycle = decision_lifecycle(load_lines(ad_check), config["allowlist"], decisions["rejected"])
    if lifecycle != json.loads((output / "lifecycle.json").read_text(encoding="utf-8")):
        raise ValueError("Decision lifecycle differs from validated Adlist")
    values = publication_values(lifecycle)
    stage = output / "publish"
    stage.mkdir(exist_ok=False)
    target = stage / "allowlist.mrs"
    shutil.copyfile(output / "generated" / "allowlist.mrs", target)
    check = output / "generated" / "publication-check.txt"
    convert(core, "mrs", target, check)
    if set(check.read_text(encoding="utf-8").splitlines()) != values:
        raise ValueError("Published MRS differs from approved exceptions")
    (stage / "allowlist.list").write_text("\n".join(sorted(values))+"\n", encoding="utf-8")
    actual_config = {"mode":"rule",
                     "rule-providers":{"adlist@domain":provider(output/"raw"/"adlist@domain.mrs"),
                                       "allowlist@domain":provider(target)},
                     "rules":[QUIC, BLOCK, "MATCH,DIRECT"]}
    verify_config(core, output, actual_config, "publication-test.json")
    runtime_test(core, output / "runtime-test", values)
    snippet = ["# Merge these providers into the existing rule-providers section.",
               "rule-providers:",
               "  adlist@domain: {type: http, behavior: domain, format: mrs, interval: 86400, url: https://github.com/zxc-rv/ad-filter/releases/latest/download/adlist.mrs}",
               f"  allowlist@domain: {{type: http, behavior: domain, format: mrs, interval: 86400, url: {BASE}/allowlist.mrs}}",
               "", "# Place the following rule before ordinary routing rules.",
               "rules:", "  - " + BLOCK]
    (stage / "integration.yaml").write_text("\n".join(snippet)+"\n", encoding="utf-8")
    (stage / "SHA256SUMS").write_text(f"{hashlib.sha256(target.read_bytes()).hexdigest()}  {target.name}\n", encoding="utf-8")
    print(f"Publication validated: one universal allowlist, {len(values)} published rules.")

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--mihomo", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    run(args.mihomo, args.output)
