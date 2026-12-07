"""VM 内で実行する途中経過の集計（deploy/status.sh から標準入力で渡される）。

IP は末尾をマスクして表示する。
"""

import json
import re
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone

LOG = "/var/log/unko/access.jsonl"


def mask(ip: str) -> str:
    return re.sub(r"^(\d+\.\d+\.\d+)\.\d+$", r"\1.x", ip)


start, recs = None, []
with open(LOG, encoding="utf-8") as fp:
    for line in fp:
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if r.get("type") == "start" and start is None:
            start = datetime.fromisoformat(r["ts"])
        elif r.get("ip") and not r["ip"].startswith("127."):
            recs.append(r)

now = datetime.now(timezone.utc)
if start:
    print("elapsed:", str(now - start).split(".")[0])
if recs and start:
    first = datetime.fromisoformat(recs[0]["ts"])
    print("first access:", str(first - start).split(".")[0], "after start")

types = Counter(r["type"] for r in recs)
print("connections:", len(recs), " ".join(f"{k}={v}" for k, v in types.most_common()))
print("unique IPs:", len({r["ip"] for r in recs}))
print("unko delivered:", sum(r.get("unko", 0) for r in recs))

paths = Counter(r.get("path") or "(malformed)" for r in recs if r["type"] == "request")
if paths:
    print("top paths:")
    for p, n in paths.most_common(5):
        print(f"  {n:5d}  {p[:70]!r}")

if recs:
    print("latest:")
    for r in recs[-5:]:
        what = r.get("path") or r.get("reason") or (r.get("raw_hex") or "")[:16]
        print(f"  {r['ts'][11:19]}  {mask(r['ip']):18s} :{r['dst_port']:<5d} {r['type']:8s} {str(what)[:50]!r}")

ssh = subprocess.run(
    ["journalctl", "-u", "ssh.service", "-o", "cat", "--no-pager"],
    capture_output=True, text=True, check=False,
).stdout
own = set(re.findall(r"Accepted \S+ for \S+ from (\S+)", ssh))
fails = [
    m for m in re.findall(r"(?:Invalid user|by (?:authenticating|invalid) user) (\S*) (?:from )?(\S+) port", ssh)
    if m[1] not in own
]
users = Counter(u for u, _ in fails).most_common(5)
print("ssh login attempts (approx):", len(fails), " top users:", users)
