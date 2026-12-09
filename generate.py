#!/usr/bin/env python3
"""Build a client-scoped AdGuard Home allowlist that cancels one blocklist for one client.

AdGuard Home cannot disable a single blocklist per client. This script reads the
source blocklist and writes an allow rule for each of its domains, limited to one
client IP. Every other client stays blocked by the source list.
"""
import os
import re
import sys
import urllib.request
from datetime import datetime, timezone

SOURCE_URL = os.environ.get(
    "SOURCE_URL",
    "https://adguardteam.github.io/HostlistsRegistry/assets/filter_46.txt",
)
CLIENT = os.environ.get("CLIENT", "192.168.10.162")
OUTPUT = os.environ.get("OUTPUT", "nas-antipiracy-allow.txt")
MIN_RULES = int(os.environ.get("MIN_RULES", "5000"))

# Security blocklists that must keep applying to the client. Any domain they list is
# left out of the allowlist (also when it is a parent or a subdomain of one of ours).
REGISTRY = "https://adguardteam.github.io/HostlistsRegistry/assets/filter_{}.txt"
SECURITY_IDS = os.environ.get("SECURITY_IDS", "30,44,9,50,12,42,11,55").split(",")

# Plain domain rules only: ||example.com^  (no modifiers, no wildcards, no exceptions)
RULE = re.compile(r"^\|\|([a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)\^$")
ANY_DOMAIN_RULE = re.compile(r"^\|\|([a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)\^")
CLIENT_OK = re.compile(r"^[0-9a-fA-F.:/]+$")


def fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "adguard-nas-exemptions"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        return resp.read().decode("utf-8", errors="replace")


def self_and_parents(domain: str) -> list:
    parts = domain.split(".")
    return [".".join(parts[i:]) for i in range(len(parts) - 1)]


def main() -> int:
    if not CLIENT_OK.match(CLIENT):
        print(f"refusing odd CLIENT value: {CLIENT!r}", file=sys.stderr)
        return 2
    text = fetch(SOURCE_URL)

    domains, skipped = set(), 0
    for line in text.splitlines():
        line = line.strip().lower()
        if not line or line.startswith(("!", "#")):
            continue
        m = RULE.match(line)
        if m:
            domains.add(m.group(1))
        else:
            skipped += 1

    if len(domains) < MIN_RULES:
        print(f"only {len(domains)} domains parsed (< {MIN_RULES}); keeping the old file", file=sys.stderr)
        return 1

    # Remove anything a security list also blocks. A failed fetch raises and aborts the
    # run, so a partial security set can never widen the allowlist.
    security = set()
    for list_id in [i.strip() for i in SECURITY_IDS if i.strip()]:
        for line in fetch(REGISTRY.format(list_id)).splitlines():
            m = ANY_DOMAIN_RULE.match(line.strip().lower())
            if m:
                security.add(m.group(1))
    drop = {d for d in domains if d in security}
    for sec in security:
        for p in self_and_parents(sec):
            if p in domains:
                drop.add(p)
    for d in domains:
        if any(p in security for p in self_and_parents(d)):
            drop.add(d)
    domains -= drop

    if len(domains) < MIN_RULES:
        print(f"only {len(domains)} domains left after security filter; keeping the old file", file=sys.stderr)
        return 1

    lines = [
        "! Title: NAS exemption from HaGeZi Anti-Piracy",
        "! Description: Allow rules scoped to one client. Generated; do not edit by hand.",
        f"! Source: {SOURCE_URL}",
        f"! Client: {CLIENT}",
        f"! Security lists subtracted: {','.join(SECURITY_IDS)} ({len(drop)} domains withheld)",
        f"! Rules: {len(domains)} (source lines skipped as non-plain: {skipped})",
    ]
    lines += [f"@@||{d}^$client={CLIENT}" for d in sorted(domains)]
    body = "\n".join(lines) + "\n"

    # Only touch the file when the rules change, so the timestamp does not cause weekly noise.
    old = ""
    if os.path.exists(OUTPUT):
        with open(OUTPUT, encoding="utf-8") as f:
            old = "".join(l for l in f if not l.startswith("! Last modified:"))
    if old == body:
        print(f"no change ({len(domains)} rules)")
        return 0
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with open(OUTPUT, "w", encoding="utf-8") as f:
        f.write(body.replace("! Source:", f"! Last modified: {stamp}\n! Source:", 1))
    print(f"wrote {len(domains)} rules to {OUTPUT} (skipped {skipped}, withheld {len(drop)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
