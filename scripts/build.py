#!/usr/bin/env python3
"""Build a Happ subscription containing only Xray-tested working nodes."""
import base64
import html
import ipaddress
import json
import re
import socket
import urllib.parse
import urllib.request
from pathlib import Path

from v2ray_checker import run_check

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
UA = "VETMA-VPN/2.0"
PATTERN = re.compile(r"(?i)(?:vless|vmess|trojan)://[^\s\"'<>]+")
MAX_CANDIDATES = 120
MAX_SERVERS = 5


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Cache-Control": "no-cache"})
    with urllib.request.urlopen(req, timeout=30) as response:
        return response.read().decode("utf-8", "replace")


def decode_feed(payload, depth=0):
    payload = html.unescape(payload).strip()
    if PATTERN.search(payload) or depth >= 2:
        return payload
    compact = re.sub(r"\s+", "", payload)
    try:
        raw = base64.urlsafe_b64decode(compact + "=" * (-len(compact) % 4)).decode("utf-8", "ignore")
        if "://" in raw:
            return decode_feed(raw, depth + 1)
    except Exception:
        pass
    return payload


def endpoint(uri):
    try:
        if uri.lower().startswith("vmess://"):
            raw = uri[8:].split("#", 1)[0]
            raw += "=" * (-len(raw) % 4)
            obj = json.loads(base64.urlsafe_b64decode(raw))
            return str(obj.get("add", "")).strip("[]"), int(obj.get("port", 0))
        parsed = urllib.parse.urlsplit(uri)
        return parsed.hostname, parsed.port
    except Exception:
        return None, None


def is_public_endpoint(host):
    if not host:
        return False
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_global
    except ValueError:
        return not (host.lower() in {"localhost", "localhost.localdomain"} or host.lower().endswith((".local", ".internal")))


def collect_candidates():
    sources = [line.strip() for line in (ROOT / "sources.txt").read_text(encoding="utf-8").splitlines()
               if line.strip() and not line.lstrip().startswith("#")]
    candidates, seen = [], set()
    for url in sources:
        try:
            payload = decode_feed(fetch(url))
            found = 0
            for match in PATTERN.findall(payload):
                uri = match.rstrip("),;]")
                host, port = endpoint(uri)
                if not host or not port or not (1 <= port <= 65535) or not is_public_endpoint(host):
                    continue
                key = (host.lower(), port)
                if key in seen:
                    continue
                seen.add(key)
                candidates.append(uri)
                found += 1
                if len(candidates) >= MAX_CANDIDATES:
                    break
            print(f"Fetched {found} new candidates from {url}")
        except Exception as exc:
            print(f"Source failed {url}: {type(exc).__name__}: {exc}")
        if len(candidates) >= MAX_CANDIDATES:
            break
    return candidates


def main():
    DIST.mkdir(exist_ok=True)
    candidates = collect_candidates()
    print(f"Collected {len(candidates)} unique public-endpoint candidates.")
    if not candidates:
        raise SystemExit("No candidates found; refusing to publish an untested subscription.")

    # Xray launches each node and requests a real HTTPS URL through its local SOCKS proxy.
    checked = run_check("# VETMA candidate list\n" + "\n".join(candidates), timeout=12, concurrent=4)
    if checked.get("error"):
        raise SystemExit(f"Xray check failed: {checked['error']}")
    working = checked.get("working") or []
    if not working:
        # Publish an empty count and an explicit empty profile rather than leaving dead links live.
        output = [
            "#profile-title: VETMA VPN",
            "#profile-update-interval: 1",
            "#profile-web-page-url: https://t.me/vetmavpn",
            "#support-url: https://t.me/amvkm",
        ]
        (DIST / "subscription.txt").write_text("\n".join(output) + "\n", encoding="utf-8")
        (DIST / "subscription-count.txt").write_text("0\n", encoding="utf-8")
        print("No nodes passed the real HTTPS-through-proxy test.")
        return

    # Preserve the checker result order; cap at five unique working nodes.
    selected, selected_keys = [], set()
    for remark, uri in working:
        host, port = endpoint(uri)
        key = (host.lower(), port) if host else (uri, 0)
        if key in selected_keys:
            continue
        selected_keys.add(key)
        selected.append(uri)
        if len(selected) == MAX_SERVERS:
            break

    output = [
        "#profile-title: VETMA VPN",
        "#profile-update-interval: 1",
        "#profile-web-page-url: https://t.me/vetmavpn",
        "#support-url: https://t.me/amvkm",
    ]
    # AUTO is an alias of the first proven node; five unique server entries follow.
    first = selected[0].split("#", 1)[0]
    output.append(first + "#" + urllib.parse.quote("AUTO", safe=""))
    for index, uri in enumerate(selected, 1):
        output.append(uri.split("#", 1)[0] + "#" + urllib.parse.quote(f"SERVER-{index:02d}", safe=""))

    (DIST / "subscription.txt").write_text("\n".join(output) + "\n", encoding="utf-8")
    (DIST / "subscription-count.txt").write_text(f"{len(selected)}\n", encoding="utf-8")
    print(f"Published AUTO + {len(selected)} tested unique server(s).")


if __name__ == "__main__":
    main()
