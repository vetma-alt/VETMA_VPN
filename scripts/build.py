#!/usr/bin/env python3
"""Build a small Happ subscription from public, auto-refreshed config feeds."""
import base64
import html
import re
import socket
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
UA = "VETMA-VPN/1.0"
SCHEMES = ("vless", "vmess", "trojan", "ss", "hy2", "hysteria2", "tuic")
PATTERN = re.compile(r"(?i)(?:vless|vmess|trojan|ss|hy2|hysteria2|tuic)://[^\s\"'<>]+")


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Cache-Control": "no-cache"})
    with urllib.request.urlopen(req, timeout=35) as response:
        return response.read().decode("utf-8", "replace")


def decode(text):
    text = html.unescape(text).strip()
    if "://" not in text:
        compact = re.sub(r"\s+", "", text)
        try:
            raw = base64.urlsafe_b64decode(compact + "=" * (-len(compact) % 4)).decode("utf-8", "ignore")
            if "://" in raw:
                return raw
        except Exception:
            pass
    return text


def get_endpoint(uri):
    try:
        if uri.lower().startswith("vmess://"):
            import json
            data = uri[8:].split("#", 1)[0]
            data += "=" * (-len(data) % 4)
            obj = json.loads(base64.urlsafe_b64decode(data))
            return str(obj.get("add", "")).strip("[]"), int(obj.get("port", 0))
        parsed = urllib.parse.urlsplit(uri)
        return parsed.hostname, parsed.port
    except Exception:
        return None, None


def valid(uri):
    scheme = uri.split("://", 1)[0].lower()
    if scheme not in SCHEMES:
        return False
    host, port = get_endpoint(uri)
    if not host or not port or not (1 <= port <= 65535):
        return False
    if host.lower() in {"localhost", "localhost.localdomain"} or host.endswith(".local"):
        return False
    return True


def main():
    DIST.mkdir(exist_ok=True)
    sources = []
    for line in (ROOT / "sources.txt").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            sources.append(line)

    configs, endpoints = [], set()
    for url in sources:
        try:
            payload = decode(fetch(url))
            found = 0
            for match in PATTERN.findall(payload):
                uri = match.rstrip("),;]")
                if not valid(uri):
                    continue
                host, port = get_endpoint(uri)
                key = (host.lower(), port)
                if key in endpoints:
                    continue
                endpoints.add(key)
                configs.append(uri)
                found += 1
                if len(configs) >= 17:
                    break
            print(f"Source {url}: {found} new configs")
        except Exception as exc:
            print(f"Source failed {url}: {type(exc).__name__}: {exc}")
        if len(configs) >= 17:
            break

    if not configs:
        raise SystemExit("No usable configs found; old subscription was not overwritten.")

    output = [
        "#profile-title: VETMA VPN",
        "#profile-update-interval: 1",
        "#profile-web-page-url: https://t.me/vetmavpn",
        "#support-url: https://t.me/amvkm",
    ]
    for index, uri in enumerate(configs):
        name = "AUTO-BEST" if index == 0 else f"SERVER-{index + 1:02d}"
        output.append(uri.split("#", 1)[0] + "#" + urllib.parse.quote(name, safe=""))

    (DIST / "subscription.txt").write_text("\n".join(output) + "\n", encoding="utf-8")
    (DIST / "subscription-count.txt").write_text(str(len(configs)) + "\n", encoding="utf-8")
    print(f"Built {len(configs)} unique configs. First entry is AUTO-BEST.")
    print("Note: endpoint parsing is not a full VPN handshake test.")


if __name__ == "__main__":
    main()
