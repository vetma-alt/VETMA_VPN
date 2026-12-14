#!/usr/bin/env python3
"""Build a 22-entry HAPP subscription from two specialized upstream repositories."""
import base64
import concurrent.futures
import html
import json
import re
import socket
import time
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
COUNT = 10  # exactly ten named entries in each pool
UA = "VETMA-VPN-Builder/2.0"
SOURCES = {
    # Top 100 is ordered by median delay; every entry passed 3 real proxied-request rounds.
    "standard": "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs.txt",
    # Multi-country mobile whitelist pool, with country labels based on egress IP and live Xray checks.
    # Supplemented by two independently maintained whitelist subscriptions.
    "bs": [
        "https://raw.githubusercontent.com/indelingDanil/MyAppVPN-subs/output/mobile.txt",
        "https://raw.githubusercontent.com/zieng2/wl/main/vless_universal.txt",
        "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile.txt",
    ],
}
URI_RE = re.compile(r"(?im)^\s*((?:vless|vmess|trojan|ss|hy2|hysteria2|tuic)://\S+)\s*$")


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Cache-Control": "no-cache"})
    with urllib.request.urlopen(req, timeout=40) as response:
        return response.read().decode("utf-8", "ignore")


def extract(text):
    text = html.unescape(text).strip()
    if "://" not in text:
        try:
            raw = base64.b64decode(text + "=" * ((4 - len(text) % 4) % 4)).decode("utf-8", "ignore")
            if "://" in raw:
                text = raw
        except Exception:
            pass
    return [m.group(1).rstrip("),;") for m in URI_RE.finditer(text)]


def vmess_data(uri):
    raw = uri[8:].split("#", 1)[0]
    raw += "=" * ((4 - len(raw) % 4) % 4)
    return json.loads(base64.b64decode(raw))


def host_port(uri):
    try:
        if uri.lower().startswith("vmess://"):
            data = vmess_data(uri)
            return data.get("add"), int(data.get("port", 0))
        parsed = urllib.parse.urlsplit(uri)
        return parsed.hostname, parsed.port
    except Exception:
        return None, None


def identity(uri):
    """Deduplicate by actual endpoint and transport credentials, not display name."""
    try:
        if uri.lower().startswith("vmess://"):
            d = vmess_data(uri)
            return ("vmess", str(d.get("add", "")).lower(), str(d.get("port", "")),
                    str(d.get("id", "")), str(d.get("aid", "")),
                    str(d.get("net", "")), str(d.get("tls", "")),
                    str(d.get("sni", "")), str(d.get("host", "")),
                    str(d.get("path", "")))
        p = urllib.parse.urlsplit(uri)
        q = urllib.parse.parse_qs(p.query)
        return (p.scheme.lower(), (p.hostname or "").lower(), p.port,
                p.username or "", p.password or "",
                (q.get("sni") or [""])[0].lower(),
                (q.get("pbk") or q.get("publickey") or [""])[0],
                (q.get("sid") or [""])[0],
                (q.get("type") or [""])[0],
                (q.get("security") or [""])[0],
                (q.get("flow") or [""])[0],
                (q.get("path") or [""])[0],
                (q.get("serviceName") or [""])[0])
    except Exception:
        return uri.split("#", 1)[0]


def probe(uri):
    host, port = host_port(uri)
    if not host or not port:
        return None
    try:
        start = time.monotonic()
        with socket.create_connection((host, port), timeout=2.5):
            return round((time.monotonic() - start) * 1000)
    except Exception:
        return None


def ip_for(host):
    try:
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
            return host
        return socket.gethostbyname(host)
    except Exception:
        return None


def geo_batch(ips):
    result = {}
    unique = list(dict.fromkeys(ip for ip in ips if ip))
    for start in range(0, len(unique), 100):
        chunk = unique[start:start + 100]
        try:
            request = urllib.request.Request(
                "http://ip-api.com/batch?fields=status,countryCode,as,org,isp",
                data=json.dumps([{"query": ip} for ip in chunk]).encode(),
                headers={"User-Agent": UA, "Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(request, timeout=25) as response:
                records = json.load(response)
            for ip, record in zip(chunk, records):
                org = (str(record.get("org", "")) + " " + str(record.get("isp", ""))).lower()
                asn = str(record.get("as", ""))
                if record.get("status") != "success":
                    continue
                if "cloudflare" in org or "13335" in asn:
                    continue
                code = str(record.get("countryCode", "")).upper()
                if re.fullmatch(r"[A-Z]{2}", code) and code != "XK":
                    result[ip] = code
        except Exception as error:
            print("GeoIP batch warning:", str(error)[:160])
    return result


def code_from_remark(uri):
    try:
        remark = urllib.parse.unquote(urllib.parse.urlsplit(uri).fragment)
        # Prefer the actual flag; two-letter tokens may be labels such as VK or ID.
        flags = re.findall(r"[\U0001F1E6-\U0001F1FF]{2}", remark)
        if flags:
            return "".join(chr(ord(c) - 0x1F1E6 + ord("A")) for c in flags[0])
        match = re.search(r"\b([A-Z]{2})\b", remark)
        if match:
            return match.group(1)
    except Exception:
        pass
    return None


def country_code(uri, ip_map):
    host, _ = host_port(uri)
    ip = ip_for(host) if host else None
    return ip_map.get(ip) or code_from_remark(uri)


def flag(code):
    if not re.fullmatch(r"[A-Z]{2}", code or "") or code == "XK":
        return None
    return "".join(chr(0x1F1E6 + ord(ch) - ord("A")) for ch in code)


def rename(uri, label):
    return uri.split("#", 1)[0] + "#" + urllib.parse.quote(label, safe="")


def collect(url):
    entries = extract(fetch(url))
    seen = set()
    unique = []
    for uri in entries:
        key = identity(uri)
        if key not in seen:
            seen.add(key)
            unique.append(uri)
    return unique


def main():
    DIST.mkdir(exist_ok=True)
    pools = {}
    for kind, source_urls in SOURCES.items():
        urls = source_urls if isinstance(source_urls, list) else [source_urls]
        merged = []
        for url in urls:
            try:
                got = collect(url)
                print(f"{kind}: {len(got)} unique from {url}")
                merged.extend(got)
            except Exception as error:
                print(f"{kind}: source unavailable {url}: {str(error)[:160]}")
        seen = set()
        pools[kind] = []
        for uri in merged:
            key = identity(uri)
            if key not in seen:
                seen.add(key)
                pools[kind].append(uri)
    for kind, pool in pools.items():
        print(f"{kind}: {len(pool)} unique configs fetched")

    all_uris = list(dict.fromkeys(pools["standard"] + pools["bs"]))
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as executor:
        probes = list(executor.map(probe, all_uris))
        hosts = [host_port(uri)[0] for uri in all_uris]
        resolved = list(executor.map(ip_for, hosts))
    latency = {uri: ms for uri, ms in zip(all_uris, probes)}
    ip_by_uri = {uri: ip for uri, ip in zip(all_uris, resolved)}
    ip_map = geo_batch(resolved)

    def prepare(kind):
        candidates = []
        for index, uri in enumerate(pools[kind]):
            code = ip_map.get(ip_by_uri.get(uri)) or code_from_remark(uri)
            if not code or not flag(code):
                continue
            # A successful upstream health test is the primary trust signal.
            # TCP probe only ranks candidates; it does not discard nodes that may
            # be reachable only from the target mobile network.
            ms = latency.get(uri)
            rank = ms if ms is not None else 999999
            candidates.append((rank, index, uri, code))
        candidates.sort(key=lambda item: (item[0], item[1]))
        return candidates

    standard = prepare("standard")
    bs = prepare("bs")
    print(f"country-labelled candidates: ordinary={len(standard)}, BS={len(bs)}")

    used = set()

    def take(candidates, amount, diversify=False, excluded_countries=None, non_ru_only=False):
        chosen = []
        seen_countries = set()
        excluded_countries = set(excluded_countries or ())
        for _, _, uri, code in candidates:
            key = identity(uri)
            if key in used or key in {identity(item[0]) for item in chosen}:
                continue
            if non_ru_only and code == "RU":
                continue
            if code in excluded_countries:
                continue
            if diversify and code in seen_countries:
                continue
            chosen.append((uri, code))
            seen_countries.add(code)
            if len(chosen) == amount:
                break
        for uri, _ in chosen:
            used.add(identity(uri))
        return chosen

    # BS means a whitelist-compatible endpoint, not "a Russian exit".
    # Reserve 11 different non-RU countries: one AUTO plus ten named entries.
    auto_bs = take(bs, 1, diversify=True, non_ru_only=True)
    auto_standard = take(standard, 1)
    selected_bs = take(
        bs, COUNT, diversify=True,
        excluded_countries={code for _, code in auto_bs},
        non_ru_only=True,
    )
    selected_standard = take(standard, COUNT, diversify=True)

    if not auto_bs or not auto_standard or len(selected_bs) != COUNT or len(selected_standard) != COUNT:
        raise SystemExit(
            "Build stopped; nothing published. Need 1 AUTO + 10 named BS nodes from "
            "11 distinct non-RU countries, plus 1 AUTO + 10 ordinary nodes. "
            f"Available after dedup/geo: BS={len(bs)} "
            f"(non-RU countries={len({code for _, _, _, code in bs if code != 'RU'})}), "
            f"ordinary={len(standard)}."
        )

    output = [
        "#profile-title: VETMA VPN",
        "#profile-web-page-url: https://t.me/vetmavpn",
        "#support-url: https://t.me/amvkm",
        rename(auto_bs[0][0], "AUTO BS"),
        rename(auto_standard[0][0], "AUTO ОБЫЧ"),
    ]
    output.extend(rename(uri, f"{flag(code)}{code} 🏳") for uri, code in selected_bs)
    output.extend(rename(uri, f"{flag(code)}{code} 🚀") for uri, code in selected_standard)

    entries = [line for line in output if not line.startswith("#")]
    keys = [identity(line) for line in entries]
    if len(entries) != 22 or len(set(keys)) != 22:
        raise SystemExit("Internal validation failed: expected exactly 22 unique proxy entries.")

    (DIST / "subscription.txt").write_text("\n".join(output) + "\n", encoding="utf-8")
    (DIST / "subscription-count.txt").write_text("22\n", encoding="utf-8")
    print("Selected BS AUTO:", auto_bs[0][1])
    print("Selected BS (10 different non-RU countries):", ", ".join(code for _, code in selected_bs))
    print("Selected ordinary:", ", ".join(code for _, code in selected_standard))
    print("Published exactly 22 unique nodes: AUTO BS, AUTO ОБЫЧ, 10 BS, 10 ordinary.")


if __name__ == "__main__":
    main()
