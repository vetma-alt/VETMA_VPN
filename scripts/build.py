#!/usr/bin/env python3
"""Build a 22-node VETMA HAPP subscription from independently tested public pools."""
import base64
import datetime as dt
import html
import json
import re
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
ORDINARY_COUNT = 10
SPECIAL_COUNT = 10
UA = "VETMA-VPN-Builder/5.0"
SUPPORTED = ("vless", "vmess", "trojan", "ss", "hy2", "hysteria2", "tuic")
URI_RE = re.compile(r"(?im)^\s*((?:vless|vmess|trojan|ss|hy2|hysteria2|tuic)://\S+)\s*$")

COUNTRIES = {
    "AD":"AND","AE":"UAE","AL":"ALB","AM":"ARM","AR":"ARG","AT":"AUT","AU":"AUS","BA":"BIH",
    "BE":"BEL","BG":"BGR","BR":"BRA","BY":"BLR","CA":"CAN","CH":"CHE","CL":"CHL","CN":"CHN",
    "CY":"CYP","CZ":"CZE","DE":"GER","DK":"DNK","EE":"EST","EG":"EGY","ES":"ESP","FI":"FIN",
    "FR":"FRA","GB":"GBR","GE":"GEO","GR":"GRC","HK":"HKG","HR":"HRV","HU":"HUN","ID":"IDN",
    "IE":"IRL","IL":"ISR","IN":"IND","IS":"ISL","IT":"ITA","JP":"JPN","KE":"KEN","KH":"KHM",
    "KR":"KOR","KZ":"KAZ","LT":"LTU","LU":"LUX","LV":"LVA","MA":"MAR","MD":"MDA","ME":"MNE",
    "MK":"MKD","MT":"MLT","MX":"MEX","MY":"MYS","NG":"NGA","NL":"NLD","NO":"NOR","NZ":"NZL",
    "PE":"PER","PH":"PHL","PK":"PAK","PL":"POL","PT":"PRT","RO":"ROU","RS":"SRB","RU":"RUS",
    "SA":"SAU","SE":"SWE","SG":"SGP","SI":"SVN","SK":"SVK","TH":"THA","TR":"TUR","TW":"TWN",
    "UA":"UKR","US":"USA","UZ":"UZB","VN":"VNM","ZA":"ZAF"
}


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Cache-Control": "no-cache"})
    with urllib.request.urlopen(req, timeout=60) as response:
        return response.read().decode("utf-8", "replace")


def read_sources():
    pools = {"ordinary_auto": [], "ordinary": [], "special": []}
    for raw in (ROOT / "sources.txt").read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "|" not in line:
            raise SystemExit(f"Invalid sources.txt row: {line}")
        group, url = (part.strip() for part in line.split("|", 1))
        if group not in pools or not url.startswith("https://"):
            raise SystemExit(f"Invalid source row: {line}")
        pools[group].append(url)
    if not all(pools.values()):
        raise SystemExit("sources.txt needs ordinary_auto, ordinary and special sources.")
    return pools


def decode_payload(text):
    text = html.unescape(text).strip()
    if "://" not in text:
        compact = re.sub(r"\s+", "", text)
        try:
            decoded = base64.urlsafe_b64decode(compact + "=" * ((4 - len(compact) % 4) % 4)).decode("utf-8", "ignore")
            if "://" in decoded:
                return decoded
        except Exception:
            pass
    return text


def extract(text):
    text = decode_payload(text)
    return [line.strip().rstrip("),;") for line in text.splitlines()
            if re.match(r"(?i)^(?:vless|vmess|trojan|ss|hy2|hysteria2|tuic)://", line.strip())]


def vmess_data(uri):
    raw = uri[8:].split("#", 1)[0]
    raw += "=" * ((4 - len(raw) % 4) % 4)
    return json.loads(base64.urlsafe_b64decode(raw).decode("utf-8"))


def endpoint(uri):
    try:
        if uri.lower().startswith("vmess://"):
            d = vmess_data(uri)
            return ((str(d.get("add") or "")).lower(), int(d.get("port") or 0))
        p = urllib.parse.urlsplit(uri)
        return ((p.hostname or "").lower(), p.port or 0)
    except Exception:
        return uri.split("#", 1)[0]


def identity(uri):
    try:
        if uri.lower().startswith("vmess://"):
            d = vmess_data(uri)
            keys = ("add", "port", "id", "aid", "net", "tls", "sni", "host", "path", "type")
            return ("vmess",) + tuple(str(d.get(k, "")).lower() for k in keys)
        p = urllib.parse.urlsplit(uri)
        return (p.scheme.lower(), (p.hostname or "").lower(), p.port, p.username or "", p.password or "",
                tuple(sorted(urllib.parse.parse_qsl(p.query, keep_blank_values=True))))
    except Exception:
        return uri.split("#", 1)[0]


def remark(uri):
    if uri.lower().startswith("vmess://"):
        try:
            d = vmess_data(uri)
            return str(d.get("ps") or d.get("name") or "")
        except Exception:
            return ""
    return urllib.parse.unquote(urllib.parse.urlsplit(uri).fragment)


def flag_to_code(flag):
    if len(flag) != 2:
        return None
    code = "".join(chr(ord(c) - 0x1F1E6 + ord("A")) for c in flag)
    return code if code in COUNTRIES else None


def country_code(uri):
    name = remark(uri)
    for flag in re.findall(r"[\U0001F1E6-\U0001F1FF]{2}", name):
        code = flag_to_code(flag)
        if code:
            return code
    for token in re.findall(r"(?<![A-Z])([A-Z]{2})(?![A-Z])", name.upper()):
        if token in COUNTRIES:
            return token
    return None


def country_flag(code):
    if code not in COUNTRIES:
        return None
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in code)


def rename(uri, label):
    if uri.lower().startswith("vmess://"):
        d = vmess_data(uri)
        d["ps"] = label
        d["name"] = label
        payload = base64.b64encode(json.dumps(d, ensure_ascii=False, separators=(",", ":")).encode()).decode()
        return "vmess://" + payload
    return uri.split("#", 1)[0] + "#" + urllib.parse.quote(label, safe="")


def source_test_age(text):
    match = re.search(r"(?im)^#\s*tested:\s*(.+?)\s*$", text)
    if not match:
        raise ValueError("missing tested timestamp")
    tested = dt.datetime.strptime(match.group(1).strip(), "%Y-%m-%d %H:%M UTC").replace(tzinfo=dt.timezone.utc)
    age = dt.datetime.now(dt.timezone.utc) - tested
    if age < dt.timedelta(minutes=-5) or age > dt.timedelta(hours=24):
        raise ValueError(f"source test data is stale ({age})")
    return tested


def github_file_age(url):
    # The independent metrics repository refreshes its tested dataset on a short schedule.
    match = re.match(r"https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/([^/]+)/(.+)", url)
    if not match:
        raise ValueError("cannot identify GitHub source for freshness check")
    owner, repo, branch, path = match.groups()
    api = f"https://api.github.com/repos/{owner}/{repo}/commits?path={urllib.parse.quote(path)}&per_page=1"
    payload = json.loads(fetch(api))
    if not payload:
        raise ValueError("no source commit found")
    stamp = payload[0]["commit"]["committer"]["date"]
    updated = dt.datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    age = dt.datetime.now(dt.timezone.utc) - updated
    if age < dt.timedelta(minutes=-5) or age > dt.timedelta(hours=24):
        raise ValueError(f"metrics source is stale ({age})")
    return updated


def load_text_pool(urls, group):
    pool, seen = [], set()
    for url in urls:
        text = fetch(url)
        tested = source_test_age(text)
        entries = extract(text)
        added = 0
        for uri in entries:
            if uri.split("://", 1)[0].lower() not in SUPPORTED or uri.lower().startswith("vmess://"):
                continue
            code = country_code(uri)
            if not code:
                continue
            key = endpoint(uri)
            if key in seen:
                continue
            seen.add(key)
            pool.append((uri, code, None))
            added += 1
        print(f"{group}: {url.rsplit('/', 1)[-1]} tested={tested:%Y-%m-%d %H:%M UTC}, parsed={len(entries)}, usable={added}")
    return pool


def load_special_pool(urls):
    pool, seen = [], set()
    for url in urls:
        tested = github_file_age(url)
        data = json.loads(fetch(url))
        added = 0
        for item in sorted(data, key=lambda x: float(x.get("latency_ms", 999999))):
            uri = str(item.get("config") or "").strip()
            code = str(item.get("country_code") or "").upper()
            if not uri or code not in COUNTRIES or uri.split("://", 1)[0].lower() not in SUPPORTED or uri.lower().startswith("vmess://"):
                continue
            if "fuck" in uri.lower() or "porn" in uri.lower() or "xxx" in uri.lower():
                continue
            if float(item.get("latency_ms", 999999)) > 1800:
                continue
            key = endpoint(uri)
            if key in seen:
                continue
            seen.add(key)
            pool.append((uri, code, float(item.get("latency_ms", 999999))))
            added += 1
        print(f"special: {url.rsplit('/', 1)[-1]} updated={tested:%Y-%m-%d %H:%M UTC}, tested records={len(data)}, usable={added}")
    if not pool:
        raise SystemExit("special: no fresh protocol-tested entries.")
    return pool


def choose(pool, amount, used):
    selected, selected_keys, countries = [], set(), set()
    for uri, code, latency in pool:
        key = identity(uri)
        if endpoint(uri) in used or endpoint(uri) in selected_keys or code in countries:
            continue
        selected.append((uri, code, latency))
        selected_keys.add(endpoint(uri))
        countries.add(code)
        if len(selected) == amount:
            return selected
    for uri, code, latency in pool:
        key = identity(uri)
        if endpoint(uri) in used or endpoint(uri) in selected_keys:
            continue
        selected.append((uri, code, latency))
        selected_keys.add(endpoint(uri))
        if len(selected) == amount:
            return selected
    return selected


def main():
    DIST.mkdir(exist_ok=True)
    sources = read_sources()
    auto_pool = load_text_pool(sources["ordinary_auto"], "ordinary-auto")
    ordinary_pool = load_text_pool(sources["ordinary"], "ordinary")
    special_pool = load_special_pool(sources["special"])

    used = set()
    auto_best = choose(auto_pool, 1, used)
    if len(auto_best) != 1:
        raise SystemExit("No fresh verified AUTO-BEST node; refusing to publish.")
    used.add(endpoint(auto_best[0][0]))

    auto_special = choose(special_pool, 1, used)
    if len(auto_special) != 1:
        raise SystemExit("No fresh protocol-tested AUTO-BYPASS node; refusing to publish.")
    used.add(endpoint(auto_special[0][0]))

    ordinary = choose(ordinary_pool, ORDINARY_COUNT, used)
    if len(ordinary) != ORDINARY_COUNT:
        raise SystemExit(f"Only {len(ordinary)} unique ordinary nodes; need {ORDINARY_COUNT}. No publish.")
    used.update(endpoint(uri) for uri, _, _ in ordinary)

    special = choose(special_pool, SPECIAL_COUNT, used)
    if len(special) != SPECIAL_COUNT:
        raise SystemExit(f"Only {len(special)} unique special nodes; need {SPECIAL_COUNT}. No publish.")

    output = [
        "#profile-title: VETMA VPN",
        "#profile-update-interval: 1",
        "#profile-web-page-url: https://t.me/vetmavpn",
        "#support-url: https://t.me/amvkm",
        rename(auto_best[0][0], "AUTO-BEST"),
        rename(auto_special[0][0], "AUTO-BYPASS"),
    ]
    output.extend(rename(uri, f"{country_flag(code)}{COUNTRIES[code]} | 🚀") for uri, code, _ in ordinary)
    output.extend(rename(uri, f"{country_flag(code)}{COUNTRIES[code]} | 🏳") for uri, code, _ in special)

    entries = [line for line in output if not line.startswith("#")]
    keys = [identity(line) for line in entries]
    if len(entries) != 22 or len(set(keys)) != 22 or len({endpoint(x) for x in entries}) != 22:
        raise SystemExit("Validation failed: expected exactly 22 unique configs and endpoints.")
    def display_name(uri):
        if uri.lower().startswith("vmess://"):
            return str(vmess_data(uri).get("ps") or "")
        return urllib.parse.unquote(urllib.parse.urlsplit(uri).fragment)
    names = [display_name(line) for line in entries]
    if names[0] != "AUTO-BEST" or names[1] != "AUTO-BYPASS":
        raise SystemExit("AUTO order/name validation failed.")
    if any(not x.endswith(" | 🚀") for x in names[2:12]):
        raise SystemExit("Ordinary category naming validation failed.")
    if any(not x.endswith(" | 🏳") for x in names[12:22]):
        raise SystemExit("Special category naming validation failed.")
    (DIST / "subscription.txt").write_text("\n".join(output) + "\n", encoding="utf-8")
    (DIST / "subscription-count.txt").write_text("22\n", encoding="utf-8")
    print("ORDER: AUTO-BEST, AUTO-BYPASS, 10 ordinary, 10 special")
    print("Ordinary countries:", ", ".join(code for _, code, _ in ordinary))
    print("Special countries:", ", ".join(code for _, code, _ in special))
    print("Published exactly 22 unique nodes from fresh upstream test datasets.")


if __name__ == "__main__":
    main()
