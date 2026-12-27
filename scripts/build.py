#!/usr/bin/env python3
"""Build a 27-node HAPP subscription from upstream real-traffic-verified pools."""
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
BEST_NAMED = 22
BYPASS_NAMED = 3
UA = "VETMA-VPN-Builder/4.0"
URI_RE = re.compile(r"(?im)^\s*((?:vless|vmess|trojan|ss|hy2|hysteria2|tuic)://\S+)\s*$")

# ISO-3166 alpha-2 -> short display code. EU and other non-country labels are excluded.
COUNTRIES = {
    "AD":"AND","AE":"UAE","AF":"AFG","AL":"ALB","AM":"ARM","AR":"ARG","AT":"AUT","AU":"AUS",
    "AZ":"AZE","BA":"BIH","BD":"BGD","BE":"BEL","BG":"BGR","BH":"BHR","BR":"BRA","BY":"BLR",
    "CA":"CAN","CH":"CHE","CL":"CHL","CN":"CHN","CO":"COL","CR":"CRI","CY":"CYP","CZ":"CZE",
    "DE":"GER","DK":"DNK","DO":"DOM","DZ":"DZA","EC":"ECU","EE":"EST","EG":"EGY","ES":"ESP",
    "FI":"FIN","FR":"FRA","GB":"GBR","GE":"GEO","GH":"GHA","GR":"GRC","HK":"HKG","HR":"HRV",
    "HU":"HUN","ID":"IDN","IE":"IRL","IL":"ISR","IN":"IND","IQ":"IRQ","IR":"IRN","IS":"ISL",
    "IT":"ITA","JP":"JPN","KE":"KEN","KG":"KGZ","KH":"KHM","KR":"KOR","KZ":"KAZ","LA":"LAO",
    "LB":"LBN","LI":"LIE","LK":"LKA","LT":"LTU","LU":"LUX","LV":"LVA","MA":"MAR","MD":"MDA",
    "ME":"MNE","MK":"MKD","MM":"MMR","MN":"MNG","MO":"MAC","MT":"MLT","MX":"MEX","MY":"MYS",
    "NG":"NGA","NL":"NLD","NO":"NOR","NP":"NPL","NZ":"NZL","OM":"OMN","PA":"PAN","PE":"PER",
    "PH":"PHL","PK":"PAK","PL":"POL","PT":"PRT","QA":"QAT","RO":"ROU","RS":"SRB","RU":"RUS",
    "SA":"SAU","SE":"SWE","SG":"SGP","SI":"SVN","SK":"SVK","TH":"THA","TN":"TUN","TR":"TUR",
    "TW":"TWN","UA":"UKR","US":"USA","UZ":"UZB","VN":"VNM","ZA":"ZAF"
}


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Cache-Control": "no-cache"})
    with urllib.request.urlopen(req, timeout=60) as response:
        return response.read().decode("utf-8", "replace")


def read_sources():
    pools = {"ordinary": [], "bypass": []}
    path = ROOT / "sources.txt"
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "|" not in line:
            raise SystemExit(f"Invalid sources.txt row (expected group|URL): {line}")
        group, url = (part.strip() for part in line.split("|", 1))
        if group not in pools or not url.startswith("https://"):
            raise SystemExit(f"Invalid source row: {line}")
        pools[group].append(url)
    if not all(pools.values()):
        raise SystemExit("sources.txt must contain at least one ordinary and one bypass source.")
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
    # Keep spaces in URI fragments: country labels often contain flags after a space.
    items = []
    for raw in text.splitlines():
        line = raw.strip()
        if re.match(r"(?i)^(?:vless|vmess|trojan|ss|hy2|hysteria2|tuic)://", line):
            items.append(line.rstrip("),;"))
    return items


def vmess_data(uri):
    raw = uri[8:].split("#", 1)[0]
    raw += "=" * ((4 - len(raw) % 4) % 4)
    return json.loads(base64.urlsafe_b64decode(raw).decode("utf-8"))


def identity(uri):
    try:
        if uri.lower().startswith("vmess://"):
            d = vmess_data(uri)
            keys = ("add","port","id","aid","net","tls","sni","host","path","type")
            return ("vmess",) + tuple(str(d.get(k, "")).lower() for k in keys)
        p = urllib.parse.urlsplit(uri)
        return (p.scheme.lower(), (p.hostname or "").lower(), p.port,
                p.username or "", p.password or "",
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
    flags = re.findall(r"[\U0001F1E6-\U0001F1FF]{2}", name)
    for flag in flags:
        code = flag_to_code(flag)
        if code:
            return code
    # Fallback only accepts a known ISO country code, never arbitrary labels such as EU.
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


def source_test_age(text, url):
    match = re.search(r"(?im)^#\s*tested:\s*(.+?)\s*$", text)
    if not match:
        raise ValueError("source has no tested-at timestamp")
    tested = dt.datetime.strptime(match.group(1).strip(), "%Y-%m-%d %H:%M UTC").replace(tzinfo=dt.timezone.utc)
    age = dt.datetime.now(dt.timezone.utc) - tested
    if age < dt.timedelta(minutes=-5) or age > dt.timedelta(hours=24):
        raise ValueError(f"source test data is stale ({age})")
    return tested


def load_pool(urls, group):
    pool, seen = [], set()
    for url in urls:
        text = fetch(url)
        tested = source_test_age(text, url)
        entries = extract(text)
        added = 0
        for uri in entries:
            # Prefer protocols that are consistently imported by Happ; avoid VMess in AUTO-BEST.
            if group == "ordinary" and uri.lower().startswith("vmess://"):
                continue
            key = identity(uri)
            if key in seen:
                continue
            code = country_code(uri)
            if not code:
                continue
            seen.add(key)
            pool.append((uri, code))
            added += 1
        print(f"{group}: {url.rsplit('/', 1)[-1]} tested={tested:%Y-%m-%d %H:%M UTC}, parsed={len(entries)}, usable={added}")
    if not pool:
        raise SystemExit(f"{group}: no valid, country-labelled configs in fresh verified sources.")
    return pool


def choose(pool, amount, used):
    selected, selected_keys, countries = [], set(), set()
    for uri, code in pool:
        key = identity(uri)
        if key in used or key in selected_keys or code in countries:
            continue
        selected.append((uri, code))
        selected_keys.add(key)
        countries.add(code)
        if len(selected) == amount:
            return selected
    for uri, code in pool:
        key = identity(uri)
        if key in used or key in selected_keys:
            continue
        selected.append((uri, code))
        selected_keys.add(key)
        if len(selected) == amount:
            return selected
    return selected


def main():
    DIST.mkdir(exist_ok=True)
    sources = read_sources()
    ordinary_pool = load_pool(sources["ordinary"], "ordinary")
    bypass_pool = load_pool(sources["bypass"], "bypass")

    used = set()
    ordinary = choose(ordinary_pool, BEST_NAMED + 1, used)
    if len(ordinary) != BEST_NAMED + 1:
        raise SystemExit(f"Only {len(ordinary)} ordinary verified unique nodes; need {BEST_NAMED + 1}. No publish.")
    used.update(identity(uri) for uri, _ in ordinary)

    bypass = choose(bypass_pool, BYPASS_NAMED + 1, used)
    if len(bypass) != BYPASS_NAMED + 1:
        raise SystemExit(f"Only {len(bypass)} bypass verified unique nodes after dedupe; need {BYPASS_NAMED + 1}. No publish.")

    output = [
        "#profile-title: VETMA VPN",
        "#profile-update-interval: 1",
        "#profile-web-page-url: https://t.me/vetmavpn",
        "#support-url: https://t.me/amvkm",
        rename(ordinary[0][0], "AUTO-BEST"),
    ]
    output.extend(rename(uri, f"{country_flag(code)}{COUNTRIES[code]} | @amvkm") for uri, code in ordinary[1:])
    output.append(rename(bypass[0][0], "AUTO-BYPASS"))
    output.extend(rename(uri, f"{country_flag(code)}{COUNTRIES[code]} | @amvkm") for uri, code in bypass[1:])

    entries = [line for line in output if not line.startswith("#")]
    keys = [identity(line) for line in entries]
    if len(entries) != 27 or len(set(keys)) != 27:
        raise SystemExit("Validation failed: expected exactly 27 unique entries.")
    def display_name(uri):
        if uri.lower().startswith("vmess://"):
            return str(vmess_data(uri).get("ps") or "")
        return urllib.parse.unquote(urllib.parse.urlsplit(uri).fragment)
    names = [display_name(line) for line in entries]
    if names[0] != "AUTO-BEST" or names[23] != "AUTO-BYPASS":
        raise SystemExit("AUTO order/name validation failed.")
    if any(not x.endswith("| @amvkm") for x in names[1:23] + names[24:]):
        raise SystemExit("Country label validation failed.")
    (DIST / "subscription.txt").write_text("\n".join(output) + "\n", encoding="utf-8")
    (DIST / "subscription-count.txt").write_text("27\n", encoding="utf-8")
    print("ORDER: AUTO-BEST, BEST-01..22, AUTO-BYPASS, BYPASS-01..03")
    print("Ordinary countries:", ", ".join(code for _, code in ordinary))
    print("Bypass countries:", ", ".join(code for _, code in bypass))
    print("Published exactly 27 unique configs sourced from fresh upstream real-traffic tests.")


if __name__ == "__main__":
    main()
