#!/usr/bin/env python3
"""Build the VETMA VPN HAPP subscription: 23 BEST + 4 BYPASS nodes."""
import base64
import html
import ipaddress
import json
import re
import socket
import concurrent.futures
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
ORDINARY_NAMED = 22
BS_NAMED = 3
UA = "VETMA-VPN-Builder/3.0"

# One source per purpose. Both upstream projects publish pre-validated lists.
SOURCES = {
    # Morpheus rebuilds these bundles from measured sources and tests real TLS tunnels.
    "ordinary": [
        "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/best.txt",
    ],
    # Separate Reality/TLS/Hysteria2-oriented pool for restricted networks.
    "bs": [
        "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/iran.txt",
    ],
}

URI_RE = re.compile(
    r"(?im)^[ \t]*((?:vless|vmess|trojan|ss|hy2|hysteria2|tuic)://.*?)[ \t]*$"
)

# Short display labels. Country flags are generated from the source ISO-2 code.
DISPLAY_CODES = {
    "DE": "GER", "FR": "FRA", "US": "USA", "CA": "CAN", "NL": "NLD",
    "CH": "CHE", "GB": "GBR", "SE": "SWE", "JP": "JPN", "KR": "KOR",
    "IT": "ITA", "ES": "ESP", "PL": "POL", "FI": "FIN", "RU": "RUS",
    "UA": "UKR", "BR": "BRA", "TR": "TUR", "AT": "AUT", "BE": "BEL",
    "CZ": "CZE", "EE": "EST", "LV": "LAT", "LT": "LTU", "NO": "NOR",
    "DK": "DEN", "IE": "IRL", "PT": "POR", "RO": "ROU", "BG": "BUL",
    "AU": "AUS", "SG": "SGP", "HK": "HKG", "TW": "TWN", "IN": "IND",
    "ID": "IDN", "VN": "VIE", "AE": "UAE", "IL": "ISR", "IS": "ISL",
    "KZ": "KAZ", "GE": "GEO", "BY": "BLR", "ZA": "RSA", "GR": "GRE",
    "MY": "MYS", "NG": "NGA", "IR": "IRN", "BA": "BIH", "RS": "SRB",
    "HR": "CRO", "SI": "SVN", "SK": "SVK", "HU": "HUN", "CY": "CYP",
    "LU": "LUX", "MD": "MDA", "AM": "ARM", "AZ": "AZE", "UZ": "UZB",
    "TH": "THA", "PK": "PAK", "BD": "BGD", "NP": "NPL", "MX": "MEX",
    "AR": "ARG", "CL": "CHL", "PE": "PER", "CO": "COL", "CR": "CRI",
}


def fetch(url):
    request = urllib.request.Request(
        url, headers={"User-Agent": UA, "Cache-Control": "no-cache"}
    )
    with urllib.request.urlopen(request, timeout=45) as response:
        return response.read().decode("utf-8", "ignore")


def extract(text):
    text = html.unescape(text).strip()
    if "://" not in text:
        try:
            decoded = base64.urlsafe_b64decode(
                text + "=" * ((4 - len(text) % 4) % 4)
            ).decode("utf-8", "ignore")
            if "://" in decoded:
                text = decoded
        except Exception:
            pass
    found = []
    for match in URI_RE.finditer(text):
        uri = match.group(1).rstrip("),;")
        if uri:
            found.append(uri)
    return found


def vmess_data(uri):
    raw = uri[8:].split("#", 1)[0]
    raw += "=" * ((4 - len(raw) % 4) % 4)
    return json.loads(base64.urlsafe_b64decode(raw).decode("utf-8", "ignore"))


def identity(uri):
    """Stable connection identity; display names and query ordering do not matter."""
    try:
        if uri.lower().startswith("vmess://"):
            data = vmess_data(uri)
            return (
                "vmess", str(data.get("add", "")).lower(),
                str(data.get("port", "")), str(data.get("id", "")),
                str(data.get("aid", "")), str(data.get("net", "")),
                str(data.get("tls", "")), str(data.get("sni", "")).lower(),
                str(data.get("host", "")).lower(), str(data.get("path", "")),
            )
        parsed = urllib.parse.urlsplit(uri)
        query = tuple(sorted(urllib.parse.parse_qsl(
            parsed.query, keep_blank_values=True
        )))
        return (
            parsed.scheme.lower(), (parsed.hostname or "").lower(),
            parsed.port, parsed.username or "", parsed.password or "", query,
        )
    except Exception:
        return uri.split("#", 1)[0]


def remark(uri):
    if uri.lower().startswith("vmess://"):
        try:
            data = vmess_data(uri)
            return str(data.get("ps") or data.get("name") or "")
        except Exception:
            return ""
    try:
        return urllib.parse.unquote(urllib.parse.urlsplit(uri).fragment)
    except Exception:
        return ""


def country_code(uri):
    name = remark(uri)
    flags = re.findall(r"[\U0001F1E6-\U0001F1FF]{2}", name)
    if flags:
        code = "".join(
            chr(ord(char) - 0x1F1E6 + ord("A")) for char in flags[0]
        )
        if re.fullmatch(r"[A-Z]{2}", code):
            return code
    match = re.search(r"\b([A-Z]{2})\b", name)
    return match.group(1) if match else None


def country_flag(code):
    if not re.fullmatch(r"[A-Z]{2}", code or ""):
        return None
    return "".join(chr(0x1F1E6 + ord(char) - ord("A")) for char in code)


def rename(uri, label):
    # VMess stores its display name inside the Base64 JSON "ps" field.
    # A trailing URI fragment is ignored by some clients for VMess links.
    if uri.lower().startswith("vmess://"):
        data = vmess_data(uri)
        data["ps"] = label
        data["name"] = label
        payload = base64.b64encode(
            json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        ).decode("ascii")
        return "vmess://" + payload
    # Other supported URI schemes use the standard fragment remark.
    return uri.split("#", 1)[0] + "#" + urllib.parse.quote(label, safe="")


def collect(url):
    entries = extract(fetch(url))
    unique = []
    seen = set()
    for uri in entries:
        key = identity(uri)
        if key not in seen:
            seen.add(key)
            unique.append(uri)
    return unique


def endpoint(uri):
    """Return a TCP endpoint for supported URI formats, or None."""
    try:
        if uri.lower().startswith("vmess://"):
            data = vmess_data(uri)
            return str(data.get("add", "")), int(data.get("port", 0))
        parsed = urllib.parse.urlsplit(uri)
        if parsed.scheme.lower() in ("hy2", "hysteria2", "tuic"):
            return None  # UDP-based protocols cannot be meaningfully TCP-probed.
        if parsed.scheme.lower() in ("vless", "trojan", "ss"):
            return parsed.hostname, parsed.port
    except Exception:
        return None
    return None


def public_endpoint(host, port):
    """Reject private, loopback, link-local, reserved and non-public destinations."""
    if not host or not port or not (1 <= port <= 65535):
        return False
    host = host.strip().strip("[]").rstrip(".")
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_global
    except ValueError:
        pass
    if not host or host.lower() in ("localhost",) or host.lower().endswith(
        (".local", ".lan", ".internal", ".localhost", ".home", ".test", ".invalid")
    ):
        return False
    try:
        answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        ips = {ipaddress.ip_address(item[4][0]) for item in answers}
        return bool(ips) and all(ip.is_global for ip in ips)
    except (OSError, ValueError):
        return False


def tcp_alive(uri):
    target = endpoint(uri)
    if target is None:
        return False
    host, port = target
    if not public_endpoint(host, port):
        return False
    try:
        with socket.create_connection((host, port), timeout=2.5):
            return True
    except (OSError, ValueError):
        return False


def prepare(urls, kind):
    raw = []
    for url in urls:
        try:
            batch = collect(url)
            print(f"{kind}: source={url.rsplit('/', 1)[-1]}, fetched={len(batch)}")
            raw.extend(batch)
        except Exception as exc:
            print(f"{kind}: source failed: {url} ({exc})")

    unique = []
    seen = set()
    for uri in raw:
        key = identity(uri)
        if key not in seen:
            seen.add(key)
            unique.append(uri)

    candidates = []
    missing_country = 0
    for uri in unique:
        code = country_code(uri)
        if not code or not country_flag(code):
            missing_country += 1
            continue
        candidates.append((uri, code))

    # Probe a bounded candidate set concurrently; discard dead endpoints.
    probe_set = candidates[:250]
    with concurrent.futures.ThreadPoolExecutor(max_workers=40) as pool:
        statuses = list(pool.map(lambda item: tcp_alive(item[0]), probe_set))
    live = [item for item, ok in zip(probe_set, statuses) if ok]
    print(
        f"{kind}: unique={len(unique)}, country-labelled={len(candidates)}, "
        f"no-country={missing_country}, tcp-reachable={len(live)}/{len(probe_set)}"
    )
    return live


def choose(candidates, amount, used):
    """Prefer one node per country, then fill remaining slots without duplicates."""
    selected = []
    selected_keys = set()
    countries = set()

    for uri, code in candidates:
        key = identity(uri)
        if key in used or key in selected_keys or code in countries:
            continue
        selected.append((uri, code))
        selected_keys.add(key)
        countries.add(code)
        if len(selected) == amount:
            return selected

    for uri, code in candidates:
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
    ordinary_pool = prepare(SOURCES["ordinary"], "ordinary")
    bs_pool = prepare(SOURCES["bs"], "BS")

    # Pick one recommended AUTO candidate plus ten separate named entries.
    # The AUTO entries are static best-ranked picks from the upstream order.
    used = set()
    ordinary = choose(ordinary_pool, ORDINARY_NAMED + 1, used)
    if len(ordinary) != ORDINARY_NAMED + 1:
        raise SystemExit(
            f"Build stopped: ordinary pool has only {len(ordinary)} usable unique "
            f"configs; need {ORDINARY_NAMED + 1}. Nothing was published."
        )
    used.update(identity(uri) for uri, _ in ordinary)

    bs = choose(bs_pool, BS_NAMED + 1, used)
    if len(bs) != BS_NAMED + 1:
        raise SystemExit(
            f"Build stopped: BS pool has only {len(bs)} usable unique configs "
            f"after cross-pool deduplication; need {BS_NAMED + 1}. "
            "Nothing was published."
        )
    used.update(identity(uri) for uri, _ in bs)

    output = [
        "#profile-title: VETMA VPN",
        "#profile-update-interval: 1",
        "#profile-web-page-url: https://t.me/vetmavpn",
        "#support-url: https://t.me/amvkm",
        rename(ordinary[0][0], "AUTO-BEST"),
        *[rename(uri, f"{country_flag(code)}{DISPLAY_CODES.get(code, code)} | @amvkm")
          for uri, code in ordinary[1:]],
        rename(bs[0][0], "AUTO-BYPASS"),
    ]
    output.extend(
        rename(uri, f"{country_flag(code)}{DISPLAY_CODES.get(code, code)} | @amvkm")
        for uri, code in bs[1:]
    )

    entries = [line for line in output if not line.startswith("#")]
    keys = [identity(line) for line in entries]
    if len(entries) != 27 or len(set(keys)) != 27:
        raise SystemExit("Internal validation failed: expected exactly 27 unique entries.")

    # Validate names using each protocol's actual display-name field.
    def display_name(uri):
        if uri.lower().startswith("vmess://"):
            return str(vmess_data(uri).get("ps") or "")
        return urllib.parse.unquote(uri.rsplit("#", 1)[-1])

    all_names = [display_name(line) for line in entries]
    if all_names[0] != "AUTO-BEST" or all_names[23] != "AUTO-BYPASS":
        raise SystemExit("AUTO display-name validation failed.")
    best_names = all_names[1:23]
    bypass_names = all_names[24:27]
    if len(best_names) != 22 or any(not name.endswith("| @amvkm") for name in best_names):
        raise SystemExit("BEST group label validation failed.")
    if len(bypass_names) != 3 or any(not name.endswith("| @amvkm") for name in bypass_names):
        raise SystemExit("BYPASS group label validation failed.")

    (DIST / "subscription.txt").write_text(
        "\n".join(output) + "\n", encoding="utf-8"
    )
    (DIST / "subscription-count.txt").write_text("27\n", encoding="utf-8")

    print("ORDER: AUTO-BEST, BEST-01..22, AUTO-BYPASS, BYPASS-01..03")
    print("Ordinary countries:", ", ".join(code for _, code in ordinary))
    print("BS countries:", ", ".join(code for _, code in bs))
    print("Published exactly 27 unique proxy entries.")


if __name__ == "__main__":
    main()
