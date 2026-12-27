#!/usr/bin/env python3
"""
V2Ray/Xray Config Checker

Takes a subscription URL, base64 subscription, or single config link (vmess://, vless://, trojan://),
runs Xray with each node, and tests if it works with your current internet.

Requires: Xray installed and on PATH (https://github.com/XTLS/Xray-core/releases)
"""

import base64
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from queue import Queue as QueuePort
from urllib.parse import parse_qs, quote, unquote, urlparse, urlunparse
from urllib.request import Request, urlopen
from urllib.error import URLError

# Test timeout per node (seconds)
TEST_TIMEOUT = 5
# URL to fetch through proxy to verify connectivity
TEST_URL = "https://www.google.com/generate_204"
# SOCKS proxy port range for tests (we pick one per run)
SOCKS_PORT_MIN = 20000
SOCKS_PORT_MAX = 40000
# Save clean configs to disk every N nodes (so large subs don't lose progress)
BATCH_SAVE_EVERY = 10
# How many nodes to test in parallel (1 = sequential)
CONCURRENT_DEFAULT = 4
# Port pool size for parallel tests (must be >= CONCURRENT_DEFAULT)
PORT_POOL_SIZE = 64


def find_xray() -> str | None:
    """Return path to xray executable, or None if not found."""
    name = "xray.exe" if sys.platform == "win32" else "xray"
    # When packaged as .exe (PyInstaller), bundled xray is in sys._MEIPASS
    if getattr(sys, "frozen", False) and getattr(sys, "_MEIPASS", None):
        bundled = Path(sys._MEIPASS) / name
        if bundled.exists():
            return str(bundled)
    path = shutil.which(name)
    if path:
        return path
    # Script dir first (e.g. xray.exe next to v2ray_checker.py), then cwd, then common locations
    script_dir = Path(__file__).resolve().parent
    for base in [script_dir, Path("."), Path.home() / "xray", Path("/usr/local/bin")]:
        exe = base / name
        if exe.exists():
            return str(exe)
    return None


def parse_json_subscription(source: str) -> list[tuple[str, dict]] | None:
    """
    If source is a JSON array of Xray configs, return [(remark, full_config), ...].
    Otherwise return None.
    """
    source = source.strip()
    if not source or (not source.startswith("[") and not source.startswith("{")):
        return None
    try:
        data = json.loads(source)
    except json.JSONDecodeError:
        return None
    if isinstance(data, list):
        out: list[tuple[str, dict]] = []
        for i, item in enumerate(data):
            if not isinstance(item, dict):
                continue
            ob = get_proxy_outbound_from_config(item)
            if ob is None:
                continue
            remark = (item.get("remarks") or item.get("remark") or f"Node-{i + 1}")
            if not isinstance(remark, str):
                remark = str(remark)
            out.append((remark[:80], item))
        return out if out else None
    if isinstance(data, dict):
        ob = get_proxy_outbound_from_config(data)
        if ob is not None:
            remark = (data.get("remarks") or data.get("remark") or "Node-1")
            if not isinstance(remark, str):
                remark = str(remark)
            return [(remark[:80], data)]
    return None


def get_proxy_outbound_from_config(config: dict) -> dict | None:
    """Extract the proxy outbound (vless/vmess/trojan) from a full Xray config."""
    outbounds = config.get("outbounds") or []
    for ob in outbounds:
        if not isinstance(ob, dict):
            continue
        if ob.get("protocol") in ("vless", "vmess", "trojan"):
            return ob
    return None


def get_outbound_server_port(outbound: dict) -> tuple[str, int] | None:
    """
    Return (address, port) for the outbound for deduplication.
    address is normalized to lowercase (hostname); port is int.
    """
    if not isinstance(outbound, dict):
        return None
    settings = outbound.get("settings") or {}
    # vless / vmess
    vnext = settings.get("vnext") or []
    if vnext:
        v = vnext[0] if isinstance(vnext[0], dict) else None
        if v:
            addr = (v.get("address") or "").strip()
            port = int(v.get("port", 443))
            if addr:
                return (addr.lower(), port)
    # trojan
    servers = settings.get("servers") or []
    if servers:
        s = servers[0] if isinstance(servers[0], dict) else None
        if s:
            addr = (s.get("address") or "").strip()
            port = int(s.get("port", 443))
            if addr:
                return (addr.lower(), port)
    return None


def _outbound_to_link(outbound: dict, remark: str) -> str | None:
    """Convert Xray outbound dict to share link (vless://, vmess://, trojan://)."""
    protocol = (outbound.get("protocol") or "").strip().lower()
    stream = outbound.get("streamSettings") or {}
    net = (stream.get("network") or "tcp").strip().lower()
    sec = (stream.get("security") or "none").strip().lower()
    tls = stream.get("tlsSettings") or {}
    real = stream.get("realitySettings") or {}
    ws = stream.get("wsSettings") or {}
    grpc = stream.get("grpcSettings") or {}
    http_s = stream.get("httpSettings") or {}
    sni = (tls.get("serverName") or real.get("serverName") or "").strip()
    fp = (tls.get("fingerprint") or real.get("fingerprint") or "chrome").strip()
    alpn_list = tls.get("alpn") or []
    alpn = ",".join(alpn_list) if isinstance(alpn_list, list) else ""
    path = (ws.get("path") or http_s.get("path") or "/").strip()
    host = ""
    if ws.get("headers") and isinstance(ws["headers"], dict):
        host = (ws["headers"].get("Host") or "").strip()
    if not host and isinstance(http_s.get("host"), list) and http_s["host"]:
        host = (http_s["host"][0] or "").strip()
    if not host:
        host = sni
    grpc_svc = (grpc.get("serviceName") or "").strip()
    pbk = (real.get("publicKey") or "").strip()
    short_id = (real.get("shortId") or "").strip()
    spx = (real.get("spiderX") or "").strip()
    remark = (remark or "").strip()[:50]
    safe_remark = quote(remark, safe="")

    if protocol == "vless":
        vnext = (outbound.get("settings") or {}).get("vnext") or []
        if not vnext:
            return None
        v = vnext[0]
        address = (v.get("address") or "").strip()
        port = int(v.get("port", 443))
        users = v.get("users") or []
        if not users:
            return None
        u = users[0]
        uid = (u.get("id") or "").strip()
        flow = (u.get("flow") or "").strip()
        params = ["encryption=none"]
        if sec and sec != "none":
            params.append(f"security={sec}")
        if sni:
            params.append(f"sni={quote(sni, safe='')}")
        if net and net != "tcp":
            params.append(f"type={net}")
        if path and path != "/":
            params.append(f"path={quote(path, safe='')}")
        if host:
            params.append(f"host={quote(host, safe='')}")
        if fp:
            params.append(f"fp={fp}")
        if alpn:
            params.append(f"alpn={quote(alpn, safe='')}")
        if flow:
            params.append(f"flow={flow}")
        if sec == "reality" and pbk:
            params.append(f"pbk={quote(pbk, safe='')}")
        if sec == "reality" and short_id:
            params.append(f"sid={quote(short_id, safe='')}")
        if sec == "reality" and spx:
            params.append(f"spx={quote(spx, safe='')}")
        if grpc_svc and net == "grpc":
            params.append(f"serviceName={quote(grpc_svc, safe='')}")
        q = "&".join(params)
        return f"vless://{uid}@{address}:{port}?{q}#{safe_remark}"

    if protocol == "trojan":
        servers = (outbound.get("settings") or {}).get("servers") or []
        if not servers:
            return None
        s = servers[0]
        address = (s.get("address") or "").strip()
        port = int(s.get("port", 443))
        password = (s.get("password") or "").strip()
        flow = (s.get("flow") or "").strip()
        params = []
        if sec and sec != "none":
            params.append(f"security={sec}")
        if sni:
            params.append(f"sni={quote(sni, safe='')}")
        if net and net != "tcp":
            params.append(f"type={net}")
        if path and path != "/":
            params.append(f"path={quote(path, safe='')}")
        if host:
            params.append(f"host={quote(host, safe='')}")
        if fp:
            params.append(f"fp={fp}")
        if alpn:
            params.append(f"alpn={quote(alpn, safe='')}")
        if flow:
            params.append(f"flow={flow}")
        if sec == "reality" and pbk:
            params.append(f"pbk={quote(pbk, safe='')}")
        if sec == "reality" and short_id:
            params.append(f"sid={quote(short_id, safe='')}")
        if grpc_svc and net == "grpc":
            params.append(f"serviceName={quote(grpc_svc, safe='')}")
        q = "&".join(params) if params else ""
        return f"trojan://{quote(password, safe='')}@{address}:{port}?{q}#{safe_remark}" if q else f"trojan://{quote(password, safe='')}@{address}:{port}#{safe_remark}"

    if protocol == "vmess":
        vnext = (outbound.get("settings") or {}).get("vnext") or []
        if not vnext:
            return None
        v = vnext[0]
        address = (v.get("address") or "").strip()
        port = int(v.get("port", 443))
        users = v.get("users") or []
        if not users:
            return None
        u = users[0]
        uid = (u.get("id") or "").strip()
        security = (u.get("security") or "auto").strip()
        alter_id = int(u.get("alterId", 0))
        obj = {
            "v": "2",
            "ps": remark,
            "add": address,
            "port": port,
            "id": uid,
            "aid": str(alter_id),
            "scy": security,
            "net": net,
            "type": "none" if net != "http" else "http",
            "host": host or sni,
            "path": path or "/",
            "tls": "tls" if sec in ("tls", "reality") else "",
            "sni": sni,
            "alpn": alpn or "h2,http/1.1",
            "fp": fp or "chrome",
        }
        if sec == "reality":
            if pbk:
                obj["pbk"] = pbk
            if short_id:
                obj["sid"] = short_id
        raw = json.dumps(obj, ensure_ascii=False)
        return "vmess://" + base64.standard_b64encode(raw.encode("utf-8")).decode("ascii")

    return None


def build_test_config_from_json(full_config: dict, socks_port: int) -> dict:
    """Build minimal Xray config for testing: SOCKS inbound + proxy outbound + direct."""
    proxy_out = get_proxy_outbound_from_config(full_config)
    if not proxy_out:
        raise ValueError("No proxy outbound in config")
    return {
        "log": {"loglevel": "error"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": False},
            }
        ],
        "outbounds": [
            proxy_out,
            {"protocol": "freedom", "tag": "direct"},
        ],
    }


def decode_subscription(source: str) -> list[str]:
    """
    Get list of proxy links from:
    - HTTPS URL (fetch and base64 decode)
    - Raw base64 string (decode and split by newlines)
    - Single link (vmess://, vless://, trojan://)
    """
    source = source.strip()
    links: list[str] = []

    # Single link
    if source.startswith(("vmess://", "vless://", "trojan://", "ss://")):
        links.append(source)
        return links

    # URL: fetch content
    if source.startswith(("http://", "https://")):
        try:
            req = Request(source, headers={"User-Agent": "v2ray-checker/1.0"})
            with urlopen(req, timeout=20) as r:
                raw = r.read()
            body = raw.decode("utf-8", errors="replace")
        except URLError as e:
            print(f"  [ERROR] Could not fetch subscription URL: {e}")
            return []
        # Try plain-text first (one link per line, # comments allowed)
        for line in body.replace("\r", "\n").split("\n"):
            line = line.strip()
            if line and line.startswith(("vmess://", "vless://", "trojan://", "ss://")):
                links.append(line)
        if links:
            return links
        # Then try base64
        try:
            body = base64.standard_b64decode(raw).decode("utf-8", errors="replace")
        except Exception as e:
            print(f"  [ERROR] Invalid base64 from subscription: {e}")
            return []
    else:
        # Plain-text (one link per line) or raw base64
        for line in source.replace("\r", "\n").split("\n"):
            line = line.strip()
            if line and line.startswith(("vmess://", "vless://", "trojan://", "ss://")):
                links.append(line)
        if links:
            return links
        try:
            body = base64.standard_b64decode(source).decode("utf-8", errors="replace")
        except Exception as e:
            print(f"  [ERROR] Invalid base64: {e}")
            return []

    for line in body.replace("\r", "\n").split("\n"):
        line = line.strip()
        if line and line.startswith(("vmess://", "vless://", "trojan://", "ss://")):
            links.append(line)
    return links


def parse_vmess(link: str) -> dict | None:
    """Parse vmess:// link (base64 JSON) into Xray outbound dict."""
    if not link.startswith("vmess://"):
        return None
    try:
        raw = base64.standard_b64decode(link[8:]).decode("utf-8")
        o = json.loads(raw)
    except Exception:
        return None
    address = o.get("add") or o.get("address") or ""
    port = int(o.get("port", 443))
    uid = o.get("id") or o.get("uuid") or ""
    if not address or not uid:
        return None
    security = (o.get("scy") or o.get("security") or "auto").strip() or "auto"
    net = (o.get("net") or o.get("network") or "tcp").strip().lower()
    tls = (o.get("tls") or "0").strip().lower() in ("1", "true", "tls", "yes")
    sni = (o.get("sni") or o.get("host") or address).strip()
    alpn = (o.get("alpn") or "h2,http/1.1").strip()
    fp = (o.get("fp") or "chrome").strip()
    path = (o.get("path") or "/").strip()
    host = (o.get("host") or sni).strip()
    typ = (o.get("type") or "none").strip()

    outbound = {
        "protocol": "vmess",
        "tag": "proxy",
        "settings": {
            "vnext": [
                {
                    "address": address,
                    "port": port,
                    "users": [
                        {
                            "id": uid,
                            "security": security,
                            "alterId": int(o.get("aid", 0)),
                        }
                    ],
                }
            ]
        },
        "streamSettings": _stream_settings(net=net, tls=tls, sni=sni, alpn=alpn, fp=fp, path=path, host=host, typ=typ),
    }
    return outbound


def parse_vless(link: str) -> dict | None:
    """Parse vless:// link into Xray outbound dict."""
    if not link.startswith("vless://"):
        return None
    try:
        parsed = urlparse(link)
        # vless://uuid@host:port?params#remark
        netloc = parsed.netloc
        if "@" not in netloc:
            return None
        userinfo, host_port = netloc.rsplit("@", 1)
        uuid = userinfo
        if ":" in host_port:
            host, port_s = host_port.rsplit(":", 1)
            port = int(port_s)
        else:
            host = host_port
            port = 443
        q = parse_qs(parsed.query)
        def get(name: str, default: str = "") -> str:
            return (q.get(name) or [default])[0].strip()

        security = get("security", "none")
        sni = get("sni") or get("host") or host
        alpn = get("alpn", "h2,http/1.1")
        fp = get("fp", "chrome")
        flow = get("flow", "")
        net = get("type", "tcp").lower()
        path = get("path", "/")
        host_h = get("host") or sni
        service_name = get("serviceName", "")
        pbk = get("pbk") or get("publicKey", "")
        sid = get("sid") or get("shortId", "")
        spx = get("spx") or get("spiderX", "")
    except Exception:
        return None

    user = {"id": uuid, "encryption": "none"}
    if flow:
        user["flow"] = flow

    outbound = {
        "protocol": "vless",
        "tag": "proxy",
        "settings": {
            "vnext": [
                {
                    "address": host,
                    "port": port,
                    "users": [user],
                }
            ]
        },
        "streamSettings": _stream_settings(net=net, tls=security in ("tls", "reality"), sni=sni, alpn=alpn, fp=fp, path=path, host=host_h, grpc_service=service_name, security=security, reality_pbk=pbk, reality_sid=sid, reality_spx=spx),
    }
    return outbound


def parse_trojan(link: str) -> dict | None:
    """Parse trojan:// link into Xray outbound dict."""
    if not link.startswith("trojan://"):
        return None
    try:
        parsed = urlparse(link)
        netloc = parsed.netloc
        if "@" not in netloc:
            return None
        password, host_port = netloc.rsplit("@", 1)
        password = password.strip()
        if ":" in host_port:
            host, port_s = host_port.rsplit(":", 1)
            port = int(port_s)
        else:
            host = host_port
            port = 443
        q = parse_qs(parsed.query)
        def get(name: str, default: str = "") -> str:
            return (q.get(name) or [default])[0].strip()

        security = get("security", "tls")
        sni = get("sni") or get("host") or host
        alpn = get("alpn", "h2,http/1.1")
        fp = get("fp", "chrome")
        flow = get("flow", "")
        net = get("type", "tcp").lower()
        path = get("path", "/")
        host_h = get("host") or sni
        service_name = get("serviceName", "")
        pbk = get("pbk") or get("publicKey", "")
        sid = get("sid") or get("shortId", "")
        spx = get("spx") or get("spiderX", "")
    except Exception:
        return None

    server = {"address": host, "port": port, "password": password}
    if flow:
        server["flow"] = flow

    outbound = {
        "protocol": "trojan",
        "tag": "proxy",
        "settings": {"servers": [server]},
        "streamSettings": _stream_settings(net=net, tls=security in ("tls", "reality"), sni=sni, alpn=alpn, fp=fp, path=path, host=host_h, grpc_service=service_name, security=security, reality_pbk=pbk, reality_sid=sid, reality_spx=spx),
    }
    return outbound


def _stream_settings(
    net: str = "tcp",
    tls: bool = False,
    sni: str = "",
    alpn: str = "h2,http/1.1",
    fp: str = "chrome",
    path: str = "/",
    host: str = "",
    typ: str = "none",
    grpc_service: str = "",
    security: str = "tls",
    reality_pbk: str = "",
    reality_sid: str = "",
    reality_spx: str = "",
) -> dict:
    """Build streamSettings for Xray outbound."""
    ns = net if net in ("tcp", "ws", "grpc", "http", "h2") else "tcp"
    sec = "tls" if tls else "none"
    if security == "reality":
        sec = "reality"

    stream: dict = {
        "network": ns,
        "security": sec,
    }

    if sec == "tls":
        stream["tlsSettings"] = {
            "serverName": sni or host,
            "fingerprint": fp or "chrome",
            "alpn": [s.strip() for s in (alpn or "h2,http/1.1").split(",") if s.strip()],
        }
    elif sec == "reality":
        stream["realitySettings"] = {
            "serverName": sni or host,
            "fingerprint": fp or "chrome",
            "publicKey": reality_pbk,
            "shortId": reality_sid or "",
            **({"spiderX": reality_spx} if reality_spx else {}),
        }

    if ns == "ws":
        stream["wsSettings"] = {
            "path": path or "/",
            "headers": {"Host": host or sni} if (host or sni) else {},
        }
    elif ns == "grpc":
        stream["grpcSettings"] = {"serviceName": grpc_service or ""}
    elif ns in ("http", "h2"):
        stream["httpSettings"] = {"path": path or "/", "host": [host or sni] if (host or sni) else []}

    return stream


def parse_link(link: str) -> dict | None:
    """Parse one proxy link into Xray outbound, or None if unsupported."""
    link = link.strip()
    if link.startswith("vmess://"):
        return parse_vmess(link)
    if link.startswith("vless://"):
        return parse_vless(link)
    if link.startswith("trojan://"):
        return parse_trojan(link)
    # ss:// not implemented (different client)
    return None


def build_xray_config(outbound: dict, socks_port: int) -> dict:
    """Full Xray config: SOCKS inbound + proxy outbound + direct fallback."""
    return {
        "log": {"loglevel": "error"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": False},
            }
        ],
        "outbounds": [
            outbound,
            {"protocol": "freedom", "tag": "direct"},
        ],
    }


def run_xray_and_test(config_path: str, socks_port: int, timeout: int = TEST_TIMEOUT) -> tuple[bool, str, float]:
    """
    Run Xray with config and do a URL test through SOCKS.
    Returns (success, result_str, ping_ms). ping_ms is request time in ms, or -1 if no connection.
    """
    creationflags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
    xray_path = find_xray()
    cmd = [xray_path or "xray", "run", "-config", config_path]
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creationflags,
        )
    except FileNotFoundError:
        if not xray_path:
            return (False, "xray not found", -1.0)
        proc = subprocess.Popen(
            [xray_path, "run", "-config", config_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creationflags,
        )

    def fail(result_str: str) -> tuple[bool, str, float]:
        return (False, result_str, -1.0)

    try:
        time.sleep(1)  # Let Xray start
        proxy_url = f"socks5://127.0.0.1:{socks_port}"
        t0 = time.perf_counter()
        try:
            import requests
            r = requests.get(
                TEST_URL,
                proxies={"http": proxy_url, "https": proxy_url},
                timeout=timeout - 2,
            )
            ping_ms = (time.perf_counter() - t0) * 1000
            ok = r.status_code in (200, 204)
            result_str = str(r.status_code)
            return (ok, result_str, ping_ms if ok else -1.0)
        except ImportError:
            # Fallback: TCP connect only, no HTTP
            try:
                import socks
                import socket
                sock = socks.socksocket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(timeout - 2)
                sock.setproxy(socks.SOCKS5, "127.0.0.1", socks_port)
                sock.connect(("www.google.com", 443))
                ping_ms = (time.perf_counter() - t0) * 1000
                sock.close()
                return (True, "OK", ping_ms)
            except Exception:
                return fail("no connection")
        except requests.exceptions.Timeout:
            return fail("timeout")
        except requests.exceptions.ProxyError:
            return fail("proxy error")
        except requests.exceptions.ConnectionError:
            return fail("connection failed")
        except Exception as e:
            return fail(type(e).__name__)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()


def get_remark(link: str) -> str:
    """Extract remark/name from link (e.g. after # in vless/trojan)."""
    if "#" in link:
        return unquote(link.split("#", 1)[1].strip()[:50])
    if link.startswith("vmess://"):
        try:
            raw = base64.standard_b64decode(link[8:]).decode("utf-8")
            o = json.loads(raw)
            return (o.get("ps") or o.get("name") or "")[:50]
        except Exception:
            pass
    return ""


def _save_clean_configs_json(
    out_dir: Path,
    working: list[tuple[str, dict]],
    result: dict,
    out: "((str) -> None)",
    silent: bool = False,
) -> None:
    """Write clean JSON + links from working (remark, full_config) list."""
    if not working:
        return
    try:
        clean_json = out_dir / "clean_configs.json"
        clean_txt = out_dir / "clean_links.txt"
        clean_b64 = out_dir / "clean_subscription_base64.txt"
        clean_json.write_text(
            json.dumps([cfg for _, cfg in working], indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        result["clean_json_path"] = str(clean_json)
        links_from_json: list[str] = []
        for remark, full_cfg in working:
            ob = get_proxy_outbound_from_config(full_cfg)
            if ob:
                link = _outbound_to_link(ob, remark)
                if link:
                    links_from_json.append(link)
        if links_from_json:
            clean_txt.write_text("\n".join(links_from_json), encoding="utf-8")
            clean_b64.write_text(
                base64.standard_b64encode("\n".join(links_from_json).encode("utf-8")).decode("ascii"),
                encoding="utf-8",
            )
            result["clean_links_path"] = str(clean_txt)
            result["clean_b64_path"] = str(clean_b64)
        if not silent:
            out(f"\n  Clean configs saved ({len(working)} working only):")
            out(f"    - {clean_json}  (JSON, for apps that accept full config)")
            if links_from_json:
                out(f"    - {clean_txt}  (links: vless://, vmess://, trojan://)")
                out(f"    - {clean_b64}  (base64 subscription for VPN apps)")
    except OSError as e:
        if not silent:
            out(f"\n  [WARN] Could not save clean configs: {e}")


def _save_clean_configs_link(
    out_dir: Path,
    working: list[tuple[str, str]],
    result: dict,
    out: "((str) -> None)",
    silent: bool = False,
) -> None:
    """Write clean links + base64 from working (remark, link) list."""
    if not working:
        return
    try:
        links_only = [link for _, link in working]
        clean_txt = out_dir / "clean_links.txt"
        clean_b64 = out_dir / "clean_subscription_base64.txt"
        clean_txt.write_text("\n".join(links_only), encoding="utf-8")
        clean_b64.write_text(
            base64.standard_b64encode("\n".join(links_only).encode("utf-8")).decode("ascii"),
            encoding="utf-8",
        )
        result["clean_links_path"] = str(clean_txt)
        result["clean_b64_path"] = str(clean_b64)
        if not silent:
            out(f"\n  Clean configs saved ({len(working)} working only):")
            out(f"    - {clean_txt}")
            out(f"    - {clean_b64}  (paste as subscription in your client)")
    except OSError as e:
        if not silent:
            out(f"\n  [WARN] Could not save clean configs: {e}")


def _make_port_pool() -> QueuePort[int]:
    """Thread-safe pool of SOCKS ports for parallel testing."""
    q: QueuePort[int] = QueuePort()
    for i in range(PORT_POOL_SIZE):
        q.put(SOCKS_PORT_MIN + i)
    return q


def run_check(
    source: str,
    log: "None | ((str) -> None)" = None,
    cancel_check: "None | (() -> bool)" = None,
    progress_callback: "None | ((int, int) -> None)" = None,
    timeout: int = TEST_TIMEOUT,
    concurrent: int = 1,
    ping_limit: "int | None" = None,
) -> dict:
    """
    Run the checker on subscription/link. Optional log(str) callback for GUI.
    If cancel_check is set, it is called before each node; when it returns True, the run stops.
    If progress_callback is set, it is called before each node with (current_1based, total).
    timeout: seconds per node (default 5). Use 10/15/20 for slower or flaky networks.
    concurrent: number of nodes to test in parallel (1 = sequential, 3–5 recommended for speed).
    ping_limit: if set (e.g. 2000), nodes with ping > this many ms are excluded from clean results (treated as failed).
    Returns dict with: working, failed, skipped (lists), clean_links_path, clean_b64_path, error, cancelled.
    """
    def out(msg: str) -> None:
        if log:
            log(msg)
        else:
            print(msg)

    result = {
        "working": [],
        "failed": [],
        "skipped": [],
        "clean_links_path": None,
        "clean_b64_path": None,
        "clean_json_path": None,
        "error": None,
        "cancelled": False,
    }

    out("=" * 60)
    out("  V2Ray/Xray Config Checker")
    out("=" * 60)

    xray_path = find_xray()
    if not xray_path:
        result["error"] = "Xray not found. Install from https://github.com/XTLS/Xray-core/releases"
        out("\n  [ERROR] Xray not found. Install from:")
        out("    https://github.com/XTLS/Xray-core/releases")
        return result
    out(f"  Xray: {xray_path}\n")

    source = source.strip()
    if not source:
        result["error"] = "No subscription or link entered."
        return result

    # If subscription URL, fetch content first
    if source.startswith(("http://", "https://")):
        try:
            req = Request(source, headers={"User-Agent": "v2ray-checker/1.0"})
            with urlopen(req, timeout=20) as r:
                raw = r.read()
            source = raw.decode("utf-8", errors="replace")
        except URLError as e:
            result["error"] = f"Could not fetch URL: {e}"
            out(f"  [ERROR] Could not fetch subscription URL: {e}")
            return result

    # Try JSON subscription first (array of full Xray configs)
    json_configs = parse_json_subscription(source)
    if json_configs is not None:
        working = []
        failed = []
        skipped_json = []
        seen_server_port = set()
        out_dir = Path(__file__).resolve().parent
        items_json: list[tuple[int, str, dict]] = []
        for idx, (remark, full_config) in enumerate(json_configs):
            ob = get_proxy_outbound_from_config(full_config)
            if ob:
                key = get_outbound_server_port(ob)
                if key and key in seen_server_port:
                    skipped_json.append((remark, "Duplicate (same server:port)"))
                    out(f"  [SKIP] Duplicate (same server:port)  |  {remark}")
                    continue
                if key:
                    seen_server_port.add(key)
            items_json.append((idx, remark, full_config))

        total_json = len(items_json)
        concurrency_json = max(1, min(concurrent, 16))
        limit_txt = f", ping ≤ {ping_limit} ms" if ping_limit is not None else ""
        out(f"  Detected JSON subscription: {len(json_configs)} config(s). Testing {total_json} (timeout {timeout}s, parallel: {concurrency_json}{limit_txt})...\n")
        out("  URL test + ping (ping = -1 means no connection)\n")
        out(f"  (Saving clean configs every {BATCH_SAVE_EVERY} nodes if any working. Duplicates by server:port skipped.)\n")

        if concurrency_json < 2 or total_json == 0:
            for i, (idx, remark, full_config) in enumerate(items_json, 1):
                if cancel_check and cancel_check():
                    result["cancelled"] = True
                    out("  [CANCELLED] Stopped by user.")
                    break
                if progress_callback:
                    progress_callback(i, total_json)
                socks_port = random.randint(SOCKS_PORT_MIN, SOCKS_PORT_MAX)
                fd, path = tempfile.mkstemp(suffix=".json")
                try:
                    test_config = build_test_config_from_json(full_config, socks_port)
                    os.write(fd, json.dumps(test_config).encode("utf-8"))
                    os.close(fd)
                    fd = None
                    ok, result_str, ping_ms = run_xray_and_test(path, socks_port, timeout=timeout)
                    ping_val = int(ping_ms) if ping_ms >= 0 else -1
                    over_limit = ping_limit is not None and ping_ms >= 0 and ping_ms > ping_limit
                    if ok and not over_limit:
                        working.append((remark, full_config))
                        out(f"  [OK]  result: {result_str}  |  ping: {ping_val} ms  |  {remark}")
                    else:
                        fail_reason = f"ping > {ping_limit} ms" if over_limit else result_str
                        failed.append((remark, fail_reason))
                        out(f"  [FAIL]  result: {fail_reason}  |  ping: {ping_val}  |  {remark}")
                except Exception as e:
                    failed.append((remark, str(e)))
                    out(f"  [FAIL]  result: error  |  ping: -1  |  {remark} - {e}")
                finally:
                    if fd is not None:
                        try:
                            os.close(fd)
                        except OSError:
                            pass
                    try:
                        os.unlink(path)
                    except OSError:
                        pass
                if i % BATCH_SAVE_EVERY == 0 and working:
                    _save_clean_configs_json(out_dir, working, result, out, silent=True)
                    out(f"  → Saved {len(working)} working so far.")
        else:
            port_pool = _make_port_pool()

            def _test_one_json(item: tuple[int, str, dict]) -> tuple[int, str, bool, str, float, dict]:
                idx, remark, full_config = item
                port = port_pool.get()
                try:
                    fd, path = tempfile.mkstemp(suffix=".json")
                    try:
                        test_config = build_test_config_from_json(full_config, port)
                        os.write(fd, json.dumps(test_config).encode("utf-8"))
                        os.close(fd)
                        fd = None
                        ok, result_str, ping_ms = run_xray_and_test(path, port, timeout=timeout)
                        return (idx, remark, ok, result_str, ping_ms, full_config)
                    finally:
                        if fd is not None:
                            try:
                                os.close(fd)
                            except OSError:
                                pass
                        try:
                            os.unlink(path)
                        except OSError:
                            pass
                except Exception as e:
                    return (idx, remark, False, str(e), -1.0, full_config)
                finally:
                    port_pool.put(port)

            completed = 0
            with ThreadPoolExecutor(max_workers=concurrency_json) as executor:
                futures = {executor.submit(_test_one_json, item): item for item in items_json}
                try:
                    for future in as_completed(futures):
                        if cancel_check and cancel_check():
                            result["cancelled"] = True
                            out("  [CANCELLED] Stopped by user.")
                            for f in futures:
                                f.cancel()
                            break
                        try:
                            idx, remark, ok, result_str, ping_ms, full_config = future.result()
                        except Exception as e:
                            item = futures[future]
                            remark, full_config = item[1], item[2]
                            ok, result_str, ping_ms = False, str(e), -1.0
                        ping_val = int(ping_ms) if ping_ms >= 0 else -1
                        over_limit = ping_limit is not None and ping_ms >= 0 and ping_ms > ping_limit
                        if ok and not over_limit:
                            working.append((remark, full_config))
                            out(f"  [OK]  result: {result_str}  |  ping: {ping_val} ms  |  {remark}")
                        else:
                            fail_reason = f"ping > {ping_limit} ms" if over_limit else result_str
                            failed.append((remark, fail_reason))
                            out(f"  [FAIL]  result: {fail_reason}  |  ping: {ping_val}  |  {remark}")
                        completed += 1
                        if progress_callback:
                            progress_callback(completed, total_json)
                        if completed % BATCH_SAVE_EVERY == 0 and working:
                            _save_clean_configs_json(out_dir, working, result, out, silent=True)
                            out(f"  → Saved {len(working)} working so far.")
                except Exception:
                    for f in futures:
                        f.cancel()
                    raise

        out("")
        out("=" * 60)
        out(f"  Working: {len(working)}  |  Failed: {len(failed)}  |  Skipped: {len(skipped_json)}")
        if result["cancelled"]:
            out("  (Stopped by user.)")
        out("=" * 60)
        if working:
            out("\n  Working nodes:")
            for r, _ in working:
                out(f"    - {r}")
        if failed:
            out("\n  Failed nodes (ping: -1):")
            for r, _ in failed:
                out(f"    - {r}  |  ping: -1")
        if skipped_json:
            out("\n  Skipped (duplicate server:port):")
            for r, reason in skipped_json:
                out(f"    - {r}: {reason}")
        if working:
            _save_clean_configs_json(out_dir, working, result, out, silent=False)
        result["working"] = [(r, "") for r, _ in working]
        result["failed"] = failed
        result["skipped"] = skipped_json
        return result

    # Link-based subscription (URL, base64, or single link)
    links = decode_subscription(source)
    if not links:
        result["error"] = "No valid links found. Use subscription URL, base64, vmess/vless/trojan link, or JSON config array."
        out("  No valid links found in subscription.")
        return result

    # Build list of (idx, remark, outbound, link) to test; collect skipped
    working = []
    failed = []
    skipped = []
    seen_server_port: set[tuple[str, int]] = set()
    out_dir = Path(__file__).resolve().parent
    items_link: list[tuple[int, str, dict, str]] = []
    for i, link in enumerate(links):
        remark = get_remark(link) or f"Node-{i + 1}"
        outbound = parse_link(link)
        if not outbound:
            skipped.append((remark, "Unsupported link type (only vmess/vless/trojan)"))
            continue
        key = get_outbound_server_port(outbound)
        if key and key in seen_server_port:
            skipped.append((remark, "Duplicate (same server:port)"))
            out(f"  [SKIP] Duplicate (same server:port)  |  {remark}")
            continue
        if key:
            seen_server_port.add(key)
        items_link.append((i, remark, outbound, link))

    total_to_test = len(items_link)
    concurrency = max(1, min(concurrent, 16))
    limit_txt = f", ping ≤ {ping_limit} ms" if ping_limit is not None else ""
    out(f"  Found {len(links)} node(s). Testing {total_to_test} (timeout {timeout}s, parallel: {concurrency}{limit_txt})...\n")
    out("  URL test + ping (ping = -1 means no connection)\n")
    out(f"  (Saving clean configs every {BATCH_SAVE_EVERY} nodes if any working. Duplicates by server:port skipped.)\n")

    if concurrency < 2 or total_to_test == 0:
        # Sequential
        for i, (idx, remark, outbound, link) in enumerate(items_link, 1):
            if cancel_check and cancel_check():
                result["cancelled"] = True
                out("  [CANCELLED] Stopped by user.")
                break
            if progress_callback:
                progress_callback(i, total_to_test)
            socks_port = random.randint(SOCKS_PORT_MIN, SOCKS_PORT_MAX)
            config = build_xray_config(outbound, socks_port)
            fd, path = tempfile.mkstemp(suffix=".json")
            try:
                os.write(fd, json.dumps(config).encode("utf-8"))
                os.close(fd)
                fd = None
                ok, result_str, ping_ms = run_xray_and_test(path, socks_port, timeout=timeout)
                ping_val = int(ping_ms) if ping_ms >= 0 else -1
                over_limit = ping_limit is not None and ping_ms >= 0 and ping_ms > ping_limit
                if ok and not over_limit:
                    working.append((remark, link))
                    out(f"  [OK]  result: {result_str}  |  ping: {ping_val} ms  |  {remark}")
                else:
                    fail_reason = f"ping > {ping_limit} ms" if over_limit else result_str
                    failed.append((remark, fail_reason))
                    out(f"  [FAIL]  result: {fail_reason}  |  ping: {ping_val}  |  {remark}")
            except Exception as e:
                failed.append((remark, str(e)))
                out(f"  [FAIL]  result: error  |  ping: -1  |  {remark} - {e}")
            finally:
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                try:
                    os.unlink(path)
                except OSError:
                    pass
            if i % BATCH_SAVE_EVERY == 0 and working:
                _save_clean_configs_link(out_dir, working, result, out, silent=True)
                out(f"  → Saved {len(working)} working so far.")
    else:
        # Parallel: port pool + thread pool
        port_pool = _make_port_pool()

        def _test_one_link(item: tuple[int, str, dict, str]) -> tuple[int, str, bool, str, float, str]:
            idx, remark, outbound, link = item
            port = port_pool.get()
            try:
                config = build_xray_config(outbound, port)
                fd, path = tempfile.mkstemp(suffix=".json")
                try:
                    os.write(fd, json.dumps(config).encode("utf-8"))
                    os.close(fd)
                    fd = None
                    ok, result_str, ping_ms = run_xray_and_test(path, port, timeout=timeout)
                    return (idx, remark, ok, result_str, ping_ms, link)
                finally:
                    if fd is not None:
                        try:
                            os.close(fd)
                        except OSError:
                            pass
                    try:
                        os.unlink(path)
                    except OSError:
                        pass
            except Exception as e:
                return (idx, remark, False, str(e), -1.0, link)
            finally:
                port_pool.put(port)

        completed = 0
        with ThreadPoolExecutor(max_workers=concurrency) as executor:
            futures = {executor.submit(_test_one_link, item): item for item in items_link}
            try:
                for future in as_completed(futures):
                    if cancel_check and cancel_check():
                        result["cancelled"] = True
                        out("  [CANCELLED] Stopped by user.")
                        for f in futures:
                            f.cancel()
                        break
                    try:
                        idx, remark, ok, result_str, ping_ms, link = future.result()
                    except Exception as e:
                        item = futures[future]
                        remark = item[1]
                        ok, result_str, ping_ms = False, str(e), -1.0
                        link = item[3]
                    ping_val = int(ping_ms) if ping_ms >= 0 else -1
                    over_limit = ping_limit is not None and ping_ms >= 0 and ping_ms > ping_limit
                    if ok and not over_limit:
                        working.append((remark, link))
                        out(f"  [OK]  result: {result_str}  |  ping: {ping_val} ms  |  {remark}")
                    else:
                        fail_reason = f"ping > {ping_limit} ms" if over_limit else result_str
                        failed.append((remark, fail_reason))
                        out(f"  [FAIL]  result: {fail_reason}  |  ping: {ping_val}  |  {remark}")
                    completed += 1
                    if progress_callback:
                        progress_callback(completed, total_to_test)
                    if completed % BATCH_SAVE_EVERY == 0 and working:
                        _save_clean_configs_link(out_dir, working, result, out, silent=True)
                        out(f"  → Saved {len(working)} working so far.")
            except Exception:
                for f in futures:
                    f.cancel()
                raise

    out("")
    out("=" * 60)
    out(f"  Working: {len(working)}  |  Failed: {len(failed)}  |  Skipped: {len(skipped)}")
    if result["cancelled"]:
        out("  (Stopped by user.)")
    out("=" * 60)
    if working:
        out("\n  Working nodes:")
        for r, _ in working:
            out(f"    - {r}")
    if failed:
        out("\n  Failed nodes (ping: -1):")
        for r, _ in failed:
            out(f"    - {r}  |  ping: -1")
    if working:
        _save_clean_configs_link(out_dir, working, result, out, silent=False)
    if skipped:
        out("\n  Skipped (unsupported format, ping: -1):")
        for r, reason in skipped:
            out(f"    - {r}: {reason}  |  ping: -1")

    result["working"] = working
    result["failed"] = failed
    result["skipped"] = skipped
    return result


def main() -> None:
    if len(sys.argv) < 2:
        print("  Usage:")
        print("    python v2ray_checker.py <subscription_url>")
        print("    python v2ray_checker.py <base64_subscription_string>")
        print("    python v2ray_checker.py vmess://... | vless://... | trojan://...")
        print()
        sys.exit(0)
    run_check(sys.argv[1])


if __name__ == "__main__":
    main()
