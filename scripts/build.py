#!/usr/bin/env python3
"""Build a 12-entry HAPP subscription from public V2Ray sources."""
import base64, concurrent.futures, json, re, socket, time, urllib.parse, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
URI_RE = re.compile(r'(?im)^\s*((?:vless|vmess|trojan|ss|hy2|hysteria2|tuic)://\S+)\s*$')
SOURCES = {
    "standard": [
        "https://raw.githubusercontent.com/miladtahanian/V2RayCFGDumper/refs/heads/main/sub.txt",
        "https://raw.githubusercontent.com/kort0881/sbornik-vless/refs/heads/main/subs/vless_001.txt",
        "https://raw.githubusercontent.com/roosterkid/openproxylist/refs/heads/main/V2RAY_RAW.txt",
        "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list.txt",
        "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
    ],
    "bs": ["https://raw.githubusercontent.com/ByeWhiteLists/ByeWhiteLists2/refs/heads/main/ByeWhiteLists2.txt"],
}
UA = "VETMA-VPN-Builder/1.0"
def fetch(url):
    try:
        req=urllib.request.Request(url,headers={"User-Agent":UA})
        with urllib.request.urlopen(req,timeout=25) as r: return r.read().decode("utf-8","ignore")
    except Exception as e:
        print("Source unavailable:",url,str(e)[:120]); return ""
def decode(text):
    text=text.strip()
    if not text: return ""
    if "://" in text: return text
    for candidate in (text, text.replace("-","+").replace("_","/")):
        try:
            raw=base64.b64decode(candidate + "="*((4-len(candidate)%4)%4)).decode("utf-8","ignore")
            if "://" in raw: return raw
        except Exception: pass
    return text
def extract(text):
    text=decode(text)
    found=[]
    for m in URI_RE.finditer(text):
        found.append(m.group(1).rstrip("),;"))
    return found
def host_port(uri):
    try:
        p=urllib.parse.urlsplit(uri)
        if p.scheme=="vmess":
            raw=uri[7:].split("#",1)[0]
            raw += "="*((4-len(raw)%4)%4)
            d=json.loads(base64.b64decode(raw))
            return d.get("add"),int(d.get("port",0))
        return p.hostname,p.port
    except Exception: return None,None
def identity(uri):
    """Stable proxy identity, including decoded VMess endpoints."""
    try:
        p=urllib.parse.urlsplit(uri)
        if p.scheme.lower()=="vmess":
            raw=uri[7:].split("#",1)[0]
            raw += "="*((4-len(raw)%4)%4)
            d=json.loads(base64.b64decode(raw))
            return ("vmess",str(d.get("add","")).lower(),str(d.get("port","")),
                    str(d.get("id","")),str(d.get("aid","")),
                    str(d.get("net","")),str(d.get("tls","")),
                    str(d.get("sni","")))
        q=urllib.parse.parse_qs(p.query)
        return (p.scheme.lower(),(p.hostname or "").lower(),p.port,
                p.username or "",p.password or "",
                (q.get("sni") or [""])[0].lower(),
                (q.get("pbk") or q.get("publickey") or [""])[0],
                (q.get("sid") or [""])[0],
                (q.get("type") or [""])[0],
                (q.get("security") or [""])[0],
                (q.get("flow") or [""])[0])
    except Exception:
        return uri.split("#",1)[0]


def latency(uri):
    host,port=host_port(uri)
    if not host or not port: return None
    try:
        start=time.monotonic()
        with socket.create_connection((host,port),timeout=2.8): pass
        return round((time.monotonic()-start)*1000)
    except Exception: return None
def resolve_ip(host):
    try:
        return socket.gethostbyname(host)
    except Exception:
        return None

def is_shared_edge(record):
    """Reject CDN anycast/front-door IPs whose geo-IP country is not the VPN exit."""
    asn = str(record.get("asn", "")).lower()
    org = str(record.get("org", "")).lower()
    isp = str(record.get("isp", "")).lower()
    return "13335" in asn or "cloudflare" in org or "cloudflare" in isp

def country_for_ip(ip):
    if not ip: return None
    try:
        req=urllib.request.Request("https://ipwho.is/"+urllib.parse.quote(ip,safe=""),headers={"User-Agent":UA})
        with urllib.request.urlopen(req,timeout=8) as r: d=json.load(r)
        conn=d.get("connection") or {}
        if d.get("success") and d.get("country") and d.get("country_code") and not is_shared_edge({
            "asn":conn.get("asn"),"org":conn.get("org"),"isp":conn.get("isp")}):
            return (d["country"],d["country_code"].upper())
    except Exception: pass
    try:
        url="http://ip-api.com/json/"+urllib.parse.quote(ip,safe="")+"?fields=status,country,countryCode,as,org,isp"
        req=urllib.request.Request(url,headers={"User-Agent":UA})
        with urllib.request.urlopen(req,timeout=8) as r: d=json.load(r)
        if d.get("status")=="success" and d.get("country") and d.get("countryCode") and not is_shared_edge({
            "asn":d.get("as"),"org":d.get("org"),"isp":d.get("isp")}):
            return (d["country"],d["countryCode"].upper())
    except Exception: pass
    return None

def country(uri):
    host,_=host_port(uri)
    if not host: return None
    ip=host if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}",host) else resolve_ip(host)
    return country_for_ip(ip)

def flag(code):
    if not re.fullmatch(r"[A-Z]{2}", code or "") or code in ("XK",):
        return None
    return chr(0x1F1E6+ord(code[0])-ord("A")) + chr(0x1F1E6+ord(code[1])-ord("A"))

def rename(uri,label):
    clean=uri.split("#",1)[0]
    return clean+"#"+urllib.parse.quote(label,safe=" ")
def main():
    DIST.mkdir(exist_ok=True)
    pools={}
    for kind,urls in SOURCES.items():
        items=[]
        for url in urls: items.extend(extract(fetch(url)))
        seen=set(); pools[kind]=[]
        for item in items:
            key=identity(item)
            if key not in seen:
                seen.add(key); pools[kind].append(item)
        print(kind,"unique proxies:",len(pools[kind]))
    # TCP reachability is only a basic filter, not a VPN authentication test.
    candidates=[]
    all_items=list(dict.fromkeys(pools["standard"]+pools["bs"]))
    with concurrent.futures.ThreadPoolExecutor(max_workers=48) as ex:
        checks=list(ex.map(latency,all_items))
    for uri,ms in zip(all_items,checks):
        if ms is not None: candidates.append((ms,uri))
    candidates.sort(key=lambda x:x[0])
    # Keep pools independent. Standard nodes must pass TCP; BS nodes are
    # geolocated even when TCP probing fails because some networks block probes.
    reachable={u:ms for ms,u in candidates}
    std_reachable=sorted((ms,u) for u in pools["standard"] if u in reachable for ms in [reachable[u]])
    bs_ranked=sorted((reachable.get(u,9999),u) for u in pools["bs"])
    geo_targets=list(dict.fromkeys([u for _,u in std_reachable[:1000]]+[u for _,u in bs_ranked[:500]]))
    print("reachable standard:",len(std_reachable),"reachable BS:",sum(1 for u in pools["bs"] if u in reachable))
    with concurrent.futures.ThreadPoolExecutor(max_workers=48) as ex:
        geo=list(ex.map(country,geo_targets))
    info={u:c for u,c in zip(geo_targets,geo) if c}
    std=[(ms,u,info[u]) for ms,u in std_reachable if u in info and flag(info[u][1])]
    bs=[(ms,u,info[u]) for ms,u in bs_ranked if u in info and flag(info[u][1])]
    std.sort(); bs.sort()
    if len(std)<5 or len(bs)<5:
        raise SystemExit(f"Not enough reachable nodes for 12 entries: standard={len(std)}, BS={len(bs)}. No incomplete subscription published.")
    # AUTO entries are fastest currently reachable nodes. Named entries must also
    # represent five distinct countries, not merely five different proxy URIs.
    def take_unique(pool, used, limit, distinct_countries=False):
        picked=[]
        countries=set()
        for ms,u,geo in pool:
            name,code=geo
            key=identity(u)
            if key in used or (distinct_countries and code in countries): continue
            used.add(key)
            countries.add(code)
            picked.append((u,name,code))
            if len(picked)==limit: break
        return picked

    used=set()
    auto_std=take_unique(std,used,1)
    auto_bs=take_unique(bs,used,1)
    if not auto_std or not auto_bs:
        raise SystemExit("Could not find two distinct reachable AUTO nodes.")
    chosen=take_unique(std,used,5,distinct_countries=True)
    chosen_bs=take_unique(bs,used,5,distinct_countries=True)
    if len(chosen)<5 or len(chosen_bs)<5:
        raise SystemExit("Need 5 additional unique nodes from 5 different countries per pool after AUTO; standard=" + str(len(chosen)) + ", BS=" + str(len(chosen_bs)) + ". No incomplete subscription published.")

    out=[rename(auto_std[0][0],"AUTO"),rename(auto_bs[0][0],"AUTO BS")]
    out.extend(rename(u,f"{flag(code)} {name}") for u,name,code in chosen)
    out.extend(rename(u,f"{flag(code)} 🏳️ {name}") for u,name,code in chosen_bs)
    print("Selected standard countries:", ", ".join(name for _,name,_ in chosen))
    print("Selected BS countries:", ", ".join(name for _,name,_ in chosen_bs))
    if len(out)!=12: raise SystemExit("Internal error: subscription must contain exactly 12 entries")
    (DIST/"subscription.txt").write_text("\n".join(out)+"\n",encoding="utf-8")
    (DIST/"subscription-count.txt").write_text("12\n",encoding="utf-8")
    print("Published exactly 12 nodes.")
if __name__=="__main__": main()
