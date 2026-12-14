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
FLAGS = {"Germany":"🇩🇪","United States":"🇺🇸","Netherlands":"🇳🇱","Finland":"🇫🇮","France":"🇫🇷","Poland":"🇵🇱","United Kingdom":"🇬🇧","Sweden":"🇸🇪","Canada":"🇨🇦","Japan":"🇯🇵","Singapore":"🇸🇬","Turkey":"🇹🇷","Russia":"🇷🇺","Switzerland":"🇨🇭","Romania":"🇷🇴","Czechia":"🇨🇿","Austria":"🇦🇹","Italy":"🇮🇹","Spain":"🇪🇸","Ukraine":"🇺🇦","Hong Kong":"🇭🇰","India":"🇮🇳","Brazil":"🇧🇷"}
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
    """Deduplicate links that point to the same proxy, even if labels/paths differ."""
    try:
        p=urllib.parse.urlsplit(uri)
        q=urllib.parse.parse_qs(p.query)
        user=p.username or ""
        # Keep distinct Reality/TLS identities, but ignore path and fragment variations.
        sni=(q.get("sni") or [""])[0]
        pbk=(q.get("pbk") or q.get("publickey") or [""])[0]
        return (p.scheme.lower(), user, (p.hostname or "").lower(), p.port, sni.lower(), pbk)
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
def country(uri):
    host,_=host_port(uri)
    if not host: return "Unknown"
    try:
        req=urllib.request.Request("https://ipwho.is/"+urllib.parse.quote(host,safe=""),headers={"User-Agent":UA})
        with urllib.request.urlopen(req,timeout=4) as r: d=json.load(r)
        if d.get("success"): return d.get("country") or "Unknown"
    except Exception: pass
    return "Unknown"
def rename(uri,label):
    clean=uri.split("#",1)[0]
    return clean+"#"+urllib.parse.quote(label,safe=" 🇺🇸🇩🇪🇳🇱🇫🇮🇫🇷🇵🇱🇬🇧🇸🇪🇨🇦🇯🇵🇸🇬🇹🇷🇷🇺🇨🇭🇷🇴🇨🇿🇦🇹🇮🇹🇪🇸🇺🇦🇭🇰🇮🇳🇧🇷🏳️")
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
    # Geolocate the fastest reachable nodes; unknowns are retained only for AUTO pools.
    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
        geo=list(ex.map(country,[u for _,u in candidates[:160]]))
    info={u:(ms,c) for (ms,u),c in zip(candidates[:160],geo)}
    std=[(ms,u,info.get(u,(ms,"Unknown"))[1]) for ms,u in candidates if u in set(pools["standard"])]
    bs=[(ms,u,info.get(u,(ms,"Unknown"))[1]) for ms,u in candidates if u in set(pools["bs"])]
    std.sort(); bs.sort()
    if len(std)<5 or len(bs)<5:
        raise SystemExit(f"Not enough reachable nodes for 12 entries: standard={len(std)}, BS={len(bs)}. No incomplete subscription published.")
    def flag(c): return FLAGS.get(c,"🌐")
    # AUTO entries are fastest currently reachable nodes in their respective source pools.
    out=[rename(std[0][1],"AUTO"),rename(bs[0][1],"AUTO BS")]
    chosen=[]
    used=set()
    for ms,u,c in std:
        if c!="Unknown" and c not in used:
            chosen.append((u,c)); used.add(c)
        if len(chosen)==5: break
    if len(chosen)<5:
        for ms,u,c in std:
            if u not in {x[0] for x in chosen}: chosen.append((u,c))
            if len(chosen)==5: break
    out.extend(rename(u,f"{flag(c)} {c}") for u,c in chosen)
    chosen_bs=[]; used=set()
    for ms,u,c in bs:
        if c!="Unknown" and c not in used:
            chosen_bs.append((u,c)); used.add(c)
        if len(chosen_bs)==5: break
    if len(chosen_bs)<5:
        for ms,u,c in bs:
            if u not in {x[0] for x in chosen_bs}: chosen_bs.append((u,c))
            if len(chosen_bs)==5: break
    out.extend(rename(u,f"{flag(c)} 🏳️ {c}") for u,c in chosen_bs)
    if len(out)!=12: raise SystemExit("Internal error: subscription must contain exactly 12 entries")
    (DIST/"subscription.txt").write_text("\n".join(out)+"\n",encoding="utf-8")
    (DIST/"subscription-count.txt").write_text("12\n",encoding="utf-8")
    print("Published exactly 12 nodes.")
if __name__=="__main__": main()
