#!/usr/bin/env python3
"""Direct-curl screening of pinned URnetwork providers (no sing-box chain).
Country from env SCREEN_COUNTRY (default Singapore), CC from SCREEN_CC (SG).
Verdict gates: egress IP stable x2, ip-api country match + not hosting/proxy,
IPPure residential + fraud_score<=10. Binds best qualified, leaves it created.
Tokens never printed; result JSON has no proxy URLs/tokens.
"""
import json, os, subprocess, tempfile, time
from datetime import datetime, timezone

KEY = os.environ["UR_API_KEY"]
COUNTRY = os.environ.get("SCREEN_COUNTRY", "Singapore")
CC = os.environ.get("SCREEN_CC", "SG")
MAX_TEST = int(os.environ.get("SCREEN_MAX", "30"))
BIND = os.environ.get("SCREEN_BIND", "1") == "1"
STOP_QUALIFIED = int(os.environ.get("SCREEN_STOP_QUALIFIED", "3"))
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), f"screen-direct-{CC.lower()}-results.json")
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"

def log(*a):
    print(datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), *a, flush=True)

def api(path, body=None, method="POST"):
    fd, cfg = tempfile.mkstemp(dir="/tmp"); bpath = None
    try:
        lines = [f'url = "https://api.bringyour.com{path}"', f'request = "{method}"',
                 'header = "Content-Type: application/json"',
                 f'header = "Authorization: Bearer {KEY}"', 'silent', 'max-time = 60']
        if body is not None:
            bfd, bpath = tempfile.mkstemp(dir="/tmp")
            os.write(bfd, json.dumps(body).encode()); os.close(bfd)
            os.chmod(bpath, 0o600); lines.append(f'data-binary = "@{bpath}"')
        os.write(fd, ("\n".join(lines) + "\n").encode()); os.close(fd)
        os.chmod(cfg, 0o600)
        out = subprocess.run(["curl", "-K", cfg], capture_output=True, text=True, timeout=75)
        try: return json.loads(out.stdout)
        except Exception: return {"error": f"rc={out.returncode}", "head": out.stdout[:200]}
    finally:
        for p in (cfg, bpath):
            if p:
                try: os.remove(p)
                except Exception: pass

_last_create = 0.0
def create_pinned(pid):
    global _last_create
    wait = 13 - (time.time() - _last_create)
    if wait > 0: time.sleep(wait)
    _last_create = time.time()
    return api("/network/auth-client", {"proxy_config": {"initial_device_state":
               {"location": {"connect_location_id": {"client_id": pid}}}}})

def remove(cid):
    api("/network/remove-client", {"client_id": cid}); time.sleep(2)

def curl_via(purl, url, timeout=25):
    t0 = time.time()
    out = subprocess.run(["curl", "-sS", "-m", str(timeout), "-A", UA, "-x", purl, url],
                         capture_output=True, text=True, timeout=timeout + 15)
    return out.returncode, out.stdout, round(time.time() - t0, 2)

def egress_ip(purl):
    rc, body, dt = curl_via(purl, "https://api.ipify.org?format=json")
    if rc != 0: return None, f"curl_rc_{rc}", dt
    try: return json.loads(body)["ip"], None, dt
    except Exception: return None, "parse_fail", dt

def ip_api(ip):
    out = subprocess.run(["curl", "-s", "-m", "25", "-A", UA,
        f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,regionName,city,isp,org,as,proxy,hosting,mobile,query"],
        capture_output=True, text=True, timeout=40)
    try: return json.loads(out.stdout)
    except Exception: return {"status": "fail"}

def ippure(purl):
    rc, body, _ = curl_via(purl, "https://my.ippure.com/v1/info")
    if rc != 0: return {"ok": False, "error": f"curl_rc_{rc}"}
    try:
        d = json.loads(body)
        return {"ok": True, "fraud_score": d.get("fraudScore"),
                "is_residential": d.get("isResidential"), "is_broadcast": d.get("isBroadcast")}
    except Exception:
        return {"ok": False, "error": "parse_fail", "head": body[:120]}

def enum_providers():
    locs = api("/network/find-provider-locations", {"query": COUNTRY})
    seen, out = set(), []
    for loc in (locs.get("locations") or []):
        lid = loc.get("location_id")
        if not lid: continue
        loc_seen = set()
        for _ in range(3):
            body = {"specs": [{"location_id": lid}], "count": 20, "rank_mode": "quality"}
            if loc_seen: body["exclude_client_ids"] = sorted(loc_seen)
            rr = api("/network/find-providers2", body)
            new = 0
            for p in rr.get("providers") or []:
                loc_seen.add(p["client_id"])
                if p["client_id"] not in seen:
                    seen.add(p["client_id"]); p["source"] = loc.get("name"); out.append(p); new += 1
            if not new: break
    out.sort(key=lambda p: (p.get("tier", 99), -(p.get("estimated_bytes_per_second") or 0)))
    return out

def main():
    res = {"started_at": datetime.now(timezone.utc).isoformat(), "country": COUNTRY,
           "cc": CC, "candidates": [], "bound": None}
    def save(): json.dump(res, open(OUT, "w"), indent=2, ensure_ascii=False)
    start = api("/network/proxies", None, "GET")
    log("proxies at start:", len(start.get("clients") or []))
    for c in start.get("clients") or []:
        remove(c["client_id"])
    providers = enum_providers()
    res["enum_total"] = len(providers)
    log(f"enum done: {len(providers)} unique {CC} providers")
    qualified = []
    for i, p in enumerate(providers[:MAX_TEST], 1):
        if len(qualified) >= STOP_QUALIFIED:
            log("enough qualified, stop screening"); break
        pid = p["client_id"]
        rec = {"provider_client_id": pid, "tier": p.get("tier"),
               "est_bps": p.get("estimated_bytes_per_second"), "source": p.get("source")}
        r = create_pinned(pid)
        if r.get("error") or not r.get("client_id"):
            rec["verdict"] = f"create_fail:{r.get('error')}"
            res["candidates"].append(rec); save(); log(f"[{i}] create_fail {pid[:8]}"); continue
        cid = r["client_id"]; purl = (r.get("proxy_config_result") or {}).get("https_proxy_url", "")
        try:
            ip1, err1, dt1 = egress_ip(purl)
            if not ip1:
                time.sleep(5); ip1, err1, dt1 = egress_ip(purl)
            rec["egress"] = {"ip": ip1, "error": err1, "wall_s": dt1}
            if not ip1:
                rec["verdict"] = "unstable_or_timeout"
            else:
                ip2, err2, _ = egress_ip(purl)
                rec["egress2"] = {"ip": ip2, "error": err2}
                info = ip_api(ip1); rec["ip_api"] = info
                ipd = ippure(purl); rec["ippure"] = ipd
                reasons = []
                if ip2 != ip1: reasons.append(f"ip_drift {ip1}->{ip2}")
                if info.get("countryCode") != CC: reasons.append(f"country={info.get('countryCode')}")
                if info.get("hosting"): reasons.append("hosting")
                if info.get("proxy"): reasons.append("proxy_flag")
                if not ipd.get("ok"): reasons.append("ippure_unavailable")
                else:
                    if ipd.get("is_residential") is not True: reasons.append("not_residential")
                    if (ipd.get("fraud_score") or 99) > 10: reasons.append(f"ippure_score={ipd.get('fraud_score')}")
                rec["verdict"] = "qualified" if not reasons else "reject:" + ",".join(reasons)
                if not reasons: qualified.append(rec)
            log(f"[{i}] {pid[:8]} tier={p.get('tier')} ip={rec['egress']['ip']} "
                f"isp={(rec.get('ip_api') or {}).get('isp')} verdict={rec['verdict']}")
        finally:
            remove(cid)
        res["candidates"].append(rec); save()
    res["qualified_count"] = len(qualified)
    if qualified and BIND:
        qualified.sort(key=lambda x: (x["ippure"]["fraud_score"], x.get("tier", 99)))
        best = qualified[0]
        r = create_pinned(best["provider_client_id"])
        if r.get("client_id"):
            purl = (r.get("proxy_config_result") or {}).get("https_proxy_url", "")
            ip, err, dt = egress_ip(purl)
            rc, body, sdt = curl_via(purl, "https://speed.cloudflare.com/__down?bytes=5000000", timeout=60)
            mbps = round(5 * 8 / sdt, 2) if rc == 0 and sdt else None
            res["bound"] = {"provider_client_id": best["provider_client_id"],
                            "proxy_client_id": r["client_id"], "exit_ip": ip,
                            "screened_ip": best["egress"]["ip"], "isp": best["ip_api"].get("isp"),
                            "ippure": best["ippure"], "speed_5mb_mbps": mbps,
                            "note": "proxy left created; token not in this file"}
            log("BOUND", best["provider_client_id"][:8], "exit", ip, "mbps", mbps)
        else:
            log("bind create failed", r.get("error"))
    elif qualified:
        log("qualified found; bind skipped (SCREEN_BIND=0)")
    else:
        log("no qualified candidate; nothing bound")
    end = api("/network/proxies", None, "GET")
    res["proxies_at_end"] = len(end.get("clients") or [])
    save()
    log("SCREEN DONE qualified=", len(qualified), "bound=", bool(res["bound"]))

if __name__ == "__main__":
    main()
