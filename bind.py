#!/usr/bin/env python3
"""Bind (pin) one provider and leave the proxy created. Provider id via argv[1].
Prints sanitized verification: exit IP, ip-api, IPPure, 5MB speed. No tokens."""
import json, os, subprocess, sys, tempfile, time

KEY = os.environ["UR_API_KEY"]
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"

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
        except Exception: return {"error": f"rc={out.returncode}"}
    finally:
        for p in (cfg, bpath):
            if p:
                try: os.remove(p)
                except Exception: pass

def curl_via(purl, url, timeout=25):
    t0 = time.time()
    out = subprocess.run(["curl", "-sS", "-m", str(timeout), "-A", UA, "-x", purl, url],
                         capture_output=True, text=True, timeout=timeout + 15)
    return out.returncode, out.stdout, round(time.time() - t0, 2)

pid = sys.argv[1]
start = api("/network/proxies", None, "GET")
for c in start.get("clients") or []:
    api("/network/remove-client", {"client_id": c["client_id"]}); time.sleep(2)
r = api("/network/auth-client", {"proxy_config": {"initial_device_state":
        {"location": {"connect_location_id": {"client_id": pid}}}}})
if not r.get("client_id"):
    print("BIND FAIL", json.dumps(r)[:300]); sys.exit(1)
purl = (r.get("proxy_config_result") or {}).get("https_proxy_url", "")
ips = []
for _ in range(3):
    rc, body, dt = curl_via(purl, "https://api.ipify.org?format=json")
    try: ips.append(json.loads(body)["ip"])
    except Exception: ips.append(None)
    time.sleep(2)
ip = ips[0]
info = {}
if ip:
    out = subprocess.run(["curl", "-s", "-m", "25", "-A", UA,
        f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,regionName,city,isp,org,as,proxy,hosting,mobile,query"],
        capture_output=True, text=True, timeout=40)
    try: info = json.loads(out.stdout)
    except Exception: pass
rc, body, _ = curl_via(purl, "https://my.ippure.com/v1/info")
ipp = {}
try:
    d = json.loads(body)
    ipp = {"fraud_score": d.get("fraudScore"), "is_residential": d.get("isResidential")}
except Exception:
    ipp = {"error": "parse_fail"}
rc, body, sdt = curl_via(purl, "https://speed.cloudflare.com/__down?bytes=5000000", timeout=60)
mbps = round(5 * 8 / sdt, 2) if rc == 0 and sdt else None
print("BOUND", json.dumps({"provider_client_id": pid, "proxy_client_id": r["client_id"],
      "exit_ips": ips, "ip_api": info, "ippure": ipp, "speed_5mb_mbps": mbps},
      ensure_ascii=False))
print("BIND DONE")
