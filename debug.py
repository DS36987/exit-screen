#!/usr/bin/env python3
"""Diagnose URnetwork proxy data plane from this host.
Tests: best-available proxy vs pinned SG provider proxy, direct curl
through https_proxy_url (official documented method). Tokens sanitized.
"""
import base64, json, os, re, socket, subprocess, tempfile, time
from urllib.parse import urlparse

KEY = os.environ["UR_API_KEY"]

def api(path, body=None, method="POST"):
    fd, cfg = tempfile.mkstemp(dir="/tmp")
    bpath = None
    try:
        lines = [f'url = "https://api.bringyour.com{path}"', f'request = "{method}"',
                 'header = "Content-Type: application/json"',
                 f'header = "Authorization: Bearer {KEY}"', 'silent', 'max-time = 60']
        if body is not None:
            bfd, bpath = tempfile.mkstemp(dir="/tmp")
            os.write(bfd, json.dumps(body).encode()); os.close(bfd)
            os.chmod(bpath, 0o600)
            lines.append(f'data-binary = "@{bpath}"')
        os.write(fd, ("\n".join(lines) + "\n").encode()); os.close(fd)
        os.chmod(cfg, 0o600)
        out = subprocess.run(["curl", "-K", cfg], capture_output=True, text=True, timeout=75)
        try:
            return json.loads(out.stdout)
        except Exception:
            return {"error": f"rc={out.returncode}", "head": out.stdout[:200]}
    finally:
        for p in (cfg, bpath):
            if p:
                try: os.remove(p)
                except Exception: pass

def sanitize(text, token):
    # curl -v can echo the proxy URL (token in host/userinfo) and a
    # Proxy-Authorization header carrying base64(token...); redact all.
    text = re.sub(r"(?im)^([<>* ]*(?:proxy-)?authorization:).*$", r"\1 ***", text)
    if token:
        variants = {token, token.lower(), token.upper()}
        for v in list(variants):
            for raw in (v, f"{v}:", f":{v}"):
                variants.add(base64.b64encode(raw.encode()).decode())
        for v in sorted(variants, key=len, reverse=True):
            if v:
                text = text.replace(v, "***")
    return text

def test_proxy(label, create_body):
    print(f"=== {label} ===", flush=True)
    r = api("/network/auth-client", create_body)
    if r.get("error") or not r.get("client_id"):
        print("create failed:", json.dumps(r)[:400], flush=True)
        return
    cid = r["client_id"]
    pcr = r.get("proxy_config_result") or {}
    token = pcr.get("auth_token", "")
    purl = pcr.get("https_proxy_url", "")
    host = urlparse(purl).hostname or ""
    print("pcr keys:", sorted(pcr.keys()))
    print("proxy_host:", pcr.get("proxy_host"), "https_port:", pcr.get("https_proxy_port"),
          "http_port:", pcr.get("http_proxy_port"), "socks_port:", pcr.get("socks_proxy_port"))
    print("exit:", sanitize(json.dumps(pcr.get("exit"))[:300], token))
    try:
        try:
            print("dns:", socket.gethostbyname_ex(host)[2])
        except Exception as e:
            print("dns fail:", sanitize(str(e), token))
        for url in ("https://api.bringyour.com/my-ip-info",
                    "https://api.ipify.org?format=json"):
            for attempt in (1, 2):
                try:
                    out = subprocess.run(["curl", "-sv", "-m", "25", "-x", purl, url],
                                         capture_output=True, text=True, timeout=40)
                except subprocess.TimeoutExpired as e:
                    print(f"-- curl via https_proxy {url} attempt{attempt} TIMEOUT")
                    print(sanitize(((e.stderr or b"").decode(errors="ignore")
                                    if isinstance(e.stderr, bytes) else (e.stderr or ""))[-1800:], token), flush=True)
                    continue
                print(f"-- curl via https_proxy {url} attempt{attempt} rc={out.returncode}")
                print(sanitize((out.stderr + out.stdout)[-1800:], token), flush=True)
                if out.returncode == 0:
                    break
                time.sleep(5)
    finally:
        # Always release the single free-tier proxy slot, even on error.
        print("remove:", json.dumps(api("/network/remove-client", {"client_id": cid}))[:200])
        time.sleep(3)

def main():
    print("proxies at start:", json.dumps(api("/network/proxies", None, "GET"))[:300])
    test_proxy("best_available", {"proxy_config": {"initial_device_state":
               {"location": {"connect_location_id": {"best_available": True}}}}})
    locs = api("/network/find-provider-locations", {"query": "Singapore"})
    sg = [l for l in (locs.get("locations") or []) if l.get("location_id")]
    print("sg locations:", [(l.get("name"), l.get("location_type")) for l in sg])
    pid = None
    for loc in sg:
        rr = api("/network/find-providers2",
                 {"specs": [{"location_id": loc["location_id"]}], "count": 20,
                  "rank_mode": "quality"})
        provs = rr.get("providers") or []
        if provs:
            pid = provs[0]["client_id"]
            print("pinned provider:", pid[:8], "tier", provs[0].get("tier"),
                  "from", loc.get("name"))
            break
    if pid:
        test_proxy("pinned_sg", {"proxy_config": {"initial_device_state":
                   {"location": {"connect_location_id": {"client_id": pid}}}}})
    print("proxies at end:", json.dumps(api("/network/proxies", None, "GET"))[:300])
    print("DEBUG DONE")

if __name__ == "__main__":
    main()
