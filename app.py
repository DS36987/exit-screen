#!/usr/bin/env python3
"""Minimal web wrapper to run the URnetwork SG screening on a free PaaS.
Endpoints (all require ?token=RUN_TOKEN except /):
  /         health check
  /run      start screening (once at a time)
  /status   running? + log tail
  /result   screening results JSON with proxy tokens stripped
Env: UR_API_KEY (required), RUN_TOKEN (required), PORT (platform-set).
"""
import hmac, json, os, re, subprocess, sys, threading, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

NOTES_BASE = "https://notes-service-production-d2761e2c.up.railway.app"

HERE = os.path.dirname(os.path.abspath(__file__))
LOG = os.path.join(HERE, "screen.log")
RESULT = os.path.join(HERE, "screen-direct-results.json")
state = {"proc": None}

def authed(qs):
    expected = os.environ.get("RUN_TOKEN", "")
    # Fail closed: an unset/empty RUN_TOKEN must never authenticate
    # (an empty ?token= would otherwise compare equal to "").
    return bool(expected) and hmac.compare_digest(
        qs.get("token", [""])[0], expected)

def start_screen(params=None):
    if state["proc"] and state["proc"].poll() is None:
        return {"ok": False, "error": "already running"}
    params = params or {}
    key = os.environ.get("UR_API_KEY", "")
    if not key:
        return {"ok": False, "error": "UR_API_KEY env missing"}
    fd = os.open(os.path.join(HERE, "creds2.json"),
                 os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)  # O_CREAT mode is ignored if the file already exists
    with os.fdopen(fd, "w") as f:
        json.dump({"api_key": key}, f)
    env = dict(os.environ, SINGBOX_BIN=os.path.join(HERE, "sing-box"))
    for k, envk in (("country", "SCREEN_COUNTRY"), ("cc", "SCREEN_CC"),
                    ("max", "SCREEN_MAX"), ("bind", "SCREEN_BIND")):
        if params.get(k):
            env[envk] = params[k][0]
    logf = open(LOG, "ab")
    state["proc"] = subprocess.Popen(
        [sys.executable, os.path.join(HERE, "screen_direct.py")],
        stdout=logf, stderr=subprocess.STDOUT, cwd=HERE, env=env)
    return {"ok": True, "started": True}

def strip_tokens(obj):
    if isinstance(obj, dict):
        return {k: strip_tokens(v) for k, v in obj.items()
                if k not in ("auth_token", "https_proxy_url", "http_proxy_url")}
    if isinstance(obj, list):
        return [strip_tokens(x) for x in obj]
    return obj

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def reply(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        u = urlparse(self.path)
        qs = parse_qs(u.query)
        if u.path == "/":
            return self.reply({"ok": True, "service": "sg-screen"})
        if u.path == "/upstream":
            # Relay upstream sync: caller proves it holds the relay's
            # SUB_TOKEN (verified against the relay's own /sub endpoint),
            # then gets the current bound proxy's host/port. Lets the
            # relay follow rebinds without a CONFIG_JSON env edit.
            token = self.headers.get("x-config-token", "")
            if not re.fullmatch(r"[A-Za-z0-9_-]{8,128}", token or ""):
                return self.reply({"ok": False, "error": "bad token"}, 403)
            try:
                req = urllib.request.Request(
                    f"{NOTES_BASE}/sub/{token}",
                    headers={"User-Agent": "exit-screen-upstream"})
                with urllib.request.urlopen(req, timeout=20) as r:
                    # Relay returns its Notes page (200) for unknown paths,
                    # so status alone does not prove the token; the real
                    # subscription body is Clash YAML. Body is not logged.
                    body = r.read().decode("utf-8", "ignore")
                    if r.status != 200 or "type: vless" not in body:
                        return self.reply({"ok": False, "error": "bad token"}, 403)
            except Exception:
                return self.reply({"ok": False, "error": "bad token"}, 403)
            key = os.environ.get("UR_API_KEY", "")
            if not key:
                return self.reply({"ok": False, "error": "UR_API_KEY env missing"}, 500)
            try:
                req = urllib.request.Request(
                    "https://api.bringyour.com/network/proxies",
                    headers={"Authorization": "Bearer " + key,
                             "User-Agent": "exit-screen-upstream"})
                with urllib.request.urlopen(req, timeout=30) as r:
                    proxies = json.load(r)
            except Exception as e:
                return self.reply({"ok": False, "error": f"ur api {type(e).__name__}"}, 502)
            clients = proxies.get("clients") or []
            if len(clients) != 1:
                return self.reply({"ok": False, "error": f"active proxies={len(clients)}"}, 404)
            pc = clients[0].get("proxy_client") or {}
            host, port = pc.get("proxy_host"), pc.get("https_proxy_port")
            auth = pc.get("auth_token") or ""
            if not host or not port or not auth:
                return self.reply({"ok": False, "error": "upstream missing"}, 502)
            # Relay dials TLS + CONNECT with no Proxy-Authorization; the
            # edge authenticates via the auth token as host subdomain.
            return self.reply({"ok": True, "ur_host": f"{auth}.{host}",
                               "ur_port": port})
        if not authed(qs):
            return self.reply({"ok": False, "error": "bad token"}, 403)
        if u.path == "/run":
            return self.reply(start_screen(qs))
        if u.path == "/bind":
            if state["proc"] and state["proc"].poll() is None:
                return self.reply({"ok": False, "error": "already running"})
            provider = qs.get("provider", [""])[0]
            if not provider:
                return self.reply({"ok": False, "error": "provider required"})
            logf = open(LOG, "ab")
            state["proc"] = subprocess.Popen(
                [sys.executable, os.path.join(HERE, "bind.py"), provider],
                stdout=logf, stderr=subprocess.STDOUT, cwd=HERE, env=dict(os.environ))
            return self.reply({"ok": True, "started": "bind"})
        if u.path == "/relaytest":
            if state["proc"] and state["proc"].poll() is None:
                return self.reply({"ok": False, "error": "already running"})
            env = dict(os.environ, SINGBOX_BIN=os.path.join(HERE, "sing-box"),
                       RELAY_UUID=qs.get("uuid", [""])[0],
                       RELAY_HOST=qs.get("host", [""])[0])
            logf = open(LOG, "ab")
            state["proc"] = subprocess.Popen(
                [sys.executable, os.path.join(HERE, "relaytest.py")],
                stdout=logf, stderr=subprocess.STDOUT, cwd=HERE, env=env)
            return self.reply({"ok": True, "started": "relaytest"})
        if u.path == "/debug":
            if state["proc"] and state["proc"].poll() is None:
                return self.reply({"ok": False, "error": "already running"})
            if not os.environ.get("UR_API_KEY", ""):
                return self.reply({"ok": False, "error": "UR_API_KEY env missing"})
            env = dict(os.environ, SINGBOX_BIN=os.path.join(HERE, "sing-box"))
            logf = open(LOG, "ab")
            state["proc"] = subprocess.Popen(
                [sys.executable, os.path.join(HERE, "debug.py")],
                stdout=logf, stderr=subprocess.STDOUT, cwd=HERE, env=env)
            return self.reply({"ok": True, "started": "debug"})
        if u.path == "/status":
            running = bool(state["proc"] and state["proc"].poll() is None)
            tail = ""
            if os.path.exists(LOG):
                tail = open(LOG, errors="ignore").read()[-30000:]
            return self.reply({"running": running, "log_tail": tail})
        if u.path == "/result":
            cc = (qs.get("cc", ["sg"])[0] or "sg").lower()
            path = os.path.join(HERE, f"screen-direct-{cc}-results.json")
            if not os.path.exists(path):
                path = RESULT
            if not os.path.exists(path):
                return self.reply({"ok": False, "error": "no result yet"})
            return self.reply(strip_tokens(json.load(open(path))))
        return self.reply({"ok": False, "error": "not found"}, 404)

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever()
