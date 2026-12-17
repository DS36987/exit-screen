#!/usr/bin/env python3
"""Test relay-entry from this host: sing-box VLESS+WS client -> relay -> exit.
Env: RELAY_UUID, RELAY_HOST, SINGBOX_BIN."""
import json, os, subprocess, tempfile, time

uuid = os.environ["RELAY_UUID"]
host = os.environ["RELAY_HOST"]
singbox = os.environ.get("SINGBOX_BIN", "sing-box")
cfg = {"log": {"level": "warn"},
       "inbounds": [{"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": 18080}],
       "outbounds": [{"type": "vless", "tag": "relay", "server": host, "server_port": 443,
                      "uuid": uuid,
                      "tls": {"enabled": True, "server_name": host},
                      "transport": {"type": "ws", "path": "/ws-us",
                                    "headers": {"Host": host}}}],
       "route": {"final": "relay"}}
fd, path = tempfile.mkstemp(dir="/tmp", suffix=".json")
os.write(fd, json.dumps(cfg).encode()); os.close(fd); os.chmod(path, 0o600)
proc = subprocess.Popen([singbox, "run", "-c", path],
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
try:
    time.sleep(3)
    env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
    for label, url, timeout in [
            ("egress1", "https://api.ipify.org?format=json", 30),
            ("egress2", "https://api.ipify.org?format=json", 30),
            ("egress3", "https://api.ipify.org?format=json", 30),
            ("generate_204", "https://www.gstatic.com/generate_204", 30),
            ("speed5mb", "https://speed.cloudflare.com/__down?bytes=5000000", 90)]:
        out = subprocess.run(["curl", "-s", "-m", str(timeout), "-x", "socks5h://127.0.0.1:18080",
                              "-w", "\n@@%{http_code} %{time_total}s %{speed_download}B/s", url],
                             capture_output=True, text=True, timeout=timeout + 15, env=env)
        print(label, "rc=", out.returncode, out.stdout.strip()[-200:], flush=True)
finally:
    proc.terminate()
    try:
        tail = proc.communicate(timeout=5)[0]
    except Exception:
        proc.kill(); tail = ""
    print("singbox log tail:", tail[-500:])
    os.remove(path)
print("RELAYTEST DONE")
