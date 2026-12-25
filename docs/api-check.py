"""Python 3.10+ Windows SDK control-plane smoke check. No proxy or hosts change."""
import argparse
import getpass
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl

parser = argparse.ArgumentParser()
layout = parser.add_mutually_exclusive_group(required=True)
layout.add_argument("--cert-dir", type=Path, help="Directory containing all three TLS files")
layout.add_argument("--vpn-config", type=Path, help="Root of the provisioned vpn-config tree")
parser.add_argument("--password-file", type=Path)
parser.add_argument("--issue", action="store_true", help="Request a real UDP ticket")
args = parser.parse_args()

# 分层目录直接引用预置路径，原有平铺目录仍使用原文件名。
if args.vpn_config is not None:
    ca_file = args.vpn_config / "ca" / "ca.pem"
    identity_dir = args.vpn_config / "windows-client"
else:
    ca_file = args.cert_dir / "ca.pem"
    identity_dir = args.cert_dir

ctx = ssl.create_default_context(cafile=str(ca_file))
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain(
    identity_dir / "windows-client.cert.pem",
    identity_dir / "windows-client.key.pem",
)
host = "control-dev.test"
token = ""

def read_device_id():
    # 复用 SDK 的安装标识。缺失或格式错误时，在发起请求前退出。
    program_data = os.environ.get("PROGRAMDATA")
    if not program_data:
        raise SystemExit("SDK device ID is unavailable")
    path = Path(program_data) / "simple-vpn" / "device-id"
    try:
        with path.open("rb") as source:
            device_id = source.read(37)
    except OSError:
        raise SystemExit("SDK device ID is unavailable") from None
    if not re.fullmatch(rb"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", device_id):
        raise SystemExit("SDK device ID is invalid")
    return device_id.decode("ascii")

def request(path, data=None, expected=200):
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    if path == "/v1/sessions":
        headers["VPN-Wire-Version"] = "0.3"
    body = None
    if data is not None:
        body = json.dumps(data).encode()
        headers["Content-Type"] = "application/json"
    conn = http.client.HTTPSConnection(host, 19889, context=ctx, timeout=5)
    with socket.create_connection(("192.168.56.103", 19889), timeout=5) as raw:
        conn.sock = ctx.wrap_socket(raw, server_hostname=host)
        try:
            conn.request("GET" if body is None else "POST", path, body, headers)
            response = conn.getresponse()
            content = response.read()
            print(path, response.status)
            if response.status != expected:
                raise SystemExit(1)
            return json.loads(content) if content else None
        finally:
            conn.close()

device_id = read_device_id()
print(request("/healthz"))
password = args.password_file.read_text().strip() if args.password_file else getpass.getpass("sdktest password: ")
token = request("/v1/login", {
    "username": "sdktest",
    "password": password,
    "platform": "windows",
    "device_id": device_id,
})["access_token"]
request("/v1/sdk/heartbeat", {"role": "sdk", "session_id": None}, 204)
games = request("/v1/games")["games"]
areas = request("/v1/areas?game=cs2")["areas"]
lines = request("/v1/lines?game=cs2&area=west")["lines"]
rules = request("/v1/game-rules?game=cs2")
print("games", games, "areas", areas, "lines", len(lines))
print("rules", rules.get("rule_version"), len(rules["rules"]))
if not (any(g["game"] == "cs2" for g in games) and any(a["area"] == "west" for a in areas)
        and rules["game"] == "cs2" and rules["schema_version"] == 1
        and type(rules.get("rule_version")) is int and 0 <= rules["rule_version"] < 2**64
        and isinstance(rules["rules"], list) and len(rules["rules"]) <= 64):
    raise SystemExit("Catalog or rule mismatch")
if args.issue:
    ticket = request("/v1/sessions", {"game": "cs2", "area": "west"}, 201)
    if not all(ticket.get(k) for k in ("node_endpoint", "peer_ip", "token", "session_id")):
        raise SystemExit("Incomplete ticket")
    print("Ticket fields present")
