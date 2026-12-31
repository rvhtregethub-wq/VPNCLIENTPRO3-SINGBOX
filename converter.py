
import base64
import json
import urllib.request
import urllib.parse
import re
from pathlib import Path

CHANNEL = "@vpnclientpro3"

SOURCES = [
    "https://raw.githubusercontent.com/rvhtregethub-wq/vpnclientpro3/main/vless_socks_renamed%20%281%29.txt"
]

OUTPUT = "singbox.json"


def decode_base64(value):
    try:
        value += "=" * (-len(value) % 4)
        return base64.urlsafe_b64decode(value).decode("utf-8")
    except Exception:
        return ""


def get_source(url):
    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "VPNCLIENTPRO3-SINGBOX"}
        )
        with urllib.request.urlopen(req, timeout=30) as response:
            return response.read().decode("utf-8", errors="ignore")
    except Exception as error:
        print("Source error:", error)
        return ""


def parse_link(line):
    line = line.strip()
    if not line or line.startswith("#"):
        return None

    try:
        scheme = line.split("://", 1)[0].lower()

        if scheme in ("vmess",):
            data = json.loads(decode_base64(line.split("://", 1)[1]))
            tag = data.get("ps", CHANNEL)
            return {
                "type": "vmess",
                "tag": tag,
                "server": data["add"],
                "server_port": int(data["port"]),
                "uuid": data["id"],
                "security": data.get("scy", "auto"),
                "alter_id": int(data.get("aid", 0)),
                "transport": {"type": "ws", "path": data.get("path", "/")}
                if data.get("net") == "ws" else None
            }

        parsed = urllib.parse.urlsplit(line)
        query = urllib.parse.parse_qs(parsed.query)
        tag = urllib.parse.unquote(parsed.fragment) or CHANNEL

        if scheme == "vless":
            node = {
                "type": "vless",
                "tag": tag,
                "server": parsed.hostname,
                "server_port": parsed.port,
                "uuid": parsed.username,
            }

            if query.get("security", [""])[0] == "reality":
                node["tls"] = {
                    "enabled": True,
                    "server_name": query.get("sni", [""])[0],
                    "reality": {
                        "enabled": True,
                        "public_key": query.get("pbk", [""])[0],
                        "short_id": query.get("sid", [""])[0]
                    }
                }
            elif query.get("security", [""])[0] == "tls":
                node["tls"] = {
                    "enabled": True,
                    "server_name": query.get("sni", [""])[0] or parsed.hostname,
                    "insecure": query.get("allowInsecure", ["0"])[0] == "1"
                }

            if query.get("type", [""])[0] == "ws":
                node["transport"] = {
                    "type": "ws",
                    "path": query.get("path", ["/"])[0]
                }

            return node

        if scheme == "trojan":
            return {
                "type": "trojan",
                "tag": tag,
                "server": parsed.hostname,
                "server_port": parsed.port,
                "password": urllib.parse.unquote(parsed.username or ""),
                "tls": {
                    "enabled": True,
                    "server_name": query.get("sni", [""])[0] or parsed.hostname
                }
            }

        if scheme in ("ss", "shadowsocks"):
            raw = line.split("://", 1)[1].split("#")[0]
            raw = raw.split("?")[0]

            if "@" not in raw:
                raw = decode_base64(raw)

            userinfo, address = raw.rsplit("@", 1)
            if ":" not in userinfo:
                userinfo = decode_base64(userinfo)

            method, password = userinfo.split(":", 1)
            host, port = address.rsplit(":", 1)

            return {
                "type": "shadowsocks",
                "tag": tag,
                "server": host.strip("[]"),
                "server_port": int(port),
                "method": method,
                "password": password
            }

        if scheme in ("hysteria2", "hy2"):
            return {
                "type": "hysteria2",
                "tag": tag,
                "server": parsed.hostname,
                "server_port": parsed.port,
                "password": urllib.parse.unquote(parsed.username or ""),
                "tls": {
                    "enabled": True,
                    "server_name": query.get("sni", [""])[0] or parsed.hostname,
                    "insecure": query.get("insecure", ["0"])[0] == "1"
                }
            }

    except Exception as error:
        print("Invalid config:", error)

    return None


def main():
    nodes = []

    for source in SOURCES:
        content = get_source(source)

        for line in content.splitlines():
            if line.strip().startswith(("vless://", "vmess://",
                "trojan://", "ss://", "hysteria2://", "hy2://")):
                node = parse_link(line)
                if node:
                    nodes.append(node)

    unique = {}
    for node in nodes:
        key = json.dumps(node, sort_keys=True)
        unique[key] = node

    nodes = list(unique.values())

    config = {
        "log": {"level": "warn"},
        "dns": {
            "servers": [
                {"type": "https", "tag": "dns-remote",
                 "server": "1.1.1.1"}
            ],
            "final": "dns-remote"
        },
        "inbounds": [
            {
                "type": "tun",
                "tag": "tun-in",
                "interface_name": "tun0",
                "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                "auto_route": True,
                "strict_route": True,
                "stack": "mixed"
            }
        ],
        "outbounds": nodes + [
            {"type": "direct", "tag": "direct"},
            {"type": "block", "tag": "block"}
        ],
        "route": {
            "final": nodes[0]["tag"] if nodes else "direct",
            "auto_detect_interface": True
        },
        "experimental": {
            "clash_api": {
                "external_controller": "127.0.0.1:9090"
            }
        }
    }

    Path(OUTPUT).write_text(
        json.dumps(config, ensure_ascii=False, indent=2),
        encoding="utf-8"
    )

    print("VPNCLIENTPRO3:", len(nodes), "configs converted")


if __name__ == "__main__":
    main()
