
import base64
import json
import re
import urllib.parse
from pathlib import Path

CHANNEL = "@vpnclientpro3"
MANUAL_FILE = "manual.txt"
OUTPUT = "singbox.json"

TEST_URL = "http://www.gstatic.com/generate_204"

def decode_base64(value):
    try:
        value = value.strip()
        value += "=" * (-len(value) % 4)
        return base64.urlsafe_b64decode(value).decode("utf-8")
    except Exception:
        return ""

def get_tag(value):
    return urllib.parse.unquote(value or "").strip() or CHANNEL

def parse_link(line):
    line = line.strip()
    if not line or line.startswith("#"):
        return None

    try:
        scheme = line.split("://", 1)[0].lower()

        if scheme == "vmess":
            data = json.loads(decode_base64(line.split("://", 1)[1]))
            node = {
                "type": "vmess",
                "tag": get_tag(data.get("ps")),
                "server": data["add"],
                "server_port": int(data["port"]),
                "uuid": data["id"],
                "security": data.get("scy") or "auto",
                "alter_id": int(data.get("aid", 0))
            }

            if data.get("tls") == "tls":
                node["tls"] = {
                    "enabled": True,
                    "server_name": data.get("sni") or data["add"]
                }

            network = data.get("net", "")

            if network == "ws":
                node["transport"] = {
                    "type": "ws",
                    "path": data.get("path") or "/"
                }
                if data.get("host"):
                    node["transport"]["headers"] = {
                        "Host": data["host"]
                    }

            elif network == "grpc":
                node["transport"] = {
                    "type": "grpc",
                    "service_name": data.get("path", "")
                }

            return node

        parsed = urllib.parse.urlsplit(line)
        query = urllib.parse.parse_qs(parsed.query)
        server = parsed.hostname
        port = parsed.port
        tag = get_tag(parsed.fragment)

        if not server or not port:
            return None

        if scheme == "vless":
            uuid = urllib.parse.unquote(parsed.username or "")
            if not uuid:
                return None

            node = {
                "type": "vless",
                "tag": tag,
                "server": server,
                "server_port": port,
                "uuid": uuid
            }

            flow = query.get("flow", [""])[0]
            if flow:
                node["flow"] = flow

            security = query.get("security", [""])[0]
            network = query.get("type", [""])[0]

            if security in ("tls", "reality"):
                tls = {
                    "enabled": True,
                    "server_name": query.get("sni", [""])[0] or server,
                    "insecure": query.get("allowInsecure", ["0"])[0] == "1"
                }

                if security == "reality":
                    public_key = query.get("pbk", [""])[0]
                    if not public_key:
                        return None

                    tls["reality"] = {
                        "enabled": True,
                        "public_key": public_key,
                        "short_id": query.get("sid", [""])[0]
                    }
                    tls["utls"] = {
                        "enabled": True,
                        "fingerprint": query.get("fp", ["chrome"])[0] or "chrome"
                    }

                node["tls"] = tls

            if network == "ws":
                transport = {
                    "type": "ws",
                    "path": query.get("path", ["/"])[0]
                }
                host = query.get("host", [""])[0]
                if host:
                    transport["headers"] = {"Host": host}
                node["transport"] = transport

            elif network == "grpc":
                node["transport"] = {
                    "type": "grpc",
                    "service_name": query.get("serviceName", [""])[0]
                }

            return node

        if scheme == "trojan":
            password = urllib.parse.unquote(parsed.username or "")
            if not password:
                return None

            node = {
                "type": "trojan",
                "tag": tag,
                "server": server,
                "server_port": port,
                "password": password,
                "tls": {
                    "enabled": True,
                    "server_name": query.get("sni", [""])[0] or server,
                    "insecure": query.get("allowInsecure", ["0"])[0] == "1"
                }
            }

            if query.get("type", [""])[0] == "ws":
                node["transport"] = {
                    "type": "ws",
                    "path": query.get("path", ["/"])[0]
                }
            return node

        if scheme in ("ss", "shadowsocks"):
            raw = line.split("://", 1)[1].split("#")[0].split("?")[0]
            if "@" not in raw:
                raw = decode_base64(raw)
            if "@" not in raw:
                return None

            userinfo, address = raw.rsplit("@", 1)
            if ":" not in userinfo:
                userinfo = decode_base64(userinfo)
            if ":" not in userinfo:
                return None

            method, password = userinfo.split(":", 1)
            endpoint = urllib.parse.urlsplit("//" + address)

            if not endpoint.hostname or not endpoint.port:
                return None

            return {
                "type": "shadowsocks",
                "tag": tag,
                "server": endpoint.hostname,
                "server_port": endpoint.port,
                "method": method,
                "password": password
            }

        if scheme in ("hysteria2", "hy2"):
            password = urllib.parse.unquote(parsed.username or "")
            if not password:
                return None

            node = {
                "type": "hysteria2",
                "tag": tag,
                "server": server,
                "server_port": port,
                "password": password,
                "tls": {
                    "enabled": True,
                    "server_name": query.get("sni", [""])[0] or server,
                    "insecure": query.get("insecure", ["0"])[0] == "1"
                }
            }

            obfs_type = query.get("obfs", [""])[0]
            obfs_password = query.get("obfs-password", [""])[0]
            if obfs_type and obfs_password:
                node["obfs"] = {
                    "type": obfs_type,
                    "password": obfs_password
                }

            return node

    except Exception as error:
        print("Invalid config:", error)

    return None

def collect_configs():
    manual = Path(MANUAL_FILE)

    if not manual.exists():
        raise FileNotFoundError("manual.txt not found")

    nodes = []
    for number, line in enumerate(
        manual.read_text(encoding="utf-8-sig").splitlines(), 1
    ):
        node = parse_link(line)
        if node:
            nodes.append(node)
        elif line.strip() and not line.strip().startswith("#"):
            print("Skipped line:", number)

    unique = {}
    for node in nodes:
        key = json.dumps(node, sort_keys=True, ensure_ascii=False)
        unique[key] = node

    return list(unique.values())

def make_unique_tags(nodes):
    used = {"direct", "block", "auto", "proxy"}
    counts = {}
    for node in nodes:
        original = node["tag"].strip() or CHANNEL
        original = re.sub(r" \(\d+\)$", "", original).strip()

        count = counts.get(original, 0) + 1
        tag = original if count == 1 else f"{original} ({count})"

        while tag in used:
            count += 1
            tag = f"{original} ({count})"

        counts[original] = count
        used.add(tag)
        node["tag"] = tag

    return nodes

def build_config(nodes):
    if not nodes:
        raise RuntimeError("No valid configs found; old output preserved.")

    tags = [node["tag"] for node in nodes]

    outbounds = [
        {
            "type": "selector",
            "tag": "proxy",
            "outbounds": ["auto", "direct"] + tags,
            "default": "auto"
        },
        {
            "type": "urltest",
            "tag": "auto",
            "outbounds": tags,
            "url": TEST_URL,
            "interval": "10m",
            "tolerance": 50
        },
        {
            "type": "direct",
            "tag": "direct"
        },
        {
            "type": "block",
            "tag": "block"
        }
    ] + nodes

    return {
        "log": {
            "level": "warn"
        },
        "dns": {
            "servers": [
                {
                    "type": "https",
                    "tag": "proxy-dns",
                    "server": "1.1.1.1",
                    "detour": "proxy"
                },
                {
                    "type": "local",
                    "tag": "direct-dns"
                }
            ],
            "rules": [
                {
                    "action": "route",
                    "rule_set": ["geosite-ir"],
                    "server": "direct-dns"
                }
            ],
            "final": "proxy-dns",
            "strategy": "prefer_ipv4"
        },
        "inbounds": [
            {
                "type": "tun",
                "tag": "tun-in",
                "interface_name": "tun0",
                "address": [
                    "172.19.0.1/30",
                    "fdfe:dcba:9876::1/126"
                ],
                "auto_route": True,
                "strict_route": False,
                "stack": "mixed"
            },
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": 2080
            }
        ],
        "outbounds": outbounds,
        "route": {
            "final": "proxy",
            "auto_detect_interface": True
        }
    }

def main():
    nodes = make_unique_tags(collect_configs())
    config = build_config(nodes)

    output = Path(OUTPUT)
    temp = output.with_suffix(".json.tmp")

    temp.write_text(
        json.dumps(config, ensure_ascii=False, indent=2),
        encoding="utf-8"
    )

    json.loads(temp.read_text(encoding="utf-8"))
    temp.replace(output)

    print("=" * 40)
    print("VPNCLIENTPRO3 SING-BOX ADVANCED")
    print("Total configs:", len(nodes))
    print("Output:", OUTPUT)
    print("=" * 40)

if __name__ == "__main__":
    main()
