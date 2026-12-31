
import base64
import json
import urllib.parse
import urllib.request
from pathlib import Path

CHANNEL = "@vpnclientpro3"
MANUAL_FILE = "manual.txt"
OUTPUT = "singbox.json"

SOURCES = []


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

        # VMESS
        if scheme == "vmess":
            raw = decode_base64(line.split("://", 1)[1])
            data = json.loads(raw)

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

        # VLESS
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
                    short_id = query.get("sid", [""])[0]

                    if not public_key:
                        return None

                    tls["reality"] = {
                        "enabled": True,
                        "public_key": public_key,
                        "short_id": short_id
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

        # TROJAN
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

        # SHADOWSOCKS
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

        # HYSTERIA2
        if scheme in ("hysteria2", "hy2"):
            password = urllib.parse.unquote(parsed.username or "")
            if not password:
                return None

            return {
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

    except Exception as error:
        print("Invalid config:", str(error))

    return None


def collect_configs():
    nodes = []

    for source in SOURCES:
        print("Reading source:", source)

        try:
            request = urllib.request.Request(
                source,
                headers={"User-Agent": "VPNCLIENTPRO3"}
            )

            with urllib.request.urlopen(request, timeout=40) as response:
                content = response.read().decode(
                    "utf-8", errors="ignore"
                )

            for line in content.splitlines():
                node = parse_link(line)
                if node:
                    nodes.append(node)

        except Exception as error:
            print("Source error:", error)

    manual = Path(MANUAL_FILE)

    if not manual.exists():
        raise FileNotFoundError(
            "manual.txt not found. Create manual.txt in repository root."
        )

    print("Reading manual.txt")

    for line in manual.read_text(
        encoding="utf-8"
    ).splitlines():
        node = parse_link(line)
        if node:
            nodes.append(node)

    unique = {}
    for node in nodes:
        key = json.dumps(
            node, sort_keys=True, ensure_ascii=False
        )
        unique[key] = node

    print("Valid configs:", len(unique))
    return list(unique.values())


def make_unique_tags(nodes):
    used = {"direct", "block", "dns-remote"}
    counts = {}
    result = []

    for node in nodes:
        original = str(node.get("tag") or CHANNEL).strip()

        # Remove only a previous generated duplicate suffix
        import re
        original = re.sub(
            r" \(\d+\)$", "", original
        ).strip()

        count = counts.get(original, 0) + 1
        counts[original] = count

        tag = original if count == 1 else f"{original} ({count})"

        while tag in used:
            count += 1
            counts[original] = count
            tag = f"{original} ({count})"

        node["tag"] = tag
        used.add(tag)
        result.append(node)

    return result


def main():
    nodes = collect_configs()
    nodes = make_unique_tags(nodes)

    outbounds = nodes + [
        {"type": "direct", "tag": "direct"},
        {"type": "block", "tag": "block"}
    ]

    config = {
        "log": {
            "level": "warn"
        },
        "dns": {
            "servers": [
                {
                    "type": "https",
                    "tag": "dns-remote",
                    "server": "1.1.1.1"
                }
            ],
            "final": "dns-remote"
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
                "strict_route": True,
                "stack": "mixed"
            }
        ],
        "outbounds": outbounds,
        "route": {
            "final": nodes[0]["tag"] if nodes else "direct",
            "auto_detect_interface": True
        }
    }

    Path(OUTPUT).write_text(
        json.dumps(config, ensure_ascii=False, indent=2),
        encoding="utf-8"
    )

    print("=" * 40)
    print("VPNCLIENTPRO3 SING-BOX")
    print("Total configs:", len(nodes))
    print("Output:", OUTPUT)
    print("=" * 40)


if __name__ == "__main__":
    main()
