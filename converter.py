
def make_unique_tags(nodes):
    used = {"direct", "block", "dns-remote"}
    result = []

    for index, node in enumerate(nodes, start=1):
        original = node.get("tag") or CHANNEL

        # Remove previous VPNCLIENTPRO3 numbering
        import re
        original = re.sub(
            r"^VPNCLIENTPRO3\s+",
            "",
            original,
            flags=re.IGNORECASE
        )
        original = re.sub(r"\s+\d{3,}$", "", original).strip()

        base = f"VPNCLIENTPRO3 {original} {index:03d}"
        tag = base
        suffix = 2

        while tag in used:
            tag = f"{base}-{suffix}"
            suffix += 1

        node["tag"] = tag
        used.add(tag)
        result.append(node)

    return result
