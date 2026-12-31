
def make_unique_tags(nodes):
    result = []
    used = set()

    for index, node in enumerate(nodes, start=1):
        original = str(node.get("tag") or CHANNEL).strip()

        # Remove old automatic numbering
        import re
        original = re.sub(r"\s+\d{3,}$", "", original).strip()

        # Keep the manually entered name and add a unique number
        tag = f"{original} {index:03d}"

        while tag in used:
            index += 1
            tag = f"{original} {index:03d}"

        node["tag"] = tag
        used.add(tag)
        result.append(node)

    return result
