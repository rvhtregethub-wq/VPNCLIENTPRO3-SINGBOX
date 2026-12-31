def make_unique_tags(nodes):
    import re

    result = []
    used = set()

    for node in nodes:
        original = str(node.get("tag") or CHANNEL).strip()

        # Remove previous generated suffix
        original = re.sub(r" \(\d+\)$", "", original).strip()

        tag = original
        number = 2

        while tag in used:
            tag = f"{original} ({number})"
            number += 1

        node["tag"] = tag
        used.add(tag)
        result.append(node)

    return result
