
def make_unique_tags(nodes):
    import re

    result = []

    for index, node in enumerate(nodes, start=1):
        original = node.get("tag", "")

        # Extract country flag
        flags = re.findall(
            r'[\U0001F1E6-\U0001F1FF]{2}',
            original
        )

        flag = flags[-1] if flags else ""

        node["tag"] = f"@vpnclientpro3 {flag} {index:03d}".strip()
        result.append(node)

    return result
