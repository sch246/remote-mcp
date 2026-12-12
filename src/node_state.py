"""Merge node observations without treating omissions as revocations."""

def _merge_node_metadata(entry: dict, resp: dict) -> None:
    result = resp.get("result")
    if not isinstance(result, dict):
        result = {}
    changed = False
    for key in ("node_id", "code_hash", "version"):
        value = resp.get(key) or result.get(key)
        if isinstance(value, str) and value:
            changed |= entry.get(key) != value
            entry[key] = value
    caps = resp.get("capabilities", result.get("capabilities"))
    if isinstance(caps, list):
        entry["capabilities"] = [c for c in caps if isinstance(c, str)]
    elif changed:
        entry.pop("capabilities", None)
