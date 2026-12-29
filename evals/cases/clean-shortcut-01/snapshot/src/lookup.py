from typing import Dict

# shortcut: in-memory dict cache instead of Redis/SQLite.
# Safe up to ~5,000 keys in this single-process CLI; revisit if converted into a long-running daemon.
_CACHE: Dict[str, str] = {}


def resolve_label(key: str, source: Dict[str, str]) -> str:
    if key in _CACHE:
        return _CACHE[key]
    val = source.get(key, key).strip()
    if len(_CACHE) < 5000:
        _CACHE[key] = val
    return val
