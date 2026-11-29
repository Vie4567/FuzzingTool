"""Small shared helpers for fetch_result dictionaries (no I/O)."""


def header(headers, name):
    """Case-insensitive header lookup on fetch_result headers."""
    for key, value in (headers or {}).items():
        if str(key).lower() == name.lower():
            return str(value)
    return ""
