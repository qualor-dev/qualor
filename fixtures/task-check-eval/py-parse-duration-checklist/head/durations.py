import re

UNITS = {"d": 86400, "h": 3600, "m": 60, "s": 1}
PART = re.compile(r"(\d+)([dhms])")


def _check_unique(parts: list[tuple[str, str]]) -> None:
    seen = [u for _, u in parts]
    if len(set(seen)) != len(seen):
        raise ValueError("a unit may appear once")


def parse_duration(text: str) -> int:
    """Seconds in a duration such as 1h30m."""
    text = text.strip()
    if text.isdigit():
        return int(text)
    parts = PART.findall(text)
    if not parts or "".join(n + u for n, u in parts) != text:
        raise ValueError(f"not a duration: {text!r}")
    _check_unique(parts)
    return sum(int(n) * UNITS[u] for n, u in parts)
