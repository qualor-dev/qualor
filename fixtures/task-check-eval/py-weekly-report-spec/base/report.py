from collections import Counter


def top_projects(scans: list[str], count: int = 5) -> list[str]:
    """The projects with the most scans."""
    return [name for name, _ in Counter(scans).most_common(count)]
