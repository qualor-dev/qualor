import json
from functools import lru_cache
from pathlib import Path


@lru_cache(maxsize=None)
def load_settings(path: str = "settings.json") -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))
