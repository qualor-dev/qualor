import json
from pathlib import Path


def load_settings(path: str = "settings.json") -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))
