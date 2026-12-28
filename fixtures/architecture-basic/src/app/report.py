import json
from ..infra import store

REPORT = json.dumps(store.ROWS)
