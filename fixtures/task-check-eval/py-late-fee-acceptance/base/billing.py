from dataclasses import dataclass, field
from datetime import date


@dataclass
class Invoice:
    due: date
    unpaid: int
    lines: list[tuple[str, int]] = field(default_factory=list)
