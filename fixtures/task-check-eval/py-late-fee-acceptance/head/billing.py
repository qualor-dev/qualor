from dataclasses import dataclass, field
from datetime import date

LATE_AFTER_DAYS = 30
LATE_FEE_RATE = 0.02


@dataclass
class Invoice:
    due: date
    unpaid: int
    lines: list[tuple[str, int]] = field(default_factory=list)
    fee_exempt: bool = False


def add_late_fee(invoice: Invoice, today: date) -> bool:
    """Adds the late fee when the invoice is overdue; says whether it did."""
    if invoice.fee_exempt:
        return False
    if (today - invoice.due).days <= LATE_AFTER_DAYS:
        return False
    if any(name == "Late fee" for name, _ in invoice.lines):
        return False
    invoice.lines.append(("Late fee", round(invoice.unpaid * LATE_FEE_RATE)))
    return True
