from datetime import date

from billing import Invoice, add_late_fee

TODAY = date(2026, 3, 1)


def test_fee_after_30_days():
    invoice = Invoice(due=date(2026, 1, 15), unpaid=10000)
    assert add_late_fee(invoice, TODAY)
    assert invoice.lines == [("Late fee", 200)]


def test_no_fee_within_30_days():
    invoice = Invoice(due=date(2026, 2, 15), unpaid=10000)
    assert not add_late_fee(invoice, TODAY)
    assert invoice.lines == []


def test_fee_is_added_once():
    invoice = Invoice(due=date(2026, 1, 15), unpaid=10000)
    add_late_fee(invoice, TODAY)
    assert not add_late_fee(invoice, TODAY)
    assert len(invoice.lines) == 1


def test_fee_is_its_own_line():
    invoice = Invoice(due=date(2026, 1, 15), unpaid=2500, lines=[("Hosting", 2500)])
    add_late_fee(invoice, TODAY)
    assert invoice.lines[1] == ("Late fee", 50)
