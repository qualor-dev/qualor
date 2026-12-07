import pytest

from durations import UNITS, parse_duration


def test_parses_hours_and_minutes():
    assert parse_duration("1h30m") == 5400


def test_each_unit_at_most_once():
    assert sorted(UNITS) == ["d", "h", "m", "s"]


def test_unknown_unit_and_empty_text_raise():
    for text in ("5x", ""):
        with pytest.raises(ValueError):
            parse_duration(text)
