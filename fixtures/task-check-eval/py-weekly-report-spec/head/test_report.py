from datetime import datetime, timezone

from report import last_week, top_projects


def test_last_week_is_monday_to_sunday():
    now = datetime(2026, 3, 4, 12, 0, tzinfo=timezone.utc)
    monday, sunday = last_week(now, "Europe/Helsinki")
    assert (monday.isoformat(), sunday.isoformat()) == ("2026-02-23", "2026-03-01")


def test_week_follows_the_users_time_zone():
    now = datetime(2026, 3, 8, 23, 30, tzinfo=timezone.utc)
    monday, _ = last_week(now, "Pacific/Auckland")
    assert monday.isoformat() == "2026-03-02"


def test_top_projects_most_first():
    scans = ["b", "a", "a", "c", "c", "c", "d", "e", "f", "f"]
    assert top_projects(scans) == ["c", "a", "f", "b", "d"]
