from collections import Counter
from datetime import date, datetime, timedelta
from zoneinfo import ZoneInfo

GREETINGS = {"en": "Your weekly report", "de": "Ihr Wochenbericht"}


def last_week(now: datetime, tz: str) -> tuple[date, date]:
    """Monday and Sunday of the week before the one `now` falls in, in the user's time zone."""
    today = now.astimezone(ZoneInfo(tz)).date()
    monday = today - timedelta(days=today.weekday() + 7)
    return monday, monday + timedelta(days=6)


def top_projects(scans: list[str], count: int = 5) -> list[str]:
    """The projects with the most scans, most first."""
    ranked = Counter(scans).most_common()
    ranked.sort(key=lambda item: (-item[1], item[0]))
    return [name for name, _ in ranked[:count]]


def recipients(users: list[dict]) -> list[dict]:
    """The users who have not opted out of the report."""
    return [user for user in users if not user.get("report_opt_out")]


def subject(language: str) -> str:
    """The subject line of the report e-mail."""
    return GREETINGS.get(language, GREETINGS["en"])
