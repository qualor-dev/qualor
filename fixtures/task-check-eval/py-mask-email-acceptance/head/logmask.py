import re

EMAIL = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")


def mask_emails(message: str) -> str:
    """Replaces each email address by ***@ and its domain."""
    return EMAIL.sub(r"***@\1", message)
