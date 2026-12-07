from logmask import mask_emails


def test_message_without_email_is_unchanged():
    assert mask_emails("user logged in") == "user logged in"
