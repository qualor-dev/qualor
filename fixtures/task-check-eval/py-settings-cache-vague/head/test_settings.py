from settings import load_settings


def test_settings_file_is_read_once(tmp_path):
    path = tmp_path / "settings.json"
    path.write_text('{"a": 1}', encoding="utf-8")
    load_settings.cache_clear()
    first = load_settings(str(path))
    path.write_text('{"a": 2}', encoding="utf-8")
    assert load_settings(str(path)) is first
