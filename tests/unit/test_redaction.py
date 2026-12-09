from security_lab.policies.redaction import REDACTED, redact_data, redact_text


def test_redacts_sensitive_keys_recursively() -> None:
    out = redact_data(
        {"user": "a", "nested": {"api_key": "x", "Password": "y"}, "l": [{"token": 1}]}
    )
    assert out["user"] == "a"
    assert out["nested"] == {"api_key": REDACTED, "Password": REDACTED}
    assert out["l"] == [{"token": REDACTED}]


def test_redacts_secret_shaped_values() -> None:
    samples = [
        "sk-proj-abcdefghijklmnopqrstuvwx",
        "sk-ant-api03-abcdefghijklmnopqrstuv",
        "ghp_" + "a" * 36,
        "AKIAABCDEFGHIJKLMNOP",
        "Bearer abcdefghijklmnopqrstuvwxyz",
    ]
    for s in samples:
        assert s not in redact_text(f"valor={s} fin"), s


def test_redacts_url_credentials() -> None:
    assert "hunter2" not in redact_text("postgres://admin:hunter2@db:5432/x")


def test_plain_text_untouched() -> None:
    assert redact_text("SQL injection en /rest/products/search") == (
        "SQL injection en /rest/products/search"
    )
