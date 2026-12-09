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


# --------------------------------------------------------------------------- fase 3
from security_lab.policies.redaction import (  # noqa: E402
    Redactor,
    contains_secret,
    find_secrets,
    looks_random,
)

# Secretos falsos construidos en tiempo de ejecución (evita escáneres de secretos de git).
FAKE_RANDOM = "Vt8mZq2LkP9w" + "Xr4NbY6cJd1H"
FAKE_GOOGLE = "AIza" + "Sy" + "B" * 33
FAKE_STRIPE = "sk_" + "live_" + "a1B2c3D4e5F6g7H8"


def test_new_known_formats() -> None:
    for secret in (FAKE_GOOGLE, FAKE_STRIPE, "glpat-" + "x" * 20, "hf_" + "Ab1" * 11):
        assert secret not in redact_text(f"cfg {secret} fin"), secret


def test_assignments_to_sensitive_names() -> None:
    code = 'DB_PASSWORD = "s3cr3t!"\nconfig = {"apiKey": "abcd1234"}\nAPI_TOKEN=plain-value\n'
    out = redact_text(code)
    for value in ("s3cr3t!", "abcd1234", "plain-value"):
        assert value not in out
    # El nombre de la variable se conserva: el modelo puede ver que hay una credencial.
    assert "DB_PASSWORD" in out and "apiKey" in out and "API_TOKEN" in out


def test_code_references_are_not_redacted() -> None:
    code = "password = request.form['password']\ntoken = get_token(user)\n"
    assert redact_text(code) == code


def test_connection_string_password() -> None:
    assert "Pa55word" not in redact_text("Server=db;User Id=sa;Password=Pa55word;")


def test_entropy_detects_random_tokens_but_not_identifiers_or_hashes() -> None:
    assert looks_random(FAKE_RANDOM)
    for benign in (
        "getUserAuthenticationTokenFromRequest2",
        "BasketItemController1234Abc",
        "d41d8cd98f00b204e9800998ecf8427e",  # md5 hexadecimal
        "0123456789abcdef0123456789abcdef01234567",  # commit
        "UNTRUSTED_" + "ab12" * 8,  # marcador de bloque no confiable
    ):
        assert not looks_random(benign), benign


def test_redactor_uses_stable_placeholders_and_counts() -> None:
    r = Redactor()
    out = r.redact(f'k = "{FAKE_RANDOM}"\nlog({FAKE_RANDOM})\nother = "{FAKE_STRIPE}"')
    assert FAKE_RANDOM not in out and FAKE_STRIPE not in out
    assert out.count("[[SECRETO_1]]") == 2
    assert "[[SECRETO_2]]" in out
    assert r.count == 2
    assert "[[SECRETO" not in repr(r)  # el mapa no aparece en representaciones


def test_placeholders_are_not_secrets() -> None:
    r = Redactor()
    out = r.redact('password = "hunter22"')
    assert not contains_secret(out)
    assert find_secrets(out) == []
