"""El registro de auditoría debe detectar manipulaciones, y documentar sus límites."""

from __future__ import annotations

import json
import sqlite3
import stat

import pytest

from security_lab.config import Settings
from security_lab.context import AppContext, build_context
from security_lab.policies.audit import (
    GENESIS_HASH,
    AuditKeyError,
    Checkpoint,
    compute_entry_hash,
    load_or_create_key,
)

pytestmark = pytest.mark.security


def _fill(ctx: AppContext, n: int = 5) -> None:
    for i in range(n):
        ctx.audit.record("tester", "test.event", f"obj-{i}", {"i": i})


def _raw(settings: Settings) -> sqlite3.Connection:
    con = sqlite3.connect(settings.db_path)
    con.execute("DROP TRIGGER IF EXISTS audit_log_no_update")
    con.execute("DROP TRIGGER IF EXISTS audit_log_no_delete")
    return con


def test_clean_log_verifies(ctx: AppContext) -> None:
    _fill(ctx)
    report = ctx.audit.verify()
    assert report.ok, report.issues
    assert report.entries_checked == 5
    assert report.anchors_checked == 5
    assert not report.warnings


def test_triggers_block_update_and_delete(ctx: AppContext) -> None:
    _fill(ctx, 2)
    con = sqlite3.connect(ctx.settings.db_path)
    with pytest.raises(sqlite3.IntegrityError):
        con.execute("UPDATE audit_log SET actor='x' WHERE seq=1")
    with pytest.raises(sqlite3.IntegrityError):
        con.execute("DELETE FROM audit_log WHERE seq=1")


def test_detects_content_modification(ctx: AppContext) -> None:
    _fill(ctx)
    con = _raw(ctx.settings)
    con.execute("UPDATE audit_log SET details_json='{\"i\": 99}' WHERE seq=3")
    con.commit()
    report = ctx.audit.verify()
    assert not report.ok
    assert any(i.seq == 3 and "HMAC" in i.message for i in report.errors)
    assert any("trigger" in w.message for w in report.warnings)


def test_detects_deletion_in_middle(ctx: AppContext) -> None:
    _fill(ctx)
    con = _raw(ctx.settings)
    con.execute("DELETE FROM audit_log WHERE seq=2")
    con.commit()
    report = ctx.audit.verify()
    assert not report.ok
    assert any("Faltan entradas" in i.message for i in report.errors)


def test_detects_tail_truncation_via_anchors(ctx: AppContext) -> None:
    _fill(ctx)
    con = _raw(ctx.settings)
    con.execute("DELETE FROM audit_log WHERE seq>=4")
    con.commit()
    report = ctx.audit.verify()
    assert not report.ok
    assert any("Truncamiento" in i.message for i in report.errors)


def test_detects_forgery_without_key(ctx: AppContext) -> None:
    """Un atacante sin la clave no puede recalcular hashes válidos (p. ej. con SHA-256 simple)."""
    _fill(ctx, 3)
    con = _raw(ctx.settings)
    import hashlib

    fake = hashlib.sha256(b"forged").hexdigest()
    con.execute("UPDATE audit_log SET actor='mallory', hash=? WHERE seq=3", (fake,))
    con.commit()
    assert not ctx.audit.verify().ok


def test_detects_different_key(settings: Settings, ctx: AppContext) -> None:
    _fill(ctx, 2)
    settings.audit_key_path.unlink()
    other = build_context(settings)  # genera una clave nueva
    assert not other.audit.verify().ok


def test_missing_anchor_file_is_warned(ctx: AppContext) -> None:
    _fill(ctx, 2)
    ctx.settings.audit_anchor_path.unlink()
    report = ctx.audit.verify()
    assert report.ok
    assert any("anclas" in w.message for w in report.warnings)


def test_rewrite_with_stolen_key_only_detected_by_external_checkpoint(ctx: AppContext) -> None:
    """Límite documentado: con la clave y acceso total, solo un checkpoint externo lo detecta."""
    _fill(ctx)
    checkpoint = ctx.audit.checkpoint()
    assert checkpoint is not None

    key = load_or_create_key(ctx.settings.audit_key_path)
    con = _raw(ctx.settings)
    rows = con.execute(
        "SELECT seq, ts, actor, action, target, details_json FROM audit_log ORDER BY seq"
    ).fetchall()
    con.execute("DELETE FROM audit_log")
    prev = GENESIS_HASH
    anchors = []
    for seq, ts, actor, action, target, details in rows:
        if seq == 2:
            actor = "mallory"
        digest = compute_entry_hash(
            key,
            seq=seq,
            ts=ts,
            actor=actor,
            action=action,
            target=target,
            details_json=details,
            prev_hash=prev,
        )
        con.execute(
            "INSERT INTO audit_log VALUES (?,?,?,?,?,?,?,?)",
            (seq, ts, actor, action, target, details, prev, digest),
        )
        anchors.append(json.dumps({"seq": seq, "hash": digest, "ts": ts}))
        prev = digest
    con.commit()
    ctx.settings.audit_anchor_path.write_text("\n".join(anchors) + "\n")

    assert ctx.audit.verify().errors == []  # indetectable solo con datos locales
    report = ctx.audit.verify(Checkpoint.parse(checkpoint.to_string()))
    assert not report.ok


def test_secrets_never_reach_the_log(ctx: AppContext) -> None:
    ctx.audit.record(
        "tester",
        "test.secret",
        "https://user:hunter2@example.test",
        {"api_key": "sk-proj-abcdefghijklmnopqrstuvwx", "note": "token ghp_" + "a" * 36},
    )
    dump = "\n".join(sqlite3.connect(ctx.settings.db_path).iterdump())
    for secret in ("hunter2", "sk-proj-abcdefghijklmnopqrstuvwx", "ghp_" + "a" * 36):
        assert secret not in dump


def test_invalid_action_rejected(ctx: AppContext) -> None:
    with pytest.raises(ValueError):
        ctx.audit.record("t", "DROP TABLE; --")


def test_key_file_is_private_and_not_in_db(ctx: AppContext) -> None:
    path = ctx.settings.audit_key_path
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    key_hex = path.read_text().strip()
    dump = "\n".join(sqlite3.connect(ctx.settings.db_path).iterdump())
    assert key_hex not in dump


def test_insecure_key_permissions_refused(ctx: AppContext) -> None:
    ctx.settings.audit_key_path.chmod(0o644)
    with pytest.raises(AuditKeyError):
        load_or_create_key(ctx.settings.audit_key_path)


def test_db_file_is_private(ctx: AppContext) -> None:
    _fill(ctx, 1)
    assert stat.S_IMODE(ctx.settings.db_path.stat().st_mode) == 0o600
