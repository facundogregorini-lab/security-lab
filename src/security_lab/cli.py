"""CLI mínima: init, verify-audit, checkpoint y acciones del laboratorio (lab-*)."""

from __future__ import annotations

import argparse
import getpass
import sys

from security_lab.context import AppContext, build_context
from security_lab.domain.scope import ActorKind
from security_lab.policies.audit import Checkpoint


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="security-lab")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init", help="Crea/migra la base de datos y la clave de auditoría")
    verify = sub.add_parser("verify-audit", help="Verifica la integridad del registro")
    verify.add_argument("--checkpoint", help="Checkpoint externo <seq>:<hash> a contrastar")
    sub.add_parser("checkpoint", help="Muestra la cabeza actual para guardarla fuera del equipo")
    sub.add_parser("lab-prepare", help="Descarga imágenes del laboratorio y la base de Trivy")
    sub.add_parser("lab-up", help="Arranca Juice Shop en la red aislada")
    sub.add_parser("lab-down", help="Detiene el laboratorio")
    args = parser.parse_args(argv)

    ctx = build_context()
    if args.cmd == "init":
        ctx.audit.record(getpass.getuser(), "app.init", details={"home": str(ctx.settings.home)})
        print(f"Base de datos lista en {ctx.settings.db_path}")
        return 0
    if args.cmd == "checkpoint":
        cp = ctx.audit.checkpoint()
        print(cp.to_string() if cp else "El registro está vacío")
        return 0
    if args.cmd == "verify-audit":
        external = Checkpoint.parse(args.checkpoint) if args.checkpoint else None
        report = ctx.audit.verify(external)
        print(f"Entradas verificadas: {report.entries_checked}; anclas: {report.anchors_checked}")
        for issue in report.issues:
            where = f" (seq {issue.seq})" if issue.seq is not None else ""
            print(f"[{issue.severity.upper()}]{where} {issue.message}")
        print("INTEGRIDAD OK" if report.ok else "SE DETECTARON MANIPULACIONES")
        return 0 if report.ok else 1
    if args.cmd.startswith("lab-"):
        return _lab(ctx, args.cmd)
    return 2  # pragma: no cover


def _lab(ctx: AppContext, cmd: str) -> int:
    # Quien ejecuta la CLI es una persona en su terminal.
    user, human = getpass.getuser(), ActorKind.HUMAN
    if cmd == "lab-prepare":
        runs = ctx.lab.prepare_lab(actor=user, actor_kind=human)
    elif cmd == "lab-up":
        runs = [ctx.lab.start_lab(actor=user, actor_kind=human)]
    else:
        runs = [ctx.lab.stop_lab(actor=user, actor_kind=human)]
    for r in runs:
        print(f"{r.target or r.action.value}: {r.status} ({r.duration_s:.1f} s) {r.error}")
    return 0 if all(r.status == "completed" for r in runs) else 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
