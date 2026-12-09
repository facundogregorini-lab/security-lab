"""Prompts versionados de las tareas de IA.

El texto vive en ``prompts/<tarea>_v<n>.md``. Cada ejecución registra el identificador,
la versión y el SHA-256 del texto, de modo que cualquier cambio queda reflejado en los
manifiestos y no se mezclan resultados de prompts distintos.
"""

from __future__ import annotations

from pathlib import Path

from security_lab.domain.ai import AITask
from security_lab.llm.gateway import PromptSpec

PROMPT_DIR = Path(__file__).parent / "prompts"
CURRENT_VERSIONS: dict[AITask, str] = {AITask.TRIAGE: "1", AITask.CODE_REVIEW: "1"}


def load_prompt(task: AITask, version: str | None = None) -> PromptSpec:
    version = version or CURRENT_VERSIONS[task]
    if not version.isdigit():
        raise ValueError(f"Versión de prompt no válida: {version!r}")
    path = PROMPT_DIR / f"{task.value}_v{version}.md"
    return PromptSpec(prompt_id=task.value, version=version, system=path.read_text("utf-8").strip())
