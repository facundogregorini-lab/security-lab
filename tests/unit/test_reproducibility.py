from security_lab.domain.enums import ExperimentMode, ProviderKind, ProviderTrust
from security_lab.domain.reproducibility import (
    Conditions,
    InferenceParams,
    ModelSpec,
    PromptRef,
    Results,
    RunManifest,
    ToolVersion,
)


def _conditions(**overrides: object) -> Conditions:
    base: dict[str, object] = {
        "mode": ExperimentMode.TOOLS_PLUS_AI,
        "model": ModelSpec(
            provider_kind=ProviderKind.OLLAMA,
            provider_name="ollama-local",
            trust=ProviderTrust.LOCAL,
            model_name="qwen2.5-coder:7b",
            model_digest="sha256:abc",
        ),
        "inference": InferenceParams(temperature=0.0, seed=42),
        "tools": (ToolVersion(name="semgrep", version="1.90.0"),),
        "prompts": (PromptRef(prompt_id="classify", version="1", sha256="f" * 64),),
    }
    base.update(overrides)
    return Conditions(**base)  # type: ignore[arg-type]


def test_key_ignores_results_and_runtime() -> None:
    a = RunManifest(conditions=_conditions())
    b = RunManifest(conditions=_conditions(), results=Results(tokens_in=999, cost_usd=1.5))
    assert a.equivalence_key() == b.equivalence_key()


def test_key_changes_with_prompt_version() -> None:
    a = RunManifest(conditions=_conditions())
    b = RunManifest(
        conditions=_conditions(
            prompts=(PromptRef(prompt_id="classify", version="2", sha256="f" * 64),)
        )
    )
    assert a.equivalence_key() != b.equivalence_key()


def test_key_changes_with_inference_params_and_mode() -> None:
    base = RunManifest(conditions=_conditions()).equivalence_key()
    temp = RunManifest(conditions=_conditions(inference=InferenceParams(temperature=0.7, seed=42)))
    mode = RunManifest(conditions=_conditions(mode=ExperimentMode.AI_CODE_REVIEW))
    assert len({base, temp.equivalence_key(), mode.equivalence_key()}) == 3


def test_manifest_records_runtime() -> None:
    m = RunManifest(conditions=_conditions(mode=ExperimentMode.TOOLS_ONLY, model=None))
    assert m.runtime.python_version
    assert m.runtime.app_version
