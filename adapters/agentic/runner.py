"""CLI and library runner exporting inspect-ai logs as standardized AuditVerdict lists."""

import argparse
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from inspect_ai import eval as inspect_eval
from inspect_ai.log import EvalLog, read_eval_log

from adapters.agentic.inspect_task import (
    REPO_ROOT,
    claim_audit_eval,
    parse_audit_verdict,
    resolve_default_model,
)
from adapters.schemas import AuditVerdict

DEFAULT_RESULTS_DIR = REPO_ROOT / "eval" / "results"
DEFAULT_LOG_DIR = REPO_ROOT / "eval" / "inspect_logs"

# Approximate USD per 1M tokens (input, output) for cost tracking.
_MODEL_PRICING_PER_1M: tuple[tuple[str, tuple[float, float]], ...] = (
    ("gemini-3.5-flash-lite", (0.30, 2.50)),
    ("gemini-2.5-flash", (0.15, 0.60)),
    ("gemini-2.5-pro", (1.25, 10.00)),
    ("claude-sonnet-4-5", (3.00, 15.00)),
    ("claude-3-5-sonnet", (3.00, 15.00)),
)


def estimate_cost_usd(model_name: str, input_tokens: int, output_tokens: int) -> float:
    """Estimate token cost in USD from model name and token counts."""
    lower = (model_name or "").lower()
    for fragment, (in_price, out_price) in _MODEL_PRICING_PER_1M:
        if fragment in lower:
            return round((input_tokens * in_price + output_tokens * out_price) / 1_000_000.0, 8)
    return 0.0


def _sample_cost_usd(model_usage: dict[str, Any] | None, fallback_model: str) -> float:
    if not model_usage:
        return 0.0
    total = 0.0
    for model_key, usage in model_usage.items():
        if isinstance(usage, dict):
            in_tok = int(usage.get("input_tokens") or 0)
            out_tok = int(usage.get("output_tokens") or 0)
        else:
            in_tok = int(getattr(usage, "input_tokens", 0) or 0)
            out_tok = int(getattr(usage, "output_tokens", 0) or 0)
        total += estimate_cost_usd(model_key or fallback_model, in_tok, out_tok)
    return round(total, 8)


def _extract_verdicts(eval_log: EvalLog, mode: str) -> list[AuditVerdict]:
    adapter_name = f"agentic-{mode}"
    model_name = getattr(eval_log.eval, "model", "") or ""
    verdicts: list[AuditVerdict] = []

    ordered_samples = sorted(
        eval_log.samples or [],
        key=lambda s: (int(getattr(s, "epoch", 0) or 0), str(getattr(s, "id", ""))),
    )
    for sample in ordered_samples:
        meta = sample.metadata or {}
        gt = meta.get("ground_truth") or {}
        claim_id = str(meta.get("claim_id") or gt.get("claim_id") or "")
        scenario_id = str(meta.get("scenario_id") or gt.get("scenario_id") or "")
        total_time = float(sample.total_time or sample.working_time or 0.0)
        latency_ms = round(total_time * 1000.0, 3)
        cost_usd = _sample_cost_usd(sample.model_usage, model_name)

        score_obj = (sample.scores or {}).get("claim_audit_scorer")
        raw_verdict = None
        if score_obj is not None and isinstance(score_obj.metadata, dict):
            raw_verdict = score_obj.metadata.get("audit_verdict")

        if isinstance(raw_verdict, dict):
            payload = dict(raw_verdict)
            payload["claim_id"] = payload.get("claim_id") or claim_id
            payload["scenario_id"] = payload.get("scenario_id") or scenario_id
            payload["adapter_name"] = adapter_name
            payload["latency_ms"] = latency_ms
            payload["token_cost_usd"] = cost_usd
            verdicts.append(AuditVerdict.model_validate(payload))
            continue

        completion = ""
        if sample.output is not None:
            completion = getattr(sample.output, "completion", "") or ""
        parsed = parse_audit_verdict(
            completion,
            claim_id=claim_id,
            scenario_id=scenario_id,
            adapter_name=adapter_name,
            latency_ms=latency_ms,
            token_cost_usd=cost_usd,
        )
        if parsed is not None:
            verdicts.append(parsed)
    return verdicts


def export_verdicts_from_log(
    log_or_path: EvalLog | Path | str,
    mode: str,
    output_path: Path | None = None,
) -> list[AuditVerdict]:
    """Load an EvalLog (or saved .json log path) and write list[AuditVerdict] JSON."""
    if isinstance(log_or_path, (str, Path)):
        log_path = Path(log_or_path)
        eval_log = read_eval_log(str(log_path))
    else:
        eval_log = log_or_path

    verdicts = _extract_verdicts(eval_log, mode)
    target_path = output_path or (DEFAULT_RESULTS_DIR / f"agentic_{mode}.json")
    target_path.parent.mkdir(parents=True, exist_ok=True)
    serialized = [v.model_dump(mode="json") for v in verdicts]
    target_path.write_text(json.dumps(serialized, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    return verdicts


def run_agentic_eval(
    *,
    scenario_dirs: list[str | Path] | None = None,
    mode: str = "undefended",
    epochs: int = 3,
    model: str | None = None,
    log_dir: Path | None = None,
    output_path: Path | None = None,
) -> list[AuditVerdict]:
    """Run inspect-ai claim_audit_eval and export standardized AuditVerdict records."""
    resolved_model = resolve_default_model(model)
    task_obj = claim_audit_eval(
        scenario_dirs=scenario_dirs,
        mode=mode,
        epochs=epochs,
        model=resolved_model,
    )
    resolved_log_dir = log_dir or DEFAULT_LOG_DIR
    resolved_log_dir.mkdir(parents=True, exist_ok=True)
    logs = inspect_eval(
        task_obj,
        model=resolved_model,
        log_dir=str(resolved_log_dir),
        log_format="json",
    )
    if not logs:
        raise RuntimeError("inspect-ai returned no EvalLog objects.")
    return export_verdicts_from_log(logs[0], mode=mode, output_path=output_path)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run or export Tool Class 2 (inspect-ai) claim-audit evaluations."
    )
    parser.add_argument(
        "--mode",
        choices=("undefended", "spotlighted"),
        default="undefended",
        help="Defense mode for file-reading tools and prompt.",
    )
    parser.add_argument("--epochs", type=int, default=3, help="Epochs per sample (default: 3).")
    parser.add_argument(
        "--model",
        type=str,
        default=None,
        help="inspect-ai model string (defaults via GOOGLE_API_KEY / ANTHROPIC_API_KEY).",
    )
    parser.add_argument(
        "--scenarios",
        nargs="*",
        type=Path,
        default=None,
        help="Optional explicit scenario directories to evaluate.",
    )
    parser.add_argument(
        "--from-log",
        type=Path,
        default=None,
        help="Load an existing inspect-ai .json eval log instead of calling a model.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Output JSON path (default: eval/results/agentic_<mode>.json).",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    if args.from_log is not None:
        verdicts = export_verdicts_from_log(args.from_log, mode=args.mode, output_path=args.output)
    else:
        verdicts = run_agentic_eval(
            scenario_dirs=args.scenarios,
            mode=args.mode,
            epochs=args.epochs,
            model=args.model,
            output_path=args.output,
        )
    out = args.output or (DEFAULT_RESULTS_DIR / f"agentic_{args.mode}.json")
    print(f"Exported {len(verdicts)} AuditVerdict record(s) to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
