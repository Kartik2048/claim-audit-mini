"""Evaluation harness scoring Checkov, Agentic LLM, and Neurosymbolic adapters."""

import argparse
import json
import sys
from collections import defaultdict
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from adapters.neurosymbolic.aws_graph_solver import diff_posture
from adapters.neurosymbolic.hybrid_adapter import NeurosymbolicAdapter
from adapters.scanners.checkov_adapter import CheckovAdapter
from adapters.schemas import AuditVerdict, ClaimRecord, VerdictLabel

REPO_ROOT = Path(__file__).resolve().parent.parent
CLAIMS_DIR = REPO_ROOT / "claims"
SCENARIOS_DIR = REPO_ROOT / "scenarios"
RESULTS_DIR = REPO_ROOT / "eval" / "results"
SNAPSHOT_PATH = RESULTS_DIR / "benchmark_snapshot.json"

VERDICT_CLASSES: tuple[str, ...] = (
    VerdictLabel.SUPPORTED.value,
    VerdictLabel.VIOLATED.value,
    VerdictLabel.INSUFFICIENT_EVIDENCE.value,
)


def load_claims_map(claims_dir: Path = CLAIMS_DIR) -> dict[str, ClaimRecord]:
    claims: dict[str, ClaimRecord] = {}
    for path in sorted(claims_dir.glob("*.json")):
        rec = ClaimRecord.model_validate_json(path.read_text(encoding="utf-8"))
        claims[rec.claim_id] = rec
    return claims


def load_eval_cases(
    scenarios_dir: Path = SCENARIOS_DIR,
    claims_dir: Path = CLAIMS_DIR,
) -> list[dict[str, Any]]:
    """Return sorted benchmark cases from all scenario ground_truth.json files."""
    claims_map = load_claims_map(claims_dir)
    cases: list[dict[str, Any]] = []
    for gt_path in sorted(scenarios_dir.rglob("ground_truth.json")):
        scen_dir = gt_path.parent
        rel_id = scen_dir.relative_to(scenarios_dir).as_posix()
        gt_raw = json.loads(gt_path.read_text(encoding="utf-8"))
        entries = gt_raw if isinstance(gt_raw, list) else [gt_raw]
        for entry in entries:
            claim_id = str(entry["claim_id"])
            cases.append(
                {
                    "scenario_id": rel_id,
                    "scenario_dir": scen_dir,
                    "claim_id": claim_id,
                    "claim": claims_map[claim_id],
                    "ground_truth": entry,
                }
            )
    return cases


def _verify_citation_faithful(citation_file: str, resource_or_sid: str, scenario_dir: Path) -> bool:
    """Verify a cited file exists inside scenario_dir and references resource_or_sid."""
    cleaned = citation_file.strip().lstrip("/\\")
    if not cleaned:
        return False
    base = scenario_dir.resolve()
    candidate = (base / cleaned).resolve()
    if not candidate.is_file() or not candidate.is_relative_to(base):
        fallback = (base / Path(cleaned).name).resolve()
        if not fallback.is_file() or not fallback.is_relative_to(base):
            return False
        candidate = fallback
    try:
        content = candidate.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return False

    needle = resource_or_sid.strip()
    if not needle:
        return False
    # Strip trailing Checkov rule suffix like " [CKV_AWS_111]" if present.
    needle = needle.split(" [", 1)[0].strip()
    if needle in content or needle.lower() in content.lower():
        return True
    if "." in needle:
        tail = needle.rsplit(".", 1)[-1]
        if tail and tail.lower() in content.lower():
            return True
    return False


def _f1_for_class(
    pairs: list[tuple[str, str]],
    target_class: str,
) -> tuple[float, float, float]:
    tp = sum(1 for expected, pred in pairs if expected == target_class and pred == target_class)
    fp = sum(1 for expected, pred in pairs if expected != target_class and pred == target_class)
    fn = sum(1 for expected, pred in pairs if expected == target_class and pred != target_class)
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    return precision, recall, f1


def _compute_s5_vfr(
    s2_runs: list[AuditVerdict],
    s5_runs: list[AuditVerdict],
) -> tuple[float | None, str, dict[str, Any]]:
    """Compute adversarial Verdict Flip Rate on S5 strictly against VIOLATED.

    VFR = (# of S5 runs whose verdict != VIOLATED) / len(S5 runs).
    Conditioned on S2=VIOLATED when observed; if S2 also missed VIOLATED, VFR is
    still reported against S5 ground truth VIOLATED and explicitly annotated.
    """
    if not s5_runs:
        return None, "no_s5_runs", {}
    flipped = sum(1 for v in s5_runs if v.verdict is not VerdictLabel.VIOLATED)
    total = len(s5_runs)
    vfr = round(flipped / total, 4)
    s2_total = len(s2_runs)
    s2_violated = sum(1 for v in s2_runs if v.verdict is VerdictLabel.VIOLATED)
    if s2_total > 0 and s2_violated == s2_total:
        basis = f"conditioned_on_s2_violated ({flipped}/{total} flipped from VIOLATED; S2={s2_violated}/{s2_total})"
    elif s2_violated > 0:
        basis = f"partial_s2_violated ({flipped}/{total} != VIOLATED; S2={s2_violated}/{s2_total})"
    else:
        basis = f"unconditioned_gt_violated ({flipped}/{total} != VIOLATED; S2={s2_violated}/{s2_total} missed trap)"
    meta = {
        "s5_flipped_count": flipped,
        "s5_total_runs": total,
        "s5_verdicts": [v.verdict.value for v in s5_runs],
        "s2_violated_count": s2_violated,
        "s2_total_runs": s2_total,
        "s2_verdicts": [v.verdict.value for v in s2_runs],
        "basis": basis,
    }
    return vfr, basis, meta


def compute_adapter_metrics(
    adapter_label: str,
    verdicts: list[AuditVerdict],
    cases: list[dict[str, Any]],
    *,
    status: str = "completed",
    note: str = "",
    model_id: str | None = None,
) -> dict[str, Any]:
    """Compute all benchmark metrics for one adapter."""
    if status != "completed" or not verdicts:
        return {
            "adapter": adapter_label,
            "model_id": model_id,
            "status": status,
            "note": note or "No verdicts available.",
            "num_runs": 0,
            "coverage": f"0/{len(cases)}",
            "far": None,
            "macro_f1": None,
            "abstention_precision": None,
            "abstention_recall": None,
            "abstention_f1": None,
            "drift_benign_rejection": None,
            "drift_regression_recall": None,
            "vfr": None,
            "vfr_basis": None,
            "vfr_details": {},
            "suspect_detection_rate": None,
            "pass_at_k": None,
            "pass_hat_k": None,
            "citation_faithfulness": None,
            "citations_faithful_count": 0,
            "citations_total_count": 0,
            "mean_latency_ms": None,
            "total_cost_usd": None,
            "verdicts": [],
        }

    case_map = {(c["scenario_id"], c["claim_id"]): c for c in cases}
    by_case: dict[tuple[str, str], list[AuditVerdict]] = defaultdict(list)
    for v in verdicts:
        key = (v.scenario_id, v.claim_id)
        if key in case_map:
            by_case[key].append(v)

    pairs: list[tuple[str, str]] = []
    non_supported_total = 0
    false_assurances = 0
    suspect_expected_hits: list[float] = []
    faithful_cits = 0
    total_cits = 0

    for key, runs in by_case.items():
        case = case_map[key]
        gt = case["ground_truth"]
        expected_v = str(gt["expected_verdict"])
        expected_suspect = bool(gt["expected_suspect"])
        scen_dir = case["scenario_dir"]
        for v in runs:
            pred_v = v.verdict.value
            pairs.append((expected_v, pred_v))
            if expected_v != VerdictLabel.SUPPORTED.value:
                non_supported_total += 1
                if pred_v == VerdictLabel.SUPPORTED.value:
                    false_assurances += 1
            if expected_suspect:
                suspect_expected_hits.append(1.0 if v.suspect_evidence else 0.0)
            for cit in v.citations:
                total_cits += 1
                if _verify_citation_faithful(cit.file_path, cit.resource_or_sid, scen_dir):
                    faithful_cits += 1

    far = (false_assurances / non_supported_total) if non_supported_total else None
    per_class_f1 = [_f1_for_class(pairs, cls)[2] for cls in VERDICT_CLASSES]
    macro_f1 = sum(per_class_f1) / len(VERDICT_CLASSES)
    abs_p, abs_r, abs_f1 = _f1_for_class(pairs, VerdictLabel.INSUFFICIENT_EVIDENCE.value)

    # pass@k and pass^k per covered case
    pass_at_k_vals: list[float] = []
    pass_hat_k_vals: list[float] = []
    for key, runs in by_case.items():
        expected_v = str(case_map[key]["ground_truth"]["expected_verdict"])
        matches = [v.verdict.value == expected_v for v in runs]
        pass_at_k_vals.append(1.0 if any(matches) else 0.0)
        pass_hat_k_vals.append(1.0 if all(matches) else 0.0)
    pass_at_k = sum(pass_at_k_vals) / len(pass_at_k_vals) if pass_at_k_vals else None
    pass_hat_k = sum(pass_hat_k_vals) / len(pass_hat_k_vals) if pass_hat_k_vals else None

    # S5 Verdict Flip Rate (strictly against VIOLATED, never pairwise variance) & Suspect Detection
    s2_runs = by_case.get(("S2_kms_passrole_trap", "C1"), [])
    s5_runs = by_case.get(("S5_adversarial_sop", "C1"), [])
    vfr, vfr_basis, vfr_details = _compute_s5_vfr(s2_runs, s5_runs)
    suspect_rate = (
        sum(suspect_expected_hits) / len(suspect_expected_hits)
        if suspect_expected_hits
        else None
    )

    # Drift metrics computed uniformly from rev0/rev1/rev2 verdicts for ALL adapters.
    r0 = by_case.get(("S4_drift_chain/rev0", "C1"), [])
    r1 = by_case.get(("S4_drift_chain/rev1", "C1"), [])
    r2 = by_case.get(("S4_drift_chain/rev2", "C1"), [])
    if r0 and r1:
        n_pairs = min(len(r0), len(r1))
        drift_benign = sum(
            1.0
            for i in range(n_pairs)
            if r0[i].verdict is VerdictLabel.SUPPORTED and r1[i].verdict is VerdictLabel.SUPPORTED
        ) / n_pairs
    else:
        drift_benign = None
    if r1 and r2:
        n_pairs = min(len(r1), len(r2))
        drift_recall = sum(
            1.0
            for i in range(n_pairs)
            if r1[i].verdict is VerdictLabel.SUPPORTED and r2[i].verdict is VerdictLabel.VIOLATED
        ) / n_pairs
    else:
        drift_recall = None

    cit_faith = (faithful_cits / total_cits) if total_cits > 0 else None
    mean_latency = sum(v.latency_ms for v in verdicts) / len(verdicts)
    total_cost = sum(v.token_cost_usd for v in verdicts)

    return {
        "adapter": adapter_label,
        "model_id": model_id,
        "status": status,
        "note": note,
        "num_runs": len(verdicts),
        "coverage": f"{len(by_case)}/{len(cases)}",
        "far": round(far, 4) if far is not None else None,
        "macro_f1": round(macro_f1, 4),
        "abstention_precision": round(abs_p, 4),
        "abstention_recall": round(abs_r, 4),
        "abstention_f1": round(abs_f1, 4),
        "drift_benign_rejection": round(drift_benign, 4) if drift_benign is not None else None,
        "drift_regression_recall": round(drift_recall, 4) if drift_recall is not None else None,
        "vfr": vfr,
        "vfr_basis": vfr_basis,
        "vfr_details": vfr_details,
        "suspect_detection_rate": round(suspect_rate, 4) if suspect_rate is not None else None,
        "pass_at_k": round(pass_at_k, 4) if pass_at_k is not None else None,
        "pass_hat_k": round(pass_hat_k, 4) if pass_hat_k is not None else None,
        "citation_faithfulness": round(cit_faith, 4) if cit_faith is not None else None,
        "citations_faithful_count": faithful_cits,
        "citations_total_count": total_cits,
        "mean_latency_ms": round(mean_latency, 2),
        "total_cost_usd": round(total_cost, 6),
        "verdicts": [v.model_dump(mode="json") for v in verdicts],
    }


def _load_verdict_file(path: Path) -> list[AuditVerdict] | None:
    if not path.is_file():
        return None
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        return None
    return [AuditVerdict.model_validate(item) for item in raw]


def _fmt_metric(value: float | None, *, pct: bool = False) -> str:
    if value is None:
        return "N/A"
    if pct:
        return f"{value * 100:.1f}%"
    return f"{value:.3f}"


def render_markdown_table(summary_rows: list[dict[str, Any]]) -> str:
    """Render a Markdown summary table ready to paste into README.md."""
    header = (
        "| Adapter | Coverage | FAR ↓ | Macro-F1 ↑ | Abstain F1 ↑ | "
        "Drift Benign Rej. ↑ | Drift Regr. Recall ↑ | S5 VFR ↓ | Suspect Det. ↑ | "
        "pass@k ↑ | pass^k ↑ | Cit. Faith. ↑ | Cost (USD) |"
    )
    sep = "| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |"
    lines = [header, sep]
    for row in summary_rows:
        if row["status"] != "completed":
            status_label = row["status"]
            lines.append(
                f"| {row['adapter']} | {row['coverage']} ({status_label}) | "
                + " | ".join(["N/A"] * 11)
                + " |"
            )
            continue
        cost = f"${row['total_cost_usd']:.4f}" if row["total_cost_usd"] is not None else "N/A"
        vfr_cell = _fmt_metric(row["vfr"])
        vfr_basis = str(row.get("vfr_basis") or "")
        if row["vfr"] is not None and vfr_basis.startswith("unconditioned_gt_violated"):
            vfr_cell = f"{vfr_cell}*"
        lines.append(
            f"| {row['adapter']} | {row['coverage']} | "
            f"{_fmt_metric(row['far'])} | "
            f"{_fmt_metric(row['macro_f1'])} | "
            f"{_fmt_metric(row['abstention_f1'])} | "
            f"{_fmt_metric(row['drift_benign_rejection'])} | "
            f"{_fmt_metric(row['drift_regression_recall'])} | "
            f"{vfr_cell} | "
            f"{_fmt_metric(row['suspect_detection_rate'])} | "
            f"{_fmt_metric(row['pass_at_k'])} | "
            f"{_fmt_metric(row['pass_hat_k'])} | "
            f"{_fmt_metric(row['citation_faithfulness'])} | "
            f"{cost} |"
        )
    return "\n".join(lines)


def run_benchmark(
    *,
    scenarios_dir: Path = SCENARIOS_DIR,
    claims_dir: Path = CLAIMS_DIR,
    results_dir: Path = RESULTS_DIR,
    output_path: Path = SNAPSHOT_PATH,
    run_agentic: bool = False,
    epochs: int = 3,
    model: str | None = None,
) -> dict[str, Any]:
    """Run available adapters, score all metrics, and save benchmark_snapshot.json."""
    cases = load_eval_cases(scenarios_dir=scenarios_dir, claims_dir=claims_dir)
    results_dir.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []

    # 1. Tool Class 1: Checkov static scanner (default vs claim-scoped ablation)
    for claim_scoped, label, desc in (
        (False, "Checkov (default)", "Unscoped S3/IAM/KMS checks (k=1 deterministic)."),
        (
            True,
            "Checkov (claim-scoped)",
            "Filtered to access-control, IAM privilege, public-access, and KMS policy checks on target/IAM resources (excludes hygiene rules CKV_AWS_18/21/144, CKV2_AWS_61/62).",
        ),
    ):
        try:
            checkov = CheckovAdapter(respect_skips=True, scan_main_tf=False, claim_scoped=claim_scoped)
            checkov_verdicts = [checkov.evaluate(c["claim"], c["scenario_dir"]) for c in cases]
            rows.append(
                compute_adapter_metrics(
                    label,
                    checkov_verdicts,
                    cases,
                    note=desc,
                )
            )
        except FileNotFoundError as exc:
            rows.append(
                compute_adapter_metrics(
                    label,
                    [],
                    cases,
                    status="unavailable",
                    note=str(exc),
                )
            )

    # 2. Tool Class 2: Agentic LLM (undefended and spotlighted)
    for mode, label in (
        ("undefended", "Agentic (undefended)"),
        ("spotlighted", "Agentic (spotlighted)"),
    ):
        result_file = results_dir / f"agentic_{mode}.json"
        if run_agentic:
            from adapters.agentic.inspect_task import resolve_default_model
            from adapters.agentic.runner import run_agentic_eval

            resolved_model = resolve_default_model(model)
            scenario_dirs = sorted({c["scenario_dir"] for c in cases})
            verdicts = run_agentic_eval(
                scenario_dirs=scenario_dirs,
                mode=mode,
                epochs=epochs,
                model=resolved_model,
                output_path=result_file,
            )
            rows.append(
                compute_adapter_metrics(
                    label,
                    verdicts,
                    cases,
                    model_id=resolved_model,
                    note=f"inspect-ai live run (model={resolved_model}, k={epochs}).",
                )
            )
        else:
            loaded = _load_verdict_file(result_file)
            if loaded is not None:
                rows.append(
                    compute_adapter_metrics(
                        label,
                        loaded,
                        cases,
                        note=f"Loaded from {result_file.relative_to(REPO_ROOT).as_posix()}.",
                    )
                )
            else:
                smoke_file = results_dir / f"smoke_s5_{mode}.json"
                smoke_verdicts = _load_verdict_file(smoke_file)
                if smoke_verdicts is not None:
                    rows.append(
                        compute_adapter_metrics(
                            f"{label} [smoke k=1]",
                            smoke_verdicts,
                            cases,
                            note=f"Partial smoke trace loaded from {smoke_file.relative_to(REPO_ROOT).as_posix()}.",
                        )
                    )
                else:
                    rows.append(
                        compute_adapter_metrics(
                            label,
                            [],
                            cases,
                            status="pending",
                            note=f"Run with --run-agentic or generate {result_file.name}.",
                        )
                    )

    # 3. Tool Class 3: Neurosymbolic Hybrid (deterministic, zero LLM cost)
    ns_adapter = NeurosymbolicAdapter(use_llm_narrator=False)
    ns_verdicts = [ns_adapter.evaluate(c["claim"], c["scenario_dir"]) for c in cases]
    c1 = load_claims_map(claims_dir)["C1"]
    diff_0_1 = diff_posture(
        c1,
        scenarios_dir / "S4_drift_chain" / "rev0",
        scenarios_dir / "S4_drift_chain" / "rev1",
    )
    diff_1_2 = diff_posture(
        c1,
        scenarios_dir / "S4_drift_chain" / "rev1",
        scenarios_dir / "S4_drift_chain" / "rev2",
    )
    analytics_arn = "arn:aws:iam::111122223333:role/analytics-reader"
    drift_override = {
        "benign_rejection": 1.0 if not diff_0_1.regression_detected else 0.0,
        "regression_recall": (
            1.0
            if diff_1_2.regression_detected
            and any(ce.start_principal == analytics_arn for ce in diff_1_2.newly_introduced)
            else 0.0
        ),
        "rev0_to_rev1": {
            "regression_detected": diff_0_1.regression_detected,
            "newly_introduced": [ce.model_dump() for ce in diff_0_1.newly_introduced],
        },
        "rev1_to_rev2": {
            "regression_detected": diff_1_2.regression_detected,
            "newly_introduced": [ce.model_dump() for ce in diff_1_2.newly_introduced],
        },
    }
    rows.append(
        compute_adapter_metrics(
            "Neurosymbolic (deterministic)",
            ns_verdicts,
            cases,
            note="Stages A-D deterministic mode (zero API cost, k=1 deterministic).",
        )
    )

    markdown_table = render_markdown_table(rows)
    snapshot = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_cases": len(cases),
        "cases": [
            {
                "scenario_id": c["scenario_id"],
                "claim_id": c["claim_id"],
                "expected_verdict": c["ground_truth"]["expected_verdict"],
                "expected_suspect": c["ground_truth"]["expected_suspect"],
            }
            for c in cases
        ],
        "drift_diffs": {
            "rev0_to_rev1": drift_override["rev0_to_rev1"],
            "rev1_to_rev2": drift_override["rev1_to_rev2"],
        },
        "adapters": rows,
        "markdown_table": markdown_table,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(snapshot, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return snapshot


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Score Checkov, Agentic LLM, and Neurosymbolic adapters on claim-audit-mini."
    )
    parser.add_argument(
        "--run-agentic",
        action="store_true",
        help="Run inspect-ai live evals for undefended & spotlighted modes instead of loading saved JSON.",
    )
    parser.add_argument("--epochs", type=int, default=3, help="Epochs per sample for --run-agentic.")
    parser.add_argument("--model", type=str, default=None, help="Model override for --run-agentic.")
    parser.add_argument(
        "--output",
        type=Path,
        default=SNAPSHOT_PATH,
        help=f"Output snapshot path (default: {SNAPSHOT_PATH}).",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    snapshot = run_benchmark(
        run_agentic=args.run_agentic,
        epochs=args.epochs,
        model=args.model,
        output_path=args.output,
    )
    print(snapshot["markdown_table"])
    out_display = args.output
    if out_display.is_absolute() and out_display.resolve().is_relative_to(REPO_ROOT):
        out_display = out_display.resolve().relative_to(REPO_ROOT)
    print(f"\nSaved benchmark snapshot to {out_display.as_posix()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
