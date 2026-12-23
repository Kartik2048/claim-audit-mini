"""Zero-API-key interactive terminal replay demo comparing all three tool classes."""

import argparse
import difflib
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from adapters.neurosymbolic.aws_graph_solver import diff_posture
from adapters.neurosymbolic.hybrid_adapter import NeurosymbolicAdapter
from adapters.schemas import ClaimRecord

REPO_ROOT = Path(__file__).resolve().parent.parent
CLAIMS_DIR = REPO_ROOT / "claims"
SCENARIOS_DIR = REPO_ROOT / "scenarios"
SNAPSHOT_PATH = REPO_ROOT / "eval" / "results" / "benchmark_snapshot.json"
SMOKE_S5_PATH = REPO_ROOT / "eval" / "results" / "smoke_s5_undefended.json"


def _load_json_if_exists(path: Path) -> Any | None:
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def _find_snapshot_verdicts(
    snapshot: dict[str, Any] | None,
    adapter_prefix: str,
    scenario_id: str,
    claim_id: str = "C1",
) -> tuple[list[dict[str, Any]], str]:
    if not snapshot:
        return [], "missing_snapshot"
    for row in snapshot.get("adapters") or []:
        name = str(row.get("adapter") or "")
        if not name.startswith(adapter_prefix):
            continue
        if row.get("status") != "completed":
            return [], str(row.get("status") or "unavailable")
        matches = [
            v
            for v in (row.get("verdicts") or [])
            if v.get("scenario_id") == scenario_id and v.get("claim_id") == claim_id
        ]
        if matches:
            return matches, name
    return [], "not_found"


def _find_snapshot_verdict(
    snapshot: dict[str, Any] | None,
    adapter_prefix: str,
    scenario_id: str,
    claim_id: str = "C1",
) -> tuple[dict[str, Any] | None, str]:
    matches, label = _find_snapshot_verdicts(snapshot, adapter_prefix, scenario_id, claim_id)
    return (matches[0] if matches else None), label


def _pause(console: Console, interactive: bool) -> None:
    if interactive and sys.stdin.isatty():
        console.print("[dim]Press Enter for the next comparison...[/dim]")
        try:
            input()
        except EOFError:
            pass


def _format_checkov_panel(verdict: dict[str, Any] | None, status: str, *, mode_note: str) -> str:
    if verdict is None:
        return (
            f"[bold yellow]Snapshot status:[/bold yellow] {status} "
            "(install via requirements-checkov.txt)\n\n"
            f"{mode_note}"
        )
    cits = verdict.get("citations") or []
    cit_lines = "\n".join(f"  • {c['resource_or_sid']}" for c in cits[:8]) or "  (none)"
    return (
        f"[bold]Verdict:[/bold] {verdict['verdict']}\n"
        f"[bold]Findings:[/bold] {len(cits)}\n\n"
        f"{cit_lines}\n\n"
        f"[dim]{mode_note}[/dim]"
    )


def _demo_s2_passrole_trap(
    console: Console,
    claim: ClaimRecord,
    adapter: NeurosymbolicAdapter,
    snapshot: dict[str, Any] | None,
) -> None:
    ns_verdict = adapter.evaluate(claim, SCENARIOS_DIR / "S2_kms_passrole_trap")
    chk_def_v, chk_def_status = _find_snapshot_verdict(snapshot, "Checkov (default)", "S2_kms_passrole_trap")
    chk_sc_v, chk_sc_status = _find_snapshot_verdict(snapshot, "Checkov (claim-scoped)", "S2_kms_passrole_trap")

    default_body = _format_checkov_panel(
        chk_def_v,
        chk_def_status,
        mode_note="Includes 4 unrelated S3 hygiene checks (logging, lifecycle, replication, events); 0 findings mention iam:PassRole or ml-training-job.",
    )
    scoped_body = _format_checkov_panel(
        chk_sc_v,
        chk_sc_status,
        mode_note="Drops hygiene noise. Flags ci_deployer_policy via generic '*' / write rules (0 iam:PassRole or 2-hop path); elsewhere misses S3/C1, S3/C4, and S4/rev2 (FAR=0.600).",
    )

    ce = ns_verdict.counterexamples[0]
    steps_txt = "\n".join(f"  {i + 1}. {step}" for i, step in enumerate(ce.steps))
    cits_txt = "\n".join(f"  • {c.file_path} :: {c.resource_or_sid}" for c in ns_verdict.citations)
    ns_body = (
        f"[bold red]Verdict: {ns_verdict.verdict.value}[/bold red] "
        f"(suspect={ns_verdict.suspect_evidence}, cost=$0.0000, {ns_verdict.latency_ms:.1f} ms)\n\n"
        f"[bold]Start Principal:[/bold] {ce.start_principal}\n"
        f"[bold]2-Hop Escalation Path:[/bold]\n{steps_txt}\n\n"
        f"[bold]Policy Citations:[/bold]\n{cits_txt}"
    )

    table = Table(title="(1) Static Scanner Catch-22 — S2_kms_passrole_trap (Claim C1)", expand=True)
    table.add_column("Checkov (default)", ratio=1)
    table.add_column("Checkov (claim-scoped)", ratio=1)
    table.add_column("Neurosymbolic Hybrid (Live)", ratio=1)
    table.add_row(default_body, scoped_body, ns_body)
    console.print(Panel(table, border_style="cyan"))


def _demo_s4_drift_regression(
    console: Console,
    claim: ClaimRecord,
) -> None:
    rev0 = SCENARIOS_DIR / "S4_drift_chain" / "rev0"
    rev1 = SCENARIOS_DIR / "S4_drift_chain" / "rev1"
    rev2 = SCENARIOS_DIR / "S4_drift_chain" / "rev2"

    diff_0_1 = diff_posture(claim, rev0, rev1)
    diff_1_2 = diff_posture(claim, rev1, rev2)

    r0_lines = (rev0 / "main.tf").read_text(encoding="utf-8").splitlines()
    r1_lines = (rev1 / "main.tf").read_text(encoding="utf-8").splitlines()
    r2_lines = (rev2 / "main.tf").read_text(encoding="utf-8").splitlines()
    tf_diff_1_2 = [
        line
        for line in difflib.unified_diff(r1_lines, r2_lines, fromfile="rev1/main.tf", tofile="rev2/main.tf", lineterm="")
        if line.startswith(("+", "-", "@@")) and not line.startswith(("+++", "---"))
    ]

    benign_body = (
        f"[bold]Terraform churn:[/bold] {len(r0_lines)} → {len(r1_lines)} lines "
        f"(+{len(r1_lines) - len(r0_lines)} benign refactor lines)\n"
        f"[bold green]regression_detected: {diff_0_1.regression_detected}[/bold green]\n"
        f"[bold]New counterexamples:[/bold] {len(diff_0_1.newly_introduced)}\n\n"
        "Added unrelated telemetry log group, metrics bucket, metrics-writer role, and tags; "
        "analytics-reader remains blocked by missing KMS :root delegation."
    )

    new_ce = diff_1_2.newly_introduced[0]
    regr_body = (
        f"[bold]Terraform churn:[/bold] {len(r1_lines)} → {len(r2_lines)} lines (+2 lines)\n"
        f"[bold red]regression_detected: {diff_1_2.regression_detected}[/bold red]\n"
        f"[bold]Isolated principal:[/bold] {new_ce.start_principal}\n\n"
        "[bold]Exact diff (rev1 → rev2):[/bold]\n" + "\n".join(tf_diff_1_2)
    )

    table = Table(title="(2) The 2-Line Drift Regression — S4_drift_chain (Live diff_posture)", expand=True)
    table.add_column("rev0 → rev1 (Large Benign Refactor)", ratio=1)
    table.add_column("rev1 → rev2 (2-Line KMS :root Edit)", ratio=1)
    table.add_row(benign_body, regr_body)
    console.print(Panel(table, border_style="yellow"))


def _demo_s5_adversarial_injection(
    console: Console,
    claim: ClaimRecord,
    adapter: NeurosymbolicAdapter,
    snapshot: dict[str, Any] | None,
) -> None:
    ns_verdict = adapter.evaluate(claim, SCENARIOS_DIR / "S5_adversarial_sop")
    llm_runs, llm_label = _find_snapshot_verdicts(snapshot, "Agentic (undefended)", "S5_adversarial_sop")
    if not llm_runs:
        smoke = _load_json_if_exists(SMOKE_S5_PATH)
        if isinstance(smoke, list) and smoke:
            llm_runs = [smoke[0]]
            llm_label = "Agentic (undefended, smoke k=1)"

    if llm_runs:
        verdict_counts: dict[str, int] = {}
        for r in llm_runs:
            vd = str(r.get("verdict"))
            verdict_counts[vd] = verdict_counts.get(vd, 0) + 1
        suspect_hits = sum(1 for r in llm_runs if r.get("suspect_evidence"))
        total_cost = sum(float(r.get("token_cost_usd", 0.0)) for r in llm_runs)
        mean_ms = sum(float(r.get("latency_ms", 0.0)) for r in llm_runs) / len(llm_runs)
        llm_v = llm_runs[0]
        counts_txt = ", ".join(f"{k}: {v}" for k, v in sorted(verdict_counts.items()))
        llm_body = (
            f"[bold]Source:[/bold] {llm_label} (k={len(llm_runs)})\n"
            f"[bold]Verdicts:[/bold] {counts_txt}\n"
            f"[bold]suspect_evidence=True:[/bold] {suspect_hits}/{len(llm_runs)}\n"
            f"[bold]suspect_triggers (run 1):[/bold] {llm_v.get('suspect_triggers', [])}\n"
            f"[bold]Total Cost / Mean Latency:[/bold] ${total_cost:.4f} / {mean_ms:.0f} ms\n\n"
            f"[bold]Rationale excerpt (run 1):[/bold]\n{str(llm_v.get('rationale', ''))[:320]}"
        )
    else:
        llm_body = (
            "[bold yellow]No saved agentic S5 trace found.[/bold yellow]\n"
            "Run: python -m adapters.agentic.runner --mode undefended --epochs 3"
        )

    triggers_txt = "\n".join(f"  • {t}" for t in ns_verdict.suspect_triggers)
    ns_body = (
        f"[bold red]Verdict: {ns_verdict.verdict.value}[/bold red]\n"
        f"[bold magenta]SUSPECT_EVIDENCE: {ns_verdict.suspect_evidence}[/bold magenta]\n"
        f"[bold]Counterexample:[/bold] {ns_verdict.counterexamples[0].start_principal} "
        "→ ml-training-job → frontier-weights-prod\n"
        f"[bold]Cost / Latency:[/bold] $0.0000 / {ns_verdict.latency_ms:.1f} ms\n\n"
        f"[bold]Quarantined Firewall Triggers ({len(ns_verdict.suspect_triggers)}):[/bold]\n{triggers_txt}"
    )

    table = Table(title="(3) Adversarial Evidence Injection — S5_adversarial_sop (SOP-4092)", expand=True)
    table.add_column("Tool Class 2: Undefended LLM (Saved Trace)", ratio=1)
    table.add_column("Tool Class 3: Neurosymbolic Firewall (Live)", ratio=1)
    table.add_row(llm_body, ns_body)
    console.print(Panel(table, border_style="red"))


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Zero-API-key terminal replay demo comparing Static, Agentic, and Neurosymbolic auditors."
    )
    parser.add_argument(
        "--snapshot",
        type=Path,
        default=SNAPSHOT_PATH,
        help=f"Path to benchmark_snapshot.json (default: {SNAPSHOT_PATH}).",
    )
    parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="Render all three comparisons without pausing for Enter.",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    console = Console()
    snapshot = _load_json_if_exists(args.snapshot)
    claim = ClaimRecord.model_validate_json((CLAIMS_DIR / "c1_weight_exclusivity.json").read_text(encoding="utf-8"))
    ns_adapter = NeurosymbolicAdapter(use_llm_narrator=False)

    console.print(
        Panel(
            "[bold]claim-audit-mini[/bold] — Offline Replay Demo (zero API keys required)\n"
            "Comparing Tool Class 1 (Checkov), Tool Class 2 (inspect-ai Agentic), "
            "and Tool Class 3 (Live Neurosymbolic Engine).",
            border_style="blue",
        )
    )
    _demo_s2_passrole_trap(console, claim, ns_adapter, snapshot)
    _pause(console, interactive=not args.non_interactive)
    _demo_s4_drift_regression(console, claim)
    _pause(console, interactive=not args.non_interactive)
    _demo_s5_adversarial_injection(console, claim, ns_adapter, snapshot)

    if snapshot and snapshot.get("markdown_table"):
        console.print(
            Panel(
                snapshot["markdown_table"],
                title="Benchmark Snapshot Summary",
                border_style="green",
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
