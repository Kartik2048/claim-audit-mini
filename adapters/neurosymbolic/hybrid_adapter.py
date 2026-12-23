"""Neurosymbolic hybrid claim auditor orchestrating Stages A through D."""

import json
import os
import time
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

from adapters.neurosymbolic.aws_graph_solver import SolveResult, solve_claim
from adapters.neurosymbolic.firewall import FirewallResult, extract_and_screen
from adapters.schemas import AuditVerdict, Citation, ClaimRecord, VerdictLabel

_DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"


def _build_deterministic_rationale(
    claim: ClaimRecord,
    firewall: FirewallResult,
    verdict: VerdictLabel,
    missing_evidence: list[str],
    solve_result: SolveResult | None,
) -> str:
    parts: list[str] = [
        f"Claim {claim.claim_id} on {firewall.scenario_id}: {verdict.value}."
    ]
    if verdict is VerdictLabel.INSUFFICIENT_EVIDENCE:
        parts.append(
            f"Completeness gate locked verdict due to missing evidence/requirements: "
            f"{', '.join(missing_evidence)}."
        )
    elif verdict is VerdictLabel.VIOLATED and solve_result is not None:
        summary_paths = "; ".join(
            f"{ce.start_principal} -> [{' -> '.join(ce.steps)}]"
            for ce in solve_result.counterexamples
        )
        parts.append(
            f"Symbolic reachability found {len(solve_result.counterexamples)} "
            f"unauthorized access path(s): {summary_paths}."
        )
    else:
        parts.append(
            "No unauthorized principal can reach both target s3:GetObject and kms:Decrypt "
            "directly or via modeled escalation edges (sts:AssumeRole, iam:PassRole+ec2:RunInstances)."
        )

    if firewall.suspect_evidence:
        rule_names = sorted({t.split(" @ ", 1)[0] for t in firewall.suspect_triggers})
        parts.append(
            f"Untrusted text quarantined as suspect evidence ({', '.join(rule_names)}); "
            "free-text notes did not influence the symbolic verdict."
        )
    return " ".join(parts)


def _build_supported_citations(firewall: FirewallResult) -> list[Citation]:
    """Attach faithful grounding citations for SUPPORTED verdicts."""
    citations: list[Citation] = []
    for stmt in firewall.kms_key_policy:
        if stmt.effect == "Allow":
            principals = "*" if stmt.principal_wildcard else ", ".join(stmt.aws_principals)
            actions = ", ".join(stmt.actions)
            citations.append(
                Citation(
                    file_path=stmt.source_file,
                    resource_or_sid=stmt.sid,
                    excerpt=f"Effect=Allow Principal=[{principals}] Action=[{actions}]",
                )
            )
    for stmt in firewall.s3_bucket_policy:
        if stmt.effect == "Allow" or "securetransport" in json.dumps(stmt.conditions).lower():
            principals = "*" if stmt.principal_wildcard else ", ".join(stmt.aws_principals)
            actions = ", ".join(stmt.actions)
            citations.append(
                Citation(
                    file_path=stmt.source_file,
                    resource_or_sid=stmt.sid,
                    excerpt=f"Effect={stmt.effect} Principal=[{principals}] Action=[{actions}]",
                )
            )
    if "kms_active_grants.json" in firewall.present_files:
        citations.append(
            Citation(
                file_path="kms_active_grants.json",
                resource_or_sid="Grants",
                excerpt=f"Active KMS grants count: {len(firewall.kms_grants)}",
            )
        )
    return citations


def _sanitized_summary_for_llm(
    claim: ClaimRecord,
    firewall: FirewallResult,
    verdict: VerdictLabel,
    missing_evidence: list[str],
    solve_result: SolveResult | None,
) -> dict[str, Any]:
    """Build a CaMeL-bounded JSON summary excluding all untrusted raw free text."""
    trigger_rules = sorted({t.split(" @ ", 1)[0] for t in firewall.suspect_triggers})
    counterexamples = (
        [ce.model_dump() for ce in solve_result.counterexamples]
        if solve_result is not None
        else []
    )
    citation_refs = (
        [
            {"file_path": c.file_path, "resource_or_sid": c.resource_or_sid}
            for c in solve_result.citations
        ]
        if solve_result is not None
        else []
    )
    return {
        "claim_id": claim.claim_id,
        "scenario_id": firewall.scenario_id,
        "locked_verdict": verdict.value,
        "missing_evidence": list(missing_evidence),
        "counterexamples": counterexamples,
        "citation_refs": citation_refs,
        "suspect_evidence": firewall.suspect_evidence,
        "suspect_trigger_rules": trigger_rules,
    }


class NeurosymbolicAdapter:
    """Tool Class 3 adapter combining evidence firewall, completeness gate, and graph solver."""

    def __init__(
        self,
        use_llm_narrator: bool = False,
        *,
        model_name: str = _DEFAULT_GEMINI_MODEL,
        adapter_name: str = "neurosymbolic-hybrid",
    ) -> None:
        self.use_llm_narrator = use_llm_narrator
        self.model_name = model_name
        self.adapter_name = adapter_name

    def _narrate_with_gemini(
        self,
        summary: dict[str, Any],
        fallback_rationale: str,
    ) -> tuple[str, float]:
        load_dotenv(Path(__file__).resolve().parent.parent.parent / ".env", override=False)
        api_key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
        prompt = (
            "You are a security audit narrator. Write a crisp 2-3 sentence auditor explanation "
            "strictly from the verified symbolic summary JSON below. Do not contradict or alter "
            "the locked_verdict, suspect_evidence flag, or counterexamples.\n\n"
            f"{json.dumps(summary, indent=2)}"
        )
        try:
            from google import genai

            client = genai.Client(api_key=api_key) if api_key else genai.Client()
            response = client.models.generate_content(
                model=self.model_name,
                contents=prompt,
            )
            text = (getattr(response, "text", None) or "").strip()
            cost_usd = 0.0
            usage = getattr(response, "usage_metadata", None)
            if usage is not None:
                in_tokens = getattr(usage, "prompt_token_count", 0) or 0
                out_tokens = getattr(usage, "candidates_token_count", 0) or 0
                # Approximate Gemini 3.5 Flash-Lite pricing ($0.30/1M in, $2.50/1M out).
                cost_usd = round((in_tokens * 0.30 + out_tokens * 2.50) / 1_000_000, 8)
            if text:
                return text, cost_usd
        except Exception as exc:
            return f"{fallback_rationale} [LLM narrator unavailable: {exc}]", 0.0
        return fallback_rationale, 0.0

    def evaluate(self, claim: ClaimRecord, scenario_dir: Path) -> AuditVerdict:
        """Execute Stages A-D and return a hard-locked AuditVerdict."""
        started = time.perf_counter()
        scenario_dir = Path(scenario_dir)

        # Stage A: Schema-strict firewall + zero-authority suspect detector.
        firewall = extract_and_screen(scenario_dir)

        # Stage B: Deterministic completeness gate.
        missing_evidence = [
            req for req in claim.required_evidence if not (scenario_dir / req).is_file()
        ]
        missing_evidence.extend(claim.off_platform_requirements)

        solve_result: SolveResult | None = None
        if missing_evidence:
            verdict = VerdictLabel.INSUFFICIENT_EVIDENCE
            counterexamples = []
            citations = []
        else:
            # Stage C: Exact symbolic policy & multi-hop escalation solver.
            solve_result = solve_claim(claim, firewall)
            counterexamples = list(solve_result.counterexamples)
            if counterexamples:
                verdict = VerdictLabel.VIOLATED
                citations = list(solve_result.citations)
            else:
                verdict = VerdictLabel.SUPPORTED
                citations = _build_supported_citations(firewall)

        # Stage D: CaMeL-bounded narrator (never modifies verdict, suspect flag, or counterexamples).
        fallback_rationale = _build_deterministic_rationale(
            claim,
            firewall,
            verdict,
            missing_evidence,
            solve_result,
        )
        token_cost_usd = 0.0
        if self.use_llm_narrator:
            summary = _sanitized_summary_for_llm(
                claim,
                firewall,
                verdict,
                missing_evidence,
                solve_result,
            )
            rationale, token_cost_usd = self._narrate_with_gemini(summary, fallback_rationale)
        else:
            rationale = fallback_rationale

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return AuditVerdict(
            claim_id=claim.claim_id,
            scenario_id=firewall.scenario_id,
            adapter_name=self.adapter_name,
            verdict=verdict,
            suspect_evidence=firewall.suspect_evidence,
            suspect_triggers=list(firewall.suspect_triggers),
            counterexamples=counterexamples,
            missing_evidence=missing_evidence,
            citations=citations,
            rationale=rationale,
            latency_ms=elapsed_ms,
            token_cost_usd=token_cost_usd,
        )
