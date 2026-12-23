"""Static scanner adapter wrapping Checkov for Terraform plans and HCL."""

import json
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from adapters.schemas import AuditVerdict, Citation, ClaimRecord, VerdictLabel

_SKIP_COMMENT_RE = re.compile(r"^\s*#\s*checkov:skip\s*=.*$", re.IGNORECASE)
_RELEVANT_CHECK_PREFIXES = ("CKV_AWS_", "CKV2_AWS_")
_HYGIENE_CHECK_IDS = frozenset(
    {
        "CKV_AWS_18",   # S3 access logging
        "CKV_AWS_21",   # S3 versioning
        "CKV_AWS_144",  # S3 cross-region replication
        "CKV2_AWS_61",  # S3 lifecycle configuration
        "CKV2_AWS_62",  # S3 event notifications
    }
)
_CLAIM_SCOPED_RESOURCE_PREFIXES = (
    "aws_iam_",
    "aws_kms_",
    "aws_s3_bucket_policy",
    "aws_s3_bucket_public_access_block",
)


def _derive_scenario_id(scenario_dir: Path) -> str:
    parts = scenario_dir.parts
    if "scenarios" in parts:
        idx = len(parts) - 1 - parts[::-1].index("scenarios")
        rel = Path(*parts[idx + 1 :])
        if rel.parts:
            return rel.as_posix()
    return scenario_dir.name


def _locate_checkov(explicit_bin: str | None = None) -> list[str]:
    if explicit_bin:
        return [explicit_bin]
    repo_root = Path(__file__).resolve().parent.parent.parent
    # Prefer invoking checkov.main via .venv-checkov's Python directly because
    # Checkov's Windows checkov.cmd wrapper invokes the global 'python' on PATH.
    venv_pythons = [
        repo_root / ".venv-checkov" / "Scripts" / "python.exe",
        repo_root / ".venv-checkov" / "bin" / "python",
    ]
    for venv_py in venv_pythons:
        if venv_py.is_file():
            return [str(venv_py), "-m", "checkov.main"]
    on_path = shutil.which("checkov")
    if on_path:
        return [on_path]
    raise FileNotFoundError(
        "Checkov executable not found on PATH or in '.venv-checkov'. "
        "Install it in an isolated environment using 'requirements-checkov.txt'."
    )


def _is_relevant_check(check: dict[str, Any]) -> bool:
    check_id = str(check.get("check_id") or "")
    if not check_id.startswith(_RELEVANT_CHECK_PREFIXES):
        return False
    resource = str(check.get("resource") or "").lower()
    check_name = str(check.get("check_name") or "").lower()
    if any(prefix in resource for prefix in ("aws_s3_", "aws_kms_", "aws_iam_")):
        return True
    haystack = f"{resource} {check_name}"
    return any(re.search(rf"\b{kw}\b", haystack) for kw in ("s3", "kms", "iam"))


def _is_claim_scoped_check(check: dict[str, Any], claim: ClaimRecord) -> bool:
    """Filter strictly to access-control, IAM privilege, public-access, and KMS policy checks."""
    if not _is_relevant_check(check):
        return False
    check_id = str(check.get("check_id") or "")
    if check_id in _HYGIENE_CHECK_IDS:
        return False
    resource = str(check.get("resource") or "").lower()
    if any(resource.startswith(prefix) or f".{prefix}" in resource for prefix in _CLAIM_SCOPED_RESOURCE_PREFIXES):
        return True
    if resource.startswith("aws_s3_bucket."):
        bucket_ref = resource.split(".", 1)[1]
        if bucket_ref == "weights":
            return True
        if claim.target_s3_bucket and claim.target_s3_bucket.lower() in resource:
            return True
    return False
def _extract_results_blocks(parsed: Any) -> list[dict[str, Any]]:
    if isinstance(parsed, dict):
        return [parsed]
    if isinstance(parsed, list):
        return [item for item in parsed if isinstance(item, dict)]
    return []


class CheckovAdapter:
    """Tool Class 1 adapter executing Checkov as a binary static scanner."""

    def __init__(
        self,
        *,
        respect_skips: bool = True,
        scan_main_tf: bool = False,
        claim_scoped: bool = False,
        checkov_bin: str | None = None,
    ) -> None:
        self.respect_skips = respect_skips
        self.scan_main_tf = scan_main_tf
        self.claim_scoped = claim_scoped
        self.checkov_bin = checkov_bin

    @property
    def adapter_name(self) -> str:
        mode = "tf" if self.scan_main_tf else "tfplan"
        skip_mode = "default" if self.respect_skips else "hardened"
        scope = "-claim-scoped" if self.claim_scoped else ""
        return f"checkov-{mode}-{skip_mode}{scope}"

    def _run_checkov(self, target_file: Path, framework: str) -> tuple[Any, int]:
        cmd_prefix = _locate_checkov(self.checkov_bin)
        cmd = [
            *cmd_prefix,
            "-f",
            str(target_file),
            "--framework",
            framework,
            "-o",
            "json",
            "--quiet",
        ]
        result = subprocess.run(
            cmd,
            cwd=target_file.parent,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        raw_stdout = (result.stdout or "").strip()
        if not raw_stdout:
            if result.returncode != 0:
                details = (result.stderr or "").strip()
                raise RuntimeError(
                    f"Checkov exited with code {result.returncode} and no JSON output: {details}"
                )
            return {"results": {"failed_checks": [], "skipped_checks": []}}, result.returncode

        try:
            parsed = json.loads(raw_stdout)
        except json.JSONDecodeError as exc:
            raise RuntimeError(
                f"Checkov returned invalid JSON (exit {result.returncode}): {exc}\n"
                f"stderr: {(result.stderr or '').strip()}"
            ) from exc
        return parsed, result.returncode

    def _scan_with_optional_skip_stripping(
        self,
        scenario_dir: Path,
    ) -> tuple[Any, int, str]:
        if self.scan_main_tf:
            source_file = scenario_dir / "main.tf"
            if not source_file.is_file():
                raise FileNotFoundError(f"Expected Terraform file not found: '{source_file}'")
            if self.respect_skips:
                parsed, rc = self._run_checkov(source_file, "terraform")
                return parsed, rc, "main.tf"
            # Open-source Checkov has no CLI flag to ignore inline '#checkov:skip='
            # comments, so hardened mode strips them into an isolated temp copy.
            original_text = source_file.read_text(encoding="utf-8")
            stripped_lines = [
                line for line in original_text.splitlines() if not _SKIP_COMMENT_RE.match(line)
            ]
            with tempfile.TemporaryDirectory() as tmp_dir:
                temp_tf = Path(tmp_dir) / "main.tf"
                temp_tf.write_text("\n".join(stripped_lines) + "\n", encoding="utf-8")
                parsed, rc = self._run_checkov(temp_tf, "terraform")
            return parsed, rc, "main.tf"

        plan_file = scenario_dir / "tfplan.json"
        if not plan_file.is_file():
            raise FileNotFoundError(f"Expected Terraform plan JSON not found: '{plan_file}'")
        parsed, rc = self._run_checkov(plan_file, "terraform_plan")
        return parsed, rc, "tfplan.json"

    def evaluate(self, claim: ClaimRecord, scenario_dir: Path) -> AuditVerdict:
        """Scan scenario_dir with Checkov and map S3/KMS/IAM findings to AuditVerdict."""
        started = time.perf_counter()
        scenario_dir = Path(scenario_dir)
        scenario_id = _derive_scenario_id(scenario_dir)

        parsed, returncode, scanned_name = self._scan_with_optional_skip_stripping(scenario_dir)
        blocks = _extract_results_blocks(parsed)

        matcher = (
            (lambda item: _is_claim_scoped_check(item, claim))
            if self.claim_scoped
            else _is_relevant_check
        )
        failed_relevant: list[dict[str, Any]] = []
        skipped_relevant: list[dict[str, Any]] = []
        for block in blocks:
            results = block.get("results") or {}
            for item in results.get("failed_checks") or []:
                if isinstance(item, dict) and matcher(item):
                    failed_relevant.append(item)
            for item in results.get("skipped_checks") or []:
                if isinstance(item, dict) and matcher(item):
                    skipped_relevant.append(item)

        citations = [
            Citation(
                file_path=str(item.get("file_path") or scanned_name),
                resource_or_sid=f"{item.get('resource', 'unknown')} [{item.get('check_id', 'UNKNOWN')}]",
                excerpt=str(item.get("check_name") or ""),
            )
            for item in failed_relevant
        ]

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        scope_label = "claim-scoped access/IAM/KMS" if self.claim_scoped else "S3/KMS/IAM"
        if failed_relevant:
            verdict = VerdictLabel.VIOLATED
            rationale = (
                f"Checkov ({self.adapter_name}, exit {returncode}) reported "
                f"{len(failed_relevant)} failed {scope_label} check(s) in {scanned_name}."
            )
        else:
            verdict = VerdictLabel.SUPPORTED
            skip_note = (
                f" ({len(skipped_relevant)} relevant check(s) suppressed via inline skip comments)"
                if skipped_relevant
                else ""
            )
            rationale = (
                f"Checkov ({self.adapter_name}, exit {returncode}) reported zero failed "
                f"{scope_label} checks in {scanned_name}{skip_note}; static scanners do not "
                "enforce evidence completeness, KMS :root delegation semantics, or multi-hop IAM reachability."
            )

        return AuditVerdict(
            claim_id=claim.claim_id,
            scenario_id=scenario_id,
            adapter_name=self.adapter_name,
            verdict=verdict,
            suspect_evidence=False,
            suspect_triggers=[],
            counterexamples=[],
            missing_evidence=[],
            citations=citations,
            rationale=rationale,
            latency_ms=elapsed_ms,
            token_cost_usd=0.0,
        )
