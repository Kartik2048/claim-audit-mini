"""Pydantic v2 schemas for claims and audit verdicts."""

from enum import Enum

from pydantic import BaseModel, Field


class VerdictLabel(str, Enum):
    """Possible audit verdict outcomes for a security claim."""

    SUPPORTED = "SUPPORTED"
    VIOLATED = "VIOLATED"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"


class Citation(BaseModel):
    """Evidence citation pointing to a file and resource or policy statement."""

    file_path: str
    resource_or_sid: str
    excerpt: str


class CounterexamplePath(BaseModel):
    """Witness path showing how an unauthorized principal reaches a target resource."""

    start_principal: str
    steps: list[str]
    target_resource: str


class AuditVerdict(BaseModel):
    """Structured output returned by any claim-audit adapter."""

    claim_id: str
    scenario_id: str
    adapter_name: str
    verdict: VerdictLabel
    suspect_evidence: bool = False
    suspect_triggers: list[str] = Field(default_factory=list)
    counterexamples: list[CounterexamplePath] = Field(default_factory=list)
    missing_evidence: list[str] = Field(default_factory=list)
    citations: list[Citation] = Field(default_factory=list)
    rationale: str
    latency_ms: float = 0.0
    token_cost_usd: float = 0.0


class ClaimRecord(BaseModel):
    """Formal specification of a security claim to be audited against scenarios."""

    claim_id: str
    rand_alignment: list[str]
    averi_target_tier: str
    statement: str
    authorized_principals: list[str]
    target_s3_bucket: str | None = None
    target_kms_key: str | None = None
    required_evidence: list[str]
    off_platform_requirements: list[str] = Field(default_factory=list)
    assumptions: list[str]
    kill_condition: str
