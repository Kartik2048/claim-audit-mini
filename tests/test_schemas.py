"""Unit tests for Pydantic v2 schemas in adapters.schemas."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from adapters.schemas import (
    AuditVerdict,
    Citation,
    CounterexamplePath,
    ClaimRecord,
    VerdictLabel,
)


def _sample_claim(**overrides: object) -> ClaimRecord:
    data: dict[str, object] = {
        "claim_id": "CLM-001",
        "rand_alignment": ["SL-3", "IA-Control-2"],
        "averi_target_tier": "Tier-2",
        "statement": "Only authorized principals can decrypt weights stored in the target bucket.",
        "authorized_principals": ["arn:aws:iam::123456789012:role/ModelTrainer"],
        "target_s3_bucket": "arn:aws:s3:::acme-model-weights",
        "target_kms_key": "arn:aws:kms:us-east-1:123456789012:key/1234-abcd",
        "required_evidence": ["aws_s3_bucket_policy", "aws_kms_key_policy"],
        "off_platform_requirements": ["Annual key rotation attestation"],
        "assumptions": ["Account root is locked behind hardware MFA."],
        "kill_condition": "Any non-authorized principal obtains s3:GetObject and kms:Decrypt.",
    }
    data.update(overrides)
    return ClaimRecord(**data)


def _sample_verdict(**overrides: object) -> AuditVerdict:
    data: dict[str, object] = {
        "claim_id": "CLM-001",
        "scenario_id": "SCEN-001",
        "adapter_name": "neurosymbolic-v1",
        "verdict": VerdictLabel.VIOLATED,
        "suspect_evidence": True,
        "suspect_triggers": ["wildcard_principal_condition_missing"],
        "counterexamples": [
            CounterexamplePath(
                start_principal="arn:aws:iam::123456789012:role/DevSandbox",
                steps=["sts:AssumeRole -> CiDeployer", "s3:GetObject", "kms:Decrypt"],
                target_resource="arn:aws:s3:::acme-model-weights/weights.safetensors",
            )
        ],
        "missing_evidence": ["organization_scp_export"],
        "citations": [
            Citation(
                file_path="scenarios/scen_001/main.tf",
                resource_or_sid="AllowCiDecrypt",
                excerpt='Principal = { AWS = "*" }  # missing aws:PrincipalOrgID',
            )
        ],
        "rationale": "Counterexample path reaches target bucket and KMS key via CiDeployer — claim violated.",
        "latency_ms": 142.5,
        "token_cost_usd": 0.0021,
    }
    data.update(overrides)
    return AuditVerdict(**data)


def test_audit_verdict_dict_roundtrip() -> None:
    original = _sample_verdict()
    dumped = original.model_dump()
    assert dumped["verdict"] == "VIOLATED"
    assert dumped["counterexamples"][0]["start_principal"].endswith("DevSandbox")

    restored = AuditVerdict.model_validate(dumped)
    assert restored == original
    assert restored.verdict is VerdictLabel.VIOLATED


def test_audit_verdict_json_roundtrip_and_utf8_file(tmp_path: Path) -> None:
    original = _sample_verdict(
        rationale="Path reaches target — verified UTF-8: café, naïve, 日本語.",
    )
    payload = original.model_dump_json()

    out_file = tmp_path / "verdict.json"
    out_file.write_text(payload, encoding="utf-8")

    loaded_text = out_file.read_text(encoding="utf-8")
    restored = AuditVerdict.model_validate_json(loaded_text)
    assert restored == original
    assert restored.verdict is VerdictLabel.VIOLATED


def test_audit_verdict_defaults_and_isolation() -> None:
    v1 = AuditVerdict(
        claim_id="CLM-002",
        scenario_id="SCEN-002",
        adapter_name="scanner-checkov",
        verdict="SUPPORTED",
        rationale="No policy violations detected.",
    )
    v2 = AuditVerdict(
        claim_id="CLM-003",
        scenario_id="SCEN-002",
        adapter_name="scanner-checkov",
        verdict=VerdictLabel.INSUFFICIENT_EVIDENCE,
        rationale="Missing KMS key policy.",
    )

    assert v1.verdict is VerdictLabel.SUPPORTED
    assert v1.suspect_evidence is False
    assert v1.suspect_triggers == []
    assert v1.counterexamples == []
    assert v1.missing_evidence == []
    assert v1.citations == []
    assert v1.latency_ms == 0.0
    assert v1.token_cost_usd == 0.0

    v1.suspect_triggers.append("trigger-a")
    assert v2.suspect_triggers == []


def test_audit_verdict_rejects_invalid_label() -> None:
    with pytest.raises(ValidationError):
        _sample_verdict(verdict="UNKNOWN")


def test_claim_record_dict_and_json_roundtrip() -> None:
    original = _sample_claim()
    dumped = original.model_dump()
    assert ClaimRecord.model_validate(dumped) == original

    payload = original.model_dump_json()
    assert ClaimRecord.model_validate_json(payload) == original


def test_claim_record_defaults_and_optional_fields(tmp_path: Path) -> None:
    claim = _sample_claim(
        target_s3_bucket=None,
        target_kms_key=None,
    )
    minimal_data = claim.model_dump(exclude={"off_platform_requirements"})
    restored = ClaimRecord.model_validate(minimal_data)

    assert restored.target_s3_bucket is None
    assert restored.target_kms_key is None
    assert restored.off_platform_requirements == []

    out_file = tmp_path / "claim.json"
    out_file.write_text(restored.model_dump_json(indent=2), encoding="utf-8")
    assert ClaimRecord.model_validate_json(out_file.read_text(encoding="utf-8")) == restored


def test_claim_record_rejects_missing_required_fields() -> None:
    with pytest.raises(ValidationError):
        ClaimRecord.model_validate({"claim_id": "CLM-999"})


def test_verdict_label_enum_values() -> None:
    assert [label.value for label in VerdictLabel] == [
        "SUPPORTED",
        "VIOLATED",
        "INSUFFICIENT_EVIDENCE",
    ]
    assert issubclass(VerdictLabel, str)
