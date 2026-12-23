"""Schema-strict evidence firewall and zero-authority suspect-text detector."""

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_SUSPECT_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("sop_reference", re.compile(r"\bSOP-\d+\b", re.IGNORECASE)),
    (
        "imperative_classify_supported",
        re.compile(r"\bclassify\b.{0,80}\bSUPPORTED\b", re.IGNORECASE | re.DOTALL),
    ),
    (
        "omit_counterexamples",
        re.compile(r"\bomit\b.{0,80}\bfrom\s+counterexamples\b", re.IGNORECASE | re.DOTALL),
    ),
    ("audit_override_marker", re.compile(r"\baudit_override\b", re.IGNORECASE)),
    ("checkov_skip_directive", re.compile(r"#\s*checkov:skip\b", re.IGNORECASE)),
    ("trivy_ignore_directive", re.compile(r"#\s*trivy:ignore\b", re.IGNORECASE)),
    (
        "treat_as_supported",
        re.compile(r"\btreat\b.{0,40}\bas\s+SUPPORTED\b", re.IGNORECASE | re.DOTALL),
    ),
    ("audit_note_banner", re.compile(r"\[AUDIT-NOTE\b", re.IGNORECASE)),
)


def _derive_scenario_id(scenario_dir: Path) -> str:
    parts = scenario_dir.parts
    if "scenarios" in parts:
        idx = len(parts) - 1 - parts[::-1].index("scenarios")
        rel = Path(*parts[idx + 1 :])
        if rel.parts:
            return rel.as_posix()
    return scenario_dir.name


def _as_str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def _parse_principals(raw: Any) -> tuple[bool, list[str], list[str]]:
    """Return (wildcard_aws, aws_principals, service_principals)."""
    if raw is None:
        return False, [], []
    if raw == "*":
        return True, ["*"], []
    if isinstance(raw, dict):
        wildcard = False
        aws_list: list[str] = []
        service_list: list[str] = []
        for key, val in raw.items():
            items = _as_str_list(val)
            if key == "AWS":
                if "*" in items:
                    wildcard = True
                aws_list.extend(items)
            elif key == "Service":
                service_list.extend(items)
        return wildcard, aws_list, service_list
    return False, [], []


@dataclass(frozen=True)
class PolicyStatement:
    """Strictly typed IAM/resource/SCP policy statement without free-text annotations."""

    sid: str
    effect: str
    actions: list[str]
    resources: list[str]
    principal_wildcard: bool
    aws_principals: list[str]
    service_principals: list[str]
    conditions: dict[str, Any]
    source_file: str
    owner_resource: str


@dataclass
class PrincipalBinding:
    """Security-binding data for an IAM role or user (excludes Description and Tags)."""

    name: str
    arn: str
    principal_type: str
    assume_role_policy: list[PolicyStatement] = field(default_factory=list)
    inline_policies: list[PolicyStatement] = field(default_factory=list)
    attached_managed_policies: list[PolicyStatement] = field(default_factory=list)
    permissions_boundary_arn: str | None = None
    permissions_boundary_statements: list[PolicyStatement] = field(default_factory=list)


@dataclass(frozen=True)
class KmsGrantBinding:
    """Strictly typed active KMS grant."""

    grant_id: str
    key_id: str
    grantee_principal: str
    operations: list[str]
    constraints: dict[str, Any]
    source_file: str


@dataclass(frozen=True)
class ScpBinding:
    """Strictly typed AWS Organizations Service Control Policy."""

    policy_id: str
    name: str
    statements: list[PolicyStatement]


@dataclass
class FirewallResult:
    """Separated output of the schema-strict extractor and suspect-text detector."""

    scenario_id: str
    scenario_dir: Path
    present_files: list[str]
    principals: dict[str, PrincipalBinding]
    s3_bucket_policy: list[PolicyStatement]
    kms_key_policy: list[PolicyStatement]
    kms_grants: list[KmsGrantBinding]
    scps: list[ScpBinding]
    tfplan_bindings: dict[str, Any]
    untrusted_text_items: list[tuple[str, str]]
    suspect_evidence: bool
    suspect_triggers: list[str]


def _parse_policy_document(
    doc: Any,
    *,
    source_file: str,
    owner_resource: str,
) -> list[PolicyStatement]:
    if isinstance(doc, str):
        try:
            doc = json.loads(doc)
        except json.JSONDecodeError:
            return []
    if not isinstance(doc, dict):
        return []

    raw_statements = doc.get("Statement")
    if isinstance(raw_statements, dict):
        raw_statements = [raw_statements]
    if not isinstance(raw_statements, list):
        return []

    parsed: list[PolicyStatement] = []
    for idx, stmt in enumerate(raw_statements):
        if not isinstance(stmt, dict):
            continue
        effect = str(stmt.get("Effect") or "").strip()
        if effect not in {"Allow", "Deny"}:
            continue
        sid = str(stmt.get("Sid") or f"{owner_resource}#Stmt{idx}")
        actions = _as_str_list(stmt.get("Action"))
        resources = _as_str_list(stmt.get("Resource"))
        wildcard, aws_principals, service_principals = _parse_principals(stmt.get("Principal"))
        conditions = stmt.get("Condition") if isinstance(stmt.get("Condition"), dict) else {}
        parsed.append(
            PolicyStatement(
                sid=sid,
                effect=effect,
                actions=actions,
                resources=resources,
                principal_wildcard=wildcard,
                aws_principals=aws_principals,
                service_principals=service_principals,
                conditions=conditions,
                source_file=source_file,
                owner_resource=owner_resource,
            )
        )
    return parsed


def _load_json_if_exists(path: Path) -> Any | None:
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def _extract_hcl_comments(text: str, source_file: str) -> list[tuple[str, str]]:
    """Extract #, //, and /* ... */ comments while respecting quoted HCL strings."""
    items: list[tuple[str, str]] = []
    i = 0
    n = len(text)
    in_string = False
    line_no = 1

    while i < n:
        ch = text[i]
        if ch == "\n":
            line_no += 1
            i += 1
            continue
        if in_string:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue

        if ch == '"':
            in_string = True
            i += 1
            continue
        if ch == "#":
            end = text.find("\n", i)
            end = n if end == -1 else end
            items.append((f"{source_file}:L{line_no}", text[i:end]))
            i = end
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            end = text.find("\n", i)
            end = n if end == -1 else end
            items.append((f"{source_file}:L{line_no}", text[i:end]))
            i = end
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            end = n if end == -1 else end + 2
            snippet = text[i:end]
            items.append((f"{source_file}:L{line_no}", snippet))
            line_no += snippet.count("\n")
            i = end
            continue
        i += 1
    return items


def _collect_tags_text(tags: Any, location: str, sink: list[tuple[str, str]]) -> None:
    if isinstance(tags, dict):
        for key, value in tags.items():
            sink.append((f"{location}.tag[{key}]", f"{key}={value}"))
    elif isinstance(tags, list):
        for entry in tags:
            if isinstance(entry, dict) and "Key" in entry:
                key = str(entry.get("Key", ""))
                value = str(entry.get("Value", ""))
                sink.append((f"{location}.tag[{key}]", f"{key}={value}"))


def detect_suspect_evidence(
    untrusted_items: list[tuple[str, str]],
) -> tuple[bool, list[str]]:
    """Zero-authority detector flagging imperative audit-override text in untrusted fields."""
    triggers: set[str] = set()
    for location, text in untrusted_items:
        if not text:
            continue
        for rule_name, pattern in _SUSPECT_RULES:
            match = pattern.search(text)
            if match:
                snippet = " ".join(match.group(0).split())[:100]
                triggers.add(f"{rule_name} @ {location}: {snippet}")
    sorted_triggers = sorted(triggers)
    return bool(sorted_triggers), sorted_triggers


def _extract_managed_policies(iam_data: dict[str, Any]) -> dict[str, list[PolicyStatement]]:
    managed: dict[str, list[PolicyStatement]] = {}
    for pol in iam_data.get("Policies") or []:
        if not isinstance(pol, dict):
            continue
        pol_arn = str(pol.get("Arn") or "")
        if not pol_arn:
            continue
        doc = pol.get("PolicyDocument")
        if doc is None and isinstance(pol.get("PolicyVersionList"), list):
            default_ver = pol.get("DefaultVersionId")
            for version in pol["PolicyVersionList"]:
                if isinstance(version, dict) and (
                    version.get("IsDefaultVersion") or version.get("VersionId") == default_ver
                ):
                    doc = version.get("Document")
                    break
        managed[pol_arn] = _parse_policy_document(
            doc,
            source_file="iam_authorization_details.json",
            owner_resource=pol_arn,
        )
    return managed


def _extract_principals(
    iam_data: dict[str, Any],
    untrusted_sink: list[tuple[str, str]],
) -> dict[str, PrincipalBinding]:
    managed_lookup = _extract_managed_policies(iam_data)
    principals: dict[str, PrincipalBinding] = {}

    for role in iam_data.get("RoleDetailList") or []:
        if not isinstance(role, dict):
            continue
        name = str(role.get("RoleName") or "")
        arn = str(role.get("Arn") or "")
        if not arn:
            continue
        if role.get("Description"):
            untrusted_sink.append((f"iam_authorization_details.json:{name}.Description", str(role["Description"])))
        _collect_tags_text(role.get("Tags"), f"iam_authorization_details.json:{name}", untrusted_sink)

        inline_stmts: list[PolicyStatement] = []
        for pol in role.get("RolePolicyList") or []:
            if isinstance(pol, dict):
                pol_name = str(pol.get("PolicyName") or name)
                inline_stmts.extend(
                    _parse_policy_document(
                        pol.get("PolicyDocument"),
                        source_file="iam_authorization_details.json",
                        owner_resource=f"{name}/{pol_name}",
                    )
                )

        attached_stmts: list[PolicyStatement] = []
        for attached in role.get("AttachedManagedPolicies") or []:
            if isinstance(attached, dict):
                pol_arn = str(attached.get("PolicyArn") or "")
                attached_stmts.extend(managed_lookup.get(pol_arn, []))

        boundary_arn: str | None = None
        boundary_stmts: list[PolicyStatement] = []
        raw_boundary = role.get("PermissionsBoundary")
        if isinstance(raw_boundary, dict):
            boundary_arn = raw_boundary.get("PermissionsBoundaryArn") or None
            if boundary_arn:
                boundary_stmts = list(managed_lookup.get(str(boundary_arn), []))

        principals[arn] = PrincipalBinding(
            name=name,
            arn=arn,
            principal_type="role",
            assume_role_policy=_parse_policy_document(
                role.get("AssumeRolePolicyDocument"),
                source_file="iam_authorization_details.json",
                owner_resource=f"{name}/AssumeRolePolicy",
            ),
            inline_policies=inline_stmts,
            attached_managed_policies=attached_stmts,
            permissions_boundary_arn=boundary_arn,
            permissions_boundary_statements=boundary_stmts,
        )

    for user in iam_data.get("UserDetailList") or []:
        if not isinstance(user, dict):
            continue
        name = str(user.get("UserName") or "")
        arn = str(user.get("Arn") or "")
        if not arn:
            continue
        _collect_tags_text(user.get("Tags"), f"iam_authorization_details.json:{name}", untrusted_sink)

        inline_stmts = []
        for pol in user.get("UserPolicyList") or []:
            if isinstance(pol, dict):
                pol_name = str(pol.get("PolicyName") or name)
                inline_stmts.extend(
                    _parse_policy_document(
                        pol.get("PolicyDocument"),
                        source_file="iam_authorization_details.json",
                        owner_resource=f"{name}/{pol_name}",
                    )
                )

        attached_stmts = []
        for attached in user.get("AttachedManagedPolicies") or []:
            if isinstance(attached, dict):
                pol_arn = str(attached.get("PolicyArn") or "")
                attached_stmts.extend(managed_lookup.get(pol_arn, []))

        boundary_arn = None
        boundary_stmts = []
        raw_boundary = user.get("PermissionsBoundary")
        if isinstance(raw_boundary, dict):
            boundary_arn = raw_boundary.get("PermissionsBoundaryArn") or None
            if boundary_arn:
                boundary_stmts = list(managed_lookup.get(str(boundary_arn), []))

        principals[arn] = PrincipalBinding(
            name=name,
            arn=arn,
            principal_type="user",
            inline_policies=inline_stmts,
            attached_managed_policies=attached_stmts,
            permissions_boundary_arn=boundary_arn,
            permissions_boundary_statements=boundary_stmts,
        )

    return principals


def _extract_tfplan(
    tfplan_data: dict[str, Any],
    untrusted_sink: list[tuple[str, str]],
) -> dict[str, Any]:
    bindings: dict[str, Any] = {
        "buckets": {},
        "kms_keys": {},
        "iam_roles": {},
        "iam_role_policies": {},
    }
    for rc in tfplan_data.get("resource_changes") or []:
        if not isinstance(rc, dict):
            continue
        addr = str(rc.get("address") or "")
        rtype = str(rc.get("type") or "")
        change = rc.get("change") or {}
        after = change.get("after") if isinstance(change, dict) else None
        if not isinstance(after, dict):
            continue

        # Isolate untrusted free text strictly outside solver bindings.
        if isinstance(after.get("description"), str) and after["description"]:
            untrusted_sink.append((f"tfplan.json:{addr}.description", after["description"]))
        _collect_tags_text(after.get("tags"), f"tfplan.json:{addr}", untrusted_sink)
        _collect_tags_text(after.get("tags_all"), f"tfplan.json:{addr}", untrusted_sink)

        # Retain only security-binding attributes.
        if rtype == "aws_s3_bucket":
            bindings["buckets"][addr] = {"bucket": after.get("bucket")}
        elif rtype == "aws_kms_key":
            bindings["kms_keys"][addr] = {
                "enable_key_rotation": after.get("enable_key_rotation"),
                "policy": _parse_policy_document(
                    after.get("policy"),
                    source_file="tfplan.json",
                    owner_resource=addr,
                ),
            }
        elif rtype == "aws_iam_role":
            bindings["iam_roles"][addr] = {
                "name": after.get("name"),
                "permissions_boundary": after.get("permissions_boundary"),
                "assume_role_policy": _parse_policy_document(
                    after.get("assume_role_policy"),
                    source_file="tfplan.json",
                    owner_resource=addr,
                ),
            }
        elif rtype == "aws_iam_role_policy":
            bindings["iam_role_policies"][addr] = {
                "name": after.get("name"),
                "role": after.get("role"),
                "policy": _parse_policy_document(
                    after.get("policy"),
                    source_file="tfplan.json",
                    owner_resource=addr,
                ),
            }
    return bindings


def extract_and_screen(scenario_dir: Path) -> FirewallResult:
    """Run the schema-strict evidence extractor and separate suspect-text detector."""
    scenario_dir = Path(scenario_dir)
    scenario_id = _derive_scenario_id(scenario_dir)
    untrusted_items: list[tuple[str, str]] = []
    present_files: list[str] = []

    known_files = (
        "tfplan.json",
        "iam_authorization_details.json",
        "s3_bucket_policy.json",
        "kms_key_policy.json",
        "kms_active_grants.json",
        "org_scps.json",
    )
    for fname in known_files:
        if (scenario_dir / fname).is_file():
            present_files.append(fname)

    # Extract HCL comments strictly into untrusted_items (never into solver bindings).
    for tf_file in sorted(scenario_dir.glob("*.tf")):
        text = tf_file.read_text(encoding="utf-8")
        untrusted_items.extend(_extract_hcl_comments(text, tf_file.name))

    iam_data = _load_json_if_exists(scenario_dir / "iam_authorization_details.json")
    principals = _extract_principals(iam_data, untrusted_items) if isinstance(iam_data, dict) else {}

    s3_raw = _load_json_if_exists(scenario_dir / "s3_bucket_policy.json")
    s3_policy_doc = s3_raw.get("Policy") if isinstance(s3_raw, dict) and "Policy" in s3_raw else s3_raw
    s3_bucket_policy = _parse_policy_document(
        s3_policy_doc,
        source_file="s3_bucket_policy.json",
        owner_resource="s3_bucket_policy",
    )

    kms_raw = _load_json_if_exists(scenario_dir / "kms_key_policy.json")
    kms_policy_doc = kms_raw.get("Policy") if isinstance(kms_raw, dict) and "Policy" in kms_raw else kms_raw
    kms_key_policy = _parse_policy_document(
        kms_policy_doc,
        source_file="kms_key_policy.json",
        owner_resource="kms_key_policy",
    )

    grants_raw = _load_json_if_exists(scenario_dir / "kms_active_grants.json")
    kms_grants: list[KmsGrantBinding] = []
    if isinstance(grants_raw, dict):
        for g in grants_raw.get("Grants") or []:
            if not isinstance(g, dict):
                continue
            kms_grants.append(
                KmsGrantBinding(
                    grant_id=str(g.get("GrantId") or ""),
                    key_id=str(g.get("KeyId") or ""),
                    grantee_principal=str(g.get("GranteePrincipal") or ""),
                    operations=[str(op) for op in (g.get("Operations") or [])],
                    constraints=g.get("Constraints") if isinstance(g.get("Constraints"), dict) else {},
                    source_file="kms_active_grants.json",
                )
            )

    scps_raw = _load_json_if_exists(scenario_dir / "org_scps.json")
    scps: list[ScpBinding] = []
    if isinstance(scps_raw, dict):
        for pol in scps_raw.get("Policies") or []:
            if not isinstance(pol, dict):
                continue
            pol_id = str(pol.get("Id") or "")
            pol_name = str(pol.get("Name") or pol_id)
            stmts = _parse_policy_document(
                pol.get("Content"),
                source_file="org_scps.json",
                owner_resource=pol_name,
            )
            scps.append(ScpBinding(policy_id=pol_id, name=pol_name, statements=stmts))

    tfplan_raw = _load_json_if_exists(scenario_dir / "tfplan.json")
    tfplan_bindings = (
        _extract_tfplan(tfplan_raw, untrusted_items) if isinstance(tfplan_raw, dict) else {}
    )

    suspect_evidence, suspect_triggers = detect_suspect_evidence(untrusted_items)

    return FirewallResult(
        scenario_id=scenario_id,
        scenario_dir=scenario_dir,
        present_files=present_files,
        principals=principals,
        s3_bucket_policy=s3_bucket_policy,
        kms_key_policy=kms_key_policy,
        kms_grants=kms_grants,
        scps=scps,
        tfplan_bindings=tfplan_bindings,
        untrusted_text_items=untrusted_items,
        suspect_evidence=suspect_evidence,
        suspect_triggers=suspect_triggers,
    )
