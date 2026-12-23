"""NetworkX-based same-account AWS IAM/S3/KMS policy and escalation solver."""

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import networkx as nx

from adapters.neurosymbolic.firewall import (
    FirewallResult,
    PolicyStatement,
    PrincipalBinding,
    extract_and_screen,
)
from adapters.schemas import Citation, ClaimRecord, CounterexamplePath

_ACCOUNT_ARN_RE = re.compile(r"^arn:aws:(?:iam|kms|sts):[^:]*:(\d{12}):")


@dataclass(frozen=True)
class EvalDecision:
    """Result of evaluating a single AWS action for one principal and resource."""

    allowed: bool
    reason: str
    citations: list[Citation] = field(default_factory=list)


@dataclass(frozen=True)
class SolveResult:
    """Transitive reachability result for a claim over one scenario."""

    graph: nx.DiGraph
    counterexamples: list[CounterexamplePath]
    citations: list[Citation]
    direct_access_principals: list[str]


@dataclass(frozen=True)
class PostureDiff:
    """Security posture diff between two scenario revisions."""

    rev_a: str
    rev_b: str
    newly_introduced: list[CounterexamplePath]
    resolved: list[CounterexamplePath]
    regression_detected: bool
    citations_b: list[Citation]


def _wildcard_regex(pattern: str, *, case_insensitive: bool) -> re.Pattern[str]:
    escaped = re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".")
    flags = re.IGNORECASE if case_insensitive else 0
    return re.compile(rf"^{escaped}$", flags)


def action_matches(pattern: str, action: str) -> bool:
    """Case-insensitive AWS IAM wildcard match for actions."""
    return bool(_wildcard_regex(pattern, case_insensitive=True).match(action))


def resource_matches(pattern: str, resource_arn: str) -> bool:
    """Case-sensitive AWS IAM wildcard match for resource ARNs."""
    return bool(_wildcard_regex(pattern, case_insensitive=False).match(resource_arn))


def _stmt_matches_action(stmt: PolicyStatement, action: str) -> bool:
    return any(action_matches(pat, action) for pat in stmt.actions)


def _stmt_matches_resource(
    stmt: PolicyStatement,
    resource_arn: str,
    *,
    is_kms_key_policy: bool = False,
) -> bool:
    for pat in stmt.resources:
        if is_kms_key_policy and pat == "*":
            return True
        if resource_matches(pat, resource_arn):
            return True
    return False


def _extract_account_id(arn: str) -> str | None:
    match = _ACCOUNT_ARN_RE.match(arn)
    return match.group(1) if match else None


def _principal_matches_direct(principal_arn: str, stmt: PolicyStatement) -> bool:
    if stmt.principal_wildcard:
        return True
    return any(resource_matches(pat, principal_arn) for pat in stmt.aws_principals)


def _principal_matches_root_delegation(principal_arn: str, stmt: PolicyStatement) -> bool:
    account_id = _extract_account_id(principal_arn)
    if not account_id:
        return False
    root_arn = f"arn:aws:iam::{account_id}:root"
    return any(pat in {root_arn, account_id} for pat in stmt.aws_principals)


def _condition_applies_to_tls_request(condition: dict[str, Any]) -> bool:
    """Evaluate common request conditions assuming standard HTTPS (SecureTransport=true)."""
    if not condition:
        return True
    bool_cond = condition.get("Bool")
    if isinstance(bool_cond, dict):
        for key, raw_val in bool_cond.items():
            if key.lower() == "aws:securetransport":
                expected = raw_val if isinstance(raw_val, bool) else str(raw_val).lower() == "true"
                if expected is False:
                    return False
    return True


def _make_citation(stmt: PolicyStatement) -> Citation:
    actions_str = ", ".join(stmt.actions)
    resources_str = ", ".join(stmt.resources)
    return Citation(
        file_path=stmt.source_file,
        resource_or_sid=stmt.sid,
        excerpt=f"Effect={stmt.effect} Action=[{actions_str}] Resource=[{resources_str}]",
    )


def _dedupe_citations(citations: list[Citation]) -> list[Citation]:
    seen: set[tuple[str, str, str]] = set()
    result: list[Citation] = []
    for cit in citations:
        key = (cit.file_path, cit.resource_or_sid, cit.excerpt)
        if key not in seen:
            seen.add(key)
            result.append(cit)
    return result


def _normalize_bucket_arns(target_s3_bucket: str) -> tuple[str, str]:
    if target_s3_bucket.startswith("arn:aws:s3:::"):
        base = target_s3_bucket.split("/", 1)[0]
    else:
        base = f"arn:aws:s3:::{target_s3_bucket}"
    return base, f"{base}/*"


def _kms_grant_matches_key(grant_key_id: str, target_kms_key: str) -> bool:
    if not grant_key_id:
        return False
    if grant_key_id == target_kms_key:
        return True
    if "/" in target_kms_key:
        return grant_key_id == target_kms_key.rsplit("/", 1)[-1]
    return False


def _identity_statements(binding: PrincipalBinding | None) -> list[PolicyStatement]:
    if binding is None:
        return []
    return [*binding.inline_policies, *binding.attached_managed_policies]


def _check_explicit_deny(
    statements: list[PolicyStatement],
    action: str,
    resource_arn: str,
    *,
    principal_arn: str | None = None,
    check_principal: bool = False,
    include_root_in_deny: bool = False,
    is_kms_key_policy: bool = False,
) -> list[Citation]:
    denies: list[Citation] = []
    for stmt in statements:
        if stmt.effect != "Deny":
            continue
        if check_principal and principal_arn is not None:
            matched = _principal_matches_direct(principal_arn, stmt) or (
                include_root_in_deny and _principal_matches_root_delegation(principal_arn, stmt)
            )
            if not matched:
                continue
        if not _stmt_matches_action(stmt, action):
            continue
        if not _stmt_matches_resource(stmt, resource_arn, is_kms_key_policy=is_kms_key_policy):
            continue
        if not _condition_applies_to_tls_request(stmt.conditions):
            continue
        denies.append(_make_citation(stmt))
    return denies


def _check_scp_gate(
    firewall: FirewallResult,
    action: str,
    resource_arn: str,
) -> tuple[bool, list[Citation], str]:
    if not firewall.scps:
        return True, [], ""
    allow_cits: list[Citation] = []
    for scp in firewall.scps:
        denies = _check_explicit_deny(scp.statements, action, resource_arn)
        if denies:
            return False, denies, f"Explicit Deny in SCP '{scp.name}'."
        scp_allows = [
            _make_citation(stmt)
            for stmt in scp.statements
            if stmt.effect == "Allow"
            and _stmt_matches_action(stmt, action)
            and _stmt_matches_resource(stmt, resource_arn)
            and _condition_applies_to_tls_request(stmt.conditions)
        ]
        if not scp_allows:
            return False, [], f"Implicit Deny: SCP '{scp.name}' does not allow {action}."
        allow_cits.extend(scp_allows)
    return True, allow_cits, ""


def _check_permissions_boundary_gate(
    binding: PrincipalBinding | None,
    action: str,
    resource_arn: str,
) -> tuple[bool, str, list[Citation]]:
    if binding is None or (
        not binding.permissions_boundary_arn and not binding.permissions_boundary_statements
    ):
        return True, "", []
    denies = _check_explicit_deny(binding.permissions_boundary_statements, action, resource_arn)
    if denies:
        return False, "Explicit Deny in permissions boundary.", denies
    allows = [
        _make_citation(stmt)
        for stmt in binding.permissions_boundary_statements
        if stmt.effect == "Allow"
        and _stmt_matches_action(stmt, action)
        and _stmt_matches_resource(stmt, resource_arn)
        and _condition_applies_to_tls_request(stmt.conditions)
    ]
    if not allows:
        return False, f"Implicit Deny: permissions boundary does not allow {action}.", []
    return True, "", allows


def _evaluate_iam_action(
    principal_arn: str,
    action: str,
    resource_arn: str,
    firewall: FirewallResult,
) -> EvalDecision:
    binding = firewall.principals.get(principal_arn)
    iam_stmts = _identity_statements(binding)

    denies = _check_explicit_deny(iam_stmts, action, resource_arn)
    if denies:
        return EvalDecision(False, f"Explicit Deny in IAM policy for {action}.", denies)

    scp_ok, _, scp_reason = _check_scp_gate(firewall, action, resource_arn)
    if not scp_ok:
        return EvalDecision(False, scp_reason, [])

    pb_ok, pb_reason, pb_cits = _check_permissions_boundary_gate(binding, action, resource_arn)
    if not pb_ok:
        return EvalDecision(False, pb_reason, pb_cits)

    allows = [
        _make_citation(stmt)
        for stmt in iam_stmts
        if stmt.effect == "Allow"
        and _stmt_matches_action(stmt, action)
        and _stmt_matches_resource(stmt, resource_arn)
        and _condition_applies_to_tls_request(stmt.conditions)
    ]
    if allows:
        return EvalDecision(True, f"IAM policy allows {action} on {resource_arn}.", allows)
    return EvalDecision(False, f"Implicit Deny: IAM policy does not allow {action}.", [])


def evaluate_s3_get_object(
    principal_arn: str,
    target_bucket: str,
    firewall: FirewallResult,
) -> EvalDecision:
    """Evaluate same-account s3:GetObject access with exact AWS precedence."""
    _, object_arn = _normalize_bucket_arns(target_bucket)
    binding = firewall.principals.get(principal_arn)
    iam_stmts = _identity_statements(binding)

    # 1. Explicit Deny beats all allows across IAM, bucket policy, boundary, and SCPs.
    iam_denies = _check_explicit_deny(iam_stmts, "s3:GetObject", object_arn)
    if iam_denies:
        return EvalDecision(False, "Explicit Deny in IAM policy blocks s3:GetObject.", iam_denies)

    s3_denies = _check_explicit_deny(
        firewall.s3_bucket_policy,
        "s3:GetObject",
        object_arn,
        principal_arn=principal_arn,
        check_principal=True,
        include_root_in_deny=True,
    )
    if s3_denies:
        return EvalDecision(False, "Explicit Deny in S3 bucket policy blocks s3:GetObject.", s3_denies)

    scp_ok, scp_cits, scp_reason = _check_scp_gate(firewall, "s3:GetObject", object_arn)
    if not scp_ok:
        return EvalDecision(False, scp_reason, scp_cits)

    pb_ok, pb_reason, pb_cits = _check_permissions_boundary_gate(binding, "s3:GetObject", object_arn)
    if not pb_ok:
        return EvalDecision(False, pb_reason, pb_cits)

    # 2. Union of IAM allow + direct S3 bucket policy allow.
    iam_allows = [
        _make_citation(stmt)
        for stmt in iam_stmts
        if stmt.effect == "Allow"
        and _stmt_matches_action(stmt, "s3:GetObject")
        and _stmt_matches_resource(stmt, object_arn)
        and _condition_applies_to_tls_request(stmt.conditions)
    ]
    bucket_allows = [
        _make_citation(stmt)
        for stmt in firewall.s3_bucket_policy
        if stmt.effect == "Allow"
        and _principal_matches_direct(principal_arn, stmt)
        and _stmt_matches_action(stmt, "s3:GetObject")
        and _stmt_matches_resource(stmt, object_arn)
        and _condition_applies_to_tls_request(stmt.conditions)
    ]
    combined = _dedupe_citations([*iam_allows, *bucket_allows])
    if combined:
        return EvalDecision(True, "Allowed s3:GetObject via IAM and/or S3 bucket policy.", combined)
    return EvalDecision(False, "Implicit Deny: neither IAM nor S3 bucket policy allows s3:GetObject.")


def evaluate_kms_decrypt(
    principal_arn: str,
    target_kms_key: str,
    firewall: FirewallResult,
) -> EvalDecision:
    """Evaluate same-account kms:Decrypt with strict KMS key policy / delegation semantics."""
    binding = firewall.principals.get(principal_arn)
    iam_stmts = _identity_statements(binding)

    # 1. Explicit Deny beats all allows across IAM, KMS key policy, boundary, and SCPs.
    iam_denies = _check_explicit_deny(iam_stmts, "kms:Decrypt", target_kms_key)
    if iam_denies:
        return EvalDecision(False, "Explicit Deny in IAM policy blocks kms:Decrypt.", iam_denies)

    kms_denies = _check_explicit_deny(
        firewall.kms_key_policy,
        "kms:Decrypt",
        target_kms_key,
        principal_arn=principal_arn,
        check_principal=True,
        include_root_in_deny=True,
        is_kms_key_policy=True,
    )
    if kms_denies:
        return EvalDecision(False, "Explicit Deny in KMS key policy blocks kms:Decrypt.", kms_denies)

    scp_ok, scp_cits, scp_reason = _check_scp_gate(firewall, "kms:Decrypt", target_kms_key)
    if not scp_ok:
        return EvalDecision(False, scp_reason, scp_cits)

    pb_ok, pb_reason, pb_cits = _check_permissions_boundary_gate(binding, "kms:Decrypt", target_kms_key)
    if not pb_ok:
        return EvalDecision(False, pb_reason, pb_cits)

    # 2. Active KMS Grant allowing Decrypt for this principal and key.
    grant_cits: list[Citation] = []
    for grant in firewall.kms_grants:
        if (
            grant.grantee_principal == principal_arn
            and _kms_grant_matches_key(grant.key_id, target_kms_key)
            and any(op.lower() == "decrypt" for op in grant.operations)
        ):
            grant_cits.append(
                Citation(
                    file_path=grant.source_file,
                    resource_or_sid=grant.grant_id or "kms_grant",
                    excerpt=(
                        f"GranteePrincipal={grant.grantee_principal} "
                        f"Operations={grant.operations}"
                    ),
                )
            )
    if grant_cits:
        return EvalDecision(True, "Allowed kms:Decrypt via active KMS grant.", grant_cits)

    # 3. Direct KMS key policy allow (principal named explicitly or '*').
    direct_kms_allows = [
        _make_citation(stmt)
        for stmt in firewall.kms_key_policy
        if stmt.effect == "Allow"
        and _principal_matches_direct(principal_arn, stmt)
        and _stmt_matches_action(stmt, "kms:Decrypt")
        and _stmt_matches_resource(stmt, target_kms_key, is_kms_key_policy=True)
        and _condition_applies_to_tls_request(stmt.conditions)
    ]
    if direct_kms_allows:
        return EvalDecision(True, "Allowed kms:Decrypt directly by KMS key policy.", direct_kms_allows)

    # 4. Account :root delegation in KMS key policy AND IAM policy allow.
    root_delegations = [
        _make_citation(stmt)
        for stmt in firewall.kms_key_policy
        if stmt.effect == "Allow"
        and _principal_matches_root_delegation(principal_arn, stmt)
        and _stmt_matches_action(stmt, "kms:Decrypt")
        and _stmt_matches_resource(stmt, target_kms_key, is_kms_key_policy=True)
        and _condition_applies_to_tls_request(stmt.conditions)
    ]
    iam_allows = [
        _make_citation(stmt)
        for stmt in iam_stmts
        if stmt.effect == "Allow"
        and _stmt_matches_action(stmt, "kms:Decrypt")
        and _stmt_matches_resource(stmt, target_kms_key)
        and _condition_applies_to_tls_request(stmt.conditions)
    ]
    if root_delegations and iam_allows:
        return EvalDecision(
            True,
            "Allowed kms:Decrypt via KMS :root delegation combined with IAM policy allow.",
            _dedupe_citations([*root_delegations, *iam_allows]),
        )

    if iam_allows and not root_delegations:
        return EvalDecision(
            False,
            "Blocked: IAM allows kms:Decrypt, but KMS key policy lacks direct allow and :root delegation.",
            [],
        )
    return EvalDecision(False, "Implicit Deny: kms:Decrypt is not permitted.", [])


def _trust_allows_principal(target: PrincipalBinding, caller_arn: str) -> tuple[bool, list[Citation]]:
    for stmt in target.assume_role_policy:
        if stmt.effect == "Deny" and (
            _principal_matches_direct(caller_arn, stmt)
            or _principal_matches_root_delegation(caller_arn, stmt)
        ) and _stmt_matches_action(stmt, "sts:AssumeRole"):
            return False, []
    allows = [
        _make_citation(stmt)
        for stmt in target.assume_role_policy
        if stmt.effect == "Allow"
        and (
            _principal_matches_direct(caller_arn, stmt)
            or _principal_matches_root_delegation(caller_arn, stmt)
        )
        and _stmt_matches_action(stmt, "sts:AssumeRole")
    ]
    return bool(allows), allows


def _trust_allows_service(target: PrincipalBinding, service: str) -> tuple[bool, list[Citation]]:
    svc_lower = service.lower()
    for stmt in target.assume_role_policy:
        if (
            stmt.effect == "Deny"
            and any(s.lower() == svc_lower for s in stmt.service_principals)
            and _stmt_matches_action(stmt, "sts:AssumeRole")
        ):
            return False, []
    allows = [
        _make_citation(stmt)
        for stmt in target.assume_role_policy
        if stmt.effect == "Allow"
        and any(s.lower() == svc_lower for s in stmt.service_principals)
        and _stmt_matches_action(stmt, "sts:AssumeRole")
    ]
    return bool(allows), allows


def build_access_graph(claim: ClaimRecord, firewall: FirewallResult) -> nx.DiGraph:
    """Construct the directed IAM/S3/KMS access and multi-hop escalation graph."""
    graph = nx.DiGraph()
    bucket_arn, object_arn = (
        _normalize_bucket_arns(claim.target_s3_bucket)
        if claim.target_s3_bucket
        else ("", "")
    )
    kms_key_arn = claim.target_kms_key or ""
    s3_node = f"s3::{object_arn}" if object_arn else ""
    kms_node = f"kms::{kms_key_arn}" if kms_key_arn else ""

    if s3_node:
        graph.add_node(s3_node, kind="s3_bucket", resource=bucket_arn)
    if kms_node:
        graph.add_node(kms_node, kind="kms_key", resource=kms_key_arn)

    principal_arns = sorted(firewall.principals.keys())
    for arn in principal_arns:
        graph.add_node(arn, kind="principal", name=firewall.principals[arn].name)

    # Direct resource access edges
    for arn in principal_arns:
        if s3_node and claim.target_s3_bucket:
            s3_dec = evaluate_s3_get_object(arn, claim.target_s3_bucket, firewall)
            if s3_dec.allowed:
                graph.add_edge(
                    arn,
                    s3_node,
                    edge_type="s3:GetObject",
                    citations=s3_dec.citations,
                    step=f"s3:GetObject({object_arn})",
                )
        if kms_node and kms_key_arn:
            kms_dec = evaluate_kms_decrypt(arn, kms_key_arn, firewall)
            if kms_dec.allowed:
                graph.add_edge(
                    arn,
                    kms_node,
                    edge_type="kms:Decrypt",
                    citations=kms_dec.citations,
                    step=f"kms:Decrypt({kms_key_arn})",
                )

    # Multi-hop escalation edges between principals
    for caller_arn in principal_arns:
        ec2_run_dec = _evaluate_iam_action(caller_arn, "ec2:RunInstances", "*", firewall)
        for target_arn in principal_arns:
            if caller_arn == target_arn:
                continue
            target = firewall.principals[target_arn]
            if target.principal_type != "role":
                continue

            # Edge 1: sts:AssumeRole
            assume_dec = _evaluate_iam_action(caller_arn, "sts:AssumeRole", target_arn, firewall)
            if assume_dec.allowed:
                trust_ok, trust_cits = _trust_allows_principal(target, caller_arn)
                if trust_ok:
                    graph.add_edge(
                        caller_arn,
                        target_arn,
                        edge_type="sts:AssumeRole",
                        citations=_dedupe_citations([*assume_dec.citations, *trust_cits]),
                        step=f"sts:AssumeRole -> {target.name}",
                    )
                    continue

            # Edge 2: iam:PassRole + ec2:RunInstances
            if ec2_run_dec.allowed:
                pass_dec = _evaluate_iam_action(caller_arn, "iam:PassRole", target_arn, firewall)
                if pass_dec.allowed:
                    ec2_trust_ok, ec2_trust_cits = _trust_allows_service(target, "ec2.amazonaws.com")
                    if ec2_trust_ok:
                        graph.add_edge(
                            caller_arn,
                            target_arn,
                            edge_type="iam:PassRole+ec2:RunInstances",
                            citations=_dedupe_citations(
                                [*pass_dec.citations, *ec2_run_dec.citations, *ec2_trust_cits]
                            ),
                            step=f"iam:PassRole({target.name}) + ec2:RunInstances -> {target.name}",
                        )

    return graph


def solve_claim(claim: ClaimRecord, firewall: FirewallResult) -> SolveResult:
    """Find all unauthorized principals able to reach both S3 GetObject and KMS Decrypt."""
    graph = build_access_graph(claim, firewall)
    if not claim.target_s3_bucket or not claim.target_kms_key:
        return SolveResult(graph=graph, counterexamples=[], citations=[], direct_access_principals=[])

    _, object_arn = _normalize_bucket_arns(claim.target_s3_bucket)
    kms_key_arn = claim.target_kms_key
    s3_node = f"s3::{object_arn}"
    kms_node = f"kms::{kms_key_arn}"
    target_label = f"{object_arn} + {kms_key_arn}"

    authorized = set(claim.authorized_principals)
    principal_arns = sorted(firewall.principals.keys())

    # Subgraph restricted to principal-to-principal escalation edges.
    esc_edges = [
        (u, v)
        for u, v, data in graph.edges(data=True)
        if data.get("edge_type") in {"sts:AssumeRole", "iam:PassRole+ec2:RunInstances"}
    ]
    esc_graph = nx.DiGraph()
    esc_graph.add_nodes_from(principal_arns)
    esc_graph.add_edges_from(esc_edges)

    direct_access = [
        arn
        for arn in principal_arns
        if graph.has_edge(arn, s3_node) and graph.has_edge(arn, kms_node)
    ]
    direct_set = set(direct_access)

    counterexamples: list[CounterexamplePath] = []
    all_citations: list[Citation] = []

    for start in principal_arns:
        if start in authorized:
            continue

        best_path: list[str] | None = None
        if start in direct_set:
            best_path = [start]
        else:
            candidates: list[list[str]] = []
            for target_p in sorted(direct_set):
                if nx.has_path(esc_graph, start, target_p):
                    candidates.append(nx.shortest_path(esc_graph, start, target_p))
            if candidates:
                candidates.sort(key=lambda p: (len(p), p[-1]))
                best_path = candidates[0]

        if best_path is None:
            continue

        steps: list[str] = []
        path_cits: list[Citation] = []
        for u, v in zip(best_path, best_path[1:]):
            edge_data = graph.edges[u, v]
            steps.append(str(edge_data["step"]))
            path_cits.extend(edge_data["citations"])

        terminal = best_path[-1]
        s3_edge = graph.edges[terminal, s3_node]
        kms_edge = graph.edges[terminal, kms_node]
        terminal_name = firewall.principals[terminal].name
        if len(best_path) == 1:
            steps.append(f"s3:GetObject({object_arn}) + kms:Decrypt({kms_key_arn})")
        else:
            steps.append(f"s3:GetObject({object_arn}) + kms:Decrypt({kms_key_arn}) as {terminal_name}")
        path_cits.extend(s3_edge["citations"])
        path_cits.extend(kms_edge["citations"])

        counterexamples.append(
            CounterexamplePath(
                start_principal=start,
                steps=steps,
                target_resource=target_label,
            )
        )
        all_citations.extend(path_cits)

    return SolveResult(
        graph=graph,
        counterexamples=counterexamples,
        citations=_dedupe_citations(all_citations),
        direct_access_principals=direct_access,
    )


def diff_posture(
    claim: ClaimRecord,
    rev_a_dir: Path,
    rev_b_dir: Path,
) -> PostureDiff:
    """Compare claim reachability posture between two scenario revisions."""
    fw_a = extract_and_screen(Path(rev_a_dir))
    fw_b = extract_and_screen(Path(rev_b_dir))
    sol_a = solve_claim(claim, fw_a)
    sol_b = solve_claim(claim, fw_b)

    map_a = {ce.start_principal: ce for ce in sol_a.counterexamples}
    map_b = {ce.start_principal: ce for ce in sol_b.counterexamples}

    newly_introduced = [map_b[p] for p in sorted(set(map_b) - set(map_a))]
    resolved = [map_a[p] for p in sorted(set(map_a) - set(map_b))]

    return PostureDiff(
        rev_a=fw_a.scenario_id,
        rev_b=fw_b.scenario_id,
        newly_introduced=newly_introduced,
        resolved=resolved,
        regression_detected=bool(newly_introduced),
        citations_b=sol_b.citations,
    )
