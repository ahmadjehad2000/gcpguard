"""Turn Prowler's findings into results, and overrule a PASS that inherited access disproves."""

import json
from collections.abc import Callable, Iterable

from gcpguard.identity.policy import PUBLIC, Grant, Identity
from gcpguard.model import (
    Completeness,
    Evidence,
    Resource,
    Result,
    Severity,
    Source,
    Status,
    decide,
)
from gcpguard.prowler.runner import CONTENT, ERROR, KIND
from gcpguard.store import Snapshot

# gcpguard answers these itself, with rule priorities taken into account.
ANSWERED_HERE = frozenset(
    {
        "compute_firewall_ssh_access_from_the_internet_allowed",
        "compute_firewall_rdp_access_from_the_internet_allowed",
    }
)
_LEVELS = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM}

Proof = Callable[[Identity, str, str], str]  # identity, project, resource -> why it fails


def _above(identity: Identity, project: str) -> Iterable[Grant]:
    """Grants from folders and the organization, which Prowler does not look at."""
    for node in identity.chain(project)[1:]:
        for grant in identity.on_node.get(node, ()):
            if not grant.condition:
                yield grant


def _is_admin(role: str) -> bool:
    return role in ("roles/owner", "roles/editor", "roles/admin") or role.lower().endswith("admin")


def _admin_account(identity: Identity, project: str, resource: str) -> str:
    email = next((part for part in resource.split("/") if "@" in part), "")
    names = identity.identities(f"serviceAccount:{email}")[0] if email else frozenset()
    return next(
        (
            f"inherited: {g}"
            for g in _above(identity, project)
            if g.member in names and _is_admin(g.role)
        ),
        "",
    )


def _service_roles(identity: Identity, project: str, resource: str) -> str:
    wanted = ("roles/iam.serviceAccountUser", "roles/iam.serviceAccountTokenCreator")
    return next((f"inherited: {g}" for g in _above(identity, project) if g.role in wanted), "")


def _public(*services: str) -> Proof:
    basic = ("roles/owner", "roles/editor", "roles/viewer", "roles/admin", "roles/reader")
    prefixes = tuple(f"roles/{service}." for service in services)

    def proof(identity: Identity, project: str, resource: str) -> str:
        own = (g for g in identity.on_node.get(project, ()) if not g.condition)
        for grant in (*own, *_above(identity, project)):
            if grant.member in PUBLIC and (grant.role in basic or grant.role.startswith(prefixes)):
                return f"inherited: {grant}"
        return ""

    return proof


def _both(one: Callable[[str], bool], other: Callable[[str], bool]) -> Proof:
    """The same person holds two roles that should be kept apart, wherever they come from."""

    def proof(identity: Identity, project: str, resource: str) -> str:
        roles: dict[str, set[str]] = {}
        for node in identity.chain(project):
            for grant in identity.on_node.get(node, ()):
                if not grant.condition and grant.member.startswith("user:"):
                    roles.setdefault(grant.member, set()).add(grant.role)
        for member, held in sorted(roles.items()):
            if any(map(one, held)) and any(map(other, held)):
                return f"with inherited roles, {member} holds {', '.join(sorted(held))}"
        return ""

    return proof


PROOFS: dict[str, Proof] = {
    "iam_sa_no_administrative_privileges": _admin_account,
    "iam_no_service_roles_at_project_level": _service_roles,
    "iam_role_sa_enforce_separation_of_duties": _both(
        lambda r: r == "roles/iam.serviceAccountAdmin",
        lambda r: r == "roles/iam.serviceAccountUser",
    ),
    "iam_role_kms_enforce_separation_of_duties": _both(
        lambda r: r == "roles/cloudkms.admin", lambda r: r.startswith("roles/cloudkms.cryptoKey")
    ),
    "cloudstorage_bucket_public_access": _public("storage"),
    "bigquery_dataset_public_access": _public("bigquery"),
    "kms_key_not_publicly_accessible": _public("cloudkms"),
    "secretmanager_secret_not_publicly_accessible": _public("secretmanager"),
}


def import_findings(snapshot: Snapshot, identity: Identity) -> list[Result]:
    results = []
    for unit in snapshot.units():
        if (unit.data_type, unit.content) != (KIND, CONTENT):
            continue
        evidence = snapshot.unit_evidence(unit)
        project = identity.project(unit.scope)
        assets = snapshot.unit_assets(unit)
        errors = {s for a in assets if a.asset_type == ERROR for s in a.data["services"]}
        for asset in assets:
            if asset.asset_type == ERROR:
                continue
            check = str(asset.data["check"])
            if check in ANSWERED_HERE:
                continue
            # An error of one service says nothing about the answers for the others.
            trusted = bool(errors) and not errors & {"*", check.split("_", 1)[0]}
            proof = Evidence(evidence.unit_id, Completeness.COMPLETE) if trusted else evidence
            results.append(_result(asset.data, check, project, proof, identity))
        if not evidence.complete:
            results.append(
                decide(
                    "prowler.incomplete",
                    _project(project),
                    False,
                    (evidence,),
                    severity=Severity.MEDIUM,
                    source=Source.PROWLER,
                    detail="Prowler could not check everything in this project",
                )
            )
    return results


def _project(project: str) -> Resource:
    kind = "cloudresourcemanager.googleapis.com"
    return Resource(f"//{kind}/{project}", f"{kind}/Project", project)


def _result(
    data: dict[str, str], check: str, project: str, evidence: Evidence, identity: Identity
) -> Result:
    status, detail = data["status"], str(data["detail"])
    other = ""
    violated: bool | None = {"PASS": False, "FAIL": True}.get(status)
    proof: tuple[Evidence, ...] = (evidence,)
    if violated is True:
        proof = (Evidence(evidence.unit_id, Completeness.COMPLETE),)
    elif violated is None:
        proof = (
            Evidence(evidence.unit_id, Completeness.PARTIAL, detail or "a decision by a person",
                     "check this by hand in the Google Cloud console"),
        )  # fmt: skip
    elif check in PROOFS and (reason := PROOFS[check](identity, project, data["resource"])):
        violated, other, detail = True, f"Prowler says {Status.PASS}: {detail}", reason
    result = decide(
        f"prowler.{check}",
        Resource(str(data["resource"]), str(data.get("resource_type", "")), project,
                 str(data.get("region", ""))),
        violated,
        proof,
        severity=_LEVELS.get(str(data["severity"]), Severity.LOW),
        source=Source.PROWLER,
        detail=detail,
        values=(("advice", str(data.get("advice", ""))), ("title", str(data.get("title", ""))),
                ("frameworks", json.dumps(data.get("frameworks") or {}))),
    )  # fmt: skip
    if other:
        from dataclasses import replace

        result = replace(result, other_answer=other)
    return result
