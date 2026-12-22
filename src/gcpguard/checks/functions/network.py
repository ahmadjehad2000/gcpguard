"""Firewall rules and policies, with their real order of evaluation."""

import ipaddress
from collections.abc import Iterable, Iterator
from contextlib import suppress
from dataclasses import dataclass
from typing import Any

from gcpguard.checks.engine import Context, Seen, check_function, names_in
from gcpguard.checks.functions.gke import everywhere
from gcpguard.checks.functions.serverless import is_default_account
from gcpguard.store import Asset

Ranges = tuple[tuple[int, int], ...]
ALL: Ranges = ((0, 65535),)
GROUPS: dict[str, dict[int, str]] = {
    "database": {
        1433: "SQL Server", 1521: "Oracle", 2483: "Oracle", 2484: "Oracle", 3306: "MySQL",
        5432: "PostgreSQL", 5984: "CouchDB", 6379: "Redis", 7000: "Cassandra", 9042: "Cassandra",
        9200: "Elasticsearch", 9300: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
        27018: "MongoDB", 27019: "MongoDB", 50000: "Db2",
    },
    "admin": {
        22: "SSH", 23: "Telnet", 135: "Windows RPC", 139: "NetBIOS", 445: "SMB", 873: "rsync",
        2049: "NFS", 2375: "Docker", 2376: "Docker", 2379: "etcd", 2380: "etcd", 3389: "RDP",
        5900: "VNC", 5985: "WinRM", 5986: "WinRM", 6443: "Kubernetes API", 10250: "kubelet",
    },
}  # fmt: skip


@dataclass(frozen=True, slots=True)
class Rule:
    """One firewall rule, whichever of the two firewall products it comes from."""

    name: str
    priority: int
    allow: bool | None  # None hands the decision to the next level
    families: frozenset[int]  # 4 and 6: an allow opens them, a deny closes them completely
    for_everything: bool  # applies to every machine in the network
    traffic: tuple[tuple[str, Ranges], ...]


def _ranges(ports: Iterable[str]) -> Ranges:
    out = []
    for port in ports:
        low, _, high = str(port).partition("-")
        out.append((int(low), int(high or low)))
    return tuple(out) or ALL


def _hits(rule: Rule, protocol: str, port: int) -> bool:
    return any(
        name in ("all", protocol) and any(low <= port <= high for low, high in ranges)
        for name, ranges in rule.traffic
    )


def _families(sources: Iterable[str], *, limited: bool, deny: bool) -> frozenset[int]:
    """The internet families a rule is about. A deny must cover all of one to count for it."""
    sources = list(sources)
    if not sources:
        return frozenset() if limited else frozenset({4, 6})
    if not deny:
        return frozenset(6 if ":" in s else 4 for s in sources if everywhere(s))
    found = set()
    for version, whole in ((4, "0.0.0.0/0"), (6, "::/0")):
        nets = []
        for source in sources:
            with suppress(ValueError):
                net = ipaddress.ip_network(source.strip(), strict=False)
                if net.version == version:
                    nets.append(net)
        merged = ipaddress.collapse_addresses(nets)  # type: ignore[type-var]
        if any(str(net) == whole for net in merged):
            found.add(version)
    return frozenset(found)


def reaches(rule: Rule, rules: Iterable[Rule], protocol: str, port: int) -> bool:
    """Does this rule let the internet through, or do earlier rules stop all of it?"""
    if rule.allow is not True or not _hits(rule, protocol, port):
        return False
    left = set(rule.families)
    for other in rules:
        # On equal priority Google lets the deny win.
        earlier = other.allow is False and other.priority <= rule.priority
        if earlier and other.for_everything and _hits(other, protocol, port):
            left -= other.families
    return bool(left)


def open_ports(rule: Rule, rules: list[Rule], group: str) -> list[str]:
    if group == "all":
        probes = (0, 1, 80, 1024, 8081, 33333, 65535)
        wide = [
            protocol
            for protocol in ("tcp", "udp")
            if all(
                any(
                    low <= max(p, 1) <= high
                    for n, r in rule.traffic
                    if n in ("all", protocol)
                    for low, high in r
                )
                for p in probes
            )
            and all(reaches(rule, rules, protocol, max(p, 1)) for p in probes)
        ]
        return [f"all {protocol} ports" for protocol in wide]
    ports = GROUPS[group]
    return [
        f"{port} ({ports[port]})" for port in sorted(ports) if reaches(rule, rules, "tcp", port)
    ]


def _vpc_rule(data: dict[str, Any]) -> Rule:
    sources = data.get("sourceRanges") or ()
    limited = data.get("sourceTags") or data.get("sourceServiceAccounts")
    allowed, denied = data.get("allowed"), data.get("denied")
    return Rule(
        str(data.get("name", "")),
        int(data.get("priority", 1000)),
        bool(allowed),
        _families(sources, limited=bool(limited), deny=not allowed),
        not (data.get("targetTags") or data.get("targetServiceAccounts")),
        tuple(
            (str(entry.get("IPProtocol", "all")).lower(), _ranges(entry.get("ports", ())))
            for entry in allowed or denied or ()
        ),
    )


def _is_active_ingress(data: dict[str, Any]) -> bool:
    return data.get("direction", "INGRESS") == "INGRESS" and data.get("disabled") is not True


def _short(url: str) -> str:
    return url.split("/projects/", 1)[-1]


@check_function("network.firewall_open")
def firewall_open(asset: Asset, context: Context, group: str) -> Seen:
    data = asset.data
    if not _is_active_ingress(data) or not data.get("allowed"):
        return Seen(False)
    key = "firewalls"
    if key not in context.memo:
        by_network: dict[str, list[Rule]] = {}
        for other in context.assets("compute.googleapis.com/Firewall")[0]:
            if _is_active_ingress(other.data):
                network = _short(str(other.data.get("network", "")))
                by_network.setdefault(network, []).append(_vpc_rule(other.data))
        context.memo[key] = by_network
    rule = _vpc_rule(data)
    rules = context.memo[key].get(_short(str(data.get("network", ""))), [])
    others = [r for r in rules if r != rule]
    if group != "all" and open_ports(rule, others, "all"):
        return Seen(False, "counted once, as a rule that opens every port", applicable=False)
    found = open_ports(rule, others, group)
    if found and group != "all" and len(found) == len(GROUPS[group]):
        found = [f"every {group} port"]
    return Seen(bool(found), f"open to the internet: {', '.join(found)}" if found else "")


_NARROW = (
    "srcSecureTags",
    "srcFqdns",
    "srcRegionCodes",
    "srcThreatIntelligences",
    "srcAddressGroups",
)
_INSIDE = ("INTRA_VPC", "NON_INTERNET", "VPC_NETWORKS")


def _policy_rule(raw: dict[str, Any]) -> Rule:
    match = raw.get("match", {})
    action = str(raw.get("action", ""))
    allow = None if action == "goto_next" else action == "allow" or "security_profile" in action
    # Tags, countries and lists stand beside the ranges: matching one of them is enough.
    limited = any(match.get(key) for key in _NARROW)
    families = _families(match.get("srcIpRanges") or (), limited=limited, deny=allow is False)
    if any(match.get(key) in _INSIDE for key in ("srcNetworkType", "srcNetworkContext")):
        families = frozenset()
    targets = any(
        raw.get(k) for k in ("targetResources", "targetServiceAccounts", "targetSecureTags")
    )
    return Rule(
        str(raw.get("ruleName") or raw.get("priority", "")),
        int(raw.get("priority", 0)),
        allow,
        families,
        not targets,
        tuple(
            (str(entry.get("ipProtocol", "all")).lower(), _ranges(entry.get("ports", ())))
            for entry in match.get("layer4Configs", ())
        ),
    )


_NETWORK_POLICY_FIX = (
    "gcloud compute network-firewall-policies rules update {priority} --firewall-policy={name} "
    "{policy_place} --project={project} --src-ip-ranges={your_cidr}"
)


@check_function("network.policy_open")
def policy_open(asset: Asset, context: Context) -> Iterator[Seen]:
    data = asset.data
    places = names_in(asset.name)
    in_project = "project" in places
    region = places["location"]
    flag = (
        "--global-firewall-policy" if region == "global" else "--firewall-policy-region={location}"
    )
    fix = _NETWORK_POLICY_FIX.replace("{policy_place}", flag) if in_project else ""
    if not data.get("associations"):
        yield Seen(False, "the policy is not attached to anything", applicable=False)
        return
    raw = [r for r in data.get("rules", ()) if _is_active_ingress(r)]
    rules = [_policy_rule(r) for r in raw]
    bad = False
    for rule in rules:
        others = [r for r in rules if r is not rule]
        found = [
            p for group in ("all", "admin", "database") for p in open_ports(rule, others, group)
        ]
        if found:
            bad = True
            yield Seen(
                True,
                f"rule {rule.priority} opens to the internet: {', '.join(found[:6])}"
                + (f" and {len(found) - 6} more" if len(found) > 6 else ""),
                part=str(rule.priority),
                values=(("priority", str(rule.priority)),),
                fix=fix,
            )
    if not bad:
        yield Seen(False)


@check_function("compute.template_default_account")
def template_default_account(asset: Asset, context: Context) -> Seen:
    wide = "https://www.googleapis.com/auth/cloud-platform"
    for account in asset.data.get("properties", {}).get("serviceAccounts", ()):
        if is_default_account(account.get("email", "")) and wide in account.get("scopes", ()):
            return Seen(True, "machines run as the default account with full scope")
    return Seen(False)
