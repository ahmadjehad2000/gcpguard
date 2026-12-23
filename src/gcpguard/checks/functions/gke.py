"""Google Kubernetes Engine."""

import ipaddress
from collections.abc import Iterator
from typing import Any

from gcpguard.checks.engine import Context, Seen, check_function
from gcpguard.store import Asset


def everywhere(cidr: str) -> bool:
    """Half of the internet is as open as all of it."""
    try:
        return ipaddress.ip_network(cidr.strip(), strict=False).prefixlen <= 1
    except ValueError:
        return False


def _networks(cluster: dict[str, Any]) -> dict[str, Any]:
    new = cluster.get("controlPlaneEndpointsConfig", {}).get("ipEndpointsConfig", {})
    found: dict[str, Any] = (
        new.get("authorizedNetworksConfig") or cluster.get("masterAuthorizedNetworksConfig") or {}
    )
    return found


def _public_endpoint(cluster: dict[str, Any]) -> bool:
    new = cluster.get("controlPlaneEndpointsConfig", {}).get("ipEndpointsConfig")
    if new is not None:
        return bool(new.get("enablePublicEndpoint") or new.get("publicEndpoint"))
    # Clusters that never heard of the new field are public unless they say otherwise.
    return not cluster.get("privateClusterConfig", {}).get("enablePrivateEndpoint", False)


@check_function("gke.control_plane_open")
def control_plane_open(asset: Asset, context: Context) -> Seen:
    if not _public_endpoint(asset.data):
        return Seen(False, "the control plane has no public address", fact=True)
    limited = _networks(asset.data).get("enabled") is True
    return Seen(not limited, "" if limited else "public address without authorized networks")


@check_function("gke.control_plane_any_ip")
def control_plane_any_ip(asset: Asset, context: Context) -> Seen:
    blocks = [b.get("cidrBlock", "") for b in _networks(asset.data).get("cidrBlocks", ())]
    wide = [block for block in blocks if everywhere(block)]
    return Seen(bool(wide) and _public_endpoint(asset.data), ", ".join(wide))


@check_function("gke.public_nodes")
def public_nodes(asset: Asset, context: Context) -> Iterator[Seen]:
    data = asset.data
    default = data.get("networkConfig", {}).get("defaultEnablePrivateNodes")
    if default is None:
        default = data.get("privateClusterConfig", {}).get("enablePrivateNodes", False)
    pools = data.get("nodePools", ())
    if not pools:
        yield Seen(not default, "nodes get public addresses by default" if not default else "",
                   fix="" if default else "gcloud container clusters update {name} "
                   "--location={location} --project={project} --enable-private-nodes")  # fmt: skip
    for pool in pools:
        name = str(pool.get("name", "?"))
        public = not pool.get("networkConfig", {}).get("enablePrivateNodes", default)
        yield Seen(public, f"node pool {name}" if public else "", part=name,
                   values=(("your_pool", name),))  # fmt: skip


@check_function("gke.default_account")
def default_account(asset: Asset, context: Context) -> Iterator[Seen]:
    wide = "https://www.googleapis.com/auth/cloud-platform"
    for pool in asset.data.get("nodePools", ()):
        config, name = pool.get("config", {}), pool.get("name", "?")
        account = config.get("serviceAccount", "default")
        default = account == "default" or account.endswith("-compute@developer.gserviceaccount.com")
        yield Seen(
            default and wide in config.get("oauthScopes", ()),
            f"node pool {name} runs as the default account with full scope",
            part=name,
            values=(("pool", name),),
        )


def _binding(asset: Asset) -> tuple[tuple[str, str], ...]:
    kind = "rolebinding" if "/rolebindings/" in asset.name.lower() else "clusterrolebinding"
    return (("binding", kind),)


# Kubernetes creates these itself. They only show version numbers and the caller's own rights.
_BUILT_IN = frozenset({"system:public-info-viewer", "system:basic-user", "system:discovery"})
_ANYONE = frozenset({"system:anonymous", "system:unauthenticated", "system:authenticated"})


@check_function("gke.anonymous_roles")
def anonymous_roles(asset: Asset, context: Context) -> Seen:
    role = asset.data.get("roleRef", {}).get("name", "")
    who = {s.get("name") for s in asset.data.get("subjects") or ()} & _ANYONE
    if not who or role in _BUILT_IN:
        return Seen(False)
    return Seen(
        True, f"{', '.join(sorted(map(str, who)))} has the role {role}", values=_binding(asset)
    )


@check_function("gke.cluster_admin")
def cluster_admin(asset: Asset, context: Context) -> Seen:
    if asset.data.get("roleRef", {}).get("name") != "cluster-admin":
        return Seen(False)
    who = [
        f"{s.get('kind', '?')} {s.get('name', '?')}"
        for s in asset.data.get("subjects") or ()
        if s.get("name") != "system:masters"
    ]
    return Seen(
        bool(who), f"cluster-admin for {', '.join(who)}" if who else "", values=_binding(asset)
    )
