"""Load balancers and DNS."""

import json
from collections.abc import Iterator

from gcpguard.checks.engine import Context, Seen, check_function
from gcpguard.checks.functions.network import _short
from gcpguard.store import Asset

SSL_POLICY = "compute.googleapis.com/SslPolicy"
URL_MAP = "compute.googleapis.com/UrlMap"
_PUBLIC = ("EXTERNAL", "EXTERNAL_MANAGED")


@check_function("balancing.old_tls")
def old_tls(asset: Asset, context: Context) -> Seen:
    link = asset.data.get("sslPolicy")
    if not link:
        return Seen(True, "no SSL policy, so TLS 1.0 and 1.1 are accepted")
    policies, evidence = context.assets(SSL_POLICY)
    for policy in policies:
        if _short(policy.name) == _short(str(link)):
            # Without a value, Google uses TLS 1.0.
            lowest = policy.data.get("minTlsVersion", "TLS_1_0")
            return Seen(
                lowest in ("TLS_1_0", "TLS_1_1"), f"its SSL policy starts at {lowest}", fact=True
            )
    gaps = tuple(e for e in evidence if not e.complete)
    return Seen(None, "its SSL policy was not found", evidence=gaps)


@check_function("balancing.no_redirect")
def no_redirect(asset: Asset, context: Context) -> Seen:
    maps, evidence = context.assets(URL_MAP)
    link = _short(str(asset.data.get("urlMap", "")))
    found = next((m for m in maps if _short(m.name) == link), None)
    if found is None:
        gaps = tuple(e for e in evidence if not e.complete)
        return Seen(None, "its URL map was not found", evidence=gaps)
    data = found.data
    places = [data, *data.get("pathMatchers", ())]
    bare = [p for p in places if not p.get("defaultUrlRedirect", {}).get("httpsRedirect")]
    open_rules = any(
        not rule.get("urlRedirect", {}).get("httpsRedirect")
        for p in data.get("pathMatchers", ())
        for rule in (*p.get("pathRules", ()), *p.get("routeRules", ()))
    )
    return Seen(bool(bare) or open_rules, "it answers without encryption")


@check_function("balancing.no_armor")
def no_armor(asset: Asset, context: Context) -> Seen:
    data = asset.data
    web = data.get("protocol", "HTTP") in ("HTTP", "HTTPS", "HTTP2", "H2C", "GRPC")
    if data.get("loadBalancingScheme", "EXTERNAL") not in _PUBLIC or not web:
        return Seen(False, "it is not a public web backend", applicable=False)
    return Seen(not data.get("securityPolicy"), "no Cloud Armor policy protects it")


def _old_urls(service: Asset) -> list[str]:
    """The older form of a Cloud Run service lists its addresses as text in an annotation."""
    notes = service.data.get("metadata", {}).get("annotations", {})
    try:
        found = json.loads(notes.get("run.googleapis.com/urls", "[]"))
    except ValueError:
        return []
    return [str(url) for url in found] if isinstance(found, list) else []


_BUCKETS = "c.storage.googleapis.com."


@check_function("dns.dangling")
def dangling(asset: Asset, context: Context) -> Iterator[Seen]:
    """Compares names with resources that were read. It never contacts the target."""
    if asset.data.get("type") != "CNAME":
        yield Seen(False, applicable=False)
        return
    for target in asset.data.get("rrdatas", ()):
        host = str(target).lower().rstrip(".") + "."
        if host == _BUCKETS:
            name = str(asset.data.get("name", "")).rstrip(".")
            known, evidence = context.assets("storage.googleapis.com/Bucket")
            alive = any(a.name.endswith(f"/{name}") for a in known)
            text = f"it points to a bucket called {name}, which was not found"
        elif host.endswith(".run.app."):
            known, evidence = context.assets("run.googleapis.com/Service")
            hosts = [
                str(a.data.get("uri") or a.data.get("status", {}).get("url", "")) for a in known
            ]
            hosts += [str(u) for a in known for u in (*a.data.get("urls", ()), *_old_urls(a))]
            alive = any(h.removeprefix("https://") + "." == host for h in hosts)
            text = f"it points to {host}, and no such Cloud Run service was found"
        elif host.endswith(".cloudfunctions.net."):
            known, evidence = context.assets("cloudfunctions.googleapis.com/Function")
            hosts = [str(a.data.get("url", "")).split("//")[-1].split("/")[0] for a in known]
            alive = f"{host.rstrip('.')}" in hosts
            text = f"it points to {host}, and no function answers there"
        else:
            yield Seen(False, part=host)
            continue
        gaps = tuple(e for e in evidence if not e.complete)
        # In a part of the organization, the target may simply live in another project.
        whole = context.scope.startswith("organizations/") and not gaps
        yield Seen(
            False if alive else True if whole else None,
            text,
            part=host,
            evidence=() if alive else gaps,
            values=(("name", str(asset.data.get("name", ""))),),
        )
