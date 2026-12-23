"""App Engine, Composer, Dataproc, Dataflow, Vertex AI, Workstations and Private CA."""

from collections.abc import Iterator
from typing import Any

from gcpguard.checks.engine import Context, Seen, check_function, load_checks
from gcpguard.checks.functions.data import push_settings
from gcpguard.checks.functions.gke import everywhere
from gcpguard.checks.functions.serverless import is_default_account
from gcpguard.store import Asset


def _at(data: dict[str, Any], path: str) -> Any:
    value: Any = data
    for key in path.split("."):
        value = value.get(key) if isinstance(value, dict) else None
    return value


_ON_GKE = Seen(False, "it runs on a Kubernetes cluster, which has its own checks", applicable=False)


@check_function("dataproc.public_ip")
def dataproc_public_ip(asset: Asset, context: Context) -> Seen:
    if _at(asset.data, "virtualClusterConfig"):
        return _ON_GKE
    private = _at(asset.data, "config.gceClusterConfig.internalIpOnly") is True
    return Seen(not private, "its machines have public addresses")


@check_function("gke.no_binary_authorization")
def no_binary_authorization(asset: Asset, context: Context) -> Seen:
    settings = asset.data.get("binaryAuthorization") or {}
    mode = settings.get("evaluationMode", "EVALUATION_MODE_UNSPECIFIED")
    if mode == "EVALUATION_MODE_UNSPECIFIED":  # older clusters only have a switch
        return Seen(settings.get("enabled") is not True, "nothing checks its images")
    return Seen(mode == "DISABLED", "nothing checks its images")


@check_function("gke.client_certificate")
def client_certificate(asset: Asset, context: Context) -> Seen:
    auth = asset.data.get("masterAuth") or {}
    asked = _at(auth, "clientCertificateConfig.issueClientCertificate") is True
    return Seen(asked or bool(auth.get("clientCertificate")), "a certificate was issued")


@check_function("iam.uploaded_key")
def uploaded_key(asset: Asset, context: Context) -> Seen:
    origin = asset.data.get("keyOrigin", "ORIGIN_UNSPECIFIED")
    if origin == "ORIGIN_UNSPECIFIED":
        return Seen(None, "the key does not report where it comes from")
    if asset.data.get("disabled") is True:
        return Seen(False, "the key is switched off", applicable=False)
    return Seen(origin == "USER_PROVIDED", "somebody uploaded this key")


@check_function("platform.default_account")
def default_account(asset: Asset, context: Context, field: str) -> Seen:
    if _at(asset.data, "virtualClusterConfig"):
        return _ON_GKE
    return _account(asset, field)


def _account(asset: Asset, field: str) -> Seen:
    email = str(_at(asset.data, field) or "")
    return Seen(is_default_account(email), f"runs as {email or 'the default account'}", fact=True)


@check_function("appengine.plain_http")
def appengine_plain_http(asset: Asset, context: Context) -> Seen:
    levels = [h.get("securityLevel", "SECURE_OPTIONAL") for h in asset.data.get("handlers", ())]
    if not levels:
        return Seen(None, "the version does not report its handlers")
    bad = [x for x in levels if x != "SECURE_ALWAYS"]
    return Seen(bool(bad), f"{len(bad)} of {len(levels)} handlers accept plain HTTP")


@check_function("composer.open_airflow")
def open_airflow(asset: Asset, context: Context) -> Seen:
    control = _at(asset.data, "config.webServerNetworkAccessControl")
    if control is None:
        return Seen(True, "no address limit is set, so every address may open the Airflow page")
    ranges = [r.get("value", "") for r in control.get("allowedIpRanges", ())]
    wide = [r for r in ranges if everywhere(r)]
    return Seen(bool(wide), f"allowed: {', '.join(wide)}")


_ENDED = frozenset(
    {
        "JOB_STATE_DONE", "JOB_STATE_FAILED", "JOB_STATE_CANCELLED", "JOB_STATE_UPDATED",
        "JOB_STATE_DRAINED", "JOB_STATE_SUCCEEDED", "JOB_STATE_EXPIRED",
    }
)  # fmt: skip


def _is_over(data: dict[str, Any]) -> bool:
    return data.get("currentState", data.get("state")) in _ENDED


@check_function("dataflow.public_workers")
def dataflow_public_workers(asset: Asset, context: Context) -> Seen:
    if _is_over(asset.data):
        return Seen(False, "the job has ended", applicable=False)
    pools = _at(asset.data, "environment.workerPools") or ()
    settings = [p.get("ipConfiguration", "WORKER_IP_UNSPECIFIED") for p in pools]
    if not settings:
        return Seen(None, "the job does not report its workers")
    return Seen(
        any(s != "WORKER_IP_PRIVATE" for s in settings), "its workers have public addresses"
    )


@check_function("dataflow.default_account")
def dataflow_default_account(asset: Asset, context: Context) -> Seen:
    if _is_over(asset.data):
        return Seen(False, "the job has ended", applicable=False)
    return _account(asset, "environment.serviceAccountEmail")


@check_function("vertex.shell")
def vertex_shell(asset: Asset, context: Context) -> Seen:
    if _is_over(asset.data):
        return Seen(False, "the job has ended", applicable=False)
    return Seen(_at(asset.data, "jobSpec.enableWebAccess") is True, "people can open a shell in it")


@check_function("vertex.notebook_account")
def notebook_account(asset: Asset, context: Context) -> Seen:
    old = asset.data.get("serviceAccount")  # where the first version of the API keeps it
    accounts = _at(asset.data, "gceSetup.serviceAccounts") or [{"email": old or ""}]
    emails = [str(a.get("email", "")) for a in accounts]
    bad = [e for e in emails if is_default_account(e)]
    return Seen(bool(bad), f"runs as {bad[0] or 'the default account'}" if bad else "")


@check_function("privateca.no_limits")
def no_limits(asset: Asset, context: Context) -> Seen:
    policy = asset.data.get("issuancePolicy") or {}
    return Seen(not policy.get("identityConstraints"), "any name can be put into a certificate")


@check_function("vpcsc.dry_run_only")
def dry_run_only(asset: Asset, context: Context) -> Seen:
    data = asset.data
    if data.get("perimeterType") == "PERIMETER_TYPE_BRIDGE":
        return Seen(False, "a bridge has no rules of its own", applicable=False)
    real = data.get("status", {}).get("restrictedServices")
    tried = data.get("spec", {}).get("restrictedServices")
    return Seen(not real and bool(tried), "its rules are only tried out, and block nothing")


@check_function("vpcsc.nothing_protected")
def nothing_protected(asset: Asset, context: Context) -> Seen:
    data = asset.data
    if data.get("perimeterType") == "PERIMETER_TYPE_BRIDGE":
        return Seen(False, "a bridge has no rules of its own", applicable=False)
    services = data.get("status", {}).get("restrictedServices")
    return Seen(not services, "it restricts no service")


@check_function("network.nat_logging")
def nat_logging(asset: Asset, context: Context) -> Iterator[Seen]:
    gateways = asset.data.get("nats", ())
    if not gateways:
        yield Seen(False, "the router has no NAT gateway", applicable=False)
    for nat in gateways:
        name = str(nat.get("name", "?"))
        off = _at(nat, "logConfig.enable") is not True
        yield Seen(off, f"NAT gateway {name} keeps no log", part=name, values=(("nat", name),))


@check_function("network.mirroring")
def mirroring(asset: Asset, context: Context) -> Seen:
    on = asset.data.get("enable", "TRUE") == "TRUE"
    return Seen(on, "a copy of the traffic goes to a collector")


@check_function("network.private_google_access")
def private_google_access(asset: Asset, context: Context) -> Seen:
    if asset.data.get("purpose", "PRIVATE") != "PRIVATE":
        return Seen(False, "no machine can be placed in it", applicable=False)
    return Seen(asset.data.get("privateIpGoogleAccess") is not True)


@check_function("compute.template_public_ip")
def template_public_ip(asset: Asset, context: Context) -> Seen:
    cards = _at(asset.data, "properties.networkInterfaces") or ()
    public = any(c.get("accessConfigs") or c.get("ipv6AccessConfigs") for c in cards)
    return Seen(public, "machines get a public address")


@check_function("sql.recovery_off")
def recovery_off(asset: Asset, context: Context) -> Seen:
    data = asset.data
    if data.get("instanceType", "CLOUD_SQL_INSTANCE") != "CLOUD_SQL_INSTANCE":
        return Seen(False, "copies are recovered from their original", applicable=False)
    backup = _at(data, "settings.backupConfiguration") or {}
    # MySQL calls the same thing a binary log.
    key = "binaryLogEnabled" if str(data.get("databaseVersion", "")).startswith("MYSQL") else ""
    on = backup.get("pointInTimeRecoveryEnabled") is True or (bool(key) and backup.get(key) is True)
    command = load_checks()["sql.no_recovery"].fix
    if key:
        command = command.replace("--enable-point-in-time-recovery", "--enable-bin-log")
    if backup.get("enabled") is not True:
        command += " --backup-start-time=02:00"  # without backups there is nothing to recover from
    return Seen(not on, "data can only be restored to the last backup", fix=command)


@check_function("sql.password_policy")
def password_policy(asset: Asset, context: Context) -> Seen:
    if str(asset.data.get("databaseVersion", "")).startswith("SQLSERVER"):
        return Seen(False, "SQL Server has its own password policy", applicable=False)
    on = _at(asset.data, "settings.passwordValidationPolicy.enablePasswordPolicy") is True
    return Seen(not on, "weak passwords are accepted")


@check_function("gke.logs_off")
def logs_off(asset: Asset, context: Context) -> Seen:
    config = _at(asset.data, "loggingConfig.componentConfig")
    if config is not None:
        parts = config.get("enableComponents", ())
        return Seen("SYSTEM_COMPONENTS" not in parts, "system components write no logs")
    service = asset.data.get("loggingService")
    if service is None:
        return Seen(None, "the cluster does not report its log settings")
    return Seen(service == "none", "system components write no logs")


@check_function("gke.no_network_policy")
def no_network_policy(asset: Asset, context: Context) -> Seen:
    new = _at(asset.data, "networkConfig.datapathProvider") == "ADVANCED_DATAPATH"
    return Seen(not new and _at(asset.data, "networkPolicy.enabled") is not True,
                "every pod can talk to every other pod")  # fmt: skip


@check_function("gke.secrets_plain")
def secrets_plain(asset: Asset, context: Context) -> Seen:
    state = _at(asset.data, "databaseEncryption.state")
    return Seen(state not in ("ENCRYPTED", "ALL_OBJECTS_ENCRYPTION_ENABLED"),
                "secrets are not encrypted with a key of your own")  # fmt: skip


@check_function("artifact.scanning_off")
def scanning_off(asset: Asset, context: Context) -> Seen:
    if asset.data.get("format") != "DOCKER":
        return Seen(False, "this format is not scanned", applicable=False)
    state = _at(asset.data, "vulnerabilityScanningConfig.enablementState")
    if state in (None, "ENABLEMENT_STATE_UNSPECIFIED"):
        return Seen(None, "the repository does not report whether it is scanned")
    return Seen(state != "SCANNING_ACTIVE", "new images are not scanned for known flaws")


@check_function("artifact.mutable_tags")
def mutable_tags(asset: Asset, context: Context) -> Seen:
    data = asset.data
    if data.get("format") != "DOCKER" or data.get("mode") in (
        "VIRTUAL_REPOSITORY",
        "REMOTE_REPOSITORY",
    ):
        return Seen(False, applicable=False)
    return Seen(
        _at(data, "dockerConfig.immutableTags") is not True, "a tag can be moved to other code"
    )


@check_function("scheduler.weak_target")
def weak_target(asset: Asset, context: Context, look_for: str) -> Seen:
    target = asset.data.get("httpTarget")
    if not target:
        return Seen(False, "it does not call an address", applicable=False)
    if look_for == "http":
        return Seen(str(target.get("uri", "")).lower().startswith("http:"), "it calls http://")
    signed = target.get("oidcToken") or target.get("oauthToken")
    return Seen(not signed, "the receiver cannot check who is calling")


@check_function("pubsub.plain_http")
def pubsub_plain_http(asset: Asset, context: Context) -> Seen:
    address = str(_at(asset.data, "pushConfig.pushEndpoint") or "")
    if not address:
        return Seen(False, applicable=False)
    more, values = push_settings(_at(asset.data, "pushConfig") or {})
    return Seen(address.lower().startswith("http:"), "messages are sent to an http:// address",
                values=values, fix=load_checks()["pubsub.plain_http"].fix + more)  # fmt: skip
