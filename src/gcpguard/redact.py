"""Remove secret values in memory, before anything is written to disk.

Values of environment variables, startup scripts and similar free-form settings
are always removed. When one looks like a secret we keep only where it was and
what kind it was.
"""

import re
from dataclasses import dataclass
from typing import Any, Final

REMOVED: Final = "[removed]"

_PATTERNS: Final = (
    (
        "private key",
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*-----|\Z)", re.S),
    ),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("Google OAuth token", re.compile(r"ya29\.[0-9A-Za-z_\-]{20,}")),
    ("Google OAuth client secret", re.compile(r"GOCSPX-[0-9A-Za-z_\-]{20,}")),
    ("GitHub token", re.compile(r"(?:gh[pousr]_[0-9A-Za-z]{30,}|github_pat_[0-9A-Za-z_]{30,})")),
    ("GitLab token", re.compile(r"glpat-[0-9A-Za-z_\-]{20,}")),
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Slack token", re.compile(r"xox[abeoprs]-[0-9A-Za-z\-]{10,}")),
    ("Stripe key", re.compile(r"\b[rs]k_live_[0-9A-Za-z]{16,}")),
    ("JSON web token", re.compile(r"\beyJ[\w\-]{8,}\.eyJ[\w\-]{8,}\.[\w\-]{8,}")),
    ("password in a URL", re.compile(r"(?<=://)[^\s/:@]*:[^\s/@]+(?=@)")),
)
_SECRET_NAME = re.compile(
    r"(?:pass(?:word|wd|phrase)?|pwd|secret|token|api_?key|private_?key|credentials?|auth_?key)$",
    re.I,
)
# A value under one of these keys is free-form text written by a person.
_VARIABLE_KEYS: Final = frozenset(
    {
        "env",
        "environmentVariables",
        "envVariables",
        "envVars",
        "buildEnvironmentVariables",
        "buildEnvVariables",
        "substitutions",
        "betaSettings",
        "sdkPipelineOptions",
        "userEnvVars",
    }
)
# Instance metadata mixes settings we must read with scripts we must not store.
_SAFE_METADATA: Final = frozenset(
    {
        "enable-oslogin",
        "enable-oslogin-2fa",
        "enable-oslogin-sk",
        "block-project-ssh-keys",
        "serial-port-enable",
        "serial-port-logging-enable",
        "disable-legacy-endpoints",
        "enable-guest-attributes",
        "google-compute-enable-virtio-rng",
        "google-logging-enabled",
        "google-monitoring-enabled",
        "proxy-mode",
        "notebook-disable-root",
        "notebook-disable-downloads",
        "notebook-disable-terminal",
    }
)
# In Google's schemas a field called exactly "secret" names a Secret Manager secret.
_REFERENCE_KEYS: Final = frozenset({"secret"})
_REFERENCE = re.compile(r"^(?:projects/[^/]+/secrets/.+|sm://.+|\$\{?\w+\}?|)$")


@dataclass(frozen=True, slots=True)
class Hit:
    path: str
    kind: str


@dataclass(frozen=True, slots=True)
class Redacted:
    data: Any
    hits: tuple[Hit, ...]


def redact_text(text: str) -> tuple[str, tuple[str, ...]]:
    """Cut known secret formats out of text and name what was found."""
    kinds: list[str] = []
    for kind, pattern in _PATTERNS:
        text, number = pattern.subn(REMOVED, text)
        if number:
            kinds.append(kind)
    return text, tuple(kinds)


def redact(data: Any) -> Redacted:
    hits: list[Hit] = []
    return Redacted(_walk(data, "", hits), tuple(hits))


def _join(path: str, key: str) -> str:
    return f"{path}.{key}" if path else key


def _walk(value: Any, path: str, hits: list[Hit]) -> Any:
    if isinstance(value, dict):
        return {str(k): _entry(str(k), v, _join(path, str(k)), hits) for k, v in value.items()}
    if isinstance(value, list):
        return [_walk(item, f"{path}[{i}]", hits) for i, item in enumerate(value)]
    if isinstance(value, str):
        text, kinds = redact_text(value)
        hits.extend(Hit(path, kind) for kind in kinds)
        return text
    return value


def _entry(key: str, value: Any, path: str, hits: list[Hit]) -> Any:
    if key in _VARIABLE_KEYS and isinstance(value, dict | list):
        return _variables(value, path, hits)
    if key == "items" and path.endswith("etadata.items") and isinstance(value, list):
        return [_metadata_item(item, path, hits) for item in value]
    named_like_a_secret = key not in _REFERENCE_KEYS and _SECRET_NAME.search(key)
    if isinstance(value, str) and named_like_a_secret and not _REFERENCE.match(value):
        _hide(key, value, path, hits)
        return REMOVED
    return _walk(value, path, hits)


def _hide(name: str, value: Any, path: str, hits: list[Hit]) -> str:
    """Record what a removed value was, never the value."""
    text = value if isinstance(value, str) else ""
    _, kinds = redact_text(text)
    if kinds:
        hits.extend(Hit(path, kind) for kind in kinds)
    elif text and _SECRET_NAME.search(name) and not _REFERENCE.match(text):
        hits.append(Hit(path, "value of a variable named like a secret"))
    return REMOVED


def _variables(value: dict[str, Any] | list[Any], path: str, hits: list[Hit]) -> Any:
    if isinstance(value, dict):
        return {
            str(k): _hide(str(k), v, _join(path, str(k)), hits)
            if isinstance(v, str)
            else _walk(v, _join(path, str(k)), hits)
            for k, v in value.items()
        }
    out: list[Any] = []
    for i, item in enumerate(value):
        if isinstance(item, str):  # Cloud Build style: NAME=value
            name, _, text = item.partition("=")
            _hide(name, text, f"{path}[{name}]", hits)
            out.append(f"{name}={REMOVED}")
        elif isinstance(item, dict) and isinstance(item.get("value"), str):
            name = str(item.get("name") or item.get("key") or i)
            kept = {k: v for k, v in item.items() if k != "value"}
            hidden = _hide(name, item["value"], f"{path}[{name}]", hits)
            out.append({**_walk(kept, f"{path}[{name}]", hits), "value": hidden})
        else:
            out.append(_walk(item, f"{path}[{i}]", hits))
    return out


def _metadata_item(item: Any, path: str, hits: list[Hit]) -> Any:
    if not isinstance(item, dict) or not isinstance(item.get("value"), str):
        return _walk(item, path, hits)
    name = str(item.get("key", ""))
    if name.lower() in _SAFE_METADATA:
        return dict(item)
    return {**item, "value": _hide(name, item["value"], f"{path}[{name}]", hits)}
