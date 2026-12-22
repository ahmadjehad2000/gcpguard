"""Decide what an error means from Google's ErrorInfo reason, then its type. Never its words."""

import json
import math
from collections.abc import Iterator
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

import httplib2
import requests
from google.api_core import exceptions as rpc
from google.auth import exceptions as auth
from google.rpc import error_details_pb2
from googleapiclient.errors import HttpError

LONGEST_WAIT = 3600.0


class ErrorKind(StrEnum):
    TEMPORARY = "temporary"
    RATE_LIMIT = "rate limit"
    DENIED = "permission denied"
    API_OFF = "API not available"
    POLICY_BLOCK = "blocked by a security policy"
    AUTH_EXPIRED = "sign-in expired"
    OTHER = "unexpected error"


@dataclass(frozen=True, slots=True)
class Failure:
    kind: ErrorKind
    reason: str
    retry_after: float | None = None
    invalid_argument: bool = False
    not_found: bool = False

    def __str__(self) -> str:
        return f"{self.kind} ({self.reason})" if self.reason else str(self.kind)


# Names from google/api/error_reason.proto, plus the older REST names Compute still sends.
_BY_REASON = {
    **dict.fromkeys(
        (
            "SECURITY_POLICY_VIOLATED",
            "ORG_RESTRICTION_VIOLATION",
            "ORG_RESTRICTION_HEADER_INVALID",
            "LOCATION_POLICY_VIOLATED",
            "LOCATION_ORG_POLICY_VIOLATED",
            "LOCATION_TAX_POLICY_VIOLATED",
            "RESOURCE_USAGE_RESTRICTION_VIOLATED",
            "ENDPOINT_USAGE_RESTRICTION_VIOLATED",
            "TLS_ORG_POLICY_VIOLATED",
            "TLS_CIPHER_RESTRICTION_VIOLATED",
            "USER_BLOCKED_BY_ADMIN",
            "VPC_SERVICE_CONTROLS",
            "vpcServiceControls",
        ),
        ErrorKind.POLICY_BLOCK,
    ),
    **dict.fromkeys(
        (
            "SERVICE_DISABLED",
            "SERVICE_NOT_VISIBLE",
            "BILLING_DISABLED",
            "CONSUMER_SUSPENDED",
            "CONSUMER_INVALID",
            "GCP_SUSPENDED",
            "accessNotConfigured",
        ),
        ErrorKind.API_OFF,
    ),
    **dict.fromkeys(
        (
            "RATE_LIMIT_EXCEEDED",
            "RESOURCE_QUOTA_EXCEEDED",
            "rateLimitExceeded",
            "userRateLimitExceeded",
            "quotaExceeded",
        ),
        ErrorKind.RATE_LIMIT,
    ),
    **dict.fromkeys(
        (
            "ACCESS_TOKEN_EXPIRED",
            "ACCESS_TOKEN_SCOPE_INSUFFICIENT",
            "ACCESS_TOKEN_TYPE_UNSUPPORTED",
            "ACCOUNT_STATE_INVALID",
            "CREDENTIALS_MISSING",
            "JWT_TOKEN_INVALID",
        ),
        ErrorKind.AUTH_EXPIRED,
    ),
    **dict.fromkeys(("IAM_PERMISSION_DENIED", "USER_PROJECT_DENIED"), ErrorKind.DENIED),
}

_BY_STATUS = {
    401: ErrorKind.AUTH_EXPIRED,
    403: ErrorKind.DENIED,
    408: ErrorKind.TEMPORARY,
    429: ErrorKind.RATE_LIMIT,
    500: ErrorKind.TEMPORARY,
    502: ErrorKind.TEMPORARY,
    503: ErrorKind.TEMPORARY,
    504: ErrorKind.TEMPORARY,
}


def classify(error: BaseException) -> Failure:
    if isinstance(error, rpc.GoogleAPICallError):
        reasons = [str(error.reason)] if error.reason else []
        reasons += _violations(error.details)
        status = int(error.code) if error.code else 500
        if isinstance(error, rpc.Unknown):
            status = 500
        return _decide(reasons, status, _rpc_wait(error))
    if isinstance(error, HttpError):
        return _decide(list(_http_reasons(error)), int(error.resp.status), _http_wait(error))
    if isinstance(error, rpc.RetryError):
        return Failure(ErrorKind.TEMPORARY, "RetryError")
    name = type(error).__name__
    if isinstance(error, auth.TransportError):
        return Failure(ErrorKind.TEMPORARY, name)
    if isinstance(error, auth.GoogleAuthError):
        return Failure(ErrorKind.AUTH_EXPIRED, name)
    if isinstance(error, OSError | httplib2.HttpLib2Error | requests.RequestException):
        return Failure(ErrorKind.TEMPORARY, name)
    return Failure(ErrorKind.OTHER, name)


def _decide(reasons: list[str], status: int, wait: float | None) -> Failure:
    known = [(reason, _BY_REASON[reason]) for reason in reasons if reason in _BY_REASON]
    # A policy block outranks everything: we must never try to go around it.
    known.sort(key=lambda pair: pair[1] is not ErrorKind.POLICY_BLOCK)
    if known:
        return Failure(known[0][1], known[0][0], wait)
    kind = _BY_STATUS.get(status, ErrorKind.OTHER)
    return Failure(
        kind, reasons[0] if reasons else f"HTTP {status}", wait, status == 400, status == 404
    )


def _violations(details: Any) -> list[str]:
    return [
        violation.type
        for detail in details or ()
        if isinstance(detail, error_details_pb2.PreconditionFailure)
        for violation in detail.violations
    ]


def _rpc_wait(error: rpc.GoogleAPICallError) -> float | None:
    for detail in error.details or ():
        if isinstance(detail, error_details_pb2.RetryInfo):
            return float(detail.retry_delay.ToTimedelta().total_seconds())
    return None


def _http_error(error: HttpError) -> dict[str, Any]:
    try:
        body = json.loads(error.content)
    except (ValueError, TypeError):
        return {}
    if isinstance(body, list) and body:
        body = body[0]
    found = body.get("error") if isinstance(body, dict) else None
    return found if isinstance(found, dict) else {}


def _http_reasons(error: HttpError) -> Iterator[str]:
    body = _http_error(error)
    for detail in body.get("details") or ():
        if not isinstance(detail, dict):
            continue
        kind = str(detail.get("@type", ""))
        if kind.endswith("ErrorInfo") and detail.get("reason"):
            yield str(detail["reason"])
        if kind.endswith("PreconditionFailure"):
            for violation in detail.get("violations") or ():
                yield str(violation.get("type", ""))
    for old in body.get("errors") or ():
        if isinstance(old, dict) and old.get("reason"):
            yield str(old["reason"])


def _http_wait(error: HttpError) -> float | None:
    for detail in _http_error(error).get("details") or ():
        if isinstance(detail, dict) and str(detail.get("@type", "")).endswith("RetryInfo"):
            return _seconds(str(detail.get("retryDelay", "")).removesuffix("s"))
    return _seconds(str(error.resp.get("retry-after", "")))


def _seconds(text: str) -> float | None:
    try:
        seconds = float(text)
    except ValueError:
        return None
    return min(max(0.0, seconds), LONGEST_WAIT) if math.isfinite(seconds) else None
