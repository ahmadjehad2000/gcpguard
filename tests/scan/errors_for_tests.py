"""Build the exceptions that Google's clients really raise."""

import json
from typing import Any

import httplib2
from google.api_core import exceptions as grpc_errors
from google.rpc import error_details_pb2
from googleapiclient.errors import HttpError


def rpc(
    kind: type[grpc_errors.GoogleAPICallError],
    reason: str = "",
    *,
    message: str = "words that must not matter",
    retry_after: float | None = None,
) -> grpc_errors.GoogleAPICallError:
    info = error_details_pb2.ErrorInfo(reason=reason, domain="googleapis.com") if reason else None
    details: list[Any] = [info] if info else []
    if retry_after is not None:
        retry = error_details_pb2.RetryInfo()
        retry.retry_delay.FromMilliseconds(int(retry_after * 1000))
        details.append(retry)
    return kind(message, details=details, error_info=info)


def http(
    status: int,
    reason: str = "",
    *,
    legacy: str = "",
    message: str = "words that must not matter",
    headers: dict[str, str] | None = None,
    violation: str = "",
) -> HttpError:
    error: dict[str, Any] = {"code": status, "message": message}
    details: list[dict[str, Any]] = []
    if reason:
        details.append({"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": reason})
    if violation:
        details.append(
            {
                "@type": "type.googleapis.com/google.rpc.PreconditionFailure",
                "violations": [{"type": violation}],
            }
        )
    if details:
        error["details"] = details
    if legacy:
        error["errors"] = [{"domain": "global", "reason": legacy, "message": message}]
    response = httplib2.Response({"status": str(status), **(headers or {})})
    return HttpError(response, json.dumps({"error": error}).encode())
