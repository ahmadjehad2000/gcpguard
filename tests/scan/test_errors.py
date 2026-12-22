import socket

import httplib2
import pytest
from errors_for_tests import http, rpc
from google.api_core import exceptions as g
from google.auth import exceptions as auth

from gcpguard.scan.errors import ErrorKind as K
from gcpguard.scan.errors import classify

CASES = [
    # The reason decides, even when the type suggests something else.
    (rpc(g.PermissionDenied, "SECURITY_POLICY_VIOLATED"), K.POLICY_BLOCK),
    (http(403, "SECURITY_POLICY_VIOLATED"), K.POLICY_BLOCK),
    (http(403, legacy="vpcServiceControls"), K.POLICY_BLOCK),
    (http(403, violation="VPC_SERVICE_CONTROLS"), K.POLICY_BLOCK),
    (rpc(g.PermissionDenied, "ORG_RESTRICTION_VIOLATION"), K.POLICY_BLOCK),
    (rpc(g.PermissionDenied, "LOCATION_ORG_POLICY_VIOLATED"), K.POLICY_BLOCK),
    (rpc(g.PermissionDenied, "SERVICE_DISABLED"), K.API_OFF),
    (http(403, legacy="accessNotConfigured"), K.API_OFF),
    (rpc(g.PermissionDenied, "BILLING_DISABLED"), K.API_OFF),
    (rpc(g.PermissionDenied, "IAM_PERMISSION_DENIED"), K.DENIED),
    (rpc(g.PermissionDenied, "USER_PROJECT_DENIED"), K.DENIED),
    (rpc(g.ResourceExhausted, "RATE_LIMIT_EXCEEDED"), K.RATE_LIMIT),
    (http(403, legacy="rateLimitExceeded"), K.RATE_LIMIT),
    (http(403, "RATE_LIMIT_EXCEEDED"), K.RATE_LIMIT),
    (rpc(g.Unauthenticated, "ACCESS_TOKEN_EXPIRED"), K.AUTH_EXPIRED),
    # No reason, or one we do not know: the type decides.
    (rpc(g.PermissionDenied), K.DENIED),
    (rpc(g.PermissionDenied, "SOMETHING_NEW"), K.DENIED),
    (rpc(g.ResourceExhausted), K.RATE_LIMIT),
    (rpc(g.ServiceUnavailable), K.TEMPORARY),
    (rpc(g.DeadlineExceeded), K.TEMPORARY),
    (rpc(g.InternalServerError), K.TEMPORARY),
    (rpc(g.Unknown), K.TEMPORARY),
    (rpc(g.Unauthenticated), K.AUTH_EXPIRED),
    (rpc(g.InvalidArgument), K.OTHER),
    (rpc(g.NotFound), K.OTHER),
    (http(429), K.RATE_LIMIT),
    (http(500), K.TEMPORARY),
    (http(503), K.TEMPORARY),
    (http(401), K.AUTH_EXPIRED),
    (http(403), K.DENIED),
    (http(404), K.OTHER),
    (auth.RefreshError("x"), K.AUTH_EXPIRED),
    (auth.DefaultCredentialsError("x"), K.AUTH_EXPIRED),
    (auth.TransportError("x"), K.TEMPORARY),
    (TimeoutError(), K.TEMPORARY),
    (ConnectionResetError(), K.TEMPORARY),
    (socket.gaierror(), K.TEMPORARY),
    (httplib2.ServerNotFoundError(), K.TEMPORARY),
    (ValueError("bug"), K.OTHER),
]


@pytest.mark.parametrize(("error", "kind"), CASES)
def test_kind(error: Exception, kind: K) -> None:
    assert classify(error).kind is kind


@pytest.mark.parametrize(
    "words", ["Quota exceeded", "VPC Service Controls", "rate limit", "token expired", ""]
)
def test_message_text_never_changes_the_answer(words: str) -> None:
    assert classify(rpc(g.PermissionDenied, "SERVICE_DISABLED", message=words)).kind is K.API_OFF
    assert classify(rpc(g.PermissionDenied, message=words)).kind is K.DENIED
    assert classify(http(403, message=words)).kind is K.DENIED


def test_the_wait_google_asks_for_is_kept() -> None:
    assert classify(rpc(g.ResourceExhausted, retry_after=37.5)).retry_after == 37.5
    assert classify(http(429, headers={"retry-after": "12"})).retry_after == 12
    assert classify(http(429, headers={"retry-after": "Wed, 21 Oct"})).retry_after is None


def test_a_refused_page_position_is_recognized() -> None:
    assert classify(rpc(g.InvalidArgument)).invalid_argument
    assert classify(http(400)).invalid_argument
    assert not classify(rpc(g.NotFound)).invalid_argument
