import json
from typing import Any

import pytest

from gcpguard.redact import redact, redact_text

PEM = "-----BEGIN " + "PRIVATE KEY-----\nMIIEvQIBADANBg\n-----END PRIVATE KEY-----"
KEY = "AIza" + "B" * 35


def kinds(data: Any) -> set[str]:
    return {hit.kind for hit in redact(data).hits}


@pytest.mark.parametrize(
    ("data", "path"),
    [
        (
            {"template": {"containers": [{"env": [{"name": "DB_PASSWORD", "value": "hunter2!"}]}]}},
            "template.containers[0].env[DB_PASSWORD]",
        ),
        ({"environmentVariables": {"API_TOKEN": "s3cr3t-value"}}, "environmentVariables.API_TOKEN"),
        (
            {"metadata": {"items": [{"key": "startup-script", "value": f"echo {KEY}"}]}},
            "metadata.items[startup-script]",
        ),
        ({"steps": [{"env": ["NPM_TOKEN=abcd1234efgh"]}]}, "steps[0].env[NPM_TOKEN]"),
        ({"description": f"old key {KEY}"}, "description"),
        ({"note": PEM}, "note"),
        ({"rootPassword": "hunter2!"}, "rootPassword"),
        ({"masterAuth": {"clientKey": "hunter2!"}}, "masterAuth.clientKey"),
        ({"sharedSecret": "hunter2!"}, "sharedSecret"),
        ({"uri": "postgres://app:hunter2!@10.0.0.1/db"}, "uri"),
    ],
)
def test_secrets_are_found_located_and_removed(data: dict[str, Any], path: str) -> None:
    done = redact(data)
    assert [hit.path for hit in done.hits] == [path]
    saved = json.dumps(done.data) + repr(done.hits)
    for secret in ("hunter2!", "s3cr3t-value", KEY, "abcd1234efgh", "MIIEvQIBADANBg"):
        assert secret not in saved


def test_every_environment_value_is_removed_even_when_it_looks_harmless() -> None:
    done = redact({"env": [{"name": "GREETING", "value": "hello-there"}]})
    assert "hello-there" not in json.dumps(done.data)
    assert done.data["env"][0]["name"] == "GREETING"
    assert done.hits == ()


def test_a_secret_manager_reference_is_not_a_secret() -> None:
    data = {
        "env": [
            {
                "name": "DB_PASSWORD",
                "valueSource": {"secretKeyRef": {"secret": "db", "version": "1"}},
            }
        ]
    }
    assert redact(data).data == data
    assert redact(data).hits == ()


def test_settings_that_checks_need_survive() -> None:
    data = {
        "metadata": {
            "items": [
                {"key": "enable-oslogin", "value": "TRUE"},
                {"key": "serial-port-enable", "value": "1"},
            ]
        },
        "passwordValidationPolicy": {"minLength": 8, "complexity": "COMPLEXITY_DEFAULT"},
        "secretEnvironmentVariables": [{"key": "A", "secret": "db", "projectId": "p"}],
        "tokenUri": "https://oauth2.googleapis.com/token",
        "authEnabled": False,
    }
    assert redact(data).data == data


def test_the_input_is_not_changed() -> None:
    data = {"env": [{"name": "A", "value": "b"}]}
    redact(data)
    assert data == {"env": [{"name": "A", "value": "b"}]}


def test_free_text_is_filtered_too() -> None:
    clean, found = redact_text(f"key {KEY} was found")
    assert KEY not in clean and clean.startswith("key ") and clean.endswith(" was found")
    assert found == ("Google API key",)
