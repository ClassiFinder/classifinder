"""The unauthenticated demo route must be opt-in, so self-hosted servers never expose it."""

import tomllib
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import get_settings
from app.main import create_app

_ENV = "CLASSIFINDER_DEMO_ENABLED"
_BODY = {"text": "AWS_ACCESS_KEY_ID=" + "AKIA" + "QWERTYUIOPASDFGH"}


@pytest.fixture(autouse=True)
def _fresh_settings() -> Iterator[None]:
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.mark.parametrize("value", [None, "", "false", "0"])
def test_demo_is_absent_unless_enabled(monkeypatch: pytest.MonkeyPatch, value: str | None) -> None:
    if value is None:
        monkeypatch.delenv(_ENV, raising=False)
    else:
        monkeypatch.setenv(_ENV, value)
    client = TestClient(create_app())
    assert client.post("/v1/demodemo", json=_BODY).status_code == 404
    assert "/v1/demodemo" not in client.get("/v1/openapi.json").json()["paths"]


def test_demo_works_without_a_key_when_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(_ENV, "true")
    response = TestClient(create_app()).post("/v1/demodemo", json=_BODY)
    assert response.status_code == 200
    assert response.json()["redacted_text"] == "AWS_ACCESS_KEY_ID=[AWS_ACCESS_KEY_REDACTED]"


def test_hosted_deploy_enables_the_demo() -> None:
    """The landing page depends on this route, so fly.toml must keep it on."""
    config = tomllib.loads((Path(__file__).parents[1] / "fly.toml").read_text())
    assert config["env"][_ENV] == "true"
