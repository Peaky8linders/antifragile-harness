"""Shared test setup.

Every test runs on the **free plan** unless it asks for a license: the license
in effect on the developer's machine (an environment variable, or a key saved
in the user config file) must never change what a test sees.
"""

from __future__ import annotations

import base64
from collections.abc import Callable

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from scanner import licensing


@pytest.fixture(autouse=True)
def _free_plan(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(licensing.ENV_VAR, raising=False)
    monkeypatch.setattr(licensing, "_stored_key", lambda: "")


@pytest.fixture
def issue_license(monkeypatch: pytest.MonkeyPatch) -> Callable[..., str]:
    """Return ``issue(tier, licensee="Test Co", expires="")`` signing with a throwaway key.

    The engine is pointed at the throwaway public key for the duration of the
    test, so no real signing key is ever needed (or present) in the test suite.
    """
    private_key = Ed25519PrivateKey.generate()
    public_raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    monkeypatch.setattr(licensing, "_PUBLIC_KEYS", (base64.b64encode(public_raw).decode("ascii"),))

    def issue(tier: str, licensee: str = "Test Co", expires: str = "") -> str:
        payload = licensing.build_payload(
            tier=tier, licensee=licensee, expires=expires, license_id="lic_test", issued="2026-12-01"
        )
        return licensing.assemble_key(payload, private_key.sign(licensing.signing_input(payload)))

    return issue
