"""Offline license check for the paid fix tiers.

Scanning, the founder brief and every report are free. Three fix-action tiers
sit on top (see :data:`FEATURES`):

* **free** — a fix plan for every gap, and starter files for the top three gaps
  per run.
* **pro** — real fixes applied automatically (each backed up, re-scanned and
  rolled back unless it closes its gap), with no per-run limit.
* **team** — everything in pro, plus fix receipts sealed into the dossier and
  the CI gate.

A license key is a signed statement, checked on this machine:

    AFH1.<base64url(JSON payload)>.<base64url(Ed25519 signature)>

The payload names the tier, the licensee and an optional expiry date. The
signature is verified against the public key(s) in :data:`_PUBLIC_KEYS`; the
private key never ships and stays with the vendor (``scripts/license_tool.py``
issues keys). **Nothing here touches the network**: no activation server, no
usage reporting, no telemetry. A missing, malformed, forged or expired key is
never an error — the engine simply runs on the free tier and says why.

Where a key is read from, first match wins:

1. the ``ANTIFRAGILE_HARNESS_LICENSE`` environment variable (CI, containers);
2. ``[license] key = "..."`` in the user config file
   (``$XDG_CONFIG_HOME/antifragile-harness.toml``), written by
   ``antifragile-scan --activate KEY``.

A key is never read from a project file, so it cannot be committed by accident.

This is honest-user licensing: the engine is open source, and anyone who edits
it can remove the check. The key is how a customer shows they paid.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
import tomllib
from datetime import date
from pathlib import Path
from typing import Literal

from pydantic import BaseModel

Tier = Literal["free", "pro", "team"]

TIERS: tuple[Tier, ...] = ("free", "pro", "team")
KEY_PREFIX = "AFH1"
ENV_VAR = "ANTIFRAGILE_HARNESS_LICENSE"
_MAX_KEY_CHARS = 2048

# Ed25519 public keys (raw 32 bytes, base64) that may sign a license. More than
# one entry allows key rotation: issue with the new key, keep the old one here
# until its licenses expire. The matching private key is never in this repo.
_PUBLIC_KEYS: tuple[str, ...] = (
    "fqfyGFaSNZ3dUdiQQHjWpwoAbEv+KQDDFDRRNXGuRYc=",
)

# The lowest tier that unlocks each paid action.
FEATURES: dict[str, Tier] = {
    "apply_real_fixes": "pro",
    "unlimited_scaffolds": "pro",
    "fix_receipts": "team",
    "ci_gate": "team",
}

FEATURE_LABELS: dict[str, str] = {
    "apply_real_fixes": "applying real fixes automatically",
    "unlimited_scaffolds": "more than three starter files per run",
    "fix_receipts": "fix receipts sealed into the dossier",
    "ci_gate": "the CI gate",
}

FREE_SCAFFOLDS_PER_RUN = 3


class LicenseError(ValueError):
    """A license key that cannot be accepted; the message says why, in plain words."""


class License(BaseModel):
    """The license in effect. ``tier`` is ``"free"`` unless a valid key was found."""

    tier: Tier = "free"
    licensee: str = ""
    expires: str = ""  # ISO date, or "" for a key without an expiry
    license_id: str = ""
    source: str = "none"  # "env" | "user-config" | "none"
    # Why a key that was provided is not in effect (empty when none was given
    # or the key is valid). Never contains the key itself.
    problem: str = ""

    def allows(self, feature: str) -> bool:
        """True when this license unlocks ``feature`` (a key of :data:`FEATURES`)."""
        needed = FEATURES.get(feature, "team")
        return TIERS.index(self.tier) >= TIERS.index(needed)

    def summary(self) -> str:
        """One plain line for reports, without the key."""
        if self.tier == "free":
            return "Free plan" + (f" (license not accepted: {self.problem})" if self.problem else "")
        until = f", valid until {self.expires}" if self.expires else ""
        who = f" for {self.licensee}" if self.licensee else ""
        return f"{self.tier.capitalize()} license{who}{until}"


# ─── Key format ──────────────────────────────────────────────────────────────


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64url(text: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError) as exc:
        raise LicenseError("the key is damaged (not valid base64)") from exc


def build_payload(
    *,
    tier: str,
    licensee: str,
    expires: str = "",
    license_id: str = "",
    issued: str = "",
) -> str:
    """The base64url payload segment of a key (used by the issuing tool and tests)."""
    if tier not in ("pro", "team"):
        raise LicenseError(f"tier must be 'pro' or 'team', not {tier!r}")
    if expires:
        date.fromisoformat(expires)  # raises ValueError on a malformed date
    body = {"t": tier, "l": licensee.strip()[:120], "e": expires, "i": license_id, "d": issued}
    return _b64url(json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8"))


def signing_input(payload_segment: str) -> bytes:
    """The exact bytes a license signature covers."""
    return f"{KEY_PREFIX}.{payload_segment}".encode("ascii")


def assemble_key(payload_segment: str, signature: bytes) -> str:
    """Join a payload segment and its signature into a license key."""
    return f"{KEY_PREFIX}.{payload_segment}.{_b64url(signature)}"


def _signature_is_valid(message: bytes, signature: bytes) -> bool:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:  # pragma: no cover - cryptography is a core dependency
        raise LicenseError("the 'cryptography' package is missing, so the key cannot be checked") from exc
    for encoded in _PUBLIC_KEYS:
        try:
            public_key = Ed25519PublicKey.from_public_bytes(base64.b64decode(encoded))
        except (binascii.Error, ValueError):
            continue  # a placeholder or malformed entry verifies nothing
        try:
            public_key.verify(signature, message)
        except InvalidSignature:
            continue
        return True
    return False


def parse_key(key: str, *, today: date | None = None) -> License:
    """Verify a license key and return what it grants.

    Raises :class:`LicenseError` with a plain-English reason when the key is
    malformed, was not signed by a known key, or has expired.
    """
    cleaned = (key or "").strip()
    if not cleaned:
        raise LicenseError("no key was given")
    if len(cleaned) > _MAX_KEY_CHARS:
        raise LicenseError("the key is too long to be a license key")
    parts = cleaned.split(".")
    if len(parts) != 3 or parts[0] != KEY_PREFIX:
        raise LicenseError(f"the key does not look like a license key (expected {KEY_PREFIX}.<payload>.<signature>)")
    _prefix, payload_segment, signature_segment = parts
    if not _signature_is_valid(signing_input(payload_segment), _unb64url(signature_segment)):
        raise LicenseError("the signature does not match (the key was mistyped, or not issued for this product)")
    try:
        body = json.loads(_unb64url(payload_segment).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise LicenseError("the key's contents cannot be read") from exc
    if not isinstance(body, dict):
        raise LicenseError("the key's contents cannot be read")
    tier = body.get("t")
    if tier not in ("pro", "team"):
        raise LicenseError("the key names an unknown plan")
    expires = str(body.get("e") or "")
    if expires:
        try:
            expiry = date.fromisoformat(expires)
        except ValueError as exc:
            raise LicenseError("the key's expiry date cannot be read") from exc
        if (today or date.today()) > expiry:
            raise LicenseError(f"the license expired on {expires}")
    return License(
        tier=tier,
        licensee=str(body.get("l") or ""),
        expires=expires,
        license_id=str(body.get("i") or ""),
    )


# ─── Where the key lives ─────────────────────────────────────────────────────


def _user_config_file() -> Path:
    from scanner.settings import USER_CONFIG_NAME

    base = os.getenv("XDG_CONFIG_HOME")
    root = Path(base) if base else Path.home() / ".config"
    return root / USER_CONFIG_NAME


def _stored_key() -> str:
    try:
        data = tomllib.loads(_user_config_file().read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return ""
    section = data.get("license")
    key = section.get("key") if isinstance(section, dict) else None
    return key.strip() if isinstance(key, str) else ""


def current_license(*, today: date | None = None) -> License:
    """The license in effect on this machine. Never raises and never calls out."""
    for source, key in (("env", os.getenv(ENV_VAR, "")), ("user-config", _stored_key())):
        if not key.strip():
            continue
        try:
            license_ = parse_key(key, today=today)
        except LicenseError as exc:
            return License(source=source, problem=str(exc))
        return license_.model_copy(update={"source": source})
    return License()


_LICENSE_TABLE_RE = re.compile(r"(?ms)^\[license\][^\n]*\n.*?(?=^\[|\Z)")


def save_key(key: str) -> tuple[Path, License]:
    """Verify ``key`` and store it in the user config file. Returns ``(path, license)``.

    Raises :class:`LicenseError` (and writes nothing) when the key is not valid.
    Other content of the file, such as ``[scanner]`` settings, is kept.
    """
    license_ = parse_key(key)
    path = _user_config_file()
    try:
        existing = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        existing = ""
    remainder = _LICENSE_TABLE_RE.sub("", existing).rstrip("\n")
    block = f'[license]\nkey = "{key.strip()}"\n'
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text((remainder + "\n\n" if remainder else "") + block, encoding="utf-8")
    return path, license_.model_copy(update={"source": "user-config"})


# ─── Messages ────────────────────────────────────────────────────────────────


def required_tier(feature: str) -> Tier:
    """The lowest tier that unlocks ``feature``."""
    return FEATURES.get(feature, "team")


def upgrade_hint(features: str | list[str], license_: License | None = None) -> str:
    """Plain words saying what the locked action(s) need and how to unlock them.

    Returns ``""`` for an empty list. Never contains a URL or the key.
    """
    names = [features] if isinstance(features, str) else list(features)
    if not names:
        return ""
    sentences: list[str] = []
    for tier in ("pro", "team"):
        labels = [
            FEATURE_LABELS.get(name, name.replace("_", " "))
            for name in names
            if required_tier(name) == tier
        ]
        if labels:
            sentences.append(f"A {tier.capitalize()} license unlocks {' and '.join(labels)}.")
    hint = " ".join(sentences) + ' Activate one with `antifragile-scan --activate <KEY>` (see "Plans" in the README).'
    if license_ is not None and license_.problem:
        hint += f" The key that was provided is not in effect: {license_.problem}."
    return hint


__all__ = [
    "ENV_VAR",
    "FEATURES",
    "FREE_SCAFFOLDS_PER_RUN",
    "KEY_PREFIX",
    "TIERS",
    "License",
    "LicenseError",
    "assemble_key",
    "build_payload",
    "current_license",
    "parse_key",
    "required_tier",
    "save_key",
    "signing_input",
    "upgrade_hint",
]
