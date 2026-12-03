"""Issue and check Antifragile Harness license keys (vendor tool).

Customers never need this script: the engine verifies keys on its own, offline
(see ``scanner/licensing.py``). The vendor uses it to create the signing key
once and to issue a key per sale.

    python scripts/license_tool.py keygen
    python scripts/license_tool.py issue --tier pro --licensee "Acme GmbH" --days 365
    python scripts/license_tool.py verify AFH1.xxxxx.yyyyy

``keygen`` writes the private signing key to
``~/.antifragile-harness/license-signing-key.pem`` (outside any repository) and
prints the public key to paste into ``scanner/licensing.py``. Keep the private
key secret and backed up: whoever holds it can issue licenses, and losing it
means issuing new keys to every customer after a key rotation.

Run it from the repository root so ``scanner`` can be imported. No network use.
"""

from __future__ import annotations

import argparse
import base64
import secrets
import sys
from datetime import date, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from scanner import licensing  # noqa: E402

DEFAULT_KEY_PATH = Path.home() / ".antifragile-harness" / "license-signing-key.pem"


def public_key_text(private_key: Ed25519PrivateKey) -> str:
    """The base64 public key, as it is written in ``scanner.licensing._PUBLIC_KEYS``."""
    raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return base64.b64encode(raw).decode("ascii")


def generate_key(path: Path) -> Ed25519PrivateKey:
    """Create a new signing key at ``path``. Refuses to replace an existing one."""
    if path.exists():
        raise FileExistsError(f"{path} already exists; move it away first if you really want a new key")
    private_key = Ed25519PrivateKey.generate()
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(pem)
    try:
        path.chmod(0o600)
    except OSError:  # pragma: no cover - Windows ACLs are not POSIX modes
        pass
    return private_key


def load_key(path: Path) -> Ed25519PrivateKey:
    """Load the signing key from ``path``."""
    private_key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError(f"{path} is not an Ed25519 private key")
    return private_key


def issue(
    private_key: Ed25519PrivateKey,
    *,
    tier: str,
    licensee: str,
    expires: str = "",
    issued: str = "",
) -> str:
    """Sign and return a license key."""
    payload = licensing.build_payload(
        tier=tier,
        licensee=licensee,
        expires=expires,
        license_id="lic_" + secrets.token_hex(6),
        issued=issued or date.today().isoformat(),
    )
    return licensing.assemble_key(payload, private_key.sign(licensing.signing_input(payload)))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="license_tool", description=__doc__.split("\n\n", 1)[0])
    sub = parser.add_subparsers(dest="command", required=True)

    keygen = sub.add_parser("keygen", help="Create the signing key (once).")
    keygen.add_argument("--key", type=Path, default=DEFAULT_KEY_PATH, help="Where to write the private key.")

    pubkey = sub.add_parser("pubkey", help="Print the public key of an existing signing key.")
    pubkey.add_argument("--key", type=Path, default=DEFAULT_KEY_PATH)

    issue_cmd = sub.add_parser("issue", help="Issue a license key.")
    issue_cmd.add_argument("--tier", choices=("pro", "team"), required=True)
    issue_cmd.add_argument("--licensee", required=True, help="Customer name shown in reports.")
    expiry = issue_cmd.add_mutually_exclusive_group()
    expiry.add_argument("--expires", default="", help="Last valid day, YYYY-MM-DD (default: no expiry).")
    expiry.add_argument("--days", type=int, help="Valid for this many days from today.")
    issue_cmd.add_argument("--key", type=Path, default=DEFAULT_KEY_PATH)

    verify = sub.add_parser("verify", help="Check a license key against the keys built into the engine.")
    verify.add_argument("license_key")

    args = parser.parse_args(argv)

    try:
        if args.command == "keygen":
            private_key = generate_key(args.key)
            print(f"Private signing key written to: {args.key}")
            print("Keep it secret and backed up. Public key for scanner/licensing.py:")
            print(public_key_text(private_key))
        elif args.command == "pubkey":
            print(public_key_text(load_key(args.key)))
        elif args.command == "issue":
            expires = args.expires
            if args.days is not None:
                expires = (date.today() + timedelta(days=args.days)).isoformat()
            print(issue(load_key(args.key), tier=args.tier, licensee=args.licensee, expires=expires))
        else:
            license_ = licensing.parse_key(args.license_key)
            print(license_.summary())
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
