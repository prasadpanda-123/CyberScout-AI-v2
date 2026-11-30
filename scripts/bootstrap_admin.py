"""Local CLI to bootstrap an initial admin or editor account (no public setup endpoint)."""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal

import pyotp
from firebase_admin import auth as fb_auth

from apps.api.auth import encrypt_totp_secret, generate_recovery_codes
from apps.api.config import validate_fernet_key
from packages.schemas.generated.python import AdminAccount
from workers.shared.audit import append_audit_entry
from workers.shared.firestore_client import get_firebase_app, get_firestore_client


@dataclass(frozen=True)
class BootstrapResult:
    """Non-persisted setup details printed once to operator stdout."""

    uid: str
    email: str
    role: Literal["admin", "editor"]
    provisioning_uri: str
    recovery_codes: tuple[str, ...]


def bootstrap_admin(
    *,
    email: str,
    password: str | None = None,
    role: Literal["admin", "editor"] = "admin",
    issuer: str = "CyberScout AI",
    fernet_key: str | None = None,
) -> BootstrapResult:
    """Create or promote a verified Firebase Auth user to admins/{uid} with encrypted TOTP."""
    resolved_fernet = validate_fernet_key(
        "TOTP_ENCRYPTION_KEY",
        fernet_key or os.environ.get("TOTP_ENCRYPTION_KEY"),
    )

    fb_app = get_firebase_app()
    db = get_firestore_client()

    try:
        user_record = fb_auth.get_user_by_email(email, app=fb_app)
        if not user_record.email_verified:
            user_record = fb_auth.update_user(user_record.uid, email_verified=True, app=fb_app)
    except fb_auth.UserNotFoundError:
        if not password or len(password) < 12:
            raise ValueError(
                "Password (>= 12 chars) is required when creating a new admin Auth user."
            ) from None
        user_record = fb_auth.create_user(
            email=email,
            password=password,
            email_verified=True,
            app=fb_app,
        )

    # Advisory custom claim only; server endpoints always re-read admins/{uid}.
    fb_auth.set_custom_user_claims(user_record.uid, {"role": role}, app=fb_app)

    secret = pyotp.random_base32()
    encrypted_secret = encrypt_totp_secret(secret, resolved_fernet)
    plain_codes, hashed_codes = generate_recovery_codes()
    created_at = datetime.now(UTC).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")

    model = AdminAccount.model_validate(
        {
            "uid": user_record.uid,
            "email": email,
            "role": role,
            "status": "active",
            "totp": {
                "encryptedSecret": encrypted_secret,
                "lastUsedStep": None,
            },
            "recoveryHashes": hashed_codes,
            "createdAt": created_at,
            "schemaVersion": 1,
        }
    )
    db.collection("admins").document(user_record.uid).set(model.model_dump(mode="json"))

    append_audit_entry(
        db,
        actor="cli:bootstrap",
        action="admin.bootstrap",
        target=f"admins/{user_record.uid}",
        outcome="success",
        metadata={"role": role},
    )

    uri = pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=issuer)
    return BootstrapResult(
        uid=user_record.uid,
        email=email,
        role=role,
        provisioning_uri=uri,
        recovery_codes=tuple(plain_codes),
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Bootstrap CyberScout AI v2 admin/editor.")
    parser.add_argument("--email", required=True, help="Admin email address.")
    parser.add_argument("--role", choices=["admin", "editor"], default="admin")
    parser.add_argument("--issuer", default="CyberScout AI")
    parser.add_argument(
        "--prompt-password",
        action="store_true",
        help="Prompt interactively for password if creating a new Auth account.",
    )
    args = parser.parse_args()

    password: str | None = None
    if args.prompt_password:
        password = getpass.getpass("New admin password (>= 12 chars): ")

    result = bootstrap_admin(
        email=args.email,
        password=password,
        role=args.role,
        issuer=args.issuer,
    )
    print(f"Bootstrapped {result.role} uid={result.uid} email={result.email}")
    print(
        f"TOTP provisioning URI (scan once, never stored in plaintext):\n"
        f"{result.provisioning_uri}"
    )
    print("Single-use recovery codes (store securely, shown once):")
    for code in result.recovery_codes:
        print(f"  {code}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
