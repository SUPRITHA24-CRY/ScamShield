"""Core security & privacy helpers: password hashing, signed tokens, and PII redaction."""

import base64
import hashlib
import hmac
import json
import os
import re
import time
from typing import Optional

from app.config import SECRET_KEY, TOKEN_TTL_SECONDS

LONG_DIGITS_RE = re.compile(r"\b\d{4,}\b")
EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")


def safe_hash(value: str) -> str:
    """Return a short SHA-256 prefix for privacy-preserving logging/correlation."""
    return hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()[:12]


def full_sha256(value: str) -> str:
    """Return full SHA-256 hex digest for deduplication without storing raw text."""
    return hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()


def redact_preview(text: str, max_len: int = 120) -> str:
    """Redact potential OTPs, phone/account numbers, and emails before DB storage."""
    if not text:
        return ""
    redacted = LONG_DIGITS_RE.sub("[REDACTED_NUM]", text.strip())
    redacted = EMAIL_RE.sub("[REDACTED_EMAIL]", redacted)
    return f"{redacted[:max_len]}…" if len(redacted) > max_len else redacted


def hash_password(password: str) -> str:
    """Hash a password using scrypt with a random 16-byte salt (never plaintext)."""
    salt = os.urandom(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=2**14,
        r=8,
        p=1,
        dklen=32,
    )
    return f"scrypt${salt.hex()}${derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a stored scrypt hash in constant time."""
    try:
        algo, salt_hex, expected_hex = stored_hash.split("$", 2)
        if algo != "scrypt":
            return False
        salt = bytes.fromhex(salt_hex)
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=2**14,
            r=8,
            p=1,
            dklen=32,
        )
        return hmac.compare_digest(derived.hex(), expected_hex)
    except Exception:
        return False


def create_access_token(user_id: str, email: str) -> str:
    """Create a compact HMAC-SHA256 signed bearer token."""
    payload = {
        "sub": user_id,
        "email": email,
        "exp": int(time.time()) + TOKEN_TTL_SECONDS,
    }
    encoded = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).decode("ascii").rstrip("=")
    sig = hmac.new(SECRET_KEY.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{encoded}.{sig}"


def decode_access_token(token: str) -> Optional[dict]:
    """Validate and decode a signed bearer token; return None if invalid or expired."""
    try:
        encoded, sig = token.split(".", 1)
        expected_sig = hmac.new(SECRET_KEY.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return None
        padded = encoded + "=" * (-len(encoded) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return payload
    except Exception:
        return None
