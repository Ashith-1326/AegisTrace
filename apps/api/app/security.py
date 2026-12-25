"""Argon2id passwords, JWT access tokens (sid-bound), TOTP + recovery codes,
scoped at_live_ API keys, Ed25519 evidence-bundle signing."""
from __future__ import annotations
import base64, hashlib, hmac, logging, os, secrets, struct, time
from datetime import datetime, timedelta, timezone
import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from .config import settings

log = logging.getLogger("aegistrace.security")
_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)  # Argon2id


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, stored: str) -> bool:
    if not stored:
        return False
    try:
        return _hasher.verify(stored, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


_dummy_hash: str | None = None


def verify_dummy(password: str) -> None:
    """Burn one Argon2 verify so unknown-email logins match known-email timing."""
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = _hasher.hash("dummy-password-for-timing")
    verify_password(password, _dummy_hash)


def make_access_token(user_id: str, org_id: str, role: str, sid: str) -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode({"sub": user_id, "org": org_id, "role": role, "sid": sid,
                       "iat": now, "exp": now + timedelta(minutes=settings.access_ttl_min),
                       "typ": "access", "jti": secrets.token_hex(8)},
                      settings.jwt_secret, algorithm="HS256")


def decode_access_token(token: str) -> dict:
    claims = jwt.decode(token, settings.jwt_secret, algorithms=["HS256"],
                        options={"require": ["exp", "iat", "sub", "sid"]})
    if claims.get("typ") != "access":
        raise jwt.InvalidTokenError("not an access token")
    return claims


def new_refresh_token() -> str:
    return secrets.token_urlsafe(48)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


# --- TOTP (RFC 6238, stdlib) + recovery codes ---
def new_totp_secret() -> str:
    return base64.b32encode(os.urandom(20)).decode().rstrip("=")


def totp_code(secret: str, at: int | None = None, digits: int = 6) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    counter = int((at or time.time()) // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[o:o + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def verify_totp(secret: str, code: str) -> bool:
    if not secret or not code:
        return False
    t = int(time.time())
    return any(hmac.compare_digest(totp_code(secret, t + d * 30), code.strip())
               for d in (-1, 0, 1))


def totp_uri(secret: str, email: str) -> str:
    return (f"otpauth://totp/AegisTrace:{email}?secret={secret}"
            f"&issuer=AegisTrace&digits=6&period=30")


def new_recovery_codes(n: int = 8) -> list[str]:
    return [f"{secrets.token_hex(2)}-{secrets.token_hex(2)}-{secrets.token_hex(2)}"
            for _ in range(n)]


def hash_recovery_code(code: str) -> str:
    return sha256_hex(code.strip().lower())


# --- API keys: at_live_<prefix>_<secret>, SHA-256 hashed at rest ---
def new_api_key() -> tuple[str, str, str]:
    """Returns (plaintext shown once, prefix, sha256 hash)."""
    prefix = secrets.token_hex(4)
    plain = f"at_live_{prefix}_{secrets.token_urlsafe(32)}"
    return plain, f"at_live_{prefix}", sha256_hex(plain)


def verify_hmac_sha256(secret: str, body: bytes, signature: str) -> bool:
    if not secret or not signature:
        return False
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature.strip().removeprefix("sha256="))


# --- Ed25519 evidence bundles ---
_signing_key: Ed25519PrivateKey | None = None


def signing_key() -> Ed25519PrivateKey:
    global _signing_key
    if _signing_key is None:
        raw = settings.bundle_signing_private_key.strip()
        if raw:
            seed = base64.b64decode(raw)
            if len(seed) != 32:
                raise ValueError(
                    "BUNDLE_SIGNING_PRIVATE_KEY must be base64 of a raw 32-byte Ed25519 seed")
            _signing_key = Ed25519PrivateKey.from_private_bytes(seed)
        else:
            log.warning("BUNDLE_SIGNING_PRIVATE_KEY unset - using an ephemeral Ed25519 key "
                        "for this process. Bundles carry their public key, so verification "
                        "still works, but the signer identity is not stable across restarts.")
            _signing_key = Ed25519PrivateKey.generate()
    return _signing_key


def sign_bytes(data: bytes) -> tuple[str, str]:
    """Returns (signature_b64, public_key_b64_raw)."""
    key = signing_key()
    pub = key.public_key().public_bytes(serialization.Encoding.Raw,
                                        serialization.PublicFormat.Raw)
    return base64.b64encode(key.sign(data)).decode(), base64.b64encode(pub).decode()


def verify_signature(data: bytes, signature_b64: str, public_key_b64: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64)).verify(
            base64.b64decode(signature_b64), data)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
