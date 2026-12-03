import base64
import hashlib
import hmac
import json
import secrets
import struct
import time
from datetime import datetime, timezone, timedelta
from typing import Any

from backend.config import settings

# Secret key for JWT signing (derived or environment-backed)
JWT_SECRET_KEY = getattr(settings, "JWT_SECRET", "vyomx-platform-secure-jwt-hmac-sha256-key-default")
ALGORITHM = "HS256"


# ==========================================
# 1. PASSWORD HASHING (PBKDF2-HMAC-SHA256)
# ==========================================

def hash_password(password: str) -> str:
    """Hash password using PBKDF2-HMAC-SHA256 with 600,000 rounds and random salt."""
    salt = secrets.token_bytes(16)
    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 600000)
    # Store format: pbkdf2_sha256$iterations$salt_hex$key_hex
    return f"pbkdf2_sha256$600000${salt.hex()}${key.hex()}"


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify password against stored PBKDF2-HMAC-SHA256 hash."""
    try:
        parts = hashed_password.split("$")
        if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
            return False
        iterations = int(parts[1])
        salt = bytes.fromhex(parts[2])
        key = bytes.fromhex(parts[3])
        computed_key = hashlib.pbkdf2_hmac("sha256", plain_password.encode("utf-8"), salt, iterations)
        return hmac.compare_digest(key, computed_key)
    except Exception:
        return False


# ==========================================
# 2. JWT TOKEN ENGINE (Zero external dependencies)
# ==========================================

def _base64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("utf-8")


def _base64url_decode(data: str) -> bytes:
    padding = 4 - (len(data) % 4)
    if padding != 4:
        data += "=" * padding
    return base64.urlsafe_b64decode(data)


def create_access_token(
    data: dict[str, Any],
    expires_delta: timedelta | None = None,
    secret_key: str = JWT_SECRET_KEY,
) -> str:
    """Generate a signed HS256 JWT access token."""
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.now(timezone.utc) + expires_delta
    else:
        expire = datetime.now(timezone.utc) + timedelta(hours=8)
    to_encode["exp"] = int(expire.timestamp())
    to_encode["iat"] = int(datetime.now(timezone.utc).timestamp())

    header = {"alg": "HS256", "typ": "JWT"}
    header_b64 = _base64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _base64url_encode(json.dumps(to_encode, separators=(",", ":")).encode("utf-8"))
    
    signature_base = f"{header_b64}.{payload_b64}".encode("utf-8")
    signature = hmac.new(secret_key.encode("utf-8"), signature_base, hashlib.sha256).digest()
    sig_b64 = _base64url_encode(signature)

    return f"{header_b64}.{payload_b64}.{sig_b64}"


def decode_access_token(token: str, secret_key: str = JWT_SECRET_KEY) -> dict[str, Any] | None:
    """Verify and decode an HS256 JWT access token."""
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        header_b64, payload_b64, sig_b64 = parts

        signature_base = f"{header_b64}.{payload_b64}".encode("utf-8")
        expected_signature = hmac.new(secret_key.encode("utf-8"), signature_base, hashlib.sha256).digest()
        actual_signature = _base64url_decode(sig_b64)

        if not hmac.compare_digest(expected_signature, actual_signature):
            return None

        payload_bytes = _base64url_decode(payload_b64)
        payload = json.loads(payload_bytes.decode("utf-8"))

        # Verify expiration
        exp = payload.get("exp")
        if exp and exp < int(datetime.now(timezone.utc).timestamp()):
            return None

        return payload
    except Exception:
        return None


# ==========================================
# 3. RFC 6238 TOTP 2FA ENGINE
# ==========================================

def generate_totp_secret() -> str:
    """Generate 20-byte cryptographically secure Base32 secret for Authenticator apps."""
    return base64.b32encode(secrets.token_bytes(20)).decode("utf-8").replace("=", "")


def generate_totp_code(secret_b32: str, time_step: int = 30, digits: int = 6) -> str:
    """Compute current RFC 6238 TOTP code."""
    # Ensure standard uppercase Base32 with proper padding
    clean_secret = secret_b32.strip().upper()
    pad = 8 - (len(clean_secret) % 8)
    if pad != 8:
        clean_secret += "=" * pad
    key = base64.b32decode(clean_secret)
    counter = int(time.time() // time_step)
    msg = struct.pack(">Q", counter)
    h = hmac.new(key, msg, hashlib.sha1).digest()
    offset = h[-1] & 0x0F
    code = (struct.unpack(">I", h[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code).zfill(digits)


def verify_totp_code(secret_b32: str, token: str, window: int = 1) -> bool:
    """Verify TOTP token against secret within a sliding window (default +/- 1 period = 30s drift)."""
    try:
        clean_secret = secret_b32.strip().upper()
        pad = 8 - (len(clean_secret) % 8)
        if pad != 8:
            clean_secret += "=" * pad
        key = base64.b32decode(clean_secret)
        curr_counter = int(time.time() // 30)

        clean_token = token.strip()
        if len(clean_token) != 6 or not clean_token.isdigit():
            return False

        for w in range(-window, window + 1):
            msg = struct.pack(">Q", curr_counter + w)
            h = hmac.new(key, msg, hashlib.sha1).digest()
            offset = h[-1] & 0x0F
            code = str((struct.unpack(">I", h[offset : offset + 4])[0] & 0x7FFFFFFF) % 1000000).zfill(6)
            if hmac.compare_digest(code, clean_token):
                return True
        return False
    except Exception:
        return False


def get_totp_uri(secret_b32: str, username: str, issuer: str = "VyomX") -> str:
    """Build standardized otpauth:// URI for authenticator applications."""
    import urllib.parse
    label = f"{issuer}:{username}"
    params = {
        "secret": secret_b32,
        "issuer": issuer,
        "algorithm": "SHA1",
        "digits": "6",
        "period": "30",
    }
    return f"otpauth://totp/{urllib.parse.quote(label)}?{urllib.parse.urlencode(params)}"


# ==========================================
# 4. EMERGENCY RECOVERY CODES GENERATOR
# ==========================================

def generate_recovery_codes(count: int = 10) -> tuple[list[str], list[str]]:
    """Generate human-readable recovery codes formatted as VYOMX-XXXX-XXXX-XXXX and their hashes."""
    plain_codes = []
    hashed_codes = []
    for _ in range(count):
        part1 = secrets.token_hex(2).upper()
        part2 = secrets.token_hex(2).upper()
        part3 = secrets.token_hex(2).upper()
        code = f"VYOMX-{part1}-{part2}-{part3}"
        plain_codes.append(code)
        # Store simple sha256 hash
        code_hash = hashlib.sha256(code.encode("utf-8")).hexdigest()
        hashed_codes.append(code_hash)
    return plain_codes, hashed_codes


def hash_recovery_code(code: str) -> str:
    """Hash a submitted recovery code for database lookup comparison."""
    clean_code = code.strip().upper()
    return hashlib.sha256(clean_code.encode("utf-8")).hexdigest()
