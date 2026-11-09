"""
Security, Password Hashing, JWT Token Authentication, Role-Based Access Control (RBAC),
Organization Isolation, and Rate Limiting for CYVANTA SECURITY.
"""
import base64
import hashlib
import hmac
import json
import secrets
import time
from collections import defaultdict
from typing import Any, Dict, List, Optional
from fastapi import Depends, Header, HTTPException, Request, status
from .config import settings
from .database import db_repo


# ---------------------------------------------------------------------------
# 1. Password Hashing (PBKDF2-HMAC-SHA256 with 310,000 iterations per OWASP)
# ---------------------------------------------------------------------------
PBKDF2_ITERATIONS = 310_000


def hash_password(plain_password: str) -> str:
    salt = secrets.token_hex(16)
    derived = hashlib.pbkdf2_hmac(
        "sha256",
        plain_password.encode("utf-8"),
        salt.encode("utf-8"),
        PBKDF2_ITERATIONS,
    )
    digest_b64 = base64.urlsafe_b64encode(derived).decode("ascii").rstrip("=")
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt}${digest_b64}"


def verify_password(plain_password: str, stored_hash: str) -> bool:
    try:
        scheme, iter_str, salt, expected_b64 = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
        derived = hashlib.pbkdf2_hmac(
            "sha256",
            plain_password.encode("utf-8"),
            salt.encode("utf-8"),
            iterations,
        )
        actual_b64 = base64.urlsafe_b64encode(derived).decode("ascii").rstrip("=")
        return hmac.compare_digest(actual_b64, expected_b64)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# 2. Signed JWT (HMAC-SHA256 RFC 7519 Implementation)
# ---------------------------------------------------------------------------
def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode((segment + padding).encode("ascii"))


def create_access_token(
    subject: str,
    role: str = "superadmin",
    organization_id: int = 1,
    expires_minutes: Optional[int] = None,
) -> str:
    now = int(time.time())
    exp = now + int((expires_minutes or settings.jwt_expire_minutes) * 60)
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": subject,
        "role": role,
        "org_id": organization_id,
        "iat": now,
        "exp": exp,
        "iss": "cyvanta-security-api",
    }
    header_b64 = _b64url_encode(
        json.dumps(header, separators=(",", ":")).encode("utf-8")
    )
    payload_b64 = _b64url_encode(
        json.dumps(payload, separators=(",", ":")).encode("utf-8")
    )
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    signature = hmac.new(
        settings.jwt_secret_key.encode("utf-8"), signing_input, hashlib.sha256
    ).digest()
    sig_b64 = _b64url_encode(signature)
    return f"{header_b64}.{payload_b64}.{sig_b64}"


def decode_access_token(token: str) -> Dict[str, Any]:
    try:
        parts = token.split(".")
        if len(parts) != 3:
            raise ValueError("Invalid token structure")
        header_b64, payload_b64, sig_b64 = parts
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = hmac.new(
            settings.jwt_secret_key.encode("utf-8"), signing_input, hashlib.sha256
        ).digest()
        actual_sig = _b64url_decode(sig_b64)
        if not hmac.compare_digest(expected_sig, actual_sig):
            raise ValueError("Invalid token signature")
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            raise ValueError("Token has expired")
        return payload
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        )
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate authentication credentials.",
            headers={"WWW-Authenticate": "Bearer"},
        )


# ---------------------------------------------------------------------------
# 3. Role-Based Access Control (RBAC) Dependencies
# ---------------------------------------------------------------------------
def get_current_admin(authorization: Optional[str] = Header(None)) -> Dict[str, Any]:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Provide a valid Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token = authorization.split(" ", 1)[1].strip()
    payload = decode_access_token(token)
    username = payload.get("sub")
    if not username:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token subject.",
        )
    admin = db_repo.get_admin_by_username(username)
    if not admin or not admin.get("is_active"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin account is inactive or does not exist.",
        )
    return {
        "id": admin["id"],
        "organization_id": int(admin.get("organization_id", 1)),
        "username": admin["username"],
        "email": admin["email"],
        "role": admin["role"],
        "last_login_at": admin.get("last_login_at"),
    }


def require_role(allowed_roles: List[str]):
    def _role_checker(
        admin: Dict[str, Any] = Depends(get_current_admin),
    ) -> Dict[str, Any]:
        if admin.get("role") not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient role permissions for this operation.",
            )
        return admin

    return _role_checker


# ---------------------------------------------------------------------------
# 4. Privacy-Preserving IP Hash & Sliding-Window Rate Limiter
# ---------------------------------------------------------------------------
def hash_client_ip(request: Request) -> str:
    client_host = request.client.host if request.client else "127.0.0.1"
    forwarded = request.headers.get("x-forwarded-for")
    ip_str = forwarded.split(",")[0].strip() if forwarded else client_host
    return hashlib.sha256(
        (ip_str + settings.jwt_secret_key[:16]).encode("utf-8")
    ).hexdigest()[:24]


class SlidingWindowRateLimiter:
    def __init__(self):
        self._buckets: Dict[str, List[float]] = defaultdict(list)

    def check(self, key: str, max_requests: int, window_seconds: int) -> None:
        now = time.time()
        window_start = now - window_seconds
        timestamps = [ts for ts in self._buckets[key] if ts > window_start]
        if len(timestamps) >= max_requests:
            retry_after = max(1, int(window_seconds - (now - timestamps[0])))
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Rate limit exceeded. Please wait {retry_after} seconds before submitting again.",
                headers={"Retry-After": str(retry_after)},
            )
        timestamps.append(now)
        self._buckets[key] = timestamps

    def reset(self) -> None:
        self._buckets.clear()


rate_limiter = SlidingWindowRateLimiter()
