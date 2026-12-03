from datetime import datetime, timezone, timedelta
from fastapi import APIRouter, Depends, HTTPException, status, Request
from pydantic import BaseModel, Field
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database import get_db_session
from backend.models.auth import User, RecoveryCode, SecurityPolicy
from backend.core.security import (
    hash_password,
    verify_password,
    create_access_token,
    decode_access_token,
    generate_totp_secret,
    verify_totp_code,
    get_totp_uri,
    generate_recovery_codes,
    hash_recovery_code,
)
from backend.core.ip_guard import (
    get_client_ip,
    is_ip_allowed,
    record_failed_attempt,
    is_rate_limited,
    clear_failed_attempts,
)
from backend.api.dependencies import get_current_user, require_super_admin

router = APIRouter(prefix="/api/auth", tags=["Authentication & Access Control"])


# ==========================================
# PYDANTIC SCHEMAS
# ==========================================

class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64)
    email: str = Field(..., min_length=5, max_length=128)
    password: str = Field(..., min_length=8, max_length=128)


class LoginRequest(BaseModel):
    username_or_email: str
    password: str


class Verify2FARequest(BaseModel):
    temp_token: str
    totp_code: str


class VerifyRecoveryCodeRequest(BaseModel):
    temp_token: str
    recovery_code: str


class Setup2FAConfirmRequest(BaseModel):
    totp_code: str


class UpdateProfileRequest(BaseModel):
    email: str | None = None
    new_password: str | None = Field(None, min_length=8)
    current_password: str | None = None


class UpdateUserRoleRequest(BaseModel):
    role: str = Field(..., pattern="^(super_admin|security_lead|analyst)$")


class SecurityPolicyUpdateRequest(BaseModel):
    enforce_ip_whitelist: bool
    ip_whitelist: list[str]
    max_login_attempts: int = Field(default=5, ge=1, le=50)
    lockout_duration_minutes: int = Field(default=15, ge=1, le=1440)
    jwt_expiry_hours: int = Field(default=8, ge=1, le=720)


class UserResponse(BaseModel):
    id: str
    username: str
    email: str
    role: str
    is_active: bool
    totp_enabled: bool
    last_login_at: datetime | None = None


# ==========================================
# PUBLIC AUTHENTICATION ROUTES
# ==========================================

@router.post("/register", response_model=dict)
async def register(req: RegisterRequest, request: Request, session: AsyncSession = Depends(get_db_session)):
    """Register a user. The first user created automatically becomes super_admin."""
    # Check if username or email exists
    stmt = select(User).where((User.username == req.username) | (User.email == req.email))
    existing = (await session.execute(stmt)).scalars().first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username or email address is already in use.",
        )

    # Check total user count to assign first user as super_admin
    user_count = await session.scalar(select(func.count(User.id)))
    role = "super_admin" if user_count == 0 else "analyst"

    user = User(
        username=req.username.strip(),
        email=req.email.strip().lower(),
        password_hash=hash_password(req.password),
        role=role,
        is_active=True,
        totp_enabled=False,
    )
    session.add(user)
    await session.flush()

    # Generate initial recovery codes for super_admin
    plain_codes = []
    if role == "super_admin":
        plain_codes, hashed_codes = generate_recovery_codes(10)
        for h in hashed_codes:
            session.add(RecoveryCode(user_id=user.id, code_hash=h))

    # Initialize SecurityPolicy if not present
    policy_stmt = select(SecurityPolicy).where(SecurityPolicy.id == 1)
    if not (await session.execute(policy_stmt)).scalar_one_or_none():
        session.add(SecurityPolicy(id=1, enforce_ip_whitelist=False, ip_whitelist=["127.0.0.1"]))

    await session.commit()
    await session.refresh(user)

    # Automatically issue session token
    token = create_access_token(
        data={"sub": user.id, "username": user.username, "role": user.role, "type": "access"}
    )

    return {
        "status": "success",
        "token": token,
        "user": {
            "id": user.id,
            "username": user.username,
            "email": user.email,
            "role": user.role,
            "totp_enabled": user.totp_enabled,
        },
        "recovery_codes": plain_codes if plain_codes else None,
    }


@router.post("/login", response_model=dict)
async def login(req: LoginRequest, request: Request, session: AsyncSession = Depends(get_db_session)):
    """Authenticate user with username/email & password. Returns 2FA challenge if active."""
    client_ip = get_client_ip(request)

    # 1. Check IP rate limits
    is_blocked, remaining_s = is_rate_limited(client_ip, max_attempts=5, window_seconds=900)
    if is_blocked:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many failed login attempts from this network. Try again in {remaining_s}s.",
        )

    # 2. Check SecurityPolicy IP Whitelist
    policy = (await session.execute(select(SecurityPolicy).where(SecurityPolicy.id == 1))).scalar_one_or_none()
    if policy and policy.enforce_ip_whitelist:
        if not is_ip_allowed(client_ip, policy.ip_whitelist):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Connection refused by perimeter policy. IP: {client_ip}",
            )

    # 3. Lookup user
    identifier = req.username_or_email.strip().lower()
    stmt = select(User).where((func.lower(User.username) == identifier) | (func.lower(User.email) == identifier))
    user = (await session.execute(stmt)).scalar_one_or_none()

    if not user or not verify_password(req.password, user.password_hash):
        record_failed_attempt(client_ip)
        if user:
            user.failed_attempts += 1
            if user.failed_attempts >= (policy.max_login_attempts if policy else 5):
                user.locked_until = datetime.now(timezone.utc) + timedelta(minutes=15)
            await session.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

    # 4. Check account lockout
    if user.locked_until and user.locked_until > datetime.now(timezone.utc):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account temporarily locked due to failed attempts. Contact administrator.",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This account has been disabled.",
        )

    # Reset failure counters
    clear_failed_attempts(client_ip)
    user.failed_attempts = 0
    user.locked_until = None
    user.last_login_at = datetime.now(timezone.utc)
    await session.commit()

    # 5. Check if 2FA is required
    if user.totp_enabled:
        # Issue short-lived 2FA step-up token (5 minutes)
        temp_token = create_access_token(
            data={"sub": user.id, "type": "2fa_pending"},
            expires_delta=timedelta(minutes=5),
        )
        return {
            "status": "2fa_required",
            "temp_token": temp_token,
            "message": "Enter the 6-digit code from your authenticator app to complete sign in.",
        }

    # 6. Issue full access token
    token = create_access_token(
        data={"sub": user.id, "username": user.username, "role": user.role, "type": "access"}
    )
    return {
        "status": "authenticated",
        "token": token,
        "user": {
            "id": user.id,
            "username": user.username,
            "email": user.email,
            "role": user.role,
            "totp_enabled": user.totp_enabled,
        },
    }


@router.post("/verify-2fa", response_model=dict)
async def verify_2fa(req: Verify2FARequest, session: AsyncSession = Depends(get_db_session)):
    """Verify TOTP token using temporary token from login."""
    payload = decode_access_token(req.temp_token)
    if not payload or payload.get("type") != "2fa_pending":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="2FA session expired. Please log in again.",
        )

    user = await session.get(User, payload["sub"])
    if not user or not user.totp_secret:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="2FA not configured for user.")

    if not verify_totp_code(user.totp_secret, req.totp_code):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid 6-digit verification code. Check your authenticator app time synchronization.",
        )

    # Issue access token
    token = create_access_token(
        data={"sub": user.id, "username": user.username, "role": user.role, "type": "access"}
    )
    return {
        "status": "authenticated",
        "token": token,
        "user": {
            "id": user.id,
            "username": user.username,
            "email": user.email,
            "role": user.role,
            "totp_enabled": user.totp_enabled,
        },
    }


@router.post("/verify-recovery-code", response_model=dict)
async def verify_recovery_code(req: VerifyRecoveryCodeRequest, session: AsyncSession = Depends(get_db_session)):
    """Emergency Anti-Lockout: bypass 2FA using a single-use backup recovery code."""
    payload = decode_access_token(req.temp_token)
    if not payload or payload.get("type") != "2fa_pending":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expired. Please log in again.",
        )

    user = await session.get(User, payload["sub"])
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    target_hash = hash_recovery_code(req.recovery_code)
    stmt = select(RecoveryCode).where(
        (RecoveryCode.user_id == user.id)
        & (RecoveryCode.code_hash == target_hash)
        & (RecoveryCode.is_used == False)  # noqa: E712
    )
    recovery_record = (await session.execute(stmt)).scalar_one_or_none()

    if not recovery_record:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or previously consumed emergency recovery code.",
        )

    # Mark recovery code used
    recovery_record.is_used = True
    recovery_record.used_at = datetime.now(timezone.utc)
    
    # Reset failed attempts & unlock
    user.failed_attempts = 0
    user.locked_until = None
    await session.commit()

    # Issue full access token
    token = create_access_token(
        data={"sub": user.id, "username": user.username, "role": user.role, "type": "access"}
    )
    return {
        "status": "authenticated",
        "token": token,
        "notice": "Emergency recovery code accepted. We recommend re-enrolling your authenticator app in Settings.",
        "user": {
            "id": user.id,
            "username": user.username,
            "email": user.email,
            "role": user.role,
            "totp_enabled": user.totp_enabled,
        },
    }


# ==========================================
# AUTHENTICATED USER ROUTES
# ==========================================

@router.get("/me", response_model=dict)
async def get_my_profile(current_user: User = Depends(get_current_user)):
    """Get profile details for authenticated user."""
    return {
        "id": current_user.id,
        "username": current_user.username,
        "email": current_user.email,
        "role": current_user.role,
        "is_active": current_user.is_active,
        "totp_enabled": current_user.totp_enabled,
        "last_login_at": current_user.last_login_at,
    }


@router.put("/me", response_model=dict)
async def update_my_profile(
    req: UpdateProfileRequest,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
):
    """Update personal email or password."""
    if req.new_password:
        if not req.current_password or not verify_password(req.current_password, current_user.password_hash):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Current password is required and must be correct to change password.",
            )
        current_user.password_hash = hash_password(req.new_password)

    if req.email:
        # Check uniqueness
        stmt = select(User).where((User.email == req.email) & (User.id != current_user.id))
        if (await session.execute(stmt)).scalar_one_or_none():
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Email is already taken.")
        current_user.email = req.email.strip().lower()

    await session.commit()
    return {"status": "success", "message": "Profile updated successfully."}


@router.post("/2fa/setup", response_model=dict)
async def setup_2fa_init(
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
):
    """Initialize 2FA setup: returns Base32 secret, otpauth:// URI, and fresh recovery codes."""
    secret = generate_totp_secret()
    current_user.totp_secret = secret
    await session.commit()

    otpauth_uri = get_totp_uri(secret, current_user.username, issuer="VyomX")
    plain_codes, hashed_codes = generate_recovery_codes(10)

    # Store hashed recovery codes in DB (replacing previous)
    old_codes = (await session.execute(select(RecoveryCode).where(RecoveryCode.user_id == current_user.id))).scalars().all()
    for oc in old_codes:
        await session.delete(oc)
    for h in hashed_codes:
        session.add(RecoveryCode(user_id=current_user.id, code_hash=h))
    await session.commit()

    return {
        "secret": secret,
        "otpauth_uri": otpauth_uri,
        "recovery_codes": plain_codes,
    }


@router.post("/2fa/confirm", response_model=dict)
async def setup_2fa_confirm(
    req: Setup2FAConfirmRequest,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
):
    """Confirm 2FA setup with a code from the authenticator app."""
    if not current_user.totp_secret:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="2FA setup not initiated. Click Setup 2FA first.",
        )

    if not verify_totp_code(current_user.totp_secret, req.totp_code):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid 6-digit code. Check your device clock and try again.",
        )

    current_user.totp_enabled = True
    await session.commit()
    return {"status": "success", "message": "2FA Authenticator app verified and activated."}


@router.post("/2fa/disable", response_model=dict)
async def disable_2fa_self(
    req: Setup2FAConfirmRequest,
    current_user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
):
    """Disable 2FA for current user with code verification."""
    if not verify_totp_code(current_user.totp_secret or "", req.totp_code):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid verification code.")

    current_user.totp_enabled = False
    current_user.totp_secret = None
    await session.commit()
    return {"status": "success", "message": "2FA has been disabled."}


# ==========================================
# ADMINISTRATIVE ROUTES (SUPER_ADMIN ONLY)
# ==========================================

@router.get("/security-policy", response_model=dict)
async def get_security_policy(
    current_user: User = Depends(require_super_admin),
    session: AsyncSession = Depends(get_db_session),
):
    """Retrieve system security policy settings."""
    stmt = select(SecurityPolicy).where(SecurityPolicy.id == 1)
    policy = (await session.execute(stmt)).scalar_one_or_none()
    if not policy:
        policy = SecurityPolicy(id=1, enforce_ip_whitelist=False, ip_whitelist=["127.0.0.1"])
        session.add(policy)
        await session.commit()
        await session.refresh(policy)

    return {
        "enforce_ip_whitelist": policy.enforce_ip_whitelist,
        "ip_whitelist": policy.ip_whitelist,
        "max_login_attempts": policy.max_login_attempts,
        "lockout_duration_minutes": policy.lockout_duration_minutes,
        "jwt_expiry_hours": policy.jwt_expiry_hours,
    }


@router.put("/security-policy", response_model=dict)
async def update_security_policy(
    req: SecurityPolicyUpdateRequest,
    current_user: User = Depends(require_super_admin),
    session: AsyncSession = Depends(get_db_session),
):
    """Update system security policy settings."""
    stmt = select(SecurityPolicy).where(SecurityPolicy.id == 1)
    policy = (await session.execute(stmt)).scalar_one_or_none()
    if not policy:
        policy = SecurityPolicy(id=1)
        session.add(policy)

    # Clean IP whitelist & guarantee 127.0.0.1 is always present
    clean_ips = [ip.strip() for ip in req.ip_whitelist if ip.strip()]
    if "127.0.0.1" not in clean_ips:
        clean_ips.append("127.0.0.1")

    policy.enforce_ip_whitelist = req.enforce_ip_whitelist
    policy.ip_whitelist = clean_ips
    policy.max_login_attempts = req.max_login_attempts
    policy.lockout_duration_minutes = req.lockout_duration_minutes
    policy.jwt_expiry_hours = req.jwt_expiry_hours

    await session.commit()
    return {"status": "success", "message": "System security policy updated."}


@router.get("/users", response_model=list[UserResponse])
async def list_users(
    current_user: User = Depends(require_super_admin),
    session: AsyncSession = Depends(get_db_session),
):
    """List all user accounts for management."""
    stmt = select(User).order_by(User.created_at.desc())
    users = (await session.execute(stmt)).scalars().all()
    return [
        UserResponse(
            id=u.id,
            username=u.username,
            email=u.email,
            role=u.role,
            is_active=u.is_active,
            totp_enabled=u.totp_enabled,
            last_login_at=u.last_login_at,
        )
        for u in users
    ]


@router.put("/users/{user_id}/role", response_model=dict)
async def update_user_role(
    user_id: str,
    req: UpdateUserRoleRequest,
    current_user: User = Depends(require_super_admin),
    session: AsyncSession = Depends(get_db_session),
):
    """Update role for a user. Prohibits super_admin self-demotion."""
    user = await session.get(User, user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    # Anti-Lockout Constraint: prevent active super_admin from demoting themselves
    if user.id == current_user.id and req.role != "super_admin":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Anti-Lockout Constraint: You cannot demote your own super_admin account.",
        )

    user.role = req.role
    await session.commit()
    return {"status": "success", "message": f"User '{user.username}' role updated to {req.role}."}


@router.post("/users/{user_id}/reset-2fa", response_model=dict)
async def admin_reset_user_2fa(
    user_id: str,
    current_user: User = Depends(require_super_admin),
    session: AsyncSession = Depends(get_db_session),
):
    """Administrative reset: clear 2FA and unlock account for a locked-out user."""
    user = await session.get(User, user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    user.totp_enabled = False
    user.totp_secret = None
    user.failed_attempts = 0
    user.locked_until = None
    await session.commit()
    return {"status": "success", "message": f"2FA reset and lockouts cleared for '{user.username}'."}
