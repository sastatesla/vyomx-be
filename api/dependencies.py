from fastapi import Depends, HTTPException, status, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database import get_db_session
from backend.models.auth import User, SecurityPolicy
from backend.core.security import decode_access_token
from backend.core.ip_guard import get_client_ip, is_ip_allowed

security_bearer = HTTPBearer(auto_error=False)


async def check_ip_access(request: Request, session: AsyncSession = Depends(get_db_session)):
    """Enforce IP Whitelist policy before processing sensitive administrative routes."""
    client_ip = get_client_ip(request)
    
    # Retrieve security policy (id=1)
    stmt = select(SecurityPolicy).where(SecurityPolicy.id == 1)
    policy = (await session.execute(stmt)).scalar_one_or_none()

    if policy and policy.enforce_ip_whitelist:
        if not is_ip_allowed(client_ip, policy.ip_whitelist):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied by network security policy. Untrusted IP: {client_ip}",
            )


async def get_current_user(
    request: Request,
    auth_header: HTTPAuthorizationCredentials | None = Depends(security_bearer),
    session: AsyncSession = Depends(get_db_session),
) -> User:
    """Validate JWT token and return authenticated User."""
    await check_ip_access(request, session)

    if not auth_header or not auth_header.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials were not provided.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = auth_header.credentials
    payload = decode_access_token(token)

    if not payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Ensure this is a full auth token, not a 2fa_pending token
    if payload.get("type") != "access":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Multi-factor authentication (2FA) verification is pending.",
        )

    user_id = payload.get("sub")
    if not user_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token payload.")

    user = await session.get(User, user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User account not found.")

    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User account is deactivated.")

    return user


async def require_super_admin(current_user: User = Depends(get_current_user)) -> User:
    """RBAC Dependency: Ensure current user is super_admin."""
    if current_user.role != "super_admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrative privileges (super_admin) required.",
        )
    return current_user


async def require_lead_or_admin(current_user: User = Depends(get_current_user)) -> User:
    """RBAC Dependency: Ensure user has execution authorization (security_lead or super_admin)."""
    if current_user.role not in ("super_admin", "security_lead"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Read-only role (analyst) cannot execute or modify audit testing plans.",
        )
    return current_user
