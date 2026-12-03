import uuid
from datetime import datetime
from sqlalchemy import String, Boolean, Integer, DateTime, ForeignKey, Text, JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.models.base import Base, TimestampMixin


class User(Base, TimestampMixin):
    """User account entity with RBAC and 2FA status."""
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    email: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    
    # Roles: 'super_admin' | 'security_lead' | 'analyst'
    role: Mapped[str] = mapped_column(String(32), default="analyst", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    # 2FA / TOTP configuration
    totp_secret: Mapped[str | None] = mapped_column(String(64), nullable=True)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    # Anti-bruteforce tracking
    failed_attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    # Recovery codes relationship
    recovery_codes: Mapped[list["RecoveryCode"]] = relationship(
        "RecoveryCode", back_populates="user", cascade="all, delete-orphan"
    )


class RecoveryCode(Base, TimestampMixin):
    """Single-use emergency recovery codes to prevent super-admin lockout."""
    __tablename__ = "recovery_codes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False)
    code_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    is_used: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    user: Mapped["User"] = relationship("User", back_populates="recovery_codes")


class SecurityPolicy(Base, TimestampMixin):
    """System-wide security policy settings managed by super_admin."""
    __tablename__ = "security_policies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    
    # IP Whitelisting & Network Boundary Guard
    enforce_ip_whitelist: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # Stored as JSON list of IP addresses or CIDR blocks, e.g. ["127.0.0.1", "10.0.0.0/8"]
    ip_whitelist: Mapped[list] = mapped_column(JSON, default=list, nullable=False)

    # Rate Limiting & Lockout Safeguards
    max_login_attempts: Mapped[int] = mapped_column(Integer, default=5, nullable=False)
    lockout_duration_minutes: Mapped[int] = mapped_column(Integer, default=15, nullable=False)

    # Session Policy
    jwt_expiry_hours: Mapped[int] = mapped_column(Integer, default=8, nullable=False)
    require_2fa_for_admins: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
