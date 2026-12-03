"""
Host / Container Emergency Rescue Utility for VyomX
Usage:
    python -m backend.cli.rescue --help
    python -m backend.cli.rescue --list-users
    python -m backend.cli.rescue --reset-admin
    python -m backend.cli.rescue --disable-2fa <username>
    python -m backend.cli.rescue --disable-ip-whitelist
"""

import argparse
import asyncio
import secrets
from sqlalchemy import select

from backend.database import async_session_factory
from backend.models.auth import User, SecurityPolicy, RecoveryCode
from backend.core.security import hash_password, generate_recovery_codes


async def list_users():
    async with async_session_factory() as session:
        users = (await session.execute(select(User))).scalars().all()
        print("\n--- VyomX Registered Accounts ---")
        for u in users:
            status = "ACTIVE" if u.is_active else "LOCKED"
            totp = "ENABLED" if u.totp_enabled else "OFF"
            print(f"[{u.role.upper()}] {u.username} <{u.email}> | Status: {status} | 2FA: {totp}")
        print("---------------------------------\n")


async def reset_admin(username: str = "admin", password: str | None = None):
    async with async_session_factory() as session:
        stmt = select(User).where(User.username == username)
        admin = (await session.execute(stmt)).scalar_one_or_none()
        
        gen_pass = password or secrets.token_urlsafe(12)
        pwd_hash = hash_password(gen_pass)

        if not admin:
            # Create super admin
            admin = User(
                username=username,
                email=f"{username}@vyomx.internal",
                password_hash=pwd_hash,
                role="super_admin",
                is_active=True,
                totp_enabled=False,
                totp_secret=None,
            )
            session.add(admin)
            await session.flush()
            print(f"[+] Created new super_admin '{username}'")
        else:
            admin.password_hash = pwd_hash
            admin.role = "super_admin"
            admin.is_active = True
            admin.totp_enabled = False
            admin.totp_secret = None
            admin.failed_attempts = 0
            admin.locked_until = None
            print(f"[+] Reset credentials and disabled 2FA for super_admin '{username}'")

        # Generate fresh recovery codes
        plain_codes, hashed_codes = generate_recovery_codes(10)
        # Delete old recovery codes
        old_codes = (await session.execute(select(RecoveryCode).where(RecoveryCode.user_id == admin.id))).scalars().all()
        for oc in old_codes:
            await session.delete(oc)
        for h in hashed_codes:
            session.add(RecoveryCode(user_id=admin.id, code_hash=h))

        await session.commit()

        print("\n================ EMERGENCY RESCUE CREDENTIALS ================")
        print(f"Username: {username}")
        print(f"Password: {gen_pass}")
        print("Emergency Recovery Codes:")
        for idx, c in enumerate(plain_codes, 1):
            print(f"  {idx:2d}. {c}")
        print("==============================================================\n")


async def disable_2fa(username: str):
    async with async_session_factory() as session:
        user = (await session.execute(select(User).where(User.username == username))).scalar_one_or_none()
        if not user:
            print(f"[-] User '{username}' not found.")
            return
        user.totp_enabled = False
        user.totp_secret = None
        user.failed_attempts = 0
        user.locked_until = None
        await session.commit()
        print(f"[+] 2FA successfully disabled and lockouts cleared for '{username}'.")


async def disable_ip_whitelist():
    async with async_session_factory() as session:
        policy = (await session.execute(select(SecurityPolicy).where(SecurityPolicy.id == 1))).scalar_one_or_none()
        if policy:
            policy.enforce_ip_whitelist = False
            await session.commit()
            print("[+] IP Whitelist enforcement disabled successfully.")
        else:
            print("[-] No active security policy found.")


def main():
    parser = argparse.ArgumentParser(description="VyomX Anti-Lockout Rescue Utility")
    parser.add_argument("--list-users", action="store_true", help="List all users and roles")
    parser.add_argument("--reset-admin", action="store_true", help="Reset or create master super_admin account")
    parser.add_argument("--username", type=str, default="admin", help="Target username for admin reset")
    parser.add_argument("--password", type=str, default=None, help="Explicit password (randomly generated if omitted)")
    parser.add_argument("--disable-2fa", type=str, help="Username to disable 2FA for")
    parser.add_argument("--disable-ip-whitelist", action="store_true", help="Disable IP whitelist enforcement")

    args = parser.parse_args()

    if args.list_users:
        asyncio.run(list_users())
    elif args.reset_admin:
        asyncio.run(reset_admin(args.username, args.password))
    elif args.disable_2fa:
        asyncio.run(disable_2fa(args.disable_2fa))
    elif args.disable_ip_whitelist:
        asyncio.run(disable_ip_whitelist())
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
