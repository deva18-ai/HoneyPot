"""Explicitly seed development demo accounts from environment variables.

The application never calls this module during startup. Existing accounts are
left untouched, including disabled accounts.
"""

import asyncio

from sqlalchemy import func, select

from backend.core.config import get_settings
from backend.core.security import hash_password
from backend.db.session import async_session_maker
from backend.models import User


async def seed_demo_users() -> None:
    settings = get_settings()
    if not settings.DEMO_SEED_ENABLED:
        raise SystemExit(
            "Demo seeding is disabled. Set DEMO_SEED_ENABLED=true explicitly."
        )
    accounts = [
        (
            "admin",
            "Demo Administrator",
            settings.DEMO_ADMIN_EMAIL,
            settings.DEMO_ADMIN_PASSWORD,
            "admin",
        ),
        (
            "viewer",
            "Demo Viewer",
            settings.DEMO_VIEWER_EMAIL,
            settings.DEMO_VIEWER_PASSWORD,
            "viewer",
        ),
    ]
    for username, _, email, password, _role in accounts:
        if (
            not email
            or len(password) < 12
            or not any(ch.isalpha() for ch in password)
            or not any(ch.isdigit() for ch in password)
        ):
            raise SystemExit(
                f"Configured credentials for {username} are missing or do not meet password policy."
            )

    async with async_session_maker() as db:
        for username, full_name, email, password, role in accounts:
            exists = await db.scalar(
                select(User.id).where(
                    (func.lower(User.username) == username)
                    | (func.lower(User.email) == email.lower())
                )
            )
            if exists:
                print(
                    f"Skipped existing {username} demo account; account state was not changed."
                )
                continue
            db.add(
                User(
                    username=username,
                    full_name=full_name,
                    email=email.lower(),
                    password_hash=hash_password(password),
                    role=role,
                    is_active=True,
                )
            )
            print(f"Created configured {username} demo account.")
        await db.commit()


if __name__ == "__main__":
    asyncio.run(seed_demo_users())
