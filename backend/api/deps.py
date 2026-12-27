from datetime import UTC, datetime, timedelta

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPBearer, OAuth2PasswordBearer
from jose import JWTError
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.config import get_settings
from backend.core.security import decode_token, hash_token
from backend.db.session import get_db
from backend.models import RefreshToken, User

settings = get_settings()
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")
http_bearer = HTTPBearer(auto_error=False)
DB_DEPENDENCY = Depends(get_db)
OAUTH2_DEPENDENCY = Depends(oauth2_scheme)


async def get_current_user(
    token: str = OAUTH2_DEPENDENCY, db: AsyncSession = DB_DEPENDENCY
) -> User:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = decode_token(token)
        raw_user_id = payload.get("sub")
        if payload.get("type") != "access" or raw_user_id is None:
            raise credentials_exception
        user_id = int(raw_user_id)
    except (JWTError, TypeError, ValueError):
        raise credentials_exception

    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if user is None or not user.is_active:
        raise credentials_exception
    return user


CURRENT_USER_DEPENDENCY = Depends(get_current_user)


async def get_current_active_user(
    current_user: User = CURRENT_USER_DEPENDENCY,
) -> User:
    return current_user


ACTIVE_USER_DEPENDENCY = Depends(get_current_active_user)


def require_role(*roles: str):
    def role_checker(current_user: User = ACTIVE_USER_DEPENDENCY) -> User:
        if current_user.role not in roles:
            raise HTTPException(status_code=403, detail="Not enough permissions")
        return current_user

    return role_checker


require_admin = require_role("admin")
require_analyst = require_role("admin", "analyst")
ADMIN_USER_DEPENDENCY = Depends(require_admin)


async def consume_refresh_token(refresh_token: str, db: AsyncSession) -> User | None:
    """Mark a refresh token consumed once; replayed concurrent requests lose."""
    result = await db.execute(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(refresh_token))
    )
    stored = result.scalar_one_or_none()
    if not stored or stored.revoked_at is not None:
        return None
    expires_at = stored.expires_at
    if expires_at is None:
        return None
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=UTC)
    if expires_at <= datetime.now(UTC):
        return None

    user_id = stored.user_id
    consumed_at = datetime.now(UTC)
    consume_result = await db.execute(
        update(RefreshToken)
        .where(RefreshToken.id == stored.id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=consumed_at)
        .returning(RefreshToken.id)
        .execution_options(synchronize_session=False)
    )
    if consume_result.scalar_one_or_none() is None:
        await db.rollback()
        return None
    await db.commit()
    user_result = await db.execute(select(User).where(User.id == user_id))
    user = user_result.scalar_one_or_none()
    if user is not None:
        await db.refresh(user)
    return user if user and user.is_active else None


async def create_refresh_token_record(
    user_id: int, refresh_token: str, request: Request, db: AsyncSession
) -> RefreshToken:
    token = RefreshToken(
        user_id=user_id,
        token_hash=hash_token(refresh_token),
        expires_at=datetime.now(UTC)
        + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
        user_agent=request.headers.get("user-agent"),
        ip_address=request.client.host if request.client else None,
    )
    db.add(token)
    await db.commit()
    await db.refresh(token)
    return token


async def revoke_refresh_token(
    refresh_token: str, db: AsyncSession, user_id: int | None = None
) -> bool:
    query = select(RefreshToken).where(
        RefreshToken.token_hash == hash_token(refresh_token)
    )
    if user_id is not None:
        query = query.where(RefreshToken.user_id == user_id)
    result = await db.execute(query)
    stored = result.scalar_one_or_none()
    if not stored or stored.revoked_at is not None:
        return False
    stored.revoked_at = datetime.now(UTC)
    await db.commit()
    return True


async def revoke_all_user_tokens(user_id: int, db: AsyncSession) -> int:
    result = await db.execute(
        select(RefreshToken).where(
            RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None)
        )
    )
    tokens = result.scalars().all()
    now = datetime.now(UTC)
    for token in tokens:
        token.revoked_at = now
    await db.commit()
    return len(tokens)
