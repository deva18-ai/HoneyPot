import re
import secrets
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from fastapi.security import OAuth2PasswordRequestForm
from slowapi import Limiter
from slowapi.util import get_remote_address
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from backend.api.deps import (
    ACTIVE_USER_DEPENDENCY,
    DB_DEPENDENCY,
    consume_refresh_token,
    create_refresh_token_record,
    revoke_refresh_token,
)
from backend.core.config import get_settings
from backend.core.security import (
    create_access_token,
    create_refresh_token,
    hash_password,
    verify_password,
)
from backend.models import User
from backend.schemas import (
    PasswordChange,
    ProfileUpdate,
    PublicUserCreate,
    Token,
    UserResponse,
)

OAUTH_FORM_DEPENDENCY = Depends()

settings = get_settings()
router = APIRouter(prefix="/auth", tags=["authentication"])
limiter = Limiter(key_func=get_remote_address)
REFRESH_COOKIE = "honeytrap_refresh"
CSRF_COOKIE = "honeytrap_csrf"
AUTH_COOKIE_PATH = "/api/v1/auth"


def _cookie_options() -> dict:
    return {
        "secure": settings.ENVIRONMENT.lower() not in {"development", "dev", "test"},
        "samesite": "lax",
        "path": AUTH_COOKIE_PATH,
    }


def _set_auth_cookies(response: Response, refresh_token: str) -> None:
    refresh_options = _cookie_options()
    csrf_options = {**refresh_options, "path": "/"}
    max_age = settings.REFRESH_TOKEN_EXPIRE_DAYS * 24 * 60 * 60
    response.set_cookie(
        REFRESH_COOKIE,
        refresh_token,
        max_age=max_age,
        httponly=True,
        **refresh_options,
    )
    response.set_cookie(
        CSRF_COOKIE,
        secrets.token_urlsafe(32),
        max_age=max_age,
        httponly=False,
        **csrf_options,
    )


def _clear_auth_cookies(response: Response) -> None:
    refresh_options = _cookie_options()
    csrf_options = {**refresh_options, "path": "/"}
    response.delete_cookie(REFRESH_COOKIE, httponly=True, **refresh_options)
    response.delete_cookie(CSRF_COOKIE, httponly=False, **csrf_options)


def _validate_csrf(request: Request, csrf_header: str | None) -> None:
    csrf_cookie = request.cookies.get(CSRF_COOKIE)
    if (
        not csrf_cookie
        or not csrf_header
        or not secrets.compare_digest(csrf_cookie, csrf_header)
    ):
        raise HTTPException(status_code=403, detail="CSRF validation failed")


def _token_for(user: User) -> str:
    return create_access_token(
        data={"sub": str(user.id), "username": user.username, "role": user.role}
    )


def _new_username(email: str) -> str:
    local = email.split("@", 1)[0].lower()
    base = re.sub(r"[^a-z0-9_-]", "-", local).strip("-_") or "user"
    return (base if len(base) >= 3 else f"user-{base}")[:90]


async def _ensure_unique_username(db: AsyncSession, candidate: str) -> str:
    username = candidate
    suffix = 1
    while await db.scalar(
        select(User.id).where(func.lower(User.username) == username.lower())
    ):
        suffix += 1
        username = f"{candidate[:88]}-{suffix}"
    return username


async def _create_user(
    db: AsyncSession,
    *,
    username: str,
    full_name: str,
    email: str,
    password: str,
    role: str = "viewer",
) -> User:
    existing = await db.scalar(
        select(User.id).where(
            or_(
                func.lower(User.email) == email.lower(),
                func.lower(User.username) == username.lower(),
            )
        )
    )
    if existing:
        raise HTTPException(
            status_code=409, detail="Email or username is already registered"
        )

    user = User(
        username=username,
        full_name=full_name.strip(),
        email=email.lower(),
        password_hash=hash_password(password),
        role=role,
        is_active=True,
    )
    db.add(user)
    try:
        await db.commit()
        await db.refresh(user)
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=409, detail="Email or username is already registered"
        ) from exc
    return user


@router.post("/login", response_model=Token)
@limiter.limit("5/minute")
async def login(
    request: Request,
    response: Response,
    form_data: OAuth2PasswordRequestForm = OAUTH_FORM_DEPENDENCY,
    db: AsyncSession = DB_DEPENDENCY,
):
    identifier = form_data.username.strip()
    result = await db.execute(
        select(User).where(
            or_(
                func.lower(User.username) == identifier.lower(),
                func.lower(User.email) == identifier.lower(),
            )
        )
    )
    user = result.scalar_one_or_none()
    if user is None or not verify_password(form_data.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email/username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Account is disabled"
        )

    user.last_login = datetime.now(UTC)
    access_token = _token_for(user)
    prior_refresh = request.cookies.get(REFRESH_COOKIE)
    if prior_refresh:
        await revoke_refresh_token(prior_refresh, db, user_id=user.id)
    refresh_token = create_refresh_token({"sub": str(user.id)})
    await create_refresh_token_record(user.id, refresh_token, request, db)
    _set_auth_cookies(response, refresh_token)
    return Token(access_token=access_token)


@router.post(
    "/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED
)
@limiter.limit("3/hour")
async def register(
    request: Request,
    user_data: PublicUserCreate,
    db: AsyncSession = DB_DEPENDENCY,
):
    email = str(user_data.email).lower()
    username = await _ensure_unique_username(db, _new_username(email))
    return await _create_user(
        db,
        username=username,
        full_name=user_data.full_name,
        email=email,
        password=user_data.password,
    )


@router.post("/refresh", response_model=Token)
@limiter.limit("10/minute")
async def refresh(
    request: Request,
    response: Response,
    csrf_token: str | None = Header(None, alias="X-CSRF-Token"),
    db: AsyncSession = DB_DEPENDENCY,
):
    _validate_csrf(request, csrf_token)
    refresh_token = request.cookies.get(REFRESH_COOKIE)
    if not refresh_token:
        expired = JSONResponse({"detail": "Session expired"}, status_code=401)
        _clear_auth_cookies(expired)
        return expired
    user = await consume_refresh_token(refresh_token, db)
    if user is None:
        expired = JSONResponse(
            {"detail": "Invalid or expired refresh token"}, status_code=401
        )
        _clear_auth_cookies(expired)
        return expired

    access_token = _token_for(user)
    user_id = user.id
    new_refresh_token = create_refresh_token({"sub": str(user.id)})
    await create_refresh_token_record(user_id, new_refresh_token, request, db)
    _set_auth_cookies(response, new_refresh_token)
    return Token(access_token=access_token)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(
    request: Request,
    response: Response,
    csrf_token: str | None = Header(None, alias="X-CSRF-Token"),
    current_user: User = ACTIVE_USER_DEPENDENCY,
    db: AsyncSession = DB_DEPENDENCY,
):
    _validate_csrf(request, csrf_token)
    refresh_token = request.cookies.get(REFRESH_COOKIE)
    if refresh_token:
        await revoke_refresh_token(refresh_token, db, user_id=current_user.id)
    _clear_auth_cookies(response)
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@router.get("/me", response_model=UserResponse)
async def read_current_user(current_user: User = ACTIVE_USER_DEPENDENCY):
    return current_user


@router.patch("/me", response_model=UserResponse)
async def update_current_user(
    user_data: ProfileUpdate,
    current_user: User = ACTIVE_USER_DEPENDENCY,
    db: AsyncSession = DB_DEPENDENCY,
):
    email = str(user_data.email).lower()
    duplicate = await db.scalar(
        select(User.id).where(
            func.lower(User.email) == email, User.id != current_user.id
        )
    )
    if duplicate:
        raise HTTPException(status_code=409, detail="Email is already in use")
    current_user.full_name = user_data.full_name.strip()
    current_user.email = email
    try:
        await db.commit()
        await db.refresh(current_user)
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(status_code=409, detail="Email is already in use") from exc
    return current_user


@router.post("/change-password", status_code=status.HTTP_204_NO_CONTENT)
@limiter.limit("5/hour")
async def change_password(
    request: Request,
    response: Response,
    password_data: PasswordChange,
    current_user: User = ACTIVE_USER_DEPENDENCY,
    db: AsyncSession = DB_DEPENDENCY,
):
    if not verify_password(password_data.current_password, current_user.password_hash):
        raise HTTPException(status_code=400, detail="Current password is incorrect")
    if verify_password(password_data.new_password, current_user.password_hash):
        raise HTTPException(status_code=400, detail="New password must be different")
    current_user.password_hash = hash_password(password_data.new_password)
    await db.commit()
    await db.refresh(current_user)
    from backend.api.deps import revoke_all_user_tokens

    await revoke_all_user_tokens(current_user.id, db)
    _clear_auth_cookies(response)
    response.status_code = status.HTTP_204_NO_CONTENT
    return response
