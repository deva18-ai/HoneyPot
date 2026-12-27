from fastapi import APIRouter, HTTPException, Query
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from backend.api.deps import ADMIN_USER_DEPENDENCY, DB_DEPENDENCY
from backend.core.security import hash_password
from backend.models import User
from backend.schemas import PaginatedResponse, UserCreate, UserResponse, UserUpdate

router = APIRouter(prefix="/users", tags=["user management"])


@router.get("", response_model=PaginatedResponse)
async def list_users(
    search: str | None = Query(None, max_length=200),
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    _: User = ADMIN_USER_DEPENDENCY,
    db: AsyncSession = DB_DEPENDENCY,
):
    query = select(User)
    if search:
        pattern = f"%{search.strip()}%"
        query = query.where(
            User.username.ilike(pattern)
            | User.full_name.ilike(pattern)
            | User.email.ilike(pattern)
        )
    total = await db.scalar(select(func.count()).select_from(query.subquery())) or 0
    users = (
        (
            await db.execute(
                query.order_by(User.created_at.desc())
                .offset((page - 1) * page_size)
                .limit(page_size)
            )
        )
        .scalars()
        .all()
    )
    return PaginatedResponse(
        items=[UserResponse.model_validate(user) for user in users],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=(total + page_size - 1) // page_size,
    )


@router.post("", response_model=UserResponse, status_code=201)
async def create_user(
    user_data: UserCreate,
    _: User = ADMIN_USER_DEPENDENCY,
    db: AsyncSession = DB_DEPENDENCY,
):
    username = user_data.username.strip().lower()
    email = str(user_data.email).lower() if user_data.email else None
    conditions = [func.lower(User.username) == username]
    if email:
        conditions.append(func.lower(User.email) == email)
    duplicate = await db.scalar(select(User.id).where(or_(*conditions)))
    if duplicate:
        raise HTTPException(
            status_code=409, detail="Email or username is already registered"
        )
    user = User(
        username=username,
        full_name=user_data.full_name.strip(),
        email=email,
        password_hash=hash_password(user_data.password),
        role=user_data.role.value,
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


@router.patch("/{user_id}", response_model=UserResponse)
async def update_user(
    user_id: int,
    user_data: UserUpdate,
    current_user: User = ADMIN_USER_DEPENDENCY,
    db: AsyncSession = DB_DEPENDENCY,
):
    user = await db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")

    updates = user_data.model_dump(exclude_unset=True)
    if user_id == current_user.id and (
        updates.get("is_active") is False
        or ("role" in updates and updates["role"].value != "admin")
    ):
        raise HTTPException(
            status_code=409, detail="You cannot disable or demote your own account"
        )

    demoting_active_admin = (
        user.role == "admin"
        and user.is_active
        and (
            updates.get("is_active") is False
            or ("role" in updates and updates["role"].value != "admin")
        )
    )
    if demoting_active_admin:
        active_admins = await db.scalar(
            select(func.count())
            .select_from(User)
            .where(User.role == "admin", User.is_active.is_(True))
        )
        if (active_admins or 0) <= 1:
            raise HTTPException(
                status_code=409,
                detail="The only active administrator cannot be disabled or demoted",
            )

    if "email" in updates and updates["email"] is not None:
        updates["email"] = str(updates["email"]).lower()
        duplicate = await db.scalar(
            select(User.id).where(
                func.lower(User.email) == updates["email"], User.id != user.id
            )
        )
        if duplicate:
            raise HTTPException(status_code=409, detail="Email is already in use")
    if "role" in updates:
        updates["role"] = updates["role"].value

    for field, value in updates.items():
        setattr(
            user,
            field,
            value.strip() if isinstance(value, str) and field == "full_name" else value,
        )
    try:
        await db.commit()
        await db.refresh(user)
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=409, detail="Email or username is already in use"
        ) from exc
    return user
