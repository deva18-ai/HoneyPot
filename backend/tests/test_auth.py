from datetime import timedelta

import pytest
from sqlalchemy import select

from backend.core.security import create_access_token, verify_password
from backend.models import User


class TestAuthentication:
    @pytest.mark.asyncio
    async def test_login_accepts_email_and_does_not_return_refresh_token(
        self, client, admin_user
    ):
        response = await client.post(
            "/api/v1/auth/login",
            data={"username": "admin@test.com", "password": "admin123"},
        )
        assert response.status_code == 200
        assert response.json()["access_token"]
        assert "refresh_token" not in response.json()
        cookie = response.cookies.get("honeytrap_refresh")
        assert cookie
        assert response.cookies.get("honeytrap_csrf")
        cookies = response.headers.get_list("set-cookie")
        assert any(
            "honeytrap_refresh=" in item
            and "httponly" in item.lower()
            and "path=/api/v1/auth" in item.lower()
            for item in cookies
        )
        assert any(
            "honeytrap_csrf=" in item and "path=/" in item.lower() for item in cookies
        )

    @pytest.mark.asyncio
    async def test_invalid_credentials_rejected(self, client):
        response = await client.post(
            "/api/v1/auth/login", data={"username": "admin", "password": "wrong"}
        )
        assert response.status_code == 401

    @pytest.mark.asyncio
    async def test_disabled_user_cannot_login_or_use_access_token(
        self, client, db_session
    ):
        from backend.core.security import hash_password

        user = User(
            username="disabled",
            full_name="Disabled User",
            email="disabled@example.test",
            password_hash=hash_password("ValidPass1234"),
            role="viewer",
            is_active=False,
        )
        db_session.add(user)
        await db_session.commit()
        login = await client.post(
            "/api/v1/auth/login",
            data={"username": "disabled", "password": "ValidPass1234"},
        )
        assert login.status_code == 403
        access = create_access_token({"sub": str(user.id)})
        me = await client.get(
            "/api/v1/auth/me", headers={"Authorization": f"Bearer {access}"}
        )
        assert me.status_code == 401

    @pytest.mark.asyncio
    async def test_public_registration_validates_and_hashes_password(
        self, client, db_session
    ):
        response = await client.post(
            "/api/v1/auth/register",
            json={
                "full_name": "New Viewer",
                "email": "NewViewer@example.com",
                "password": "SyntheticPass1234",
                "terms_accepted": True,
            },
        )
        assert response.status_code == 201, response.text
        assert response.json()["role"] == "viewer"
        assert "password_hash" not in response.json()
        user = (
            await db_session.execute(
                select(User).where(User.email == "newviewer@example.com")
            )
        ).scalar_one()
        assert user.password_hash.startswith("$argon2")
        assert verify_password("SyntheticPass1234", user.password_hash)

    @pytest.mark.asyncio
    async def test_duplicate_email_and_weak_password_rejected(self, client):
        payload = {
            "full_name": "New User",
            "email": "same@example.com",
            "password": "SyntheticPass1234",
            "terms_accepted": True,
        }
        first = await client.post("/api/v1/auth/register", json=payload)
        assert first.status_code == 201, first.text
        assert (
            await client.post("/api/v1/auth/register", json=payload)
        ).status_code == 409
        payload["email"] = "weak@example.com"
        payload["password"] = "short123"
        assert (
            await client.post("/api/v1/auth/register", json=payload)
        ).status_code == 422

    @pytest.mark.asyncio
    async def test_registration_requires_terms_and_valid_email(self, client):
        response = await client.post(
            "/api/v1/auth/register",
            json={
                "full_name": "New User",
                "email": "not-an-email",
                "password": "SyntheticPass1234",
                "terms_accepted": False,
            },
        )
        assert response.status_code == 422

    @pytest.mark.asyncio
    async def test_refresh_rotates_cookie_and_rejects_reuse(self, client, admin_user):
        login = await client.post(
            "/api/v1/auth/login", data={"username": "admin", "password": "admin123"}
        )
        old_refresh = login.cookies.get("honeytrap_refresh")
        csrf = login.cookies.get("honeytrap_csrf")
        refresh = await client.post(
            "/api/v1/auth/refresh", headers={"X-CSRF-Token": csrf}
        )
        assert refresh.status_code == 200
        assert refresh.json()["access_token"]
        new_refresh = refresh.cookies.get("honeytrap_refresh")
        assert new_refresh and new_refresh != old_refresh
        replay = await client.post(
            "/api/v1/auth/refresh",
            headers={"X-CSRF-Token": csrf},
            cookies={"honeytrap_refresh": old_refresh, "honeytrap_csrf": csrf},
        )
        assert replay.status_code == 401

    @pytest.mark.asyncio
    async def test_refresh_rejects_missing_csrf(self, client, admin_user):
        await client.post(
            "/api/v1/auth/login", data={"username": "admin", "password": "admin123"}
        )
        response = await client.post("/api/v1/auth/refresh")
        assert response.status_code == 403

    @pytest.mark.asyncio
    async def test_logout_revokes_refresh_and_clears_cookies(self, client, admin_user):
        login = await client.post(
            "/api/v1/auth/login", data={"username": "admin", "password": "admin123"}
        )
        access = login.json()["access_token"]
        csrf = login.cookies.get("honeytrap_csrf")
        response = await client.post(
            "/api/v1/auth/logout",
            headers={"Authorization": f"Bearer {access}", "X-CSRF-Token": csrf},
        )
        assert response.status_code == 204
        assert "honeytrap_refresh" not in client.cookies
        assert (
            await client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": csrf})
        ).status_code == 403

    @pytest.mark.asyncio
    async def test_current_user_and_expired_access_token(self, client, admin_user):
        login = await client.post(
            "/api/v1/auth/login", data={"username": "admin", "password": "admin123"}
        )
        me = await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {login.json()['access_token']}"},
        )
        assert me.status_code == 200
        assert me.json()["email"] == "admin@test.com"
        expired = create_access_token(
            {"sub": str(admin_user.id)}, expires_delta=timedelta(seconds=-1)
        )
        assert (
            await client.get(
                "/api/v1/auth/me", headers={"Authorization": f"Bearer {expired}"}
            )
        ).status_code == 401

    @pytest.mark.asyncio
    async def test_password_change_revokes_refresh_sessions(self, client, admin_user):
        login = await client.post(
            "/api/v1/auth/login", data={"username": "admin", "password": "admin123"}
        )
        old_refresh = login.cookies.get("honeytrap_refresh")
        csrf = login.cookies.get("honeytrap_csrf")
        response = await client.post(
            "/api/v1/auth/change-password",
            json={
                "current_password": "admin123",
                "new_password": "NewSyntheticPass123",
            },
            headers={"Authorization": f"Bearer {login.json()['access_token']}"},
        )
        assert response.status_code == 204
        assert "honeytrap_refresh" not in client.cookies
        replay = await client.post(
            "/api/v1/auth/refresh",
            headers={"X-CSRF-Token": csrf},
            cookies={"honeytrap_refresh": old_refresh, "honeytrap_csrf": csrf},
        )
        assert replay.status_code == 401
        relogin = await client.post(
            "/api/v1/auth/login",
            data={"username": "admin", "password": "NewSyntheticPass123"},
        )
        assert relogin.status_code == 200

    @pytest.mark.asyncio
    async def test_admin_user_management_and_last_admin_guard(
        self, client, admin_user, auth_headers
    ):
        created = await client.post(
            "/api/v1/users",
            headers=auth_headers,
            json={
                "username": "extra-admin",
                "full_name": "Extra Admin",
                "email": "extra@example.com",
                "password": "SyntheticAdmin1234",
                "role": "admin",
            },
        )
        assert created.status_code == 201
        listed = await client.get("/api/v1/users?search=extra", headers=auth_headers)
        assert listed.status_code == 200 and listed.json()["total"] == 1
        disabled = await client.patch(
            f"/api/v1/users/{admin_user.id}",
            headers=auth_headers,
            json={"is_active": False},
        )
        assert disabled.status_code == 409

    @pytest.mark.asyncio
    async def test_viewer_is_read_only_and_cannot_manage_users_or_services(
        self, client, db_session
    ):
        from backend.core.security import hash_password

        viewer = User(
            username="readonly",
            full_name="Read Only",
            email="viewer@example.com",
            password_hash=hash_password("ViewerPassword123"),
            role="viewer",
            is_active=True,
        )
        db_session.add(viewer)
        await db_session.commit()
        login = await client.post(
            "/api/v1/auth/login",
            data={"username": "readonly", "password": "ViewerPassword123"},
        )
        headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
        assert (await client.get("/api/v1/alerts", headers=headers)).status_code == 200
        assert (await client.get("/api/v1/users", headers=headers)).status_code == 403
        assert (
            await client.post("/api/v1/services/ssh/stop", headers=headers)
        ).status_code == 403

    @pytest.mark.asyncio
    async def test_login_rate_limit(self, client):
        for _ in range(6):
            response = await client.post(
                "/api/v1/auth/login", data={"username": "admin", "password": "wrong"}
            )
        assert response.status_code == 429
