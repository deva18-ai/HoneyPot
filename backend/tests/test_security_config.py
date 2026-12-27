import pytest
from pydantic import ValidationError

from backend.core.config import Settings
from backend.services.honeypot_manager import HONEYPOT_BIND_HOST


def test_cors_origins_are_explicit_loopback_only():
    settings = Settings(_env_file=None, SECRET_KEY="x" * 32)
    assert settings.CORS_ORIGINS == [
        "http://127.0.0.1:5173",
        "http://localhost:5173",
    ]

    with pytest.raises(ValidationError):
        Settings(_env_file=None, SECRET_KEY="x" * 32, CORS_ORIGINS=["*"])
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            SECRET_KEY="x" * 32,
            CORS_ORIGINS=["https://dashboard.example.test"],
        )


def test_secret_key_requires_minimum_length_in_development_and_production():
    with pytest.raises(ValidationError):
        Settings(_env_file=None, ENVIRONMENT="development", SECRET_KEY="short")
    with pytest.raises(ValidationError):
        Settings(_env_file=None, ENVIRONMENT="production", SECRET_KEY="x" * 31)


def test_honeypot_services_bind_to_loopback():
    assert HONEYPOT_BIND_HOST == "127.0.0.1"
