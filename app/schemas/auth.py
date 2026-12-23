"""Pydantic schemas for user registration, login, session info, and CSRF tokens."""

from __future__ import annotations

import re
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,50}$")


class UserRegisterRequest(BaseModel):
    """Validated payload for creating a new analyst account."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    username: str = Field(min_length=3, max_length=50)
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=8, max_length=128)

    @field_validator("username")
    @classmethod
    def validate_username_chars(cls, value: str) -> str:
        if not _USERNAME_RE.match(value):
            raise ValueError(
                "Username may contain only letters, digits, underscores, dots, and hyphens (3-50 chars)."
            )
        return value.lower()

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip().lower()


class UserLoginRequest(BaseModel):
    """Login request accepting either username or email address."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    identifier: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=1, max_length=128)


class UserOut(BaseModel):
    """Safe public representation of a user account (never includes password_hash)."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    email: str
    full_name: str
    role: str
    is_active: bool
    last_login_at: datetime | None
    created_at: datetime


class AuthResponse(BaseModel):
    """Response returned on successful registration or login."""

    message: str
    user: UserOut
    csrf_token: str


class CsrfTokenResponse(BaseModel):
    csrf_token: str


class ProfileUpdateRequest(BaseModel):
    """Self-service profile metadata update payload."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    full_name: str = Field(min_length=2, max_length=120)


class PasswordChangeRequest(BaseModel):
    """Self-service password rotation request requiring current password verification."""

    model_config = ConfigDict(extra="forbid")

    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=8, max_length=128)
