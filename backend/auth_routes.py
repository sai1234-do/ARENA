from __future__ import annotations

import re
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field, field_validator

from auth_service import authenticate, create_account, get_user, initialize_auth_store, verify_token

router = APIRouter(prefix="/arena/auth", tags=["ARENA account authentication"])
initialize_auth_store()


class RegisterRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    full_name: str = Field(min_length=2, max_length=80)
    email: str = Field(min_length=5, max_length=254)
    workspace_name: str = Field(default="My workspace", min_length=2, max_length=80)
    password: str = Field(min_length=12, max_length=128)
    invite_token: str | None = Field(default=None, min_length=20, max_length=200)

    @field_validator("email")
    @classmethod
    def valid_email(cls, value: str) -> str:
        value = value.lower()
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value):
            raise ValueError("Enter a valid email address.")
        return value

    @field_validator("password")
    @classmethod
    def strong_password(cls, value: str) -> str:
        if not any(c.islower() for c in value) or not any(c.isupper() for c in value) or not any(c.isdigit() for c in value):
            raise ValueError("Use at least one uppercase letter, one lowercase letter, and one number.")
        return value


class LoginRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=1, max_length=128)


class AuthResponse(BaseModel):
    token: str
    token_type: str = "bearer"
    expires_in: int = 28800
    user: dict


def current_user(authorization: Annotated[str | None, Header()] = None) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Sign in to continue.")
    claims = verify_token(authorization[7:].strip())
    if not claims:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Your session is invalid or expired. Please sign in again.")
    user = get_user(claims["sub"])
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Account not found. Please sign in again.")
    return user


@router.post("/register", response_model=AuthResponse, status_code=status.HTTP_201_CREATED)
def register(body: RegisterRequest):
    try:
        result = create_account(body.full_name, body.email, body.workspace_name, body.password, body.invite_token)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return result


@router.post("/login", response_model=AuthResponse)
def login(body: LoginRequest):
    result = authenticate(body.email, body.password)
    if not result:
        raise HTTPException(status_code=401, detail="Email or password is incorrect.")
    return result


@router.get("/me")
def me(user: dict = Depends(current_user)):
    return {"user": user}
