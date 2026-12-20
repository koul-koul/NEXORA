from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

UserRole = Literal["admin", "analyst"]


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64, examples=["analyst1"])
    email: str = Field(..., min_length=5, max_length=255, examples=["analyst1@nexora.local"])
    password: str = Field(..., min_length=8, max_length=128, examples=["StrongPass123!"])
    role: UserRole = "analyst"


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, examples=["admin"])
    password: str = Field(..., min_length=1, examples=["StrongPass123!"])


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    username: str
    email: str
    role: UserRole
    is_active: bool
    created_at: datetime


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    username: str
    role: UserRole
