from fastapi import APIRouter
from pydantic import BaseModel, Field

router = APIRouter(prefix="/auth", tags=["auth"])


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, examples=["analyst"])
    password: str = Field(..., min_length=1, examples=["changeme"])


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    username: str
    role: str
    is_stub: bool = True


@router.post("/login", response_model=LoginResponse)
def login_stub(payload: LoginRequest) -> LoginResponse:
    """Stub login endpoint for early team integration.

    Replaced in the auth phase with real password verification,
    PostgreSQL user lookup, and signed JWT + RBAC enforcement.
    """
    role = "admin" if payload.username.lower() == "admin" else "analyst"
    return LoginResponse(
        access_token="stub-jwt-token",
        username=payload.username,
        role=role,
        is_stub=True,
    )
