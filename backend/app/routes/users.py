"""User management and profile routes for SENTINEL X."""

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from app.core.auth import get_current_user
from app.core.permissions import UserRole, require_roles
from app.core.security import record_audit_log
from app.firebase import get_firestore_client

router = APIRouter(prefix="/users", tags=["Users & Identity"])


class UserProfileResponse(BaseModel):
    uid: str
    email: str
    display_name: str
    role: str
    status: str
    mfa_enabled: bool = False
    created_at: str
    last_login: str | None = None
    updated_at: str | None = None


class UserProfileUpdateRequest(BaseModel):
    display_name: str | None = Field(None, min_length=2, max_length=50)
    phone_number: str | None = Field(None, max_length=20)


class UserRoleUpdateRequest(BaseModel):
    role: UserRole = Field(..., description="Target role: Admin, Security Analyst, or User")


@router.get("/me", response_model=UserProfileResponse)
async def get_my_profile(current_user: dict = Depends(get_current_user)):  # noqa: B008
    """Retrieve the authenticated user's profile information."""
    return current_user


@router.patch("/me", response_model=UserProfileResponse)
async def update_my_profile(
    body: UserProfileUpdateRequest,
    current_user: dict = Depends(get_current_user),  # noqa: B008
):
    """Update permitted personal profile fields for the authenticated user."""
    db = get_firestore_client()
    uid = current_user["uid"]
    users_ref = db.collection("users")

    updates = {}
    if body.display_name is not None:
        updates["display_name"] = body.display_name.strip()
    if body.phone_number is not None:
        updates["phone_number"] = body.phone_number.strip()

    if not updates:
        return current_user

    updates["updated_at"] = datetime.now(UTC).isoformat()
    users_ref.document(uid).update(updates)

    updated_doc = users_ref.document(uid).get().to_dict()
    return updated_doc


@router.get("", response_model=list[UserProfileResponse])
async def list_all_users(
    current_user: dict = Depends(require_roles(UserRole.ADMIN)),  # noqa: B008
):
    """Admin only: List all registered user profiles."""
    db = get_firestore_client()
    users_ref = db.collection("users")
    user_list = []
    for doc in users_ref.stream():
        user_list.append(doc.to_dict())
    return user_list


@router.patch("/{user_id}/role", response_model=UserProfileResponse)
async def update_user_role(
    user_id: str,
    body: UserRoleUpdateRequest,
    current_user: dict = Depends(require_roles(UserRole.ADMIN)),  # noqa: B008
):
    """Admin only: Assign a new role to a user. Prevents self-demotion to avoid lockout."""
    if user_id == current_user["uid"] and body.role != UserRole.ADMIN:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Administrators cannot demote their own account to prevent system lockout",
        )

    db = get_firestore_client()
    target_ref = db.collection("users").document(user_id)
    target_doc = target_ref.get()

    if not target_doc.exists:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    target_ref.update({
        "role": body.role.value,
        "updated_at": datetime.now(UTC).isoformat(),
    })

    await record_audit_log(
        action="USER_ROLE_CHANGED",
        user_id=current_user["uid"],
        severity="High",
        details={"target_user_id": user_id, "new_role": body.role.value},
    )

    return target_ref.get().to_dict()
