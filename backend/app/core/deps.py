from dataclasses import dataclass, field
from datetime import datetime, timezone

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.permissions import has_permission
from app.core.redis import get_redis
from app.core.security import decode_token, hash_api_key
from app.db.mongo import get_db

bearer = HTTPBearer(auto_error=False)


@dataclass
class CurrentUser:
    id: str
    username: str
    roles: list[str]
    permissions: set[str] = field(default_factory=set)
    jti: str | None = None
    via_api_key: bool = False

    def can(self, perm: str) -> bool:
        return has_permission(self.permissions, perm)


async def _permissions_for(db, roles: list[str]) -> set[str]:
    perms: set[str] = set()
    async for r in db.roles.find({"name": {"$in": roles}}):
        perms.update(r.get("permissions", []))
    return perms


async def get_current_user(
    request: Request, creds: HTTPAuthorizationCredentials | None = Depends(bearer)
) -> CurrentUser:
    db = get_db()
    api_key = request.headers.get("x-api-key")
    if api_key:
        user = await db.users.find_one({"api_keys.hash": hash_api_key(api_key), "active": True})
        if not user:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid API key")
        await db.users.update_one(
            {"_id": user["_id"], "api_keys.hash": hash_api_key(api_key)},
            {"$set": {"api_keys.$.last_used": datetime.now(timezone.utc)}},
        )
        cu = CurrentUser(str(user["_id"]), user["username"], user.get("roles", []), via_api_key=True)
        cu.permissions = await _permissions_for(db, cu.roles)
        request.state.user = cu
        return cu

    if not creds:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated")
    try:
        payload = decode_token(creds.credentials)
    except jwt.PyJWTError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or expired token")

    # Server-side session: logout / admin revocation removes the key.
    if not await get_redis().exists(f"sess:{payload['jti']}"):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Session expired or revoked")

    from bson import ObjectId
    user = await db.users.find_one({"_id": ObjectId(payload["sub"]), "active": True})
    if not user:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "User disabled")
    cu = CurrentUser(str(user["_id"]), user["username"], user.get("roles", []), jti=payload["jti"])
    cu.permissions = await _permissions_for(db, cu.roles)
    request.state.user = cu
    return cu


def require(perm: str):
    async def checker(user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
        if not user.can(perm):
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Missing permission: {perm}")
        return user
    return checker


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"
