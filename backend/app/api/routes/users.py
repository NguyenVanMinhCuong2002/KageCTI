from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from app.core.deps import CurrentUser, client_ip, get_current_user, require
from app.core.permissions import PERMISSIONS
from app.core.redis import get_redis
from app.core.security import hash_password, new_api_key, password_policy_error
from app.core.utils import jsonable, oid, utcnow
from app.db.mongo import get_db
from app.services.audit import audit

router = APIRouter(prefix="/api", tags=["users"])


class UserIn(BaseModel):
    username: str = Field(pattern=r"^[a-zA-Z0-9_.-]{3,40}$")
    full_name: str | None = None
    email: str | None = Field(default=None, max_length=200)
    password: str | None = None
    roles: list[str] = ["viewer"]
    active: bool = True


class UserPatch(BaseModel):
    full_name: str | None = None
    email: str | None = Field(default=None, max_length=200)
    password: str | None = None
    roles: list[str] | None = None
    active: bool | None = None


class RoleIn(BaseModel):
    name: str = Field(pattern=r"^[a-z0-9_-]{2,40}$")
    description: str | None = None
    permissions: list[str]


def _public(u: dict) -> dict:
    u = {k: v for k, v in u.items() if k != "password_hash"}
    u["api_keys"] = [{k: v for k, v in key.items() if k != "hash"} for key in u.get("api_keys", [])]
    return jsonable(u)


@router.get("/users")
async def list_users(_: CurrentUser = Depends(require("user:manage"))):
    return [_public(u) async for u in get_db().users.find().sort("username", 1)]


@router.get("/users/directory")
async def directory(_: CurrentUser = Depends(get_current_user)):
    """Minimal list for assignee pickers."""
    return [{"username": u["username"], "full_name": u.get("full_name")}
            async for u in get_db().users.find({"active": True}, {"username": 1, "full_name": 1})]


async def _check_roles(db, roles: list[str]):
    known = {r["name"] async for r in db.roles.find({}, {"name": 1})}
    if bad := set(roles) - known:
        raise HTTPException(400, f"Unknown roles: {sorted(bad)}")


@router.post("/users")
async def create_user(body: UserIn, request: Request, user: CurrentUser = Depends(require("user:manage"))):
    db = get_db()
    await _check_roles(db, body.roles)
    if not body.password or (err := password_policy_error(body.password)):
        raise HTTPException(400, err if body.password else "Password required")
    if await db.users.find_one({"username": body.username}):
        raise HTTPException(409, "Username exists")
    doc = {**body.model_dump(exclude={"password"}), "password_hash": hash_password(body.password),
           "must_change_password": True, "api_keys": [], "created_at": utcnow(), "created_by": user.username}
    res = await db.users.insert_one(doc)
    await audit(db, action="user_created", category="user", actor=user.username, actor_id=user.id,
                target_type="user", target_id=body.username, ip=client_ip(request), details={"roles": body.roles})
    return _public({**doc, "_id": res.inserted_id})


@router.patch("/users/{user_id}")
async def update_user(user_id: str, body: UserPatch, request: Request,
                      user: CurrentUser = Depends(require("user:manage"))):
    db = get_db()
    target = await db.users.find_one({"_id": oid(user_id)})
    if not target:
        raise HTTPException(404, "User not found")
    changes = body.model_dump(exclude_unset=True)
    if "roles" in changes:
        await _check_roles(db, changes["roles"])
        if target["_id"] == oid(user.id) and "admin" in target.get("roles", []) and "admin" not in changes["roles"]:
            raise HTTPException(400, "You cannot remove your own admin role")
    if pw := changes.pop("password", None):
        if err := password_policy_error(pw):
            raise HTTPException(400, err)
        changes["password_hash"] = hash_password(pw)
        changes["must_change_password"] = True
    changes["updated_at"] = utcnow()
    await db.users.update_one({"_id": target["_id"]}, {"$set": changes})
    if changes.get("active") is False or "password_hash" in changes:
        r = get_redis()
        for jti in await r.smembers(f"user_sessions:{user_id}"):
            await r.delete(f"sess:{jti}")
        await r.delete(f"user_sessions:{user_id}")
    await audit(db, action="user_updated", category="user", actor=user.username, actor_id=user.id,
                target_type="user", target_id=target["username"], ip=client_ip(request),
                details={"fields": sorted(k for k in changes if k != "password_hash")})
    return _public(await db.users.find_one({"_id": target["_id"]}))


@router.get("/roles")
async def list_roles(_: CurrentUser = Depends(get_current_user)):
    return {"roles": [jsonable(r) async for r in get_db().roles.find().sort("name", 1)], "permissions": PERMISSIONS}


@router.put("/roles")
async def upsert_role(body: RoleIn, request: Request, user: CurrentUser = Depends(require("user:manage"))):
    db = get_db()
    if bad := [p for p in body.permissions if p != "*" and p not in PERMISSIONS and not p.endswith(":*")]:
        raise HTTPException(400, f"Unknown permissions: {bad}")
    existing = await db.roles.find_one({"name": body.name})
    if existing and existing.get("builtin") and body.name == "admin":
        raise HTTPException(400, "The admin role cannot be modified")
    await db.roles.update_one({"name": body.name}, {"$set": {**body.model_dump(), "updated_at": utcnow()},
                                                    "$setOnInsert": {"builtin": False}}, upsert=True)
    await audit(db, action="role_saved", category="user", actor=user.username, actor_id=user.id, target_type="role",
                target_id=body.name, ip=client_ip(request),
                changes={"permissions": {"from": (existing or {}).get("permissions"), "to": body.permissions}})
    return jsonable(await db.roles.find_one({"name": body.name}))


@router.delete("/roles/{name}")
async def delete_role(name: str, request: Request, user: CurrentUser = Depends(require("user:manage"))):
    db = get_db()
    role = await db.roles.find_one({"name": name})
    if not role:
        raise HTTPException(404, "Role not found")
    if role.get("builtin"):
        raise HTTPException(400, "Built-in roles cannot be deleted")
    if await db.users.count_documents({"roles": name}):
        raise HTTPException(400, "Role is assigned to users")
    await db.roles.delete_one({"name": name})
    await audit(db, action="role_deleted", category="user", actor=user.username, target_type="role", target_id=name,
                ip=client_ip(request))
    return {"ok": True}


# ---- API keys (per user, hashed at rest, shown once) ----
class ApiKeyIn(BaseModel):
    name: str = Field(min_length=2, max_length=60)


@router.post("/me/api-keys")
async def create_api_key(body: ApiKeyIn, request: Request, user: CurrentUser = Depends(require("user:manage"))):
    import uuid
    raw, h = new_api_key()
    key = {"id": uuid.uuid4().hex[:12], "name": body.name, "hash": h, "prefix": raw[:10], "created_at": utcnow(),
           "last_used": None}
    await get_db().users.update_one({"_id": oid(user.id)}, {"$push": {"api_keys": key}})
    await audit(get_db(), action="api_key_created", category="user", actor=user.username, actor_id=user.id,
                target_type="api_key", target_id=key["id"], ip=client_ip(request))
    return {"id": key["id"], "name": body.name, "key": raw}


@router.delete("/me/api-keys/{key_id}")
async def delete_api_key(key_id: str, request: Request, user: CurrentUser = Depends(get_current_user)):
    await get_db().users.update_one({"_id": oid(user.id)}, {"$pull": {"api_keys": {"id": key_id}}})
    await audit(get_db(), action="api_key_revoked", category="user", actor=user.username, actor_id=user.id,
                target_type="api_key", target_id=key_id, ip=client_ip(request))
    return {"ok": True}


@router.get("/me/api-keys")
async def my_api_keys(user: CurrentUser = Depends(get_current_user)):
    u = await get_db().users.find_one({"_id": oid(user.id)}, {"api_keys": 1})
    return [jsonable({k: v for k, v in key.items() if k != "hash"}) for key in (u or {}).get("api_keys", [])]
