from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from app.core.config import get_settings
from app.core.deps import CurrentUser, client_ip, get_current_user
from app.core.ratelimit import login_limit
from app.core.redis import get_redis
from app.core.security import create_access_token, hash_password, password_policy_error, verify_password
from app.core.utils import utcnow
from app.db.mongo import get_db
from app.services.audit import audit

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginIn(BaseModel):
    username: str
    password: str


class ChangePasswordIn(BaseModel):
    current_password: str
    new_password: str


@router.post("/login")
async def login(body: LoginIn, request: Request):
    await login_limit(request, body.username)
    db = get_db()
    ip = client_ip(request)
    user = await db.users.find_one({"username": body.username})
    if not user or not user.get("active", True) or not verify_password(body.password, user["password_hash"]):
        await audit(db, action="login_failed", category="auth", actor=body.username, ip=ip, status="failure")
        raise HTTPException(401, "Invalid username or password")
    token, jti, exp = create_access_token(str(user["_id"]), user["username"])
    ttl = get_settings().access_token_minutes * 60
    await get_redis().set(f"sess:{jti}", str(user["_id"]), ex=ttl)
    await get_redis().sadd(f"user_sessions:{user['_id']}", jti)
    await db.users.update_one({"_id": user["_id"]}, {"$set": {"last_login": utcnow(), "last_login_ip": ip}})
    await audit(db, action="login", category="auth", actor=user["username"], actor_id=str(user["_id"]), ip=ip)
    perms = set()
    async for r in db.roles.find({"name": {"$in": user.get("roles", [])}}):
        perms.update(r["permissions"])
    return {"access_token": token, "token_type": "bearer", "expires_at": exp.isoformat(),
            "user": {"id": str(user["_id"]), "username": user["username"], "full_name": user.get("full_name"),
                     "roles": user.get("roles", []), "permissions": sorted(perms),
                     "must_change_password": user.get("must_change_password", False)}}


@router.post("/logout")
async def logout(request: Request, user: CurrentUser = Depends(get_current_user)):
    if user.jti:
        await get_redis().delete(f"sess:{user.jti}")
        await get_redis().srem(f"user_sessions:{user.id}", user.jti)
    await audit(get_db(), action="logout", category="auth", actor=user.username, actor_id=user.id,
                ip=client_ip(request))
    return {"ok": True}


@router.get("/me")
async def me(user: CurrentUser = Depends(get_current_user)):
    from bson import ObjectId
    u = await get_db().users.find_one({"_id": ObjectId(user.id)})
    return {"id": user.id, "username": user.username, "full_name": u.get("full_name"), "email": u.get("email"),
            "roles": user.roles, "permissions": sorted(user.permissions),
            "must_change_password": u.get("must_change_password", False)}


@router.post("/change-password")
async def change_password(body: ChangePasswordIn, request: Request, user: CurrentUser = Depends(get_current_user)):
    from bson import ObjectId
    db = get_db()
    u = await db.users.find_one({"_id": ObjectId(user.id)})
    if not verify_password(body.current_password, u["password_hash"]):
        raise HTTPException(400, "Current password is incorrect")
    if err := password_policy_error(body.new_password):
        raise HTTPException(400, err)
    await db.users.update_one({"_id": u["_id"]}, {"$set": {"password_hash": hash_password(body.new_password),
                                                           "must_change_password": False, "updated_at": utcnow()}})
    # revoke all other sessions
    r = get_redis()
    for jti in await r.smembers(f"user_sessions:{user.id}"):
        if jti != user.jti:
            await r.delete(f"sess:{jti}")
            await r.srem(f"user_sessions:{user.id}", jti)
    await audit(db, action="password_changed", category="user", actor=user.username, actor_id=user.id,
                ip=client_ip(request))
    return {"ok": True}
