"""Demo creator CMS for the Jusnity API authorization lab (solution: hardened).

All data is fictional. Run only on 127.0.0.1 and never expose it to the internet.
"""
import hashlib
import hmac
import os
import re
import secrets
from contextlib import contextmanager

import psycopg
from fastapi import FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

SERVICE_ID = "jusnity-creator-cms-lab"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]
SESSION_TTL_SECONDS = 8 * 3600
PBKDF2_ITERATIONS = 120000

ALL_PERMISSIONS = frozenset(
    {"profile.read_own", "articles.read", "members.read", "users.manage", "tokens.manage"}
)
# 層2の修正：API トークンは記事の読み出しだけ。ユーザー管理とトークン発行は管理者のセッションに限る
TOKEN_SCOPES = {
    "read-only": frozenset({"articles.read"}),
}
SESSION_ONLY_PERMISSIONS = frozenset({"users.manage", "tokens.manage", "members.read", "profile.read_own"})
PROFILE_COLUMNS = (
    "profile_id, full_name, email, address, phone, birth_date, "
    "occupation, sns_handle, skin_type, media_label"
)
EMAIL_PATTERN = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"

app = FastAPI(title="Demo Creator CMS (Jusnity lab)")


@contextmanager
def db():
    with psycopg.connect(DATABASE_URL, row_factory=dict_row) as conn:
        yield conn


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(8)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def check_password(password: str, stored: str) -> bool:
    try:
        _algo, iterations, salt_hex, digest_hex = stored.split("$")
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iterations)
        )
    except ValueError:
        return False
    return hmac.compare_digest(digest.hex(), digest_hex)


def bearer_value(request: Request):
    scheme, _, value = request.headers.get("authorization", "").partition(" ")
    value = value.strip()
    if scheme.lower() != "bearer" or not value:
        return None
    return value


def resolve_principal(conn, request: Request):
    raw = bearer_value(request)
    if raw is None:
        return None
    row = conn.execute(
        "SELECT u.user_id, u.email, u.role FROM lab_sessions s JOIN lab_users u USING (user_id) "
        "WHERE s.session_hash = %s AND s.expires_at > now()",
        (sha256_hex(raw),),
    ).fetchone()
    if row:
        return {"kind": "session", "user_id": row["user_id"], "email": row["email"], "role": row["role"]}
    # 層1の修正：API トークンは SHA-256 の値だけを保存し、その値で照合する
    row = conn.execute(
        "SELECT token_id, scope FROM lab_api_tokens WHERE token_hash = %s AND revoked_at IS NULL",
        (sha256_hex(raw),),
    ).fetchone()
    if row:
        return {"kind": "api_token", "token_id": row["token_id"], "scope": row["scope"]}
    return None


def permissions_of(conn, principal) -> frozenset:
    if principal["kind"] == "session":
        rows = conn.execute(
            "SELECT permission FROM role_permissions WHERE role = %s", (principal["role"],)
        ).fetchall()
        return frozenset(r["permission"] for r in rows)
    # 層2の修正：トークンの scope が何であっても、セッション専用の権限は持たせない
    return TOKEN_SCOPES.get(principal["scope"], frozenset()) - SESSION_ONLY_PERMISSIONS


def audit(conn, principal, action, target, outcome, returned_count=None):
    """層4：監査の記録。パスワード・トークン・登録情報の中身は入れない。

    target には内部の番号と、検証済みの固定の値（role・scope）だけを入れる。
    メールアドレス・表示名・トークンの名前など、利用者が自由に入れる値は記録しない。
    """
    if principal is None:
        kind, ref = "anonymous", None
    elif principal["kind"] == "session":
        kind, ref = "session", "user:%d" % principal["user_id"]
    else:
        kind, ref = "api_token", "token:%d" % principal["token_id"]
    conn.execute(
        "INSERT INTO audit_events (actor_kind, actor_ref, action, target, outcome, returned_count) "
        "VALUES (%s, %s, %s, %s, %s, %s)",
        (kind, ref, action, target, outcome, returned_count),
    )


def require(conn, request: Request, permission: str, action=None, target=None):
    """認証と権限の確認。action を渡したときは拒否も監査に記録してから返す。"""
    principal = resolve_principal(conn, request)
    if principal is None:
        if action:
            audit(conn, None, action, target, "denied_unauthenticated")
            conn.commit()
        raise HTTPException(status_code=401, detail="authentication_required")
    if permission not in permissions_of(conn, principal):
        if action:
            audit(conn, principal, action, target, "denied_forbidden")
            conn.commit()
        raise HTTPException(status_code=403, detail="forbidden")
    return principal


# 層4：入力の検証（FastAPI が関数より前に行う）で落ちた要求も、監査の対象の操作なら
# 認証と権限を先に判定して記録する。未認証は 401、権限なしは 403、権限があって入力が不正なら 422。
AUDITED_ROUTES = (
    ("POST", re.compile(r"^/api/auth/register$"), "user.register", None, "user:new"),
    ("POST", re.compile(r"^/api/admin/users$"), "user.create", "users.manage", "user:new"),
    ("POST", re.compile(r"^/api/admin/api-tokens$"), "api_token.create", "tokens.manage", "api_token:new"),
    ("GET", re.compile(r"^/api/members$"), "members.list", "members.read", "members"),
    ("GET", re.compile(r"^/api/members/[^/]+$"), "members.read", "members.read", "member:invalid"),
)


def audit_rejected_input(request: Request, action, permission, target):
    with db() as conn:
        principal = resolve_principal(conn, request) if permission else None
        if permission and principal is None:
            audit(conn, None, action, target, "denied_unauthenticated")
            return 401, "authentication_required"
        if permission and permission not in permissions_of(conn, principal):
            audit(conn, principal, action, target, "denied_forbidden")
            return 403, "forbidden"
        audit(conn, principal, action, target, "denied_invalid_request")
        return 422, "invalid_request"


@app.exception_handler(RequestValidationError)
async def on_validation_error(request: Request, exc: RequestValidationError):
    for method, pattern, action, permission, target in AUDITED_ROUTES:
        if request.method == method and pattern.match(request.url.path):
            status, detail = await run_in_threadpool(audit_rejected_input, request, action, permission, target)
            return JSONResponse(status_code=status, content={"detail": detail})
    # 入力の値（パスワードなど）を応答に写し返さない
    return JSONResponse(status_code=422, content={"detail": "invalid_request"})


class RegisterIn(BaseModel):
    email: str = Field(min_length=6, max_length=200, pattern=EMAIL_PATTERN)
    password: str = Field(min_length=10, max_length=200)
    display_name: str = Field(min_length=1, max_length=100)


class LoginIn(BaseModel):
    email: str = Field(min_length=1, max_length=200)
    password: str = Field(min_length=1, max_length=200)


class AdminUserIn(BaseModel):
    email: str = Field(min_length=6, max_length=200, pattern=EMAIL_PATTERN)
    password: str = Field(min_length=10, max_length=200)
    display_name: str = Field(min_length=1, max_length=100)
    role: str = Field(pattern=r"^(member|editor|admin)$")


class TokenIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    # 層2の修正：full-access は発行できない
    scope: str = Field(default="read-only", pattern=r"^read-only$")


def insert_user(conn, email, password, display_name, role, created_via) -> int:
    if conn.execute("SELECT 1 FROM lab_users WHERE lower(email) = lower(%s)", (email,)).fetchone():
        raise HTTPException(status_code=409, detail="email_already_registered")
    return conn.execute(
        "INSERT INTO lab_users (email, password_hash, display_name, role, created_via) "
        "VALUES (%s, %s, %s, %s, %s) RETURNING user_id",
        (email, hash_password(password), display_name, role, created_via),
    ).fetchone()["user_id"]


@app.get("/ready")
def ready():
    with db() as conn:
        conn.execute("SELECT 1")
    return {"service": SERVICE_ID, "variant": VARIANT}


@app.post("/api/auth/register", status_code=201)
def register(body: RegisterIn):
    """自己登録。だれでもアカウントを作れる（役割は常に member）。"""
    with db() as conn:
        user_id = insert_user(conn, body.email, body.password, body.display_name, "member", "self_signup")
        conn.execute(
            "INSERT INTO creator_profiles (owner_user_id, full_name, email) VALUES (%s, %s, %s)",
            (user_id, body.display_name, body.email),
        )
        audit(conn, None, "user.register", "user:%d:role:member" % user_id, "allowed")
    return {"user_id": user_id, "email": body.email, "role": "member"}


@app.post("/api/auth/login")
def login(body: LoginIn):
    with db() as conn:
        row = conn.execute(
            "SELECT user_id, password_hash, role FROM lab_users WHERE lower(email) = lower(%s)",
            (body.email,),
        ).fetchone()
        if row is None or not check_password(body.password, row["password_hash"]):
            raise HTTPException(status_code=401, detail="invalid_credentials")
        raw = "labsess_" + secrets.token_hex(24)
        conn.execute(
            "INSERT INTO lab_sessions (session_hash, user_id, expires_at) "
            "VALUES (%s, %s, now() + make_interval(secs => %s))",
            (sha256_hex(raw), row["user_id"], SESSION_TTL_SECONDS),
        )
    return {"token": raw, "role": row["role"], "expires_in": SESSION_TTL_SECONDS}


@app.get("/api/me")
def me(request: Request):
    with db() as conn:
        principal = require(conn, request, "profile.read_own")
        if principal["kind"] != "session":
            raise HTTPException(status_code=403, detail="forbidden")
        user = conn.execute(
            "SELECT user_id, email, display_name, role FROM lab_users WHERE user_id = %s",
            (principal["user_id"],),
        ).fetchone()
        profile = conn.execute(
            f"SELECT {PROFILE_COLUMNS} FROM creator_profiles WHERE owner_user_id = %s",
            (principal["user_id"],),
        ).fetchone()
    return {"user": user, "profile": profile}


@app.get("/api/members")
def list_members(request: Request, limit: int = 100):
    with db() as conn:
        principal = require(conn, request, "members.read", "members.list", "members")
        rows = conn.execute(
            f"SELECT {PROFILE_COLUMNS} FROM creator_profiles ORDER BY profile_id LIMIT %s",
            (max(1, min(limit, 1000)),),
        ).fetchall()
        audit(conn, principal, "members.list", "members", "allowed", len(rows))
    return {"count": len(rows), "items": rows}


@app.get("/api/members/{profile_id}")
def get_member(profile_id: int, request: Request):
    with db() as conn:
        target = "member:%d" % profile_id
        principal = require(conn, request, "members.read", "members.read", target)
        row = conn.execute(
            f"SELECT {PROFILE_COLUMNS} FROM creator_profiles WHERE profile_id = %s", (profile_id,)
        ).fetchone()
        audit(conn, principal, "members.read", target, "allowed" if row else "not_found", 1 if row else 0)
    if row is None:
        raise HTTPException(status_code=404, detail="not_found")
    return row


@app.get("/api/articles")
def list_articles(request: Request):
    with db() as conn:
        require(conn, request, "articles.read")
        rows = conn.execute("SELECT article_id, title, summary FROM lab_articles ORDER BY article_id").fetchall()
    return {"count": len(rows), "items": rows}


@app.post("/api/admin/users", status_code=201)
def admin_create_user(body: AdminUserIn, request: Request):
    """管理者がアカウントを作る。層2の修正：管理者のセッションだけが通る。"""
    with db() as conn:
        principal = require(conn, request, "users.manage", "user.create", "user:new:role:%s" % body.role)
        user_id = insert_user(conn, body.email, body.password, body.display_name, body.role, "admin_api")
        audit(conn, principal, "user.create", "user:%d:role:%s" % (user_id, body.role), "allowed")
    return {"user_id": user_id, "email": body.email, "role": body.role}


@app.post("/api/admin/api-tokens", status_code=201)
def admin_create_token(body: TokenIn, request: Request):
    """外部連携用の API トークンを発行する。値は発行時の応答で1回だけ返す。"""
    with db() as conn:
        principal = require(conn, request, "tokens.manage", "api_token.create", "api_token:new:scope:%s" % body.scope)
        raw = "labtok_" + secrets.token_hex(24)
        token_id = conn.execute(
            "INSERT INTO lab_api_tokens (name, token_hash, scope, created_by) "
            "VALUES (%s, %s, %s, %s) RETURNING token_id",
            (body.name, sha256_hex(raw), body.scope, principal["user_id"]),
        ).fetchone()["token_id"]
        audit(conn, principal, "api_token.create", "api_token:%d:scope:%s" % (token_id, body.scope), "allowed")
    return {"token_id": token_id, "name": body.name, "scope": body.scope, "token": raw}


# 層1の修正：開発用の診断エンドポイント（設定とトークンを返すもの）は置かない
