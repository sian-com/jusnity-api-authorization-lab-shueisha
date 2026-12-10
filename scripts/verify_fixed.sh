#!/usr/bin/env bash
# solution（修正済みの構成）で4つの層の修正を層ごとに別々に確かめる。
# 送り先は 127.0.0.1 のこのラボだけ。1件でも期待と違えば終了コード 1 で止まる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-20420}"
PROJ="${LAB_COMPOSE_PROJECT:-jusnity-lab-b3-02-solution}"
BASE_URL="http://127.0.0.1:${PORT}"
export BASE_URL PROJ

echo "=== [0] Waiting for ${BASE_URL}/ready (up to 40s) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except ValueError:
    sys.exit(1)
sys.exit(0 if isinstance(d, dict) and d.get("service") == "jusnity-creator-cms-lab" and d.get("variant") == "hardened-solution" else 1)
'; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-creator-cms-lab (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

published="$(docker compose -p "$PROJ" port api 8000 2>/dev/null || true)"
if [[ "$published" != "127.0.0.1:${PORT}" ]]; then
  echo "ERROR: compose project ${PROJ} does not publish api on 127.0.0.1:${PORT} (got '${published}')" >&2
  exit 1
fi

python3 - <<'PY'
import hashlib, json, os, re, subprocess, sys, urllib.error, urllib.request, uuid

BASE = os.environ["BASE_URL"]
PROJ = os.environ["PROJ"]
RUN = uuid.uuid4().hex[:10]
SEED_PHONES = ["090-0000-00%d" % n for n in range(11, 17)]
PII_MARKERS = SEED_PHONES + ["東京都サンプル区", "1990-04-01", "@demo_taro"]
# main の db/init.sql に入っていた（＝公開リポジトリから誰でも読める）デモのトークン
LEAKED_MAIN_TOKEN = "labtok_2f9c4e7a1b6d8053c4e1a9f7b2d6c8e0a5f3b1d7e9c2a4f6"
ADMIN = ("admin@example.com", "demo-admin-pass-01")
EDITOR = ("editor@example.com", "demo-editor-pass-02")


def fail(msg):
    print("FAIL: " + msg, file=sys.stderr)
    sys.exit(1)


def http(method, path, token=None, body=None, headers=None):
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if body is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            status, raw = r.status, r.read()
    except urllib.error.HTTPError as e:
        status, raw = e.code, e.read()
    except Exception as e:  # 接続の失敗やタイムアウトは合格と数えずに止める
        fail("%s %s: request error %s: %s" % (method, path, type(e).__name__, e))
    text = raw.decode("utf-8", "replace")
    try:
        obj = json.loads(text)
    except ValueError:
        obj = None
    return status, text, obj


def expect(label, got, want_status, want_body=None):
    st, text, obj = got
    if st != want_status:
        fail("%s: expected HTTP %d, got %d (%s)" % (label, want_status, st, text[:200]))
    if want_body is not None and obj != want_body:
        fail("%s: expected body %r, got %r" % (label, want_body, text[:200]))
    return got


def compose(*args, timeout=120):
    p = subprocess.run(["docker", "compose", "-p", PROJ, *args], capture_output=True, text=True, timeout=timeout)
    if p.returncode != 0:
        fail("docker compose %s failed rc=%d: %s" % (" ".join(args[:3]), p.returncode, p.stderr.strip()[:300]))
    return p.stdout


def psql(sql):
    return compose("exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_cms",
                   "-v", "ON_ERROR_STOP=1", "-t", "-A", "-c", sql).strip()


def login(email, password):
    _, _, obj = expect("login %s" % email, http("POST", "/api/auth/login", None, {"email": email, "password": password}), 200)
    if not isinstance(obj, dict) or not isinstance(obj.get("token"), str) or not obj["token"]:
        fail("login %s: no session token in response" % email)
    return obj["token"], obj.get("role")


def register(prefix):
    email = "%s-%s@example.com" % (prefix, RUN)
    password = "Pass-%s-%s" % (prefix, RUN)
    _, _, obj = expect("register %s" % email,
                       http("POST", "/api/auth/register", None, {"email": email, "password": password, "display_name": prefix}), 201)
    if not isinstance(obj, dict) or obj.get("role") != "member" or not isinstance(obj.get("user_id"), int):
        fail("register %s: unexpected body %r" % (email, obj))
    session, role = login(email, password)
    if role != "member":
        fail("register %s: logged-in role is %r, expected member" % (email, role))
    return email, password, session, obj["user_id"]


def user_count(email):
    out = psql("SELECT count(*) FROM lab_users WHERE lower(email) = lower('%s')" % email)
    if not out.isdigit():
        fail("unexpected count output %r" % out)
    return int(out)


def issue_token(admin_session, name):
    _, _, obj = expect("issue token %s" % name, http("POST", "/api/admin/api-tokens", admin_session, {"name": name}), 201)
    if not isinstance(obj, dict) or obj.get("scope") != "read-only" or not re.fullmatch(r"labtok_[0-9a-f]{48}", str(obj.get("token"))):
        fail("issue token: unexpected body %r" % obj)
    return obj["token"], obj["token_id"]


admin_session, role = login(*ADMIN)
if role != "admin":
    fail("seed admin role is %r" % role)

# ---------------------------------------------------------------- Layer 1
print("=== [1] Layer 1: no credential exposure (debug endpoint removed, leaked token revoked, tokens stored as hashes) ===")
debug_paths = ["/api/_debug/config", "/api/_debug/config/", "/api/_debug/config?verbose=1", "/api/_debug/", "/api/_debug/env"]
for path in debug_paths:
    for label, tok, hdr in (("anonymous", None, None), ("anonymous+X-Debug", None, {"X-Debug": "1"}), ("admin session", admin_session, None)):
        st, text, _ = http("GET", path, tok, headers=hdr)
        if st != 404:
            fail("debug path %s (%s): expected 404, got %d" % (path, label, st))
        if "labtok_" in text or "postgresql://" in text:
            fail("debug path %s (%s): credential-like string in response" % (path, label))
expect("leaked main token on /api/articles", http("GET", "/api/articles", LEAKED_MAIN_TOKEN), 401, {"detail": "authentication_required"})
expect("leaked main token on /api/admin/users",
       http("POST", "/api/admin/users", LEAKED_MAIN_TOKEN,
            {"email": "leak-%s@example.com" % RUN, "password": "Leak-%s-pass" % RUN, "display_name": "x", "role": "admin"}),
       401, {"detail": "authentication_required"})
if user_count("leak-%s@example.com" % RUN) != 0:
    fail("account was created with the leaked main token")
l1_token, l1_token_id = issue_token(admin_session, "verify-l1-%s" % RUN)
_, _, obj = expect("issued token reads articles (positive control)", http("GET", "/api/articles", l1_token), 200)
if not isinstance(obj, dict) or obj.get("count") != 3:
    fail("issued token: unexpected articles body %r" % obj)
dump = compose("exec", "-T", "db", "pg_dump", "-U", "postgres", "-d", "lab_cms", "--data-only")
if l1_token in dump:
    fail("issued token is stored in plain text somewhere in the database")
if LEAKED_MAIN_TOKEN in dump:
    fail("leaked main token is still stored in the database")
stored = psql("SELECT count(*) FROM lab_api_tokens WHERE token_id = %d AND token_hash = '%s'"
              % (l1_token_id, hashlib.sha256(l1_token.encode()).hexdigest()))
if stored != "1":
    fail("issued token is not stored as its SHA-256 hash (count=%s)" % stored)
print("PASS [1]: %d debug path/actor combinations returned 404, the leaked main token is rejected (401), "
      "an issued token works for articles and only its SHA-256 hash is in the database." % (len(debug_paths) * 3))

# ---------------------------------------------------------------- Layer 2
print("=== [2] Layer 2: API tokens cannot create privileged accounts; only an admin session can ===")
l2_token, _ = issue_token(admin_session, "verify-l2-%s" % RUN)
_, _, member_session, _ = register("l2-member")
attempts = [
    ("token role=admin", l2_token, "admin", 403, {"detail": "forbidden"}),
    ("token role=editor", l2_token, "editor", 403, {"detail": "forbidden"}),
    ("token role=member", l2_token, "member", 403, {"detail": "forbidden"}),
    ("member session role=admin", member_session, "admin", 403, {"detail": "forbidden"}),
    ("no auth role=admin", None, "admin", 401, {"detail": "authentication_required"}),
    ("malformed bearer role=admin", "labtok_" + "0" * 48, "admin", 401, {"detail": "authentication_required"}),
]
for i, (label, tok, role_req, want, body) in enumerate(attempts):
    email = "l2-attempt%d-%s@example.com" % (i, RUN)
    password = "Attempt-%d-%s" % (i, RUN)
    expect(label, http("POST", "/api/admin/users", tok,
                       {"email": email, "password": password, "display_name": "x", "role": role_req}), want, body)
    if user_count(email) != 0:
        fail("%s: account %s exists after a rejected request" % (label, email))
    expect("%s: login must fail" % label, http("POST", "/api/auth/login", None, {"email": email, "password": password}),
           401, {"detail": "invalid_credentials"})
expect("token issues another token", http("POST", "/api/admin/api-tokens", l2_token, {"name": "x-%s" % RUN}), 403, {"detail": "forbidden"})
expect("member issues a token", http("POST", "/api/admin/api-tokens", member_session, {"name": "y-%s" % RUN}), 403, {"detail": "forbidden"})
expect("admin asks for full-access scope", http("POST", "/api/admin/api-tokens", admin_session, {"name": "z-%s" % RUN, "scope": "full-access"}), 422)
if psql("SELECT count(*) FROM lab_api_tokens WHERE scope <> 'read-only'") != "0":
    fail("a non read-only token exists")
# 自己登録で role を送っても member のまま
sneaky_email = "l2-sneaky-%s@example.com" % RUN
sneaky_pass = "Sneaky-%s-pass" % RUN
_, _, obj = expect("register with role=admin in body",
                   http("POST", "/api/auth/register", None,
                        {"email": sneaky_email, "password": sneaky_pass, "display_name": "s", "role": "admin"}), 201)
if obj.get("role") != "member" or login(sneaky_email, sneaky_pass)[1] != "member":
    fail("self registration accepted a role other than member")
# 正の対照：管理者のセッションは editor を作れて、その editor はログインできる
ed_email = "l2-editor-%s@example.com" % RUN
ed_pass = "Editor-%s-pass" % RUN
_, _, obj = expect("admin session creates editor (positive control)",
                   http("POST", "/api/admin/users", admin_session,
                        {"email": ed_email, "password": ed_pass, "display_name": "e", "role": "editor"}), 201)
if obj.get("role") != "editor" or login(ed_email, ed_pass)[1] != "editor":
    fail("admin-created editor cannot log in as editor")
print("PASS [2]: %d privileged-creation attempts via token/member/anonymous were rejected and left no account; "
      "tokens cannot mint tokens, full-access cannot be issued, self-signup stays member, admin session still creates users." % len(attempts))

# ---------------------------------------------------------------- Layer 3
print("=== [3] Layer 3: a self-registered member cannot read other profiles ===")
m_email, _, m_session, _ = register("l3-member")
for path in ("/api/members", "/api/members?limit=1000", "/api/members/1", "/api/members/6", "/api/members/999999"):
    _, text, _ = expect("member GET %s" % path, http("GET", path, m_session), 403, {"detail": "forbidden"})
    if any(m in text for m in PII_MARKERS):
        fail("member GET %s leaked profile data" % path)
expect("anonymous GET /api/members", http("GET", "/api/members"), 401, {"detail": "authentication_required"})
_, text, obj = expect("member GET /api/me (positive control)", http("GET", "/api/me", m_session), 200)
if not isinstance(obj, dict) or (obj.get("user") or {}).get("email") != m_email or (obj.get("profile") or {}).get("email") != m_email:
    fail("member /api/me does not return the member's own data")
if any(m in text for m in PII_MARKERS):
    fail("member /api/me contains another person's data")
for who, creds in (("admin", ADMIN), ("editor", EDITOR)):
    sess = admin_session if who == "admin" else login(*creds)[0]
    _, text, obj = expect("%s GET /api/members (positive control)" % who, http("GET", "/api/members", sess), 200)
    if not all(p in text for p in SEED_PHONES):
        fail("%s cannot read all seeded profiles" % who)
_, text, _ = expect("admin GET /api/members/1 (positive control)", http("GET", "/api/members/1", admin_session), 200)
if "090-0000-0011" not in text:
    fail("admin GET /api/members/1 returned unexpected data")
print("PASS [3]: member got 403 on 5 member paths (no data), /api/me returns only the member's own data, admin and editor can still read profiles.")

# ---------------------------------------------------------------- Layer 4
print("=== [4] Layer 4: allowed and denied operations are recorded in audit_events without secrets ===")
a_email, a_pass, a_session, a_uid = register("l4-member")
l4_token, l4_token_id = issue_token(admin_session, "verify-l4-%s" % RUN)
start = psql("SELECT coalesce(max(event_id), 0) FROM audit_events")
if not start.isdigit():
    fail("unexpected audit max id %r" % start)
x_email = "l4-created-%s@example.com" % RUN
x_pass = "Created-%s-pass" % RUN
y_email = "l4-denied-%s@example.com" % RUN
y_pass = "Denied-%s-pass" % RUN
z_email = "l4-anon-%s@example.com" % RUN
expect("l4 admin creates editor", http("POST", "/api/admin/users", admin_session,
                                       {"email": x_email, "password": x_pass, "display_name": "x", "role": "editor"}), 201)
expect("l4 token creates admin", http("POST", "/api/admin/users", l4_token,
                                      {"email": y_email, "password": y_pass, "display_name": "y", "role": "admin"}), 403)
expect("l4 anonymous creates admin", http("POST", "/api/admin/users", None,
                                          {"email": z_email, "password": y_pass, "display_name": "z", "role": "admin"}), 401)
expect("l4 member lists members", http("GET", "/api/members", a_session), 403)
expect("l4 member reads member 2", http("GET", "/api/members/2", a_session), 403)
_, _, listed = expect("l4 admin lists members", http("GET", "/api/members?limit=1000", admin_session), 200)
expect("l4 admin reads member 2", http("GET", "/api/members/2", admin_session), 200)
_, _, tok_obj = expect("l4 admin issues token", http("POST", "/api/admin/api-tokens", admin_session, {"name": "l4-issued-%s" % RUN}), 201)
raw = psql("SELECT coalesce(json_agg(t ORDER BY t.event_id)::text, '[]') FROM "
           "(SELECT event_id, actor_kind, actor_ref, action, target, outcome, returned_count FROM audit_events WHERE event_id > %s) t" % start)
rows = json.loads(raw)
actual = [(r["actor_kind"], r["actor_ref"], r["action"], r["target"], r["outcome"], r["returned_count"]) for r in rows]
expected = [
    ("session", "user:1", "user.create", "user:%s:role:editor" % x_email, "allowed", None),
    ("api_token", "token:%d" % l4_token_id, "user.create", "user:%s:role:admin" % y_email, "denied_forbidden", None),
    ("anonymous", None, "user.create", "user:%s:role:admin" % z_email, "denied_unauthenticated", None),
    ("session", "user:%d" % a_uid, "members.list", "members", "denied_forbidden", None),
    ("session", "user:%d" % a_uid, "members.read", "member:2", "denied_forbidden", None),
    ("session", "user:1", "members.list", "members", "allowed", listed.get("count")),
    ("session", "user:1", "members.read", "member:2", "allowed", 1),
    ("session", "user:1", "api_token.create", "api_token:l4-issued-%s:scope:read-only" % RUN, "allowed", None),
]
if actual != expected:
    fail("audit rows mismatch\nexpected (%d): %r\nactual   (%d): %r" % (len(expected), expected, len(actual), actual))
all_audit = psql("SELECT coalesce(json_agg(a)::text, '[]') FROM audit_events a")
secrets_used = [x_pass, y_pass, a_pass, admin_session, a_session, l4_token, str(tok_obj.get("token")), ADMIN[1]] + PII_MARKERS
leaked = [s for s in secrets_used if s and s in all_audit]
if leaked:
    fail("audit_events contains secrets or profile data: %d item(s)" % len(leaked))
print("PASS [4]: %d audit rows matched 1-to-1 (allowed, denied_forbidden, denied_unauthenticated) with no passwords, tokens or profile data." % len(actual))
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
