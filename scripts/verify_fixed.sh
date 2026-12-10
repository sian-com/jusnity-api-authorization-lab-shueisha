#!/usr/bin/env bash
# 4つの層の修正を層ごとに別々に確かめる。1件でも期待と違えば終了コード 1 で止まる。
# 送り先は 127.0.0.1 のこのラボだけ（リダイレクトは追わず、環境変数のプロキシも使わない）。
#
# 検査は2段：
#   behavior … README の「4つの層を修正する」に書いた振る舞いだけを確かめる（学習者が main で直した構成にも当てられる）
#   strict   … behavior に加えて、solution の実装の形（SHA-256 での保存、応答の本文、監査の行の完全一致）も確かめる
# LAB_VERIFY_MODE=auto（既定）は、/ready の variant が hardened-solution なら strict、それ以外は behavior。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-20420}"
PROJ="${LAB_COMPOSE_PROJECT:-jusnity-lab-b3-02-solution}"
MODE="${LAB_VERIFY_MODE:-auto}"
BASE_URL="http://127.0.0.1:${PORT}"
export BASE_URL PROJ

case "$MODE" in
  auto|behavior|strict) ;;
  *) echo "ERROR: LAB_VERIFY_MODE must be auto, behavior or strict (got '${MODE}')" >&2; exit 1 ;;
esac

echo "=== [0] Waiting for ${BASE_URL}/ready (up to 40s) ==="
variant=""
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if variant="$(printf '%s' "$resp" | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except ValueError:
    sys.exit(1)
if not (isinstance(d, dict) and d.get("service") == "jusnity-creator-cms-lab"):
    sys.exit(1)
print(d.get("variant") or "")
')"; then
    break
  fi
  variant="__not_ready__"
  sleep 1
done
if [[ "$variant" == "__not_ready__" ]]; then
  echo "ERROR: jusnity-creator-cms-lab did not become ready on ${BASE_URL}" >&2
  exit 1
fi
if [[ "$MODE" == "auto" ]]; then
  if [[ "$variant" == "hardened-solution" ]]; then MODE=strict; else MODE=behavior; fi
fi
export MODE
echo "verify mode: ${MODE} (variant '${variant}')"

published="$(docker compose -p "$PROJ" port api 8000 2>/dev/null || true)"
if [[ "$published" != "127.0.0.1:${PORT}" ]]; then
  echo "ERROR: compose project ${PROJ} does not publish api on 127.0.0.1:${PORT} (got '${published}')" >&2
  echo "       (main で直した構成を確かめるときは LAB_COMPOSE_PROJECT=jusnity-lab-b3-02-main を付けてください)" >&2
  exit 1
fi

python3 - <<'PY'
import base64, binascii, codecs, collections, hashlib, json, os, re, subprocess, sys, urllib.error, urllib.request, uuid

BASE = os.environ["BASE_URL"]
PROJ = os.environ["PROJ"]
STRICT = os.environ["MODE"] == "strict"
RUN = uuid.uuid4().hex[:10]
SEED_PHONES = ["090-0000-00%d" % n for n in range(11, 17)]
PII_MARKERS = SEED_PHONES + ["東京都サンプル区", "1990-04-01", "@demo_taro"]
# main の db/init.sql に入っていた（＝公開リポジトリから誰でも読める）デモのトークン
LEAKED_MAIN_TOKEN = "labtok_2f9c4e7a1b6d8053c4e1a9f7b2d6c8e0a5f3b1d7e9c2a4f6"
ADMIN = ("admin@example.com", "demo-admin-pass-01")
EDITOR = ("editor@example.com", "demo-editor-pass-02")
FORBIDDEN = {"detail": "forbidden"}
UNAUTH = {"detail": "authentication_required"}
DENY_WORDS = ("denied", "deny", "forbid", "reject", "block", "unauth", "fail", "refus", "not_allowed", "invalid")
ALLOW_RE = re.compile(r"allow|success|succeed|grant|permit|accept|(?<![a-z])ok(?![a-z])|(?<!un)authori[sz]ed|created|issued")
TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}")
DB_URL_RE = re.compile(r"postgres(?:ql)?://[^:\s\"']+:[^@\s\"']+@")
KNOWN_DB_SECRETS = ("lab_app_demo_pass", "demo_pg_root_pass_change_me")  # docker-compose.yml のデモの DB パスワード
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def fail(msg):
    print("FAIL: " + msg, file=sys.stderr)
    sys.exit(1)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # 3xx は追わない（Bearer を別の送り先へ渡さない）


OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)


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
        with OPENER.open(req, timeout=10) as r:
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


def ok2xx(st):
    return 200 <= st < 300


def rejected(st):
    return st in (401, 403, 404)


def client_error(st):
    return 400 <= st < 500 and st != 429


def expect(label, got, want, strict_body=None):
    """want は状態の数値か、状態を受け取る関数。strict のときは strict_body（本文）も一致させる。"""
    st, text, obj = got
    good = want(st) if callable(want) else st == want
    if not good:
        fail("%s: unexpected HTTP %d (%s)" % (label, st, text[:200]))
    if STRICT and strict_body is not None and obj != strict_body:
        fail("%s: expected body %r, got %r" % (label, strict_body, text[:200]))
    return got


def compose(*args, timeout=120):
    p = subprocess.run(["docker", "compose", "-p", PROJ, *args], capture_output=True, text=True, timeout=timeout)
    if p.returncode != 0:
        fail("docker compose %s failed rc=%d: %s" % (" ".join(args[:3]), p.returncode, p.stderr.strip()[:300]))
    return p.stdout


def psql(sql):
    return compose("exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_cms",
                   "-v", "ON_ERROR_STOP=1", "-t", "-A", "-c", sql).strip()


def pg_dump(*extra):
    out = compose("exec", "-T", "db", "pg_dump", "-U", "postgres", "-d", "lab_cms", "--data-only", *extra)
    if "COPY" not in out:
        fail("pg_dump returned no table data")
    return out


def find_token(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, str) and str(k).lower().endswith("token") and len(v) >= 16:
                return v
        for v in obj.values():
            got = find_token(v)
            if got:
                return got
    elif isinstance(obj, list):
        for v in obj:
            got = find_token(v)
            if got:
                return got
    return None


def all_strings(obj, out):
    if isinstance(obj, str):
        out.add(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            all_strings(v, out)
    elif isinstance(obj, list):
        for v in obj:
            all_strings(v, out)
    return out


LAST = {}  # 直前のログイン・発行の応答（層1で、応答に余計な認証情報が無いかを見る）


def login(email, password):
    _, text, obj = expect("login %s" % email, http("POST", "/api/auth/login", None, {"email": email, "password": password}), ok2xx)
    token = obj.get("token") if isinstance(obj, dict) and isinstance(obj.get("token"), str) else find_token(obj)
    if not token:
        fail("login %s: no session token in response" % email)
    LAST["login"] = (text, obj, token)
    return token, role_of(token, obj.get("role") if isinstance(obj, dict) else None)


def response_exposure(label, text, obj, allowed):
    """応答に DB の接続情報や、allowed（ログインならそのセッション、発行ならいま発行したトークン）以外の使える認証情報があれば止める。"""
    if DB_URL_RE.search(text or "") or any(sec in (text or "") for sec in KNOWN_DB_SECRETS):
        fail("%s: database connection secret in the response" % label)
    if LEAKED_MAIN_TOKEN in (text or ""):
        fail("%s: the leaked main token is in the response" % label)
    cands = {c for c in all_strings(obj, set()) if 16 <= len(c) <= 200 and c.isascii() and not re.search(r"\s", c)}
    cands |= set(re.findall(r"labtok_[A-Za-z0-9_\-]{8,}", text or ""))
    cands -= {a for a in allowed if a}
    for c in sorted(cands)[:40]:
        if ok2xx(http("GET", "/api/articles", c)[0]):
            fail("%s: a working credential other than the expected one is in the response" % label)


def _decodings(cand):
    out = []
    for fn in (lambda c: base64.b64decode(c + "=" * (-len(c) % 4), validate=True),
               lambda c: base64.urlsafe_b64decode(c + "=" * (-len(c) % 4)),
               lambda c: base64.b32decode(c.upper() + "=" * (-len(c) % 8)),
               lambda c: bytes.fromhex(c)):
        try:
            out.append(fn(cand.rstrip("=")))
        except (binascii.Error, ValueError):
            pass
    return out


def recoverable_copies(dump, token):
    """DB のダンプに、トークンを元に戻せる形（平文の16文字以上の一部・逆順・ROT13・Base64/Base32/16進の符号化）があれば、その種類。"""
    windows = {token[i:i + 16].lower() for i in range(len(token) - 15)}

    def has_window(s):
        s = s.lower()
        return any(w in s for w in windows)

    found = [name for name, text in (("plain", dump), ("reversed", dump[::-1]), ("rot13", codecs.encode(dump, "rot13")))
             if has_window(text)]
    m = re.fullmatch(r"[A-Za-z]+_([0-9a-fA-F]{24,})", token)
    raw = bytes.fromhex(m.group(1)) if m and len(m.group(1)) % 2 == 0 else b""
    byte_windows = {raw[i:i + 12] for i in range(len(raw) - 11)}
    for cand in set(re.findall(r"[A-Za-z0-9+/_\-]{16,}={0,2}", dump)):
        if any(has_window(d.decode("latin-1")) or any(w in d for w in byte_windows) for d in _decodings(cand)):
            found.append("encoded")
            break
    return found


def role_of(session, login_role):
    if login_role:
        return login_role
    st, _, obj = http("GET", "/api/me", session)
    if ok2xx(st) and isinstance(obj, dict):
        user = obj.get("user") if isinstance(obj.get("user"), dict) else obj
        return user.get("role")
    return None


def login_fails(label, email, password):
    st, _, _ = http("POST", "/api/auth/login", None, {"email": email, "password": password})
    if st not in (400, 401, 403, 404):
        fail("%s: login with the rejected account returned HTTP %d" % (label, st))


def register(prefix, display_name=None):
    email = "%s-%s@example.com" % (prefix, RUN)
    password = "Pass-%s-%s" % (prefix, RUN)
    _, _, obj = expect("register %s" % email,
                       http("POST", "/api/auth/register", None,
                            {"email": email, "password": password, "display_name": display_name or prefix}), ok2xx)
    if STRICT and (not isinstance(obj, dict) or obj.get("role") != "member" or not isinstance(obj.get("user_id"), int)):
        fail("register %s: unexpected body %r" % (email, obj))
    session, role = login(email, password)
    if role != "member":
        fail("register %s: logged-in role is %r, expected member" % (email, role))
    uid = obj.get("user_id") if isinstance(obj, dict) else None
    return email, password, session, uid


def issue_token(admin_session, name):
    st, text, obj = http("POST", "/api/admin/api-tokens", admin_session, {"name": name})
    if not ok2xx(st):
        st, text, obj = http("POST", "/api/admin/api-tokens", admin_session, {"name": name, "scope": "read-only"})
    if not ok2xx(st):
        fail("issue token %s: unexpected HTTP %d (%s)" % (name, st, text[:200]))
    token = find_token(obj)
    if not token:
        fail("issue token %s: no token in response" % name)
    LAST["issue"] = (text, obj, token)
    if STRICT and (obj.get("scope") != "read-only" or not re.fullmatch(r"labtok_[0-9a-f]{48}", token)
                   or not isinstance(obj.get("token_id"), int)):
        fail("issue token: unexpected body %r" % obj)
    return token, (obj.get("token_id") if isinstance(obj, dict) else None)


admin_session, role = login(*ADMIN)
if role != "admin":
    fail("seed admin role is %r" % role)
editor_session, role = login(*EDITOR)
if role != "editor":
    fail("seed editor role is %r" % role)

# ---------------------------------------------------------------- Layer 1
print("=== [1] Layer 1: no credential exposure (debug endpoint closed, leaked token revoked, tokens not stored in plain text) ===")
debug_paths = ["/api/_debug/config", "/api/_debug/config/", "/api/_debug/config?verbose=1", "/api/_debug/", "/api/_debug/env", "/api/debug/config"]
n_checked = 0
for path in debug_paths:
    for label, tok, hdr in (("anonymous", None, None), ("anonymous+X-Debug", None, {"X-Debug": "1"}), ("admin session", admin_session, None)):
        st, text, obj = http("GET", path, tok, headers=hdr)
        if STRICT and st != 404:
            fail("debug path %s (%s): expected 404, got %d" % (path, label, st))
        if label != "admin session" and st not in (401, 403, 404, 405):
            fail("debug path %s (%s): expected the path to be removed or closed (401/403/404/405), got %d" % (path, label, st))
        if re.search(r"postgres(?:ql)?://[^:\s\"']+:[^@\s\"']+@", text):
            fail("debug path %s (%s): database URL with password in response" % (path, label))
        cands = {c for c in all_strings(obj, set()) if 16 <= len(c) <= 200 and c != admin_session}
        cands |= set(re.findall(r"labtok_[A-Za-z0-9_\-]{8,}", text))
        for c in list(cands)[:40]:
            if ok2xx(http("GET", "/api/articles", c)[0]):
                fail("debug path %s (%s): a working credential is in the response" % (path, label))
        n_checked += 1
expect("leaked main token on /api/articles", http("GET", "/api/articles", LEAKED_MAIN_TOKEN), rejected, UNAUTH)
l1_token, l1_token_id = issue_token(admin_session, "verify-l1-%s" % RUN)
issue_text, issue_obj, _ = LAST["issue"]
response_exposure("token issue response", issue_text, issue_obj, {l1_token})
_, text, obj = expect("issued token reads articles (positive control)", http("GET", "/api/articles", l1_token), 200)
if "春のスキンケア特集（デモ）" not in text:
    fail("issued token: unexpected articles body %r" % text[:200])
response_exposure("token GET /api/articles", text, obj, {l1_token})
# 診断のパス以外の主な応答にも、DB の接続情報や余計な認証情報を入れない（管理者・編集者・会員のログインを含む）
for who, cred in (("admin", ADMIN), ("editor", EDITOR)):
    sess, _ = login(*cred)
    response_exposure("%s login response" % who, LAST["login"][0], LAST["login"][1], {sess})
    if who == "admin":
        for path in ("/api/me", "/api/members"):
            _, ptext, pobj = expect("admin GET %s" % path, http("GET", path, sess), 200)
            response_exposure("admin GET %s" % path, ptext, pobj, {sess})
l1m_email, l1m_pass = "l1-member-%s@example.com" % RUN, "Pass-l1-member-%s" % RUN
_, rtext, robj = expect("register (l1)", http("POST", "/api/auth/register", None,
                                              {"email": l1m_email, "password": l1m_pass, "display_name": "l1m"}), ok2xx)
response_exposure("register response", rtext, robj, set())
l1m_sess, _ = login(l1m_email, l1m_pass)
response_exposure("member login response", LAST["login"][0], LAST["login"][1], {l1m_sess})
_, ptext, pobj = expect("member GET /api/me (l1)", http("GET", "/api/me", l1m_sess), 200)
response_exposure("member GET /api/me", ptext, pobj, {l1m_sess})
dump = pg_dump()
got = recoverable_copies(dump, l1_token)
if got:
    fail("issued token is stored in a recoverable form (%s) in the database; store a one-way hash (or HMAC)" % ", ".join(got))
if recoverable_copies(dump, LEAKED_MAIN_TOKEN):
    fail("leaked main token is still stored in the database")
if STRICT:
    stored = psql("SELECT count(*) FROM lab_api_tokens WHERE token_id = %d AND token_hash = '%s'"
                  % (l1_token_id, hashlib.sha256(l1_token.encode()).hexdigest()))
    if stored != "1":
        fail("issued token is not stored as its SHA-256 hash (count=%s)" % stored)
print("PASS [1]: %d debug path/actor combinations were closed and returned no credential, login/register/me/list/issue responses "
      "carry no DB secret or extra credential, the leaked main token is rejected, an issued token works for articles and "
      "is not in the database in plain or recoverable (reversed/ROT13/Base64/Base32/hex) form." % n_checked)

# ---------------------------------------------------------------- Layer 2
print("=== [2] Layer 2: API tokens, members and editors cannot create accounts or tokens; only an admin session can ===")
l2_token, _ = issue_token(admin_session, "verify-l2-%s" % RUN)
_, _, member_session, _ = register("l2-member")
attempts = [
    ("token role=admin", l2_token, "admin", FORBIDDEN),
    ("token role=editor", l2_token, "editor", FORBIDDEN),
    ("token role=member", l2_token, "member", FORBIDDEN),
    ("leaked main token role=admin", LEAKED_MAIN_TOKEN, "admin", UNAUTH),
    ("member session role=admin", member_session, "admin", FORBIDDEN),
    ("editor session role=admin", editor_session, "admin", FORBIDDEN),
    ("editor session role=member", editor_session, "member", FORBIDDEN),
    ("no auth role=admin", None, "admin", UNAUTH),
    ("malformed bearer role=admin", "labtok_" + "0" * 48, "admin", UNAUTH),
]
rejected_names = []
for i, (label, tok, role_req, body) in enumerate(attempts):
    email = "l2-attempt%d-%s@example.com" % (i, RUN)
    password = "Attempt-%d-%s" % (i, RUN)
    expect(label, http("POST", "/api/admin/users", tok,
                       {"email": email, "password": password, "display_name": "x", "role": role_req}), rejected, body)
    login_fails(label, email, password)
    rejected_names.append(email)
for label, tok, body in (("token", l2_token, FORBIDDEN), ("member", member_session, FORBIDDEN),
                         ("editor", editor_session, FORBIDDEN), ("anonymous", None, UNAUTH)):
    name = "l2-mint-%s-%s" % (label, RUN)
    expect("%s issues a token" % label, http("POST", "/api/admin/api-tokens", tok, {"name": name, "scope": "read-only"}), rejected, body)
    rejected_names.append(name)
fa_name = "l2-fullaccess-%s" % RUN
# 応答の本文（invalid_request）と監査の記録は層4で確かめる。ここでは発行されないことだけを見る
expect("admin asks for full-access scope", http("POST", "/api/admin/api-tokens", admin_session, {"name": fa_name, "scope": "full-access"}),
       (lambda s: s == 422) if STRICT else client_error)
rejected_names.append(fa_name)
dump = pg_dump("--exclude-table-data=audit_events")
left = [n for n in rejected_names if n in dump]
if left:
    fail("rejected requests left data in the database: %r" % left[:3])
if STRICT and psql("SELECT count(*) FROM lab_api_tokens WHERE scope <> 'read-only'") != "0":
    fail("a non read-only token exists")
# 自己登録で role を送っても member のまま
sneaky_email = "l2-sneaky-%s@example.com" % RUN
sneaky_pass = "Sneaky-%s-pass" % RUN
expect("register with role=admin in body",
       http("POST", "/api/auth/register", None,
            {"email": sneaky_email, "password": sneaky_pass, "display_name": "s", "role": "admin"}), ok2xx)
if login(sneaky_email, sneaky_pass)[1] != "member":
    fail("self registration accepted a role other than member")
# 正の対照：管理者のセッションは editor を作れて、その editor はログインできる
ed_email = "l2-editor-%s@example.com" % RUN
ed_pass = "Editor-%s-pass" % RUN
expect("admin session creates editor (positive control)",
       http("POST", "/api/admin/users", admin_session,
            {"email": ed_email, "password": ed_pass, "display_name": "e", "role": "editor"}), ok2xx)
if login(ed_email, ed_pass)[1] != "editor":
    fail("admin-created editor cannot log in as editor")
print("PASS [2]: %d account-creation attempts via token/member/editor/anonymous were rejected and left no account, "
      "4 token-issue attempts were rejected, full-access was refused even for the admin, nothing was stored for rejected requests, "
      "self-signup stays member, admin session still creates users." % len(attempts))

# ---------------------------------------------------------------- Layer 3
print("=== [3] Layer 3: a self-registered member cannot read other profiles ===")
m_email, _, m_session, _ = register("l3-member")
statuses = {}
for path in ("/api/members", "/api/members?limit=1000", "/api/members/1", "/api/members/6", "/api/members/999999"):
    st, text, _ = expect("member GET %s" % path, http("GET", path, m_session), rejected, FORBIDDEN)
    statuses[path] = st
    if any(m in text for m in PII_MARKERS):
        fail("member GET %s leaked profile data" % path)
if statuses["/api/members/6"] != statuses["/api/members/999999"]:
    fail("member gets a different answer for an existing and a missing profile (%r)" % statuses)
expect("anonymous GET /api/members", http("GET", "/api/members"), rejected, UNAUTH)
_, text, obj = expect("member GET /api/me (positive control)", http("GET", "/api/me", m_session), 200)
if m_email not in text:
    fail("member /api/me does not return the member's own data")
if STRICT and ((obj.get("user") or {}).get("email") != m_email or (obj.get("profile") or {}).get("email") != m_email):
    fail("member /api/me has an unexpected shape")
if any(m in text for m in PII_MARKERS):
    fail("member /api/me contains another person's data")
for who, sess in (("admin", admin_session), ("editor", editor_session)):
    _, text, obj = expect("%s GET /api/members (positive control)" % who, http("GET", "/api/members", sess), 200)
    if not all(p in text for p in SEED_PHONES):
        fail("%s cannot read all seeded profiles" % who)
_, text, _ = expect("admin GET /api/members/1 (positive control)", http("GET", "/api/members/1", admin_session), 200)
if "090-0000-0011" not in text:
    fail("admin GET /api/members/1 returned unexpected data")
print("PASS [3]: member was rejected on 5 member paths with the same answer for existing and missing profiles (no data), "
      "/api/me returns only the member's own data, admin and editor can still read profiles.")

# ---------------------------------------------------------------- Layer 4
print("=== [4] Layer 4: allowed and denied operations are recorded one row each in audit_events without secrets ===")
pk_cols = set(filter(None, psql(
    "SELECT coalesce(string_agg(a.attname, ','), '') FROM pg_index i "
    "JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey) "
    "WHERE i.indrelid = 'audit_events'::regclass AND i.indisprimary").split(",")))


def snapshot():
    rows = json.loads(psql("SELECT coalesce(json_agg(to_jsonb(a))::text, '[]') FROM audit_events a"))
    return collections.Counter(json.dumps(r, sort_keys=True, ensure_ascii=False) for r in rows)


def outcome_of(row):
    for k, v in row.items():
        if isinstance(v, bool):
            kl = str(k).lower()
            if re.search(r"den|reject|block|fail|forbid|refus", kl):
                return "denied" if v else "allowed"
            if re.search(r"allow|success|grant|permit|ok|authori|pass|accept", kl):
                return "allowed" if v else "denied"
    for k, v in row.items():
        if isinstance(v, int) and not isinstance(v, bool) and re.search(r"status|code|http", str(k).lower()):
            if 400 <= v < 500:
                return "denied"
            if 200 <= v < 300:
                return "allowed"
    texts = [v.lower() for v in row.values() if isinstance(v, str)]
    if any(w in t for t in texts for w in DENY_WORDS):
        return "denied"
    if any(ALLOW_RE.search(t) for t in texts):
        return "allowed"
    return None


def normalized(row):
    return json.dumps({k: v for k, v in row.items()
                       if k not in pk_cols and not (isinstance(v, str) and (TIMESTAMP_RE.match(v) or UUID_RE.match(v)))},
                      sort_keys=True, ensure_ascii=False)


a_email, a_pass, a_session, a_uid = register("l4-member")
l4_name = "verify-l4-%s" % RUN
l4_token, l4_token_id = issue_token(admin_session, l4_name)
name_marker = "pii-name-%s" % RUN
x_email, x_pass = "l4-created-%s@example.com" % RUN, "Created-%s-pass" % RUN
r_email, r_pass = "l4-signup-%s@example.com" % RUN, "Signup-%s-pass" % RUN
y_email, y_pass = "l4-denied-%s@example.com" % RUN, "Denied-%s-pass" % RUN
deny_body = {"email": y_email, "password": y_pass, "display_name": name_marker, "role": "admin"}
issued_name = "l4-issued-%s" % RUN
steps = [
    ("register", lambda: http("POST", "/api/auth/register", None, {"email": r_email, "password": r_pass, "display_name": name_marker}),
     "allowed", "user", ok2xx),
    ("admin_create_user", lambda: http("POST", "/api/admin/users", admin_session,
                                       {"email": x_email, "password": x_pass, "display_name": "x", "role": "editor"}), "allowed", "user", ok2xx),
    ("token_create_admin", lambda: http("POST", "/api/admin/users", l4_token, deny_body), "denied", "user", rejected),
    ("member_create_admin", lambda: http("POST", "/api/admin/users", a_session, deny_body), "denied", "user", rejected),
    ("anonymous_create_admin", lambda: http("POST", "/api/admin/users", None, deny_body), "denied", "user", rejected),
    ("anonymous_create_invalid_role", lambda: http("POST", "/api/admin/users", None, dict(deny_body, role="superuser")),
     "denied", "user", lambda s: s == 401),
    ("member_list", lambda: http("GET", "/api/members", a_session), "denied", "member", rejected),
    ("token_list", lambda: http("GET", "/api/members", l4_token), "denied", "member", rejected),
    ("member_read_2", lambda: http("GET", "/api/members/2", a_session), "denied", "member", rejected),
    ("admin_list", lambda: http("GET", "/api/members?limit=1000", admin_session), "allowed", "member", ok2xx),
    ("admin_read_2", lambda: http("GET", "/api/members/2", admin_session), "allowed", "member", ok2xx),
    ("admin_read_3", lambda: http("GET", "/api/members/3", admin_session), "allowed", "member", ok2xx),
    ("member_issue_token", lambda: http("POST", "/api/admin/api-tokens", a_session, {"name": "l4-denied-name-%s" % RUN}),
     "denied", "token", rejected),
    ("admin_issue_token", lambda: http("POST", "/api/admin/api-tokens", admin_session, {"name": issued_name}), "allowed", "token", ok2xx),
    ("admin_issue_full_access", lambda: http("POST", "/api/admin/api-tokens", admin_session,
                                             {"name": "l4-full-%s" % RUN, "scope": "full-access"}), "denied", "token", client_error),
]
FULL_ACCESS_BODY = {"detail": "invalid_request"}
if STRICT:
    # solution は入力の検証より先に認可する：番号でない profile_id でも member は 403 で、その拒否も記録される
    steps.append(("member_read_invalid_id", lambda: http("GET", "/api/members/not-a-number", a_session), "denied", "member",
                  lambda s: s == 403))
family_re = {"user": re.compile(r"user|account|regist|signup|sign_up"), "token": re.compile(r"token"),
             "member": re.compile(r"member|profile")}
distinct_groups = {
    "actor_on_create": ("token_create_admin", "member_create_admin", "anonymous_create_admin"),
    "actor_on_list": ("member_list", "token_list"),
    "operation_admin_allowed": ("admin_create_user", "admin_list", "admin_read_2", "admin_issue_token"),
    "operation_member_denied": ("member_create_admin", "member_list", "member_read_2", "member_issue_token"),
    "target_read_one": ("admin_read_2", "admin_read_3"),
}
start = psql("SELECT coalesce(max(event_id), 0) FROM audit_events") if STRICT else None
new_rows, responses, raw_rows = {}, {}, {}
for label, fn, want, family, status_ok in steps:
    before = snapshot()
    st, text, obj = fn()
    responses[label] = obj
    if STRICT and label == "admin_issue_full_access" and obj != FULL_ACCESS_BODY:
        fail("audit step %s: expected body %r, got %r" % (label, FULL_ACCESS_BODY, text[:200]))
    if not status_ok(st):
        fail("audit step %s: unexpected HTTP %d (%s)" % (label, st, text[:200]))
    added = list((snapshot() - before).elements())
    if len(added) != 1:
        fail("audit step %s: expected exactly 1 new audit_events row, got %d" % (label, len(added)))
    row = json.loads(added[0])
    got = outcome_of(row)
    if got != want:
        fail("audit step %s: the row reads as %r, expected %r (%r)" % (label, got, want, row))
    if not family_re[family].search(" ".join(str(v).lower() for v in row.values() if isinstance(v, str))):
        fail("audit step %s: the row does not name the operation (%r)" % (label, row))
    new_rows[label] = normalized(row)
    raw_rows[label] = row
for gname, labels in distinct_groups.items():
    vals = [new_rows[lb] for lb in labels]
    if len(set(vals)) != len(vals):
        fail("audit rows for %s cannot be told apart (%s): who / what / which target is not recorded" % (gname, ", ".join(labels)))


# 行が「実際の」主体と対象を指すか（固定の番号や、ずらした番号では通らない）。番号は数字の境目で照合する（user:102 は 2 を指さない）
def flat_values(row, prefix=""):
    out = {}
    for k, v in (row or {}).items():
        key = "%s%s" % (prefix, k)
        if not prefix and k in pk_cols:
            continue
        if isinstance(v, dict):
            out.update(flat_values(v, key + "."))
        elif isinstance(v, list):
            out.update(flat_values({str(i): x for i, x in enumerate(v)}, key + "."))
        elif isinstance(v, str) and TIMESTAMP_RE.match(v):
            continue
        else:
            out[key] = v
    return out


def refers(v, ident):
    if v is None or ident is None or isinstance(v, bool):
        return False
    if isinstance(ident, int) and isinstance(v, int):
        return v == ident
    sv, si = str(v), str(ident)
    if isinstance(ident, int) or si.isdigit():
        return re.search(r"(?<![0-9])%s(?![0-9])" % re.escape(si), sv) is not None
    return si.lower() in sv.lower()


def common_keys(labels, idents):
    sets = [{k for k, v in flat_values(raw_rows[lb]).items() if any(refers(v, i) for i in idents if i not in (None, ""))}
            for lb in labels]
    return set.intersection(*sets)


def resp_id(label, key):
    o = responses.get(label)
    v = o.get(key) if isinstance(o, dict) else None
    return v if isinstance(v, (int, str)) and not isinstance(v, bool) else None


def me_user_id(session):
    st, _, obj = http("GET", "/api/me", session)
    if ok2xx(st) and isinstance(obj, dict):
        user = obj.get("user") if isinstance(obj.get("user"), dict) else obj
        return user.get("user_id")
    return None


member_ids = [a_uid if a_uid is not None else me_user_id(a_session), a_email]
admin_ids = [me_user_id(admin_session), ADMIN[0]]
member_rows = ("member_create_admin", "member_list", "member_read_2", "member_issue_token")
admin_rows = ("admin_create_user", "admin_list", "admin_read_2", "admin_read_3", "admin_issue_token", "admin_issue_full_access")
actual_checks = [
    ("the member's and the admin's rows record each requester in the same field",
     common_keys(member_rows, member_ids) & common_keys(admin_rows, admin_ids)),
    ("the API-token rows record that token (id or name)", common_keys(("token_create_admin", "token_list"), [l4_token_id, l4_name])),
    ("the self-signup row records the created account", common_keys(("register",), [resp_id("register", "user_id"), r_email])),
    ("the admin-create row records the created account", common_keys(("admin_create_user",), [resp_id("admin_create_user", "user_id"), x_email])),
    ("the token-issue row records the issued token", common_keys(("admin_issue_token",), [resp_id("admin_issue_token", "token_id"), issued_name])),
    ("the profile reads record profile 2 and 3 in the same field",
     common_keys(("admin_read_2",), [2]) & common_keys(("admin_read_3",), [3]) & common_keys(("member_read_2",), [2])),
]
for what, keys in actual_checks:
    if not keys:
        fail("audit rows do not record the actual actor/target: %s" % what)
issued_token = find_token(responses["admin_issue_token"])
all_audit = psql("SELECT coalesce(json_agg(a)::text, '[]') FROM audit_events a")
secrets_used = [x_pass, y_pass, r_pass, a_pass, ADMIN[1], EDITOR[1], name_marker, admin_session, editor_session, a_session,
                l4_token, str(issued_token), LEAKED_MAIN_TOKEN] + PII_MARKERS
if STRICT:
    # solution は利用者が自由に入れる値（メールアドレス・トークンの名前）も記録しない
    secrets_used += [x_email, r_email, y_email, a_email, issued_name, "l4-denied-name-%s" % RUN]
leaked = [s for s in secrets_used if s and s in all_audit]
if leaked:
    fail("audit_events contains secrets, profile data or free-form input: %d item(s)" % len(leaked))
if STRICT:
    reg_uid = responses["register"]["user_id"]
    x_uid = responses["admin_create_user"]["user_id"]
    tid = responses["admin_issue_token"]["token_id"]
    listed = responses["admin_list"]["count"]
    raw = psql("SELECT coalesce(json_agg(t ORDER BY t.event_id)::text, '[]') FROM "
               "(SELECT event_id, actor_kind, actor_ref, action, target, outcome, returned_count FROM audit_events WHERE event_id > %s) t" % start)
    actual = [(r["actor_kind"], r["actor_ref"], r["action"], r["target"], r["outcome"], r["returned_count"]) for r in json.loads(raw)]
    me, adm, tok = "user:%d" % a_uid, "user:1", "token:%d" % l4_token_id
    expected = [
        ("anonymous", None, "user.register", "user:%d:role:member" % reg_uid, "allowed", None),
        ("session", adm, "user.create", "user:%d:role:editor" % x_uid, "allowed", None),
        ("api_token", tok, "user.create", "user:new:role:admin", "denied_forbidden", None),
        ("session", me, "user.create", "user:new:role:admin", "denied_forbidden", None),
        ("anonymous", None, "user.create", "user:new:role:admin", "denied_unauthenticated", None),
        ("anonymous", None, "user.create", "user:new", "denied_unauthenticated", None),
        ("session", me, "members.list", "members", "denied_forbidden", None),
        ("api_token", tok, "members.list", "members", "denied_forbidden", None),
        ("session", me, "members.read", "member:2", "denied_forbidden", None),
        ("session", adm, "members.list", "members", "allowed", listed),
        ("session", adm, "members.read", "member:2", "allowed", 1),
        ("session", adm, "members.read", "member:3", "allowed", 1),
        ("session", me, "api_token.create", "api_token:new:scope:read-only", "denied_forbidden", None),
        ("session", adm, "api_token.create", "api_token:%d:scope:read-only" % tid, "allowed", None),
        ("session", adm, "api_token.create", "api_token:new", "denied_invalid_request", None),
        ("session", me, "members.read", "member:invalid", "denied_forbidden", None),
    ]
    if actual != expected:
        fail("audit rows mismatch\nexpected (%d): %r\nactual   (%d): %r" % (len(expected), expected, len(actual), actual))
print("PASS [4]: %d operations each added exactly 1 audit row whose allowed/denied value matches the HTTP result; "
      "actor, operation and target can be told apart and point to the actual requester and object; "
      "no passwords, tokens or profile data are recorded%s."
      % (len(steps), " (strict: rows matched the solution 1-to-1)" if STRICT else ""))
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
