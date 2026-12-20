#!/usr/bin/env python3
"""Anas Agent multi-user subscription service (stdlib only).

Each user registers with own password and own OpenMinds API key (encrypted
at rest with ENCRYPTION_KEY, never shown to admin/logs). Manual payment:
admin activates +24h per payment. Admin: ADMIN_PASSWORD env.
Local test hook: TEST_VAULT_USERNAME=<name> routes that user's model calls
through Muse Secure Vault surrogate (local only, never set in production).

Isolation model (shell): the app process must run as root (the Docker
default) ONLY so it can drop each user's shell commands to a distinct
unprivileged UID/GID (10000+user_id; kept
under 65536 so it also works in user-namespace containers) via subprocess user=/group=.
Layout: DATA and DATA/users and DATA/users/<id> are root-owned 0711
(traverse-only, cannot list); service.db is root-owned 0600;
DATA/users/<id>/workspace is 0700 owned by that user's UID;
DATA/users/<id>/private is root-owned 0700 (agent history).
So a shell child cannot read the DB, another user's workspace, the app
directory (locked 0700 in Docker), or /proc/<app-pid>/environ (different
UID). If the app is not root, run_shell fails closed unless
AGENT_ALLOW_INSECURE_SHELL=1 is set explicitly (local dev only, NEVER
in production). Shell network access is NOT blocked (see README-AR.md).
"""
import base64, datetime, gzip, hashlib, hmac, html, http.client, ipaddress, json, os
import re, secrets, signal, socket, sqlite3, ssl, subprocess, tempfile
import xml.etree.ElementTree as ET
import threading, time, urllib.error, urllib.parse, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DATA = Path(os.environ.get("AGENT_DATA", ROOT / "data")).resolve()
UID_BASE = 10000
ALLOW_INSECURE_SHELL = os.environ.get("AGENT_ALLOW_INSECURE_SHELL", "") == "1"
MAX_UPLOAD = 25 * 1024 * 1024
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
ENC_KEY = os.environ.get("ENCRYPTION_KEY", "")
TEST_VAULT_USER = os.environ.get("TEST_VAULT_USERNAME", "")
DATABASE_URL = os.environ.get("DATABASE_URL", "")
S3_ENDPOINT = os.environ.get("S3_ENDPOINT", "").rstrip("/")
S3_BUCKET = os.environ.get("S3_BUCKET", "")
S3_ACCESS_KEY = os.environ.get("S3_ACCESS_KEY_ID", "")
S3_SECRET_KEY = os.environ.get("S3_SECRET_ACCESS_KEY", "")
S3_REGION = os.environ.get("S3_REGION", "auto")
S3_PREFIX = os.environ.get("S3_PREFIX", "").strip("/")
STORAGE_ON = bool(S3_ENDPOINT and S3_BUCKET and S3_ACCESS_KEY and S3_SECRET_KEY)
HYDRATED = set()  # user ids whose workspace was pulled from object storage
MAX_SYNC_BYTES = 200 * 1024 * 1024
BASE = "https://openminds.one/v1"
MODELS = ["gpt-6.1-sol", "gpt-6-astra", "gpt-6.3-astra"]
MAX_STEPS = int(os.environ.get("AGENT_MAX_STEPS", "12"))
SESSIONS = {}   # token -> (kind, user_id, expiry) kind: user|admin
TASKS = {}      # id -> task dict (owner user_id)
TASK_SEQ = [0]
LOCK = threading.Lock()

# ---------- crypto ----------
def _keystream(key, nonce, n):
    out = b""; i = 0
    while len(out) < n:
        out += hmac.new(key, nonce + i.to_bytes(4, "big"), hashlib.sha256).digest(); i += 1
    return out[:n]

def encrypt_secret(plain):
    if not ENC_KEY: raise RuntimeError("ENCRYPTION_KEY غير مضبوط في إعدادات الخادم")
    key = hashlib.sha256(ENC_KEY.encode()).digest()
    nonce = secrets.token_bytes(16); data = plain.encode()
    ct = bytes(a ^ b for a, b in zip(data, _keystream(key, nonce, len(data))))
    tag = hmac.new(key, b"tag" + nonce + ct, hashlib.sha256).digest()
    return base64.b64encode(nonce + tag + ct).decode()

def decrypt_secret(blob):
    key = hashlib.sha256(ENC_KEY.encode()).digest()
    raw = base64.b64decode(blob); nonce, tag, ct = raw[:16], raw[16:48], raw[48:]
    if not hmac.compare_digest(tag, hmac.new(key, b"tag" + nonce + ct, hashlib.sha256).digest()):
        raise RuntimeError("فشل فك تشفير المفتاح")
    return bytes(a ^ b for a, b in zip(ct, _keystream(key, nonce, len(ct)))).decode()

def hash_pw(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200_000).hex()
    return salt, h

# ---------- filesystem layout / isolation ----------
def user_uid(uid):
    uid = int(uid)
    if not (1 <= uid <= 50000): raise ValueError("معرّف مستخدم غير صالح للعزل")
    return UID_BASE + uid

def _ensure_dir(path, mode, owner=None):
    """Create dir if needed; if root, enforce owner+mode. Never follow a
    symlink planted at path (unlink and recreate)."""
    try:
        st = os.lstat(path)
        if not os.path.isdir(path) or os.path.islink(path):
            os.unlink(path); raise FileNotFoundError
    except FileNotFoundError:
        os.mkdir(path, mode)
    if os.geteuid() == 0:
        if owner is not None: os.chown(path, owner, owner)
        os.chmod(path, mode)

def ensure_data_layout():
    DATA.mkdir(parents=True, exist_ok=True)
    if os.geteuid() == 0:
        os.chown(DATA, 0, 0); os.chmod(DATA, 0o711)
    _ensure_dir(DATA / "users", 0o711, 0 if os.geteuid() == 0 else None)
    dbfile = DATA / "service.db"
    if dbfile.exists() and os.geteuid() == 0:
        os.chown(dbfile, 0, 0); os.chmod(dbfile, 0o600)

def _fix_tree_ownership(work, uid_num):
    """Chown an existing workspace tree to the user (migration), stripping
    group/other bits. Symlinks are lchown'ed, never followed."""
    for dirpath, dirnames, filenames in os.walk(work):
        for name in dirnames + filenames:
            p = os.path.join(dirpath, name)
            try:
                os.lchown(p, uid_num, uid_num)
                if not os.path.islink(p):
                    mode = os.lstat(p).st_mode & 0o700
                    os.chmod(p, mode or (0o700 if os.path.isdir(p) else 0o600))
            except OSError:
                pass
    os.chown(work, uid_num, uid_num); os.chmod(work, 0o700)

def user_dirs(uid):
    """Return (workspace, private) ensuring the isolation layout."""
    ensure_data_layout()
    base = DATA / "users" / str(int(uid))
    work, priv = base / "workspace", base / "private"
    root = os.geteuid() == 0
    _ensure_dir(base, 0o711, 0 if root else None)
    existed = work.exists() and not work.is_symlink()
    needs_migration = root and existed and os.stat(work).st_uid != user_uid(uid)
    _ensure_dir(work, 0o700, user_uid(uid) if root else None)
    _ensure_dir(priv, 0o700, 0 if root else None)
    if needs_migration:
        _fix_tree_ownership(work, user_uid(uid))
    # migrate pre-hardening history out of the shell-visible workspace
    old = work / ".agent" / "history.json"
    if old.exists() and not (priv / "history.json").exists():
        try:
            os.replace(old, priv / "history.json")
            os.chmod(priv / "history.json", 0o600)
            os.rmdir(work / ".agent")
        except OSError:
            pass
    return work, priv

def user_work(uid):
    return user_dirs(uid)[0]

def user_private(uid):
    return user_dirs(uid)[1]

# ---------- db ----------
# Postgres (Neon/Supabase free tier) when DATABASE_URL is set, so accounts,
# subscriptions, payments, encrypted keys, settings and history survive
# free-Render restarts; local SQLite fallback for dev/tests/paid disk.
class _Cur:
    def __init__(self, cur): self._cur = cur
    def fetchone(self): return self._cur.fetchone()
    def fetchall(self): return self._cur.fetchall()
    @property
    def lastrowid(self): return getattr(self._cur, "lastrowid", None)

class _Conn:
    def __init__(self, raw, pg):
        self.raw, self.pg = raw, pg
    def execute(self, sql, params=()):
        if self.pg: sql = sql.replace("?", "%s")
        return _Cur(self.raw.execute(sql, params))
    def __enter__(self): return self
    def __exit__(self, exc, *a):
        if exc: self.raw.rollback()
        else: self.raw.commit()
        self.raw.close()
        return False

def db():
    if DATABASE_URL:
        import psycopg
        from psycopg.rows import dict_row
        return _Conn(psycopg.connect(DATABASE_URL, row_factory=dict_row,
                                     connect_timeout=15), True)
    ensure_data_layout()
    c = sqlite3.connect(DATA / "service.db"); c.row_factory = sqlite3.Row
    if os.geteuid() == 0:
        try: os.chown(DATA / "service.db", 0, 0); os.chmod(DATA / "service.db", 0o600)
        except OSError: pass
    return _Conn(c, False)

_SCHEMA = [
 """CREATE TABLE IF NOT EXISTS users(
      id {ID}, username TEXT UNIQUE, pw_salt TEXT, pw_hash TEXT,
      api_key_enc TEXT DEFAULT '', expires_at DOUBLE PRECISION DEFAULT 0,
      suspended INTEGER DEFAULT 0, created_at DOUBLE PRECISION)""",
 """CREATE TABLE IF NOT EXISTS payments(
      id {ID}, user_id INTEGER, amount TEXT, note TEXT, t DOUBLE PRECISION)""",
 """CREATE TABLE IF NOT EXISTS activations(
      id {ID}, user_id INTEGER, hours DOUBLE PRECISION,
      new_expiry DOUBLE PRECISION, t DOUBLE PRECISION)""",
 """CREATE TABLE IF NOT EXISTS task_counts(
      user_id INTEGER, day TEXT, n INTEGER, PRIMARY KEY(user_id, day))""",
 "CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT)",
 """CREATE TABLE IF NOT EXISTS user_history(
      user_id INTEGER PRIMARY KEY, data TEXT)""",
]

def init_db():
    ensure_data_layout()
    idtype = "SERIAL PRIMARY KEY" if DATABASE_URL else "INTEGER PRIMARY KEY"
    with db() as c:
        for stmt in _SCHEMA:
            sql = stmt.replace("{ID}", idtype)
            if not DATABASE_URL:
                sql = sql.replace("DOUBLE PRECISION", "REAL")
            c.execute(sql)
        for k, v in (("daily_task_cap", "40"), ("registration_open", "1")):
            c.execute("INSERT INTO settings VALUES(?,?) ON CONFLICT(k) DO NOTHING",
                      (k, v))

def load_history(uid):
    with db() as c:
        r = c.execute("SELECT data FROM user_history WHERE user_id=?", (uid,)).fetchone()
    if r:
        try: return json.loads(r["data"])
        except Exception: return []
    # migrate pre-external-DB history file if present
    hf = user_private(uid) / "history.json"
    try: return json.loads(hf.read_text(encoding="utf-8"))
    except Exception: return []

def save_history(uid, hist):
    data = json.dumps(hist[-50:], ensure_ascii=False)
    with db() as c:
        c.execute("INSERT INTO user_history VALUES(?,?) "
                  "ON CONFLICT(user_id) DO UPDATE SET data=excluded.data",
                  (uid, data))

def setting(k, default=""):
    with db() as c:
        r = c.execute("SELECT v FROM settings WHERE k=?", (k,)).fetchone()
    return r["v"] if r else default

def tasks_today(uid):
    with db() as c:
        r = c.execute("SELECT n FROM task_counts WHERE user_id=? AND day=?",
                      (uid, time.strftime("%Y-%m-%d"))).fetchone()
    return r["n"] if r else 0

# ---------- model ----------
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a): raise RuntimeError("redirect refused")

def model_call(user, model, instructions, user_text, timeout=300):
    payload = {"model": model, "instructions": instructions, "input": user_text,
               "stream": True, "max_output_tokens": 4000}
    req = urllib.request.Request(BASE + "/responses", data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "User-Agent": "codex-cli/0.156.0",
                 "Accept": "text/event-stream"}, method="POST")
    if TEST_VAULT_USER and user["username"] == TEST_VAULT_USER:
        import sys; sys.path.insert(0, "/opt/muse/skills/custom-connector-setup/bin")
        from dynamic_credentials import add_surrogate_to_request
        add_surrogate_to_request(req, "custom.openminds", allowed_hosts=["openminds.one"])
    elif user["api_key_enc"]:
        req.add_header("Authorization", "Bearer " + decrypt_secret(user["api_key_enc"]))
    else:
        raise RuntimeError("أدخل مفتاح OpenMinds الخاص بك أولاً من إعدادات حسابك")
    parts, usage = [], {}
    try:
        with urllib.request.build_opener(NoRedirect()).open(req, timeout=timeout) as r:
            for raw in r:
                line = raw.decode("utf-8", "replace").strip()
                if not line.startswith("data:"): continue
                data = line[5:].strip()
                if data == "[DONE]": break
                try: ev = json.loads(data)
                except json.JSONDecodeError: continue
                if ev.get("type") == "response.output_text.delta":
                    parts.append(ev.get("delta", ""))
                elif ev.get("type") in ("response.completed", "response.incomplete"):
                    usage = (ev.get("response") or {}).get("usage") or {}
                    if not parts:
                        for item in (ev.get("response") or {}).get("output") or []:
                            for b in item.get("content") or []:
                                if b.get("text"): parts.append(b["text"])
                elif ev.get("type") in ("error", "response.failed"):
                    raise RuntimeError("خطأ من النموذج: " + json.dumps(ev, ensure_ascii=False)[:400])
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"HTTP {e.code}: " + e.read().decode("utf-8", "replace")[:600])
    return "".join(parts), usage


# ---------- external object storage (S3-compatible: R2 / Supabase) ----------
# When S3_* env is set, each user's workspace lives in the bucket under
# users/<id>/workspace/ and the local dir is a temp cache: hydrated once
# per process before first access, synced back after tasks/uploads.
# Single-instance assumption (free Render = 1 instance).
def _s3_key(uid, rel=""):
    base = f"users/{int(uid)}/workspace"
    if S3_PREFIX: base = f"{S3_PREFIX}/{base}"
    return base + ("/" + rel if rel else "/")

def _s3_request(method, key, body=b"", query=""):
    """SigV4-signed path-style request. Returns (status, bytes)."""
    u = urllib.parse.urlparse(S3_ENDPOINT)
    path = "/" + S3_BUCKET + ("/" + urllib.parse.quote(key, safe="/~") if key else "")
    now = datetime.datetime.now(datetime.timezone.utc)
    amzdate = now.strftime("%Y%m%dT%H%M%SZ"); datestamp = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(body).hexdigest()
    headers = {"host": u.netloc, "x-amz-content-sha256": payload_hash,
               "x-amz-date": amzdate}
    signed = ";".join(sorted(headers))
    canon_headers = "".join(f"{k}:{headers[k]}\n" for k in sorted(headers))
    canon = "\n".join([method, path, query, canon_headers, signed, payload_hash])
    scope = f"{datestamp}/{S3_REGION}/s3/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amzdate, scope,
                          hashlib.sha256(canon.encode()).hexdigest()])
    def sign(k, msg): return hmac.new(k, msg.encode(), hashlib.sha256).digest()
    k = sign(("AWS4" + S3_SECRET_KEY).encode(), datestamp)
    k = sign(k, S3_REGION); k = sign(k, "s3"); k = sign(k, "aws4_request")
    sig = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
    req = urllib.request.Request(
        f"{S3_ENDPOINT}{path}" + (f"?{query}" if query else ""),
        data=body if method in ("PUT", "POST") else None, method=method,
        headers={**headers, "Authorization":
                 f"AWS4-HMAC-SHA256 Credential={S3_ACCESS_KEY}/{scope}, "
                 f"SignedHeaders={signed}, Signature={sig}"})
    try:
        with urllib.request.build_opener(NoRedirect()).open(req, timeout=60) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()

def _s3_list(prefix):
    keys, token = [], ""
    while True:
        q = {"list-type": "2", "prefix": prefix}
        if token: q["continuation-token"] = token
        query = urllib.parse.urlencode(sorted(q.items()))
        status, body = _s3_request("GET", "", query=query)
        if status != 200:
            raise RuntimeError(f"تخزين خارجي: قائمة فشلت HTTP {status}")
        root = ET.fromstring(body)
        ns = {"s": "http://s3.amazonaws.com/doc/2006-03-01/"}
        for el in root.findall(".//s:Contents/s:Key", ns) or root.findall(".//Contents/Key"):
            keys.append(el.text)
        trunc = root.findtext(".//s:IsTruncated", namespaces=ns) or root.findtext(".//IsTruncated")
        if (trunc or "").lower() != "true": break
        token = (root.findtext(".//s:NextContinuationToken", namespaces=ns)
                 or root.findtext(".//NextContinuationToken") or "")
        if not token: break
    return keys

def hydrate_workspace(uid):
    """Pull the user's files from object storage once per process."""
    if not STORAGE_ON or uid in HYDRATED: return
    work = user_work(uid); prefix = _s3_key(uid)
    total = 0
    for key in _s3_list(prefix):
        rel = key[len(prefix):]
        if not rel or rel.endswith("/") or ".." in Path(rel).parts: continue
        status, body = _s3_request("GET", key)
        if status != 200: continue
        total += len(body)
        if total > MAX_SYNC_BYTES:
            raise RuntimeError("مساحة التخزين الخارجية أكبر من الحد المسموح")
        write_workspace_bytes(work, rel, body, user_uid(uid))
    HYDRATED.add(uid)

def sync_workspace(uid):
    """Push local workspace to object storage; delete remote orphans.
    Symlinks and .tmp are never synced."""
    if not STORAGE_ON: return
    work = user_work(uid); prefix = _s3_key(uid)
    local = {}
    for dirpath, dirnames, filenames in os.walk(work):
        dirnames[:] = [d for d in dirnames if d != ".tmp"
                       and not os.path.islink(os.path.join(dirpath, d))]
        for name in filenames:
            p = Path(dirpath) / name
            if p.is_symlink(): continue
            local[str(p.relative_to(work))] = p
    total = sum(p.lstat().st_size for p in local.values())
    if total > MAX_SYNC_BYTES:
        raise RuntimeError("مساحة العمل أكبر من حد المزامنة (200MB)")
    for rel, p in local.items():
        status, _ = _s3_request("PUT", prefix + rel,
                                read_workspace_bytes(work, rel))
        if status not in (200, 201):
            raise RuntimeError(f"تخزين خارجي: رفع {rel} فشل HTTP {status}")
    for key in _s3_list(prefix):
        if key[len(prefix):] not in local:
            _s3_request("DELETE", key)

# ---------- tools (per-user workspace) ----------
SENSITIVE_SHELL = re.compile(r"\b(rm\s+-rf|sudo|mkfs|dd\s|shutdown|reboot|curl[^|]*\|\s*(sh|bash)|wget[^|]*\|\s*(sh|bash)|chmod\s+777|>\s*/|git\s+push|npm\s+publish)\b")

def safe_path(work, rel):
    """Resolve rel inside work; reject absolute/escaping paths (incl. via
    symlinks, since resolve() follows them)."""
    if not isinstance(rel, str) or not rel: raise ValueError("مسار غير صالح")
    p = (work / rel).resolve()
    if work not in p.parents and p != work: raise ValueError("المسار خارج مساحة عملك")
    return p

def _rel_parts(rel):
    if not isinstance(rel, str) or not rel or os.path.isabs(rel):
        raise ValueError("المسار خارج مساحة عملك")
    parts = [p for p in Path(rel).parts if p not in (".", "")]
    if any(p == ".." for p in parts): raise ValueError("المسار خارج مساحة عملك")
    return parts

def _open_parent(work, rel, create=False, uid_num=None):
    """Open parent dir of rel component-by-component with O_NOFOLLOW, so a
    symlink planted by the user's shell can never redirect the root app
    process outside the workspace. Returns (parent_fd, last_name)."""
    parts = _rel_parts(rel)
    if not parts: raise ValueError("مسار غير صالح")
    fd = os.open(work, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in parts[:-1]:
            try:
                nfd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except FileNotFoundError:
                if not create: raise
                os.mkdir(part, 0o700, dir_fd=fd)
                if uid_num is not None and os.geteuid() == 0:
                    os.chown(part, uid_num, uid_num, dir_fd=fd, follow_symlinks=False)
                nfd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd); fd = nfd
    except BaseException:
        os.close(fd); raise
    return fd, parts[-1]

def read_workspace_bytes(work, rel, limit=None):
    fd, name = _open_parent(work, rel)
    try:
        f = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
    finally:
        os.close(fd)
    with os.fdopen(f, "rb") as fh:
        return fh.read() if limit is None else fh.read(limit)

def write_workspace_bytes(work, rel, data, uid_num):
    fd, name = _open_parent(work, rel, create=True, uid_num=uid_num)
    try:
        # O_NOFOLLOW: if name is a planted symlink this fails instead of
        # following it (e.g. onto the service DB) as root.
        f = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
                    0o600, dir_fd=fd)
    finally:
        os.close(fd)
    with os.fdopen(f, "wb") as fh:
        if os.geteuid() == 0:
            os.fchown(fh.fileno(), uid_num, uid_num)
            mode = os.fstat(fh.fileno()).st_mode & 0o700
            os.fchmod(fh.fileno(), mode or 0o600)
        fh.write(data)
    return len(data)

# --- shell: dropped to the user's own UID, minimal env, resource limits ---
_SHELL_LAUNCHER = (
    "import os,resource,signal,sys\n"
    "signal.signal(signal.SIGXFSZ, signal.SIG_IGN)\n"
    "for res,lim in [(resource.RLIMIT_CPU,90),(resource.RLIMIT_FSIZE,100*1024*1024),"
    "(resource.RLIMIT_NOFILE,256),(resource.RLIMIT_NPROC,128),"
    "(resource.RLIMIT_CORE,0),(resource.RLIMIT_AS,1024*1024*1024)]:\n"
    "    try: resource.setrlimit(res,(lim,lim))\n"
    "    except Exception: pass\n"
    "os.execv('/bin/sh',['/bin/sh','-c',sys.argv[1]])\n"
)

def make_tools(work, uid):
    uid_num = user_uid(uid)
    def list_files(a):
        base = safe_path(work, a.get("path", "."))
        if base.is_symlink(): raise ValueError("روابط رمزية غير مسموحة")
        out = []
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames
                           if not os.path.islink(os.path.join(dirpath, d))]
            for name in sorted(dirnames + filenames):
                p = Path(dirpath) / name
                rel = str(p.relative_to(work))
                if p.is_symlink(): out.append(rel + " (رابط رمزي)")
                elif p.is_dir(): out.append(rel + "/")
                else: out.append(f"{rel} ({p.lstat().st_size}B)")
                if len(out) >= 200: return "\n".join(out)
        return "\n".join(out) or "(فارغ)"
    def read_file(a):
        return read_workspace_bytes(work, a["path"], 20000).decode("utf-8", "replace")
    def write_file(a):
        n = write_workspace_bytes(work, a["path"],
                                  a.get("content", "").encode("utf-8"), uid_num)
        return f"كُتب {a['path']} ({n} بايت)"
    def delete_file(a):
        fd, name = _open_parent(work, a["path"])
        try:
            if os.path.isdir(os.path.join(work, a["path"])) and not os.path.islink(os.path.join(work, a["path"])):
                raise ValueError("حذف المجلدات غير مسموح")
            os.unlink(name, dir_fd=fd)
        finally:
            os.close(fd)
        return f"حُذف {a['path']}"
    def run_shell(a):
        command = a["command"]
        if os.geteuid() != 0 and not ALLOW_INSECURE_SHELL:
            raise RuntimeError(
                "الأوامر معطلة: الخادم لا يعمل كـroot فلا يمكن عزل المستخدمين "
                "(في الإنتاج شغّل حاوية Docker كما هي؛ محلياً فقط يمكن "
                "AGENT_ALLOW_INSECURE_SHELL=1 على مسؤوليتك)")
        tmp = work / ".tmp"
        _ensure_dir(tmp, 0o700, uid_num if os.geteuid() == 0 else None)
        env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(work),
               "USER": f"agent{uid}", "LOGNAME": f"agent{uid}",
               "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TERM": "dumb",
               "TMPDIR": str(tmp), "GIT_CONFIG_NOSYSTEM": "1"}
        kwargs = dict(cwd=work, env=env, stdin=subprocess.DEVNULL,
                      start_new_session=True)
        if os.geteuid() == 0:
            # Real isolation: distinct unprivileged UID/GID per user.
            kwargs.update(user=uid_num, group=uid_num, extra_groups=[],
                          umask=0o077)
            argv = ["/usr/local/bin/python3", "-c", _SHELL_LAUNCHER, command]
            if not os.path.exists(argv[0]):
                import shutil; argv[0] = shutil.which("python3") or "python3"
        else:  # ALLOW_INSECURE_SHELL, checked above
            argv = ["/bin/sh", "-c", command]  # local dev only, no isolation
        with tempfile.TemporaryFile() as out_f, tempfile.TemporaryFile() as err_f:
            proc = subprocess.Popen(argv, stdout=out_f, stderr=err_f, **kwargs)
            timed_out = False
            try:
                proc.wait(timeout=120)
            except subprocess.TimeoutExpired:
                timed_out = True
            # kill the whole session group: no leftover background processes
            try: os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError): pass
            try: proc.wait(timeout=10)
            except subprocess.TimeoutExpired: pass
            def tail(fh, n):
                fh.seek(0, os.SEEK_END); size = fh.tell()
                fh.seek(max(0, size - n)); return fh.read().decode("utf-8", "replace")
            note = " (انتهت المهلة 120 ثانية وقُتلت العملية)" if timed_out else ""
            return (f"exit={proc.returncode}{note}\nstdout:\n{tail(out_f, 6000)}"
                    f"\nstderr:\n{tail(err_f, 3000)}")
    def fetch_url(a):
        return fetch_url_safe(a["url"])
    return {"list_files": list_files, "read_file": read_file, "write_file": write_file,
            "delete_file": delete_file, "run_shell": run_shell, "fetch_url": fetch_url}

# --- fetch_url with SSRF protection ---
_BLOCKED_NETS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
    "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
    "::/128", "::1/128", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64",
    "2001::/32", "2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10",
    "ff00::/8")]

def _ip_is_public(ip):
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if any(ip in net for net in _BLOCKED_NETS if ip.version == net.version):
        return False
    return bool(ip.is_global and not ip.is_private and not ip.is_loopback
                and not ip.is_link_local and not ip.is_multicast
                and not ip.is_reserved and not ip.is_unspecified)

def _resolve_public(host_ascii, port):
    """Resolve and require EVERY result to be a public IP (fail closed).
    Returns (family, sockaddr) to connect to directly, so DNS cannot be
    rebound between check and connect."""
    try:
        infos = socket.getaddrinfo(host_ascii, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise ValueError(f"تعذر حل اسم المضيف: {e}")
    if not infos: raise ValueError("تعذر حل اسم المضيف")
    chosen = None
    for family, _type, _proto, _canon, sockaddr in infos:
        ip = ipaddress.ip_address(sockaddr[0])
        if not _ip_is_public(ip):
            raise ValueError("رابط مرفوض: يشير إلى عنوان داخلي أو خاص")
        if chosen is None: chosen = (family, sockaddr)
    return chosen

def _fetch_once(url):
    """One HTTP(S) GET to a validated public IP. Returns
    (status, headers_dict_lower, body_bytes). TLS SNI/cert use hostname."""
    u = urllib.parse.urlparse(url)
    if u.scheme not in ("http", "https"):
        raise ValueError("رابط مرفوض: http/https فقط")
    if u.username or u.password:
        raise ValueError("رابط مرفوض: بيانات دخول داخل الرابط")
    host = u.hostname
    if not host: raise ValueError("رابط غير صالح")
    try:
        port = u.port or (443 if u.scheme == "https" else 80)
    except ValueError:
        raise ValueError("رابط غير صالح: منفذ")
    if not (1 <= port <= 65535): raise ValueError("رابط غير صالح: منفذ")
    try:
        host_ascii = host.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        raise ValueError("رابط غير صالح: اسم مضيف")
    family, sockaddr = _resolve_public(host_ascii, port)
    raw = socket.socket(family, socket.SOCK_STREAM)
    raw.settimeout(15)
    raw.connect(sockaddr)
    if u.scheme == "https":
        ctx = ssl.create_default_context()
        raw = ctx.wrap_socket(raw, server_hostname=host_ascii)
    conn = http.client.HTTPConnection(host_ascii, port, timeout=15)
    conn.sock = raw
    path = urllib.parse.quote(u.path or "/", safe="/%:@&=$,;~+!*'()[]-._")
    if u.query: path += "?" + u.query
    host_hdr = f"[{host_ascii}]" if ":" in host_ascii else host_ascii
    if port not in (80, 443): host_hdr += f":{port}"
    try:
        conn.request("GET", path, headers={
            "Host": host_hdr, "User-Agent": "Mozilla/5.0",
            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
            "Accept-Encoding": "identity", "Connection": "close"})
        resp = conn.getresponse()
        body = resp.read(300001)
        headers = {k.lower(): v for k, v in resp.getheaders()}
        charset = resp.msg.get_content_charset() or "utf-8"
        return resp.status, headers, body, charset
    finally:
        conn.close()

def fetch_url_safe(url, max_redirects=5):
    for _ in range(max_redirects + 1):
        status, headers, body, charset = _fetch_once(url)
        if status in (301, 302, 303, 307, 308):
            loc = headers.get("location")
            if not loc: raise RuntimeError(f"HTTP {status} بلا وجهة تحويل")
            url = urllib.parse.urljoin(url, loc)  # re-validated next loop
            continue
        if status != 200:
            raise RuntimeError(f"HTTP {status}")
        if headers.get("content-encoding", "").lower() == "gzip":
            try: body = gzip.decompress(body)
            except OSError: pass
        text = body[:300000].decode(charset, "replace")
        text = re.sub(r"<script.*?</script>|<style.*?</style>", " ", text, flags=re.S | re.I)
        return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", text)))[:12000]
    raise RuntimeError("تحويلات كثيرة جداً")

def needs_approval(action):
    t, a = action.get("tool"), action.get("args") or {}
    if t == "delete_file": return f"حذف الملف {a.get('path')}"
    if t == "run_shell" and SENSITIVE_SHELL.search(a.get("command", "")):
        return f"أمر حساس: {a.get('command')}"
    return None

SYSTEM = """أنت وكيل ذكاء خاص بالمستخدم يعمل داخل مساحة عمل معزولة على خادمه.
في كل رد أخرج كائن JSON واحداً فقط بلا أي نص حوله، بأحد شكلين:
{"tool":"اسم_الأداة","args":{...},"note":"شرح قصير بالعربية"}
{"final":"النتيجة النهائية بالعربية"}
الأدوات: list_files{path}, read_file{path}, write_file{path,content}, delete_file{path}, run_shell{command}, fetch_url{url}
القواعد: مسارات نسبية داخل مساحة العمل فقط. تحقق بأداة قبل final. لا أسرار. كن مختصراً ودقيقاً."""

def parse_action(text):
    text = re.sub(r"^```(?:json)?|```$", "", text.strip(), flags=re.M).strip()
    for cand in [text] + re.findall(r"\{.*\}", text, flags=re.S):
        try:
            obj = json.loads(cand)
            if isinstance(obj, dict) and ("tool" in obj or "final" in obj): return obj
        except Exception: continue
    return None

def run_task(tid, user, goal, model):
    task = TASKS[tid]
    try: hydrate_workspace(user["id"])
    except Exception as e:
        task["status"] = "خطأ"; task["result"] = str(e)
        task["steps"].append({"kind": "error", "text": str(e)}); return
    work = user_work(user["id"]); tools = make_tools(work, user["id"])
    def log(kind, text): task["steps"].append({"kind": kind, "text": str(text)[:4000]})
    try:
        transcript = f"الهدف: {goal}\n"
        for step in range(1, MAX_STEPS + 1):
            task["status"] = f"خطوة {step}/{MAX_STEPS}: يفكر"
            reply, usage = model_call(user, model, SYSTEM, transcript)
            if usage: log("usage", f"tokens: {usage.get('total_tokens','?')}")
            action = parse_action(reply)
            if action is None:
                log("repair", "رد غير صالح، طلب إصلاح")
                transcript += "\nردك السابق لم يكن JSON صالحاً. أعد الرد بكائن JSON واحد فقط.\n"; continue
            if "final" in action:
                task["result"] = action["final"]; task["status"] = "اكتمل"; log("final", action["final"])
                h = load_history(user["id"])
                h.append({"goal": goal, "model": model, "result": action["final"], "t": time.time()})
                save_history(user["id"], h)
                return
            tool, args = action.get("tool"), action.get("args") or {}
            log("tool", f"{tool} {json.dumps(args, ensure_ascii=False)[:400]} — {action.get('note','')}")
            if tool not in tools:
                obs = f"أداة غير معروفة: {tool}"
            else:
                why = needs_approval(action)
                if why:
                    task["pending"] = {"why": why, "decision": None}
                    task["status"] = "بانتظار موافقتك"; log("approval", why)
                    while task["pending"] and task["pending"]["decision"] is None: time.sleep(0.5)
                    if not task["pending"] or not task["pending"]["decision"]:
                        task["pending"] = None
                        transcript += "\nملاحظة: رفض المستخدم هذا الفعل. اختر طريقاً آخر أو أنهِ.\n"; continue
                    task["pending"] = None
                try: obs = tools[tool](args)
                except Exception as e: obs = f"خطأ: {e}"
            log("obs", obs[:1200])
            transcript += f"\nنفذت {tool} وكانت النتيجة:\n{obs[:6000]}\nتابع نحو الهدف.\n"
        task["result"] = "وصل الوكيل حد الخطوات دون إنهاء."
        task["status"] = "توقف عند حد الخطوات"; log("final", task["result"])
    except Exception as e:
        task["status"] = "خطأ"; task["result"] = str(e); log("error", e)
    finally:
        try: sync_workspace(user["id"])
        except Exception as e: log("error", f"مزامنة التخزين: {e}")

# ---------- pages ----------
CSS = """body{font-family:system-ui;background:#0f172a;color:#e2e8f0;margin:0;padding:14px;max-width:680px;margin:auto}
.card{background:#111827;border:1px solid #1f2937;border-radius:14px;padding:14px;margin-bottom:12px}
button{background:#0ea5e9;color:#fff;border:0;border-radius:10px;padding:10px 14px;font-weight:700;cursor:pointer}
button.alt{background:#1e293b;color:#e2e8f0;border:1px solid #334155}
button.on{background:#0284c7;outline:2px solid #7dd3fc}
button.danger{background:#b91c1c}
textarea,input,select{width:100%;box-sizing:border-box;background:#020617;color:#e2e8f0;border:1px solid #334155;border-radius:12px;padding:11px;margin-top:6px}
#log{font-size:13px;line-height:1.8;white-space:pre-wrap;word-break:break-word}
.tool{color:#93c5fd}.obs{color:#94a3b8}.final{color:#6ee7b7}.error,.approval{color:#fca5a5}.usage{color:#64748b}
a{color:#7dd3fc}.row{display:flex;gap:8px;flex-wrap:wrap}.row>*{flex:1}
table{width:100%;border-collapse:collapse;font-size:13px}td,th{padding:7px;border-bottom:1px solid #1f2937;text-align:right}
.badge{padding:2px 9px;border-radius:999px;font-size:12px}.ok{background:#14532d;color:#bbf7d0}.off{background:#450a0a;color:#fecaca}"""

def page(title, body):
    return (f'<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>{title}</title><style>{CSS}</style></head><body>{body}</body></html>')

AUTH_PAGE = page("وكيل أنس", """
<div class="card"><b style="font-size:20px">خدمة الوكيل الخاص</b>
<p style="color:#94a3b8">بيئة وكيل ذكاء خاصة بك: مفتاح OpenMinds الخاص بك، ملفاتك المعزولة، اشتراك يومي يُفعَّل بعد الدفع.</p></div>
<div class="card"><b>تسجيل الدخول</b>
<input id="lu" placeholder="اسم المستخدم"><input id="lp" type="password" placeholder="كلمة السر">
<button style="width:100%;margin-top:10px" onclick="login()">دخول</button></div>
<div class="card"><b>حساب جديد</b>
<input id="ru" placeholder="اسم مستخدم جديد"><input id="rp" type="password" placeholder="كلمة سر قوية">
<button class="alt" style="width:100%;margin-top:10px" onclick="register()">إنشاء حساب</button>
<p style="color:#64748b;font-size:12px">بعد إنشاء الحساب ضع مفتاحك الخاص، ثم ادفع وسيُفعَّل اشتراكك 24 ساعة.</p></div>
<script>
async function post(p,b){const r=await fetch(p,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)});return[r.status,await r.json()];}
async function login(){const[s,d]=await post('/api/login',{username:lu.value,password:lp.value});
if(s==200)location='/app';else alert(d.error);}
async function register(){const[s,d]=await post('/api/register',{username:ru.value,password:rp.value});
if(s==200)location='/app';else alert(d.error);}
</script>""")

APP_PAGE = page("وكيلي", """
<div class="card"><b style="font-size:19px">وكيلي الخاص</b>
<span id="sub" class="badge ok" style="float:left"></span>
<div class="row" style="margin-top:12px">
<button id="m-sol" class="on" onclick="setModel('gpt-6.1-sol')">gpt-6.1-sol</button>
<button id="m-astra" class="alt" onclick="setModel('gpt-6-astra')">gpt-6-astra</button>
<button class="alt" onclick="logout()">خروج</button></div></div>
<div class="card" id="locked" style="display:none;border-color:#b45309">
<b>🔒 اشتراكك غير مفعَّل</b><p>ادفع ثم أخبر المدير ليُفعِّل لك 24 ساعة. ملفاتك ومفتاحك محفوظان.</p></div>
<div class="card"><textarea id="goal" rows="3" placeholder="اكتب مهمتك هنا..."></textarea>
<button style="width:100%;margin-top:8px" onclick="run()">تشغيل الوكيل</button>
<div id="status" style="color:#94a3b8;margin-top:8px"></div></div>
<div class="card" id="approve" style="display:none;border-color:#b45309">
<b>⚠️ فعل حساس يحتاج موافقتك</b><div id="approveWhy" style="margin:8px 0"></div>
<div class="row"><button onclick="decide(true)">أوافق</button>
<button class="alt" onclick="decide(false)">أرفض</button></div></div>
<div class="card"><b>سجل الخطوات</b><div id="log">لا مهام بعد.</div></div>
<div class="card"><b>ملفاتي</b><div id="files" style="font-size:13px;line-height:2"></div>
<div class="row"><input type="file" id="up"><button class="alt" onclick="upload()">رفع</button>
<button class="alt" onclick="loadFiles()">تحديث</button></div></div>
<div class="card"><b>مفتاح OpenMinds الخاص بي</b>
<div id="keyState" style="color:#94a3b8;margin:6px 0"></div>
<input id="key" type="password" placeholder="الصق مفتاحك هنا (يُخزن مشفراً ولا يراه المدير)">
<div class="row" style="margin-top:8px"><button onclick="saveKey()">حفظ المفتاح</button>
<button class="danger" onclick="delKey()">حذف المفتاح</button></div></div>
<script>
let model='gpt-6.1-sol',tid=null;
function setModel(m){model=m;mSol();}function mSol(){
document.getElementById('m-sol').className=model.endsWith('sol')?'on':'alt';
document.getElementById('m-astra').className=model.endsWith('astra')?'on':'alt';}
async function me(){const r=await fetch('/api/me');if(r.status!=200){location='/';return;}
const d=await r.json();const sub=document.getElementById('sub');
if(d.active){sub.textContent='مفعَّل حتى '+new Date(d.expires_at*1000).toLocaleString('ar');sub.className='badge ok';}
else{sub.textContent='غير مفعَّل';sub.className='badge off';document.getElementById('locked').style.display='block';}
document.getElementById('keyState').textContent=d.has_key?'المفتاح محفوظ مشفراً ✓':'لا مفتاح بعد';}
async function run(){const goal=document.getElementById('goal').value.trim();if(!goal)return;
const r=await fetch('/api/run',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({goal,model})});
const d=await r.json();if(d.error){alert(d.error);return;}tid=d.id;poll();}
async function poll(){if(!tid)return;const r=await fetch('/api/task/'+tid);const d=await r.json();
document.getElementById('status').textContent=d.status;
document.getElementById('log').innerHTML=d.steps.map(s=>'<div class="'+s.kind+'">'+s.text.replace(/</g,'&lt;')+'</div>').join('')||'يعمل...';
const ap=document.getElementById('approve');
if(d.pending){ap.style.display='block';document.getElementById('approveWhy').textContent=d.pending.why;}
else ap.style.display='none';
if(d.status!=='اكتمل'&&d.status!=='خطأ'&&!d.status.startsWith('توقف'))setTimeout(poll,1200);else loadFiles();}
async function decide(ok){await fetch('/api/approve/'+tid,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ok})});poll();}
async function loadFiles(){const r=await fetch('/api/files');const d=await r.json();
document.getElementById('files').innerHTML=(d.files||[]).map(f=>'<a href="/api/download?path='+encodeURIComponent(f)+'">'+f+'</a>').join('<br>')||'فارغة';}
async function upload(){const f=document.getElementById('up').files[0];if(!f)return;
await fetch('/api/upload?name='+encodeURIComponent(f.name),{method:'POST',body:f});loadFiles();}
async function saveKey(){const k=document.getElementById('key').value.trim();if(!k)return;
const r=await fetch('/api/key',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({key:k})});
const d=await r.json();alert(d.error||'حُفظ المفتاح مشفراً');document.getElementById('key').value='';me();}
async function delKey(){await fetch('/api/key/delete',{method:'POST'});me();}
async function logout(){await fetch('/api/logout',{method:'POST'});location='/';}
me();loadFiles();
</script>""")

ADMIN_PAGE = page("الإدارة", """
<div class="card"><b style="font-size:19px">لوحة إدارة الخدمة</b>
<button class="alt" style="float:left" onclick="logout()">خروج</button></div>
<div class="card"><b>المستخدمون</b><div id="users"></div></div>
<div class="card"><b>الإعدادات</b>
<label>حد المهام اليومي لكل مستخدم</label><input id="cap" type="number">
<label>التسجيل</label><select id="reg"><option value="1">مفتوح</option><option value="0">مغلق</option></select>
<button style="width:100%;margin-top:10px" onclick="saveSettings()">حفظ الإعدادات</button></div>
<div class="card"><b>سجل الدفعات والتفعيلات</b><div id="log" style="font-size:13px;line-height:1.9"></div></div>
<script>
async function load(){const r=await fetch('/api/admin/overview');if(r.status!=200){location='/admin/login';return;}
const d=await r.json();document.getElementById('cap').value=d.daily_task_cap;
document.getElementById('reg').value=d.registration_open;
document.getElementById('users').innerHTML='<table><tr><th>المستخدم</th><th>الحالة</th><th>الانتهاء</th><th>مهام اليوم</th><th></th></tr>'+
d.users.map(u=>'<tr><td>'+u.username+'</td><td>'+(u.suspended?'<span class="badge off">موقوف</span>':u.active?'<span class="badge ok">مفعَّل</span>':'<span class="badge off">منتهي</span>')+'</td><td>'+
(u.expires_at?new Date(u.expires_at*1000).toLocaleString('ar'):'—')+'</td><td>'+u.tasks_today+'</td>'+
'<td><button onclick="activate('+u.id+')">تفعيل 24 ساعة</button> '+
'<button class="alt" onclick="suspend('+u.id+','+(!u.suspended)+')">'+(u.suspended?'رفع الإيقاف':'إيقاف')+'</button></td></tr>').join('')+'</table>';
document.getElementById('log').innerHTML=d.log.map(l=>new Date(l.t*1000).toLocaleString('ar')+' — '+l.text).join('<br>')||'لا سجل بعد';}
async function activate(id){const amount=prompt('مبلغ الدفعة (للتوثيق):','');if(amount===null)return;
const note=prompt('ملاحظة الدفع:','')||'';
await fetch('/api/admin/activate',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({user_id:id,amount,note})});load();}
async function suspend(id,on){await fetch('/api/admin/suspend',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({user_id:id,suspended:on})});load();}
async function saveSettings(){await fetch('/api/admin/settings',{method:'POST',headers:{'Content-Type':'application/json'},
body:JSON.stringify({daily_task_cap:document.getElementById('cap').value,registration_open:document.getElementById('reg').value})});alert('حُفظت');}
async function logout(){await fetch('/api/logout',{method:'POST'});location='/';}
load();
</script>""")

ADMIN_LOGIN = page("دخول المدير", """
<div class="card" style="max-width:360px;margin:12vh auto"><b>لوحة الإدارة</b>
<input id="pw" type="password" placeholder="كلمة سر المدير">
<button style="width:100%;margin-top:10px" onclick="login()">دخول</button></div>
<script>async function login(){const r=await fetch('/api/admin/login',{method:'POST',
headers:{'Content-Type':'application/json'},body:JSON.stringify({password:pw.value})});
if(r.status==200)location='/admin';else alert('كلمة سر خاطئة');}</script>""")

# ---------- http ----------
def session(handler):
    m = re.search(r"agent_session=([A-Za-z0-9_-]+)", handler.headers.get("Cookie", ""))
    if not m: return None
    s = SESSIONS.get(m.group(1))
    if not s or s[2] < time.time(): return None
    return s  # (kind, uid, expiry)

def get_user(uid):
    with db() as c:
        return c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()

def is_active(u):
    return bool(u) and not u["suspended"] and u["expires_at"] > time.time()

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_body(self, body, ctype="text/html; charset=utf-8", code=200, extra=None):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers(); self.wfile.write(b)
    def json(self, obj, code=200): self.send_body(json.dumps(obj, ensure_ascii=False), "application/json", code)
    def read_json(self):
        n = int(self.headers.get("Content-Length", 0))
        return json.loads(self.rfile.read(n) or b"{}")
    def set_session(self, kind, uid):
        tok = secrets.token_urlsafe(32); SESSIONS[tok] = (kind, uid, time.time() + 7 * 86400)
        return {"Set-Cookie": f"agent_session={tok}; HttpOnly; Path=/; SameSite=Lax; Max-Age=604800"}
    def require_user(self):
        s = session(self)
        if not s or s[0] != "user": self.json({"error": "سجل الدخول أولاً"}, 401); return None
        u = get_user(s[1])
        if not u: self.json({"error": "لا حساب"}, 401); return None
        return u
    def require_admin(self):
        s = session(self)
        if not s or s[0] != "admin": self.json({"error": "دخول المدير مطلوب"}, 401); return False
        return True

    def do_GET(self):
        u = urllib.parse.urlparse(self.path); q = urllib.parse.parse_qs(u.query)
        if u.path == "/health": return self.json({"ok": True})
        if u.path == "/":
            s = session(self)
            return self.send_body(APP_PAGE if s and s[0] == "user" else AUTH_PAGE)
        if u.path == "/app":
            s = session(self)
            return self.send_body(APP_PAGE if s and s[0] == "user" else AUTH_PAGE)
        if u.path == "/admin/login": return self.send_body(ADMIN_LOGIN)
        if u.path == "/admin":
            s = session(self)
            return self.send_body(ADMIN_PAGE if s and s[0] == "admin" else ADMIN_LOGIN)
        if u.path == "/api/me":
            user = self.require_user()
            if not user: return
            return self.json({"username": user["username"], "active": is_active(user),
                              "expires_at": user["expires_at"], "has_key": bool(user["api_key_enc"])})
        if u.path == "/api/files":
            user = self.require_user()
            if not user: return
            try: hydrate_workspace(user["id"])
            except Exception as e: return self.json({"error": str(e)}, 502)
            work = user_work(user["id"])
            files = []
            for dirpath, dirnames, filenames in os.walk(work):
                dirnames[:] = [d for d in dirnames if d != ".tmp"
                               and not os.path.islink(os.path.join(dirpath, d))]
                for name in sorted(filenames):
                    p = Path(dirpath) / name
                    if not p.is_symlink():
                        files.append(str(p.relative_to(work)))
            return self.json({"files": sorted(files)})
        if u.path == "/api/download":
            user = self.require_user()
            if not user: return
            try: hydrate_workspace(user["id"])
            except Exception as e: return self.json({"error": str(e)}, 502)
            work = user_work(user["id"])
            try:
                safe_path(work, q["path"][0])
                data = read_workspace_bytes(work, q["path"][0])
            except FileNotFoundError:
                return self.json({"error": "لا ملف"}, 404)
            except Exception as e:
                return self.json({"error": str(e)}, 400)
            return self.send_body(data, "application/octet-stream",
                extra={"Content-Disposition":
                       f'attachment; filename="{Path(q["path"][0]).name}"'})
        if u.path.startswith("/api/task/"):
            user = self.require_user()
            if not user: return
            t = TASKS.get(u.path.rsplit("/", 1)[1])
            if not t or t["owner"] != user["id"]: return self.json({"error": "لا مهمة"}, 404)
            return self.json({"status": t["status"], "steps": t["steps"],
                              "pending": ({"why": t["pending"]["why"]} if t["pending"] else None),
                              "result": t["result"]})
        if u.path == "/api/admin/overview":
            if not self.require_admin(): return
            with db() as c:
                users = c.execute("SELECT id,username,expires_at,suspended FROM users ORDER BY id").fetchall()
                pays = c.execute("SELECT p.*,u.username FROM payments p JOIN users u ON u.id=p.user_id ORDER BY p.id DESC LIMIT 50").fetchall()
                acts = c.execute("SELECT a.*,u.username FROM activations a JOIN users u ON u.id=a.user_id ORDER BY a.id DESC LIMIT 50").fetchall()
            log = [{"t": p["t"], "text": f"دفعة {p['amount']} من {p['username']} {p['note']}"} for p in pays]
            log += [{"t": a["t"], "text": f"تفعيل {a['hours']} ساعة لـ{a['username']} حتى {time.strftime('%Y-%m-%d %H:%M', time.localtime(a['new_expiry']))}"} for a in acts]
            log.sort(key=lambda x: -x["t"])
            return self.json({
                "users": [{"id": x["id"], "username": x["username"], "expires_at": x["expires_at"],
                           "suspended": bool(x["suspended"]), "active": is_active(x),
                           "tasks_today": tasks_today(x["id"])} for x in users],
                "daily_task_cap": setting("daily_task_cap", "40"),
                "registration_open": setting("registration_open", "1"), "log": log[:50]})
        self.json({"error": "غير موجود"}, 404)

    def do_POST(self):
        u = urllib.parse.urlparse(self.path); q = urllib.parse.parse_qs(u.query)
        if u.path == "/api/register":
            if setting("registration_open", "1") != "1":
                return self.json({"error": "التسجيل مغلق حالياً"}, 403)
            d = self.read_json(); name = (d.get("username") or "").strip()
            pw = d.get("password") or ""
            if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", name):
                return self.json({"error": "اسم المستخدم 3-32 حرفاً إنجليزياً أو أرقام"}, 400)
            if len(pw) < 8: return self.json({"error": "كلمة السر 8 أحرف على الأقل"}, 400)
            salt, h = hash_pw(pw)
            try:
                with db() as c:
                    cur = c.execute("INSERT INTO users(username,pw_salt,pw_hash,created_at) VALUES(?,?,?,?) RETURNING id",
                                    (name, salt, h, time.time()))
                    uid = cur.fetchone()["id"]
            except Exception as e:
                if "unique" not in str(e).lower() and "duplicate" not in str(e).lower():
                    raise
                return self.json({"error": "اسم المستخدم مأخوذ"}, 409)
            user_work(uid)
            return self.send_body(json.dumps({"ok": True}), "application/json",
                                  extra=self.set_session("user", uid))
        if u.path == "/api/login":
            d = self.read_json()
            with db() as c:
                user = c.execute("SELECT * FROM users WHERE username=?",
                                 ((d.get("username") or "").strip(),)).fetchone()
            if not user: return self.json({"error": "بيانات خاطئة"}, 401)
            _, h = hash_pw(d.get("password") or "", user["pw_salt"])
            if not hmac.compare_digest(h, user["pw_hash"]):
                return self.json({"error": "بيانات خاطئة"}, 401)
            return self.send_body(json.dumps({"ok": True}), "application/json",
                                  extra=self.set_session("user", user["id"]))
        if u.path == "/api/admin/login":
            d = self.read_json()
            if ADMIN_PASSWORD and hmac.compare_digest(
                    hashlib.sha256((d.get("password") or "").encode()).hexdigest(),
                    hashlib.sha256(ADMIN_PASSWORD.encode()).hexdigest()):
                return self.send_body(json.dumps({"ok": True}), "application/json",
                                      extra=self.set_session("admin", 0))
            return self.json({"error": "كلمة سر خاطئة"}, 401)
        if u.path == "/api/logout":
            m = re.search(r"agent_session=([A-Za-z0-9_-]+)", self.headers.get("Cookie", ""))
            if m: SESSIONS.pop(m.group(1), None)
            return self.json({"ok": True})
        # admin actions
        if u.path.startswith("/api/admin/"):
            if not self.require_admin(): return
            d = self.read_json()
            if u.path == "/api/admin/activate":
                uid = int(d["user_id"]); now = time.time()
                user = get_user(uid)
                if not user: return self.json({"error": "لا مستخدم"}, 404)
                base = max(now, user["expires_at"] or 0)  # renewing early stacks
                new_expiry = base + 24 * 3600
                with db() as c:
                    c.execute("UPDATE users SET expires_at=?, suspended=0 WHERE id=?", (new_expiry, uid))
                    c.execute("INSERT INTO payments(user_id,amount,note,t) VALUES(?,?,?,?)",
                              (uid, str(d.get("amount", "")), str(d.get("note", "")), now))
                    c.execute("INSERT INTO activations(user_id,hours,new_expiry,t) VALUES(?,?,?,?)",
                              (uid, 24, new_expiry, now))
                return self.json({"ok": True, "expires_at": new_expiry})
            if u.path == "/api/admin/suspend":
                with db() as c:
                    c.execute("UPDATE users SET suspended=? WHERE id=?",
                              (1 if d.get("suspended") else 0, int(d["user_id"])))
                return self.json({"ok": True})
            if u.path == "/api/admin/settings":
                with db() as c:
                    c.execute("INSERT INTO settings VALUES('daily_task_cap',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                              (str(max(1, int(d.get("daily_task_cap", 40)))),))
                    c.execute("INSERT INTO settings VALUES('registration_open',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                              ("1" if str(d.get("registration_open")) == "1" else "0",))
                return self.json({"ok": True})
            return self.json({"error": "غير موجود"}, 404)
        # user actions
        user = self.require_user()
        if not user: return
        if u.path == "/api/key":
            d = self.read_json(); key = (d.get("key") or "").strip()
            if len(key) < 10: return self.json({"error": "المفتاح قصير جداً"}, 400)
            try: enc = encrypt_secret(key)
            except Exception as e: return self.json({"error": str(e)}, 500)
            with db() as c:
                c.execute("UPDATE users SET api_key_enc=? WHERE id=?", (enc, user["id"]))
            return self.json({"ok": True})
        if u.path == "/api/key/delete":
            with db() as c:
                c.execute("UPDATE users SET api_key_enc='' WHERE id=?", (user["id"],))
            return self.json({"ok": True})
        if u.path == "/api/upload":
            if not is_active(user): return self.json({"error": "اشتراكك غير مفعَّل"}, 403)
            name = Path(q["name"][0]).name
            n = int(self.headers.get("Content-Length", 0))
            if n > MAX_UPLOAD:
                return self.json({"error": "الملف أكبر من 25MB"}, 413)
            data = self.rfile.read(n)
            try: hydrate_workspace(user["id"])
            except Exception as e: return self.json({"error": str(e)}, 502)
            try:
                write_workspace_bytes(user_work(user["id"]), name, data,
                                      user_uid(user["id"]))
            except OSError:
                # e.g. a planted symlink with this name: remove the link
                # itself (never its target) and retry once
                link = user_work(user["id"]) / name
                if link.is_symlink():
                    link.unlink()
                    write_workspace_bytes(user_work(user["id"]), name, data,
                                          user_uid(user["id"]))
                else:
                    raise
            try: sync_workspace(user["id"])
            except Exception as e: return self.json({"error": str(e)}, 502)
            return self.json({"ok": True, "name": name})
        if u.path == "/api/run":
            if not is_active(user):
                return self.json({"error": "اشتراكك منتهٍ أو غير مفعَّل. ادفع ليُفعِّل المدير 24 ساعة."}, 403)
            if not user["api_key_enc"] and not (TEST_VAULT_USER and user["username"] == TEST_VAULT_USER):
                return self.json({"error": "أدخل مفتاح OpenMinds الخاص بك أولاً"}, 400)
            d = self.read_json(); goal = (d.get("goal") or "").strip()
            model = d.get("model") if d.get("model") in MODELS else "gpt-6.1-sol"
            if not goal: return self.json({"error": "اكتب مهمة"}, 400)
            cap = int(setting("daily_task_cap", "40"))
            today = time.strftime("%Y-%m-%d")
            with LOCK:
                if tasks_today(user["id"]) >= cap:
                    return self.json({"error": "وصلت حد المهام اليومي"}, 429)
                with db() as c:
                    c.execute("INSERT INTO task_counts VALUES(?,?,1) ON CONFLICT(user_id,day) DO UPDATE SET n=n+1",
                              (user["id"], today))
                TASK_SEQ[0] += 1; tid = str(TASK_SEQ[0])
            TASKS[tid] = {"owner": user["id"], "status": "يبدأ", "steps": [], "pending": None, "result": None}
            threading.Thread(target=run_task, args=(tid, dict(user), goal, model), daemon=True).start()
            return self.json({"id": tid})
        if u.path.startswith("/api/approve/"):
            t = TASKS.get(u.path.rsplit("/", 1)[1]); d = self.read_json()
            if t and t["owner"] == user["id"] and t["pending"]:
                t["pending"]["decision"] = bool(d.get("ok"))
            return self.json({"ok": True})
        self.json({"error": "غير موجود"}, 404)

if __name__ == "__main__":
    os.umask(0o077)
    init_db()
    if os.geteuid() == 0 and os.environ.get("AGENT_LOCK_APP_DIR") == "1":
        # Docker only: shell children (other UIDs) cannot read app source
        try: os.chown(ROOT, 0, 0); os.chmod(ROOT, 0o700)
        except OSError: pass
    if os.geteuid() != 0 and not ALLOW_INSECURE_SHELL:
        print("WARNING: not running as root -> run_shell disabled (fail closed)")
    port = int(os.environ.get("PORT", "8000"))
    print(f"Anas Agent service on :{port}, data {DATA}, admin_set={bool(ADMIN_PASSWORD)}, enc_set={bool(ENC_KEY)}, db={'postgres' if DATABASE_URL else 'sqlite'}, storage={'s3' if STORAGE_ON else 'local'}")
    ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever()
