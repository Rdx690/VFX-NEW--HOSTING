import os
import re
import json
import time
import shutil
import zipfile
import hashlib
import random
import subprocess
import signal
import threading
import py_compile
import io
import urllib.request
import urllib.error
from datetime import datetime
from collections import defaultdict, deque

from flask import Flask, render_template, render_template_string, request, redirect, url_for, session, jsonify, send_file, send_from_directory
from werkzeug.security import generate_password_hash, check_password_hash

# ============================================================
# APP SETUP
# ============================================================
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or os.urandom(32).hex()
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['MAX_CONTENT_LENGTH'] = 200 * 1024 * 1024  # 200MB hard ceiling (safety net, not a target)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.abspath(os.environ.get("DATA_DIR", os.path.join(BASE_DIR, "data")))
UPLOAD_FOLDER = os.path.join(DATA_DIR, "uploads")
VENV_FOLDER = os.path.join(DATA_DIR, "venvs")
LOG_FOLDER = os.path.join(DATA_DIR, "logs")
DB_FILE = os.path.join(DATA_DIR, "database.json")
DB_LOCK = threading.Lock()

os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(VENV_FOLDER, exist_ok=True)
os.makedirs(LOG_FOLDER, exist_ok=True)

ADMIN_PASS_ENV = os.environ.get("ADMIN_PASS", "")
ADMIN_INTERNAL_ID = "__admin__"   # internal folder/key used for admin's own unlimited apps

ENTRY_FILES_PY = ["main.py", "bot.py", "app.py", "run.py", "start.py"]
ENTRY_FILES_JS = ["index.js", "server.js", "bot.js", "app.js", "main.js"]

# ============================================================
# IN-MEMORY RUNTIME STATE (per-process, rebuilt from DB when needed)
# ============================================================
processes = {}          # (user, app_name) -> subprocess.Popen
proc_meta = {}          # (user, app_name) -> {"device": str, "started": ts, "restarts": int}
request_windows = defaultdict(lambda: deque())   # (user, app_name) -> deque of timestamps (outbound activity log, self-reported)
login_attempts = defaultdict(lambda: {"count": 0, "locked_until": 0})  # username -> attempt tracking

STATE_LOCK = threading.Lock()

# ============================================================
# DATABASE HELPERS
# ============================================================
def default_db():
    return {
        "users": {},               # email -> {"pw_hash":..., "vip": False, "created": ts}
        "admin_device_tokens": {}, # token -> True  (long-lived cookie tokens for admin device trust)
        "start_times": {},        # "user_app" -> epoch ms
        "app_settings": {},       # "user_app" -> {auto_on, auto_restart, sleep_until, req_hash, device, unlimited, public_token}
        "public_tokens": {},      # token -> "user_app"  (reverse lookup for public share links)
        "config": {
            "max_concurrent_per_user": 3,
            "max_concurrent_vip": 10,
            "max_concurrent_global": 25,
            "sleep_after_hours": 4,
            "auto_wake_after_minutes": 20,
            "request_baseline_per_min": 30,
            "telegram_bot_token": "",
            "telegram_chat_id": "",
            "telegram_notifications": False
        }
    }

def load_db():
    with DB_LOCK:
        if not os.path.exists(DB_FILE):
            data = default_db()
            _write_db(data)
            return data
        try:
            with open(DB_FILE, "r") as f:
                data = json.load(f)
        except Exception:
            data = default_db()
            _write_db(data)
            return data

        # backfill any missing keys so old DB files never break new code
        defaults = default_db()
        for k, v in defaults.items():
            if k not in data:
                data[k] = v
        for k, v in defaults["config"].items():
            if k not in data.get("config", {}):
                data["config"][k] = v

        # migrate legacy (username-based, plaintext or hashed) users to the
        # new email-based structure. Old entries can't have a real email, so
        # they're kept under their old key but upgraded to dict form.
        migrated_users = {}
        for uname, val in data.get("users", {}).items():
            if isinstance(val, dict):
                migrated_users[uname] = val
            else:
                pw = val
                if not (isinstance(pw, str) and (pw.startswith("pbkdf2:") or pw.startswith("scrypt:"))):
                    pw = generate_password_hash(pw)
                migrated_users[uname] = {"pw_hash": pw, "vip": False, "created": int(time.time() * 1000)}
        data["users"] = migrated_users
        return data

def _write_db(data):
    temp_db = DB_FILE + ".tmp"
    with open(temp_db, "w") as f:
        json.dump(data, f, indent=2)
    os.replace(temp_db, DB_FILE)

def save_db(data):
    with DB_LOCK:
        _write_db(data)

def get_config(db, key):
    return db.get("config", {}).get(key, default_db()["config"].get(key))

def get_user_concurrency_limit(db, email):
    user_rec = db.get("users", {}).get(email, {})
    if user_rec.get("vip"):
        return get_config(db, "max_concurrent_vip")
    return get_config(db, "max_concurrent_per_user")

# ============================================================
# SECURITY HELPERS
# ============================================================
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9_\-\.]+$")

def is_safe_component(name):
    """Rejects path traversal, absolute paths, empty names."""
    if not name or name in (".", ".."):
        return False
    if "/" in name or "\\" in name:
        return False
    if not SAFE_NAME_RE.match(name):
        return False
    return True

def safe_join(base, *parts):
    """Joins paths and guarantees the result stays inside base. Raises ValueError otherwise."""
    base = os.path.abspath(base)
    target = os.path.abspath(os.path.join(base, *parts))
    if not (target == base or target.startswith(base + os.sep)):
        raise ValueError("Path traversal blocked")
    return target

def is_locked_out(username):
    rec = login_attempts[username]
    return time.time() < rec["locked_until"]

def register_failed_login(username):
    rec = login_attempts[username]
    rec["count"] += 1
    if rec["count"] >= 5:
        rec["locked_until"] = time.time() + 60
        rec["count"] = 0

def reset_login_attempts(username):
    login_attempts[username] = {"count": 0, "locked_until": 0}

EMAIL_RE = re.compile(r"^[A-Za-z0-9_.+\-]+@[A-Za-z0-9\-]+\.[A-Za-z0-9\-.]+$")

def is_valid_email(email):
    return bool(email) and len(email) <= 120 and bool(EMAIL_RE.match(email))

def user_folder_id(email):
    """Emails contain @ and . which aren't safe as raw folder names, so we
    derive a stable, filesystem-safe id from the email for storage purposes."""
    return hashlib.sha256(email.lower().encode()).hexdigest()[:24]

def generate_secret_token(nbytes=24):
    return os.urandom(nbytes).hex()

# ============================================================
# DEVICE FINGERPRINT POOL
# One is picked per app per run/restart, stays consistent for that
# run's lifetime (a real device doesn't change mid-session).
# ============================================================
DEVICE_POOL = [
    {"ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36", "platform": "Windows"},
    {"ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15", "platform": "Windows"},
    {"ua": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15", "platform": "Mac"},
    {"ua": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36", "platform": "Mac"},
    {"ua": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1", "platform": "iOS"},
    {"ua": "Mozilla/5.0 (iPad; CPU OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1", "platform": "iOS"},
    {"ua": "Mozilla/5.0 (Linux; Android 14; SM-S928B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36", "platform": "Android"},
    {"ua": "Mozilla/5.0 (Linux; Android 13; SM-G991B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Mobile Safari/537.36", "platform": "Android"},
    {"ua": "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36", "platform": "Android"},
    {"ua": "Mozilla/5.0 (Linux; Android 12; CPH2449) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Mobile Safari/537.36", "platform": "Android"},
    {"ua": "Dalvik/2.1.0 (Linux; U; Android 14; SM-S918B Build/UP1A.231005.007)", "platform": "Android-App"},
    {"ua": "Dalvik/2.1.0 (Linux; U; Android 13; Pixel 7 Build/TQ3A.230901.001)", "platform": "Android-App"},
    {"ua": "Mozilla/5.0 (Windows NT 11.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36 Edg/123.0.0.0", "platform": "Windows"},
    {"ua": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36", "platform": "Linux"},
    {"ua": "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0", "platform": "Linux"},
    {"ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0", "platform": "Windows"},
    {"ua": "Mozilla/5.0 (iPhone; CPU iPhone OS 16_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Mobile/15E148 Safari/604.1", "platform": "iOS"},
    {"ua": "Mozilla/5.0 (Linux; Android 11; SM-G975F) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Mobile Safari/537.36", "platform": "Android"},
    {"ua": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36 OPR/109.0.0.0", "platform": "Mac"},
    {"ua": "Mozilla/5.0 (Linux; Android 14; SM-A546E) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36", "platform": "Android"},
]

def assign_device(seed_key):
    """Deterministic-but-random pick, stable per app-run via seed_key (user_appname_starttime)."""
    rnd = random.Random(seed_key)
    device = rnd.choice(DEVICE_POOL)
    return device

def device_env_vars(device):
    """Environment variables injected into a child process so libraries that
    respect them (requests default headers via env, custom bots reading os.environ)
    can pick a consistent identity. The app's own code decides whether to use these."""
    return {
        "BOT_USER_AGENT": device["ua"],
        "BOT_DEVICE_PLATFORM": device["platform"],
    }

# ============================================================
# ADAPTIVE PROTECTION (no hard caps — baseline + spike detection)
# Goal: don't throttle normal traffic. Only step in when an app's
# self-reported activity deviates sharply from its own recent baseline.
# ============================================================
class AppActivityTracker:
    """Tracks a rolling window of activity per app and exposes a soft
    'should_slow_down' signal plus a circuit-breaker for repeated crashes."""
    def __init__(self):
        self.windows = defaultdict(lambda: deque())   # key -> timestamps
        self.crash_log = defaultdict(lambda: deque())  # key -> crash timestamps
        self.paused_until = {}                         # key -> epoch seconds
        self.lock = threading.Lock()

    def ping(self, key):
        now = time.time()
        with self.lock:
            dq = self.windows[key]
            dq.append(now)
            cutoff = now - 60
            while dq and dq[0] < cutoff:
                dq.popleft()

    def current_rate(self, key):
        with self.lock:
            return len(self.windows[key])

    def suggested_delay(self, key, baseline_per_min):
        """Returns a small random delay (seconds) to space out requests.
        Grows only if recent rate is far above the app's own historical baseline."""
        rate = self.current_rate(key)
        base_delay = random.uniform(0.4, 1.8)
        if baseline_per_min and rate > baseline_per_min * 3:
            # sharp spike vs configured baseline -> add gentle extra spacing
            return base_delay + random.uniform(1.5, 4.0)
        return base_delay

    def is_paused(self, key):
        return time.time() < self.paused_until.get(key, 0)

    def register_crash(self, key, cooldown_seconds=300):
        now = time.time()
        with self.lock:
            dq = self.crash_log[key]
            dq.append(now)
            cutoff = now - 600
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= 4:
                self.paused_until[key] = now + cooldown_seconds
                return True
        return False

    def clear_pause(self, key):
        self.paused_until.pop(key, None)
        self.crash_log[key].clear()

activity = AppActivityTracker()

# ============================================================
# VALIDATION (pre-deploy syntax check)
# ============================================================
def validate_python_file(path):
    try:
        py_compile.compile(path, doraise=True)
        return {"ok": True}
    except py_compile.PyCompileError as e:
        msg = str(e.exc_value) if hasattr(e, "exc_value") else str(e)
        line = None
        m = re.search(r"line (\d+)", msg)
        if m:
            line = int(m.group(1))
        return {"ok": False, "line": line, "error": msg.strip()}
    except SyntaxError as e:
        return {"ok": False, "line": e.lineno, "error": f"{e.msg}"}
    except Exception as e:
        return {"ok": False, "line": None, "error": str(e)}

def validate_js_file(path):
    node_bin = shutil.which("node")
    if not node_bin:
        return {"ok": True, "skipped": True, "note": "Node not available on this server to validate JS"}
    try:
        result = subprocess.run([node_bin, "--check", path], capture_output=True, text=True, timeout=15)
        if result.returncode == 0:
            return {"ok": True}
        err = result.stderr.strip()
        line = None
        # Node's --check prints "path/to/file.js:LINE" as the very first line of stderr
        first_line = err.splitlines()[0] if err else ""
        m = re.search(re.escape(path) + r":(\d+)", first_line)
        if m:
            line = int(m.group(1))
        return {"ok": False, "line": line, "error": err}
    except Exception as e:
        return {"ok": False, "line": None, "error": str(e)}

def find_entry_file(extract_dir):
    package_path = os.path.join(extract_dir, "package.json")
    if os.path.isfile(package_path):
        try:
            with open(package_path, "r", encoding="utf-8") as package_file:
                package = json.load(package_file)
            if not isinstance(package, dict):
                package = {}
            scripts = package.get("scripts")
            if isinstance(scripts, dict) and scripts.get("start"):
                return "__npm_start__", "node"
            main = package.get("main")
            if isinstance(main, str) and main.strip():
                main = os.path.normpath(main.strip())
                project_root = os.path.abspath(extract_dir)
                candidate = os.path.abspath(os.path.join(project_root, main))
                if main not in (".", "..") and not main.startswith(".." + os.sep) and os.path.commonpath([project_root, candidate]) == project_root and os.path.isfile(candidate):
                    return os.path.relpath(candidate, project_root), "node"
        except (OSError, ValueError, json.JSONDecodeError):
            pass
    for f in ENTRY_FILES_PY:
        if os.path.isfile(os.path.join(extract_dir, f)):
            return f, "python"
    for f in ENTRY_FILES_JS:
        if os.path.isfile(os.path.join(extract_dir, f)):
            return f, "node"
    if os.path.isfile(os.path.join(extract_dir, "index.html")):
        return "index.html", "html"
    for root, dirs, files in os.walk(extract_dir):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__")]
        if "index.html" in files:
            return os.path.relpath(os.path.join(root, "index.html"), extract_dir), "html"
        html_names = [name for name in sorted(files) if name.lower().endswith((".html", ".htm"))]
        if html_names:
            return os.path.relpath(os.path.join(root, html_names[0]), extract_dir), "html"
    return None, None

def validate_project(extract_dir):
    """Walks entry file + all .py/.js files it can find at top level and reports
    the first error with a line number, or ok:true if everything compiles."""
    entry, kind = find_entry_file(extract_dir)
    if not entry:
        return {"ok": False, "error": f"Entry file nahi mili. Inme se ek honi chahiye: {', '.join(ENTRY_FILES_PY + ENTRY_FILES_JS)} ya index.html"}
    if kind == "html":
        return {"ok": True, "entry": entry, "kind": kind}

    problems = []
    for root, dirs, files in os.walk(extract_dir):
        dirs[:] = [d for d in dirs if d not in ("venv", "node_modules", "__pycache__", ".git")]
        for fname in files:
            fpath = os.path.join(root, fname)
            rel = os.path.relpath(fpath, extract_dir)
            if fname.endswith(".py"):
                res = validate_python_file(fpath)
                if not res["ok"]:
                    problems.append({"file": rel, "line": res.get("line"), "error": res.get("error")})
            elif fname.endswith(".js") and kind == "node":
                res = validate_js_file(fpath)
                if not res.get("ok") and not res.get("skipped"):
                    problems.append({"file": rel, "line": res.get("line"), "error": res.get("error")})

    req_path = os.path.join(extract_dir, "requirements.txt")
    if os.path.exists(req_path):
        try:
            with open(req_path, "r", encoding="utf-8", errors="ignore") as f:
                for i, line in enumerate(f, 1):
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if not re.match(r"^[A-Za-z0-9_\-\.\[\]]+([=<>!~]=?[A-Za-z0-9_\-\.\*]+)?$", line):
                        problems.append({"file": "requirements.txt", "line": i, "error": f"Suspicious/invalid line: {line}"})
        except Exception as e:
            problems.append({"file": "requirements.txt", "line": None, "error": str(e)})

    if problems:
        return {"ok": False, "entry": entry, "kind": kind, "problems": problems}
    return {"ok": True, "entry": entry, "kind": kind}

# ============================================================
# SMART REQUIREMENTS INSTALL
# - one virtualenv per app
# - only installs what's missing / changed (hash of requirements.txt)
# - skips entirely if nothing changed since last successful install
# ============================================================
def venv_path_for(user, app_name):
    return safe_join(VENV_FOLDER, f"{user}__{app_name}")

def file_hash(path):
    if not os.path.exists(path):
        return None
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()

def get_installed_packages(python_bin):
    try:
        result = subprocess.run([python_bin, "-m", "pip", "list", "--format=freeze"],
                                 capture_output=True, text=True, timeout=30)
        installed = {}
        for line in result.stdout.splitlines():
            if "==" in line:
                name, ver = line.split("==", 1)
                installed[name.lower()] = ver
        return installed
    except Exception:
        return {}

def parse_requirements(req_path):
    reqs = []
    with open(req_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            reqs.append(line)
    return reqs

def ensure_venv(venv_dir):
    if not os.path.exists(os.path.join(venv_dir, "bin", "python")):
        subprocess.run(["python3", "-m", "venv", venv_dir], check=True, timeout=120)
    return os.path.join(venv_dir, "bin", "python")

def smart_install_python(extract_dir, venv_dir, log_callback):
    req_path = os.path.join(extract_dir, "requirements.txt")
    state_path = os.path.join(venv_dir, ".install_state.json")

    if not os.path.exists(req_path):
        log_callback("Koi requirements.txt nahi mili, install step skip.\n")
        return {"ok": True, "skipped": True}

    current_hash = file_hash(req_path)
    prev_state = {}
    if os.path.exists(state_path):
        try:
            with open(state_path) as f:
                prev_state = json.load(f)
        except Exception:
            prev_state = {}

    if prev_state.get("hash") == current_hash and prev_state.get("last_ok"):
        log_callback("requirements.txt me koi change nahi hai, install skip (already up to date).\n")
        return {"ok": True, "skipped": True}

    try:
        python_bin = ensure_venv(venv_dir)
    except Exception as e:
        log_callback(f"Virtual environment banane me error: {e}\n")
        return {"ok": False, "error": str(e)}

    installed = get_installed_packages(python_bin)
    wanted = parse_requirements(req_path)

    to_install = []
    for spec in wanted:
        pkg_name = re.split(r"[=<>!~\[]", spec, 1)[0].strip().lower()
        if "==" in spec:
            _, ver = spec.split("==", 1)
            if installed.get(pkg_name) == ver.strip():
                continue  # already installed at exact version, skip
        else:
            if pkg_name in installed:
                continue  # already installed, no version pinned, skip
        to_install.append(spec)

    if not to_install:
        log_callback("Sab packages already installed hain, kuch naya install nahi karna.\n")
        with open(state_path, "w") as f:
            json.dump({"hash": current_hash, "last_ok": True}, f)
        return {"ok": True, "skipped": True}

    log_callback(f"Installing/updating {len(to_install)} package(s): {', '.join(to_install)}\n")
    try:
        result = subprocess.run(
            [python_bin, "-m", "pip", "install", "--disable-pip-version-check"] + to_install,
            capture_output=True, text=True, timeout=600
        )
        log_callback(result.stdout[-3000:] + "\n")
        if result.returncode != 0:
            log_callback("PIP INSTALL WARNING (kuch packages fail ho sakte hain):\n" + result.stderr[-2000:] + "\n")
            with open(state_path, "w") as f:
                json.dump({"hash": current_hash, "last_ok": False}, f)
            return {"ok": False, "partial": True, "error": result.stderr[-500:]}
        with open(state_path, "w") as f:
            json.dump({"hash": current_hash, "last_ok": True}, f)
        log_callback("Dependencies installed successfully.\n")
        return {"ok": True}
    except subprocess.TimeoutExpired:
        log_callback("Install timeout ho gaya (10 min se zyada laga). App phir bhi start karne ki koshish karenge.\n")
        return {"ok": False, "error": "timeout"}
    except Exception as e:
        log_callback(f"Install error: {e}\n")
        return {"ok": False, "error": str(e)}

def smart_install_node(extract_dir, log_callback):
    pkg_path = os.path.join(extract_dir, "package.json")
    if not os.path.exists(pkg_path):
        log_callback("Koi package.json nahi mili, npm install skip.\n")
        return {"ok": True, "skipped": True}
    npm_bin = shutil.which("npm")
    if not npm_bin:
        log_callback("npm is server par available nahi hai, Node dependency install skip.\n")
        return {"ok": False, "error": "npm not found"}

    state_path = os.path.join(extract_dir, ".npm_install_state.json")
    lock_path = os.path.join(extract_dir, "package-lock.json")
    current_hash = hashlib.sha256((file_hash(pkg_path) + (file_hash(lock_path) or "")).encode()).hexdigest()
    prev_state = {}
    if os.path.exists(state_path):
        try:
            with open(state_path) as f:
                prev_state = json.load(f)
        except Exception:
            prev_state = {}

    package_data = {}
    try:
        with open(pkg_path, "r", encoding="utf-8") as package_file:
            package_data = json.load(package_file)
    except Exception:
        pass
    has_dependencies = any(package_data.get(key) for key in ("dependencies", "devDependencies", "optionalDependencies"))
    dependencies_ready = not has_dependencies or os.path.isdir(os.path.join(extract_dir, "node_modules"))
    if prev_state.get("hash") == current_hash and prev_state.get("last_ok") and dependencies_ready:
        log_callback("package.json me koi change nahi hai, npm install skip.\n")
        return {"ok": True, "skipped": True}

    command = [npm_bin, "ci" if os.path.isfile(lock_path) else "install", "--no-audit", "--no-fund"]
    log_callback(f"Node runtime: {shutil.which('node') or 'node'} · npm dependency install: {'npm ci' if os.path.isfile(lock_path) else 'npm install'}\n")
    try:
        result = subprocess.run(command,
                                 cwd=extract_dir, capture_output=True, text=True, timeout=600)
        log_callback(result.stdout[-3000:] + "\n")
        ok = result.returncode == 0
        if not ok:
            log_callback("NPM INSTALL FAILED:\n" + result.stderr[-3000:] + "\n")
        installed_hash = hashlib.sha256((file_hash(pkg_path) + (file_hash(lock_path) or "")).encode()).hexdigest()
        with open(state_path, "w") as f:
            json.dump({"hash": installed_hash, "last_ok": ok}, f)
        return {"ok": ok, "error": None if ok else result.stderr[-700:] or "npm returned a non-zero exit status"}
    except subprocess.TimeoutExpired:
        log_callback("npm install timeout ho gaya (10 minutes).\n")
        return {"ok": False, "error": "timeout"}
    except Exception as e:
        log_callback(f"npm install error: {e}\n")
        return {"ok": False, "error": str(e)}

# ============================================================
# APP SETTINGS (per user_app: auto_on, auto_restart, sleep state, device)
# ============================================================
def app_settings_key(user, name):
    return f"{user}_{name}"

def default_app_port(user, name):
    # A stable per-project port for processes sharing the panel's network namespace.
    digest = hashlib.sha256(f"{user}:{name}".encode()).digest()
    return 12000 + int.from_bytes(digest[:4], "big") % 48000

ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
RESERVED_PROJECT_ENV_KEYS = {
    "PATH", "PYTHONPATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "DATA_DIR",
    "SECRET_KEY", "ADMIN_PASS", "PORT", "HOST", "BIND_HOST",
}

def parse_project_env(content):
    """Parse simple KEY=value lines without shell expansion or execution."""
    if not isinstance(content, str) or len(content.encode("utf-8")) > 16 * 1024:
        raise ValueError("Environment settings are limited to 16 KB of UTF-8 text.")
    parsed = {}
    for line_number, raw_line in enumerate(content.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        key, separator, value = line.partition("=")
        key = key.strip()
        if not separator or not ENV_KEY_RE.fullmatch(key):
            raise ValueError(f"Line {line_number}: use a valid KEY=value assignment.")
        if key in RESERVED_PROJECT_ENV_KEYS:
            raise ValueError(f"Line {line_number}: {key} is reserved by the hosting panel.")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if "\x00" in value:
            raise ValueError(f"Line {line_number}: values cannot contain NUL characters.")
        parsed[key] = value
    return parsed

def project_env_path(user, name):
    app_dir, _, _ = app_dirs(user, name)
    return safe_join(app_dir, "runtime.env")

def read_project_env(user, name):
    path = project_env_path(user, name)
    if not os.path.isfile(path):
        return ""
    with open(path, "r", encoding="utf-8") as env_file:
        return env_file.read()

def write_project_env(user, name, content):
    parse_project_env(content)
    path = project_env_path(user, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    temp_path = path + ".tmp-" + generate_secret_token(6)
    try:
        with open(temp_path, "w", encoding="utf-8") as env_file:
            env_file.write(content)
        os.chmod(temp_path, 0o600)
        os.replace(temp_path, path)
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)

def is_private_static_path(filename):
    parts = (filename or "").replace("\\", "/").split("/")
    return any(part.startswith(".") or part.lower() == "runtime.env" for part in parts)

def get_app_settings(db, user, name):
    key = app_settings_key(user, name)
    settings = db.setdefault("app_settings", {}).setdefault(key, {})
    settings.setdefault("auto_on", False)
    settings.setdefault("auto_restart", False)
    settings.setdefault("sleep_until", 0)
    settings.setdefault("offline_at", 0)
    settings.setdefault("device_ua", None)
    settings.setdefault("device_platform", None)
    settings.setdefault("manual_stop", False)
    settings.setdefault("unlimited", False)   # True for admin apps -> skip 4h auto-sleep
    settings.setdefault("public_token", None) # secret token for the no-login share link
    settings.setdefault("port", default_app_port(user, name))
    return settings

def ensure_public_token(db, user, name):
    settings = get_app_settings(db, user, name)
    if not settings.get("public_token"):
        token = generate_secret_token()
        settings["public_token"] = token
        db.setdefault("public_tokens", {})[token] = app_settings_key(user, name)
        save_db(db)
    return settings["public_token"]

def revoke_public_token(db, user, name):
    settings = get_app_settings(db, user, name)
    old = settings.get("public_token")
    if old:
        db.get("public_tokens", {}).pop(old, None)
    settings["public_token"] = None
    save_db(db)

def app_dirs(user, name):
    app_dir = safe_join(UPLOAD_FOLDER, user, name)
    extract_dir = os.path.join(app_dir, "extracted")
    log_path = os.path.join(app_dir, "logs.txt")
    return app_dir, extract_dir, log_path

def append_log(log_path, text):
    try:
        with open(log_path, "a", encoding="utf-8", errors="ignore") as f:
            f.write(text)
    except Exception:
        pass

def trim_log_if_needed(log_path, max_bytes=500_000):
    try:
        if os.path.exists(log_path) and os.path.getsize(log_path) > max_bytes:
            with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                f.seek(-max_bytes // 2, os.SEEK_END)
                tail = f.read()
            with open(log_path, "w", encoding="utf-8", errors="ignore") as f:
                f.write("...[log truncated]...\n" + tail)
    except Exception:
        pass

def count_running_for_user(user):
    return sum(1 for (u, _), p in processes.items() if u == user and p.poll() is None)

def count_running_global():
    return sum(1 for p in processes.values() if p.poll() is None)

def start_app_process(user, name, db):
    """Core launcher: validates, installs deps if needed, assigns a device
    fingerprint, and starts the subprocess. Returns dict with ok/error info."""
    app_dir, extract_dir, log_path = app_dirs(user, name)
    key = (user, name)

    if key in processes and processes[key].poll() is None:
        return {"ok": True, "already_running": True}

    if activity.is_paused(f"{user}_{name}"):
        return {"ok": False, "error": "Ye app abhi cooldown me hai (baar baar crash hone ki wajah se). Thodi der baad try karo."}

    entry, kind = find_entry_file(extract_dir)
    if not entry:
        msg = f"Entry file nahi mili. Inme se ek honi chahiye: {', '.join(ENTRY_FILES_PY + ENTRY_FILES_JS)} ya index.html"
        append_log(log_path, f"[{datetime.now()}] START FAILED: {msg}\n")
        return {"ok": False, "error": msg}

    settings = get_app_settings(db, user, name)
    if kind == "html":
        return {"ok": False, "error": "HTML projects are static sites. Open Preview instead of starting a process."}

    # concurrency guards (soft, configurable — not meant to block normal usage)
    # admin's own apps are unlimited/unmanaged — only the server-wide global cap still applies
    max_global = get_config(db, "max_concurrent_global")
    if user != ADMIN_INTERNAL_ID:
        max_user = get_user_concurrency_limit(db, user)
        if count_running_for_user(user) >= max_user:
            return {"ok": False, "error": f"Aapki max {max_user} apps ek saath chal sakti hain. Koi ek stop karke try karo."}
    if count_running_global() >= max_global:
        return {"ok": False, "error": "Server abhi apni max capacity par hai, thodi der baad try karo."}

    append_log(log_path, f"\n[{datetime.now()}] ===== Deploy start =====\n")

    def log_cb(text):
        append_log(log_path, text)

    if kind == "python":
        venv_dir = venv_path_for(user, name)
        install_res = smart_install_python(extract_dir, venv_dir, log_cb)
        try:
            python_bin = ensure_venv(venv_dir)
        except Exception as e:
            append_log(log_path, f"Venv error: {e}\n")
            return {"ok": False, "error": f"Environment setup fail: {e}"}
        cmd = [python_bin, entry]
    else:
        install_res = smart_install_node(extract_dir, log_cb)
        if not install_res.get("ok"):
            message = install_res.get("error") or "Node dependencies could not be installed. See project logs."
            append_log(log_path, f"Node dependency setup failed: {message}\n")
            return {"ok": False, "error": f"Node dependency install failed: {message[:300]}"}
        if entry == "__npm_start__":
            npm_bin = shutil.which("npm")
            if not npm_bin:
                append_log(log_path, "npm is not available on this host.\n")
                return {"ok": False, "error": "npm is not installed on this host."}
            cmd = [npm_bin, "start"]
        else:
            node_bin = shutil.which("node")
            if not node_bin:
                append_log(log_path, "Node.js is not available on this host. Install Node.js 22+ and npm.\n")
                return {"ok": False, "error": "Node.js is not installed on this host."}
            cmd = [node_bin, entry]

    # device fingerprint: stable for this run
    seed_key = f"{user}_{name}_{int(time.time())}"
    device = assign_device(seed_key)
    settings["device_ua"] = device["ua"]
    settings["device_platform"] = device["platform"]
    settings["manual_stop"] = False

    env = os.environ.copy()
    try:
        env.update(parse_project_env(read_project_env(user, name)))
    except (OSError, ValueError) as exc:
        append_log(log_path, f"Project environment settings could not be loaded: {exc}\n")
        return {"ok": False, "error": f"Project environment settings are invalid: {exc}"}
    env.update(device_env_vars(device))
    env["PYTHONUNBUFFERED"] = "1"
    env["PORT"] = str(settings.get("port", default_app_port(user, name)))
    env["HOST"] = "0.0.0.0"
    env["BIND_HOST"] = "0.0.0.0"

    trim_log_if_needed(log_path)
    log_file = open(log_path, "a", encoding="utf-8", errors="ignore")
    try:
        proc = subprocess.Popen(cmd, cwd=extract_dir, stdout=log_file, stderr=log_file,
                                 text=True, env=env, start_new_session=True)
    except Exception as e:
        log_file.close()
        append_log(log_path, f"Process start error: {e}\n")
        return {"ok": False, "error": str(e)}
    log_file.close()

    processes[key] = proc
    proc_meta[key] = {"device": device, "started": time.time(), "restarts": proc_meta.get(key, {}).get("restarts", 0)}

    now_ms = int(time.time() * 1000)
    db["start_times"][app_settings_key(user, name)] = now_ms
    settings["offline_at"] = 0
    settings["sleep_until"] = 0
    save_db(db)

    append_log(log_path, f"[{datetime.now()}] Started with entry={entry}, device={device['platform']}\n")
    time.sleep(0.25)
    if proc.poll() is not None:
        exit_code = proc.returncode
        processes.pop(key, None)
        db.get("start_times", {}).pop(app_settings_key(user, name), None)
        save_db(db)
        with open(log_path, "r", encoding="utf-8", errors="ignore") as log_file_read:
            tail = log_file_read.read()[-900:]
        return {"ok": False, "error": f"Process exited immediately (code {exit_code}). Check Logs for the startup error.", "log_tail": tail}
    return {"ok": True, "install": install_res, "device": device["platform"]}

def stop_app_process(user, name, db, manual=True):
    key = (user, name)
    p = processes.get(key)
    if p and p.poll() is None:
        try:
            os.killpg(p.pid, signal.SIGTERM)
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid, signal.SIGKILL)
        except Exception:
            try:
                p.terminate()
                p.wait(timeout=2)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
    if key in processes:
        del processes[key]

    settings = get_app_settings(db, user, name)
    settings["manual_stop"] = manual
    tkey = app_settings_key(user, name)
    if tkey in db["start_times"]:
        del db["start_times"][tkey]
    save_db(db)

# ============================================================
# BACKGROUND SCHEDULER: sleep-after-4h, conditional auto-wake,
# crash detection -> circuit breaker, auto-restart if enabled
# ============================================================
def scheduler_loop():
    while True:
        try:
            db = load_db()
            sleep_hours = get_config(db, "sleep_after_hours")
            wake_minutes = get_config(db, "auto_wake_after_minutes")
            now = time.time()
            changed = False

            for tkey, started_ms in list(db.get("start_times", {}).items()):
                if "_" not in tkey:
                    continue
                user, name = tkey.split("_", 1)
                key = (user, name)
                settings = get_app_settings(db, user, name)
                started_s = started_ms / 1000.0

                p = processes.get(key)
                is_running = bool(p and p.poll() is None)

                if is_running and not settings.get("unlimited") and (now - started_s) >= sleep_hours * 3600:
                    _, _, log_path = app_dirs(user, name)
                    append_log(log_path, f"[{datetime.now()}] Auto-sleep: {sleep_hours}h reached, stopping.\n")
                    stop_app_process(user, name, db, manual=False)
                    settings = get_app_settings(db, user, name)
                    settings["offline_at"] = now
                    changed = True

                if p and not is_running and key in processes:
                    # process died on its own (crash)
                    tracker_key = f"{user}_{name}"
                    tripped = activity.register_crash(tracker_key)
                    del processes[key]
                    if tkey in db["start_times"]:
                        del db["start_times"][tkey]
                    settings["offline_at"] = now
                    changed = True
                    _, _, log_path = app_dirs(user, name)
                    if tripped:
                        append_log(log_path, f"[{datetime.now()}] Repeated crashes detected, cooling down for 5 min.\n")
                    elif settings.get("auto_restart") and not settings.get("manual_stop"):
                        append_log(log_path, f"[{datetime.now()}] Crash detected, auto-restart is ON, restarting.\n")
                        start_app_process(user, name, db)

                if not is_running and settings.get("offline_at") and settings.get("auto_on") and not settings.get("manual_stop"):
                    if (now - settings["offline_at"]) >= wake_minutes * 60 and not activity.is_paused(f"{user}_{name}"):
                        _, _, log_path = app_dirs(user, name)
                        append_log(log_path, f"[{datetime.now()}] Auto-On: {wake_minutes} min cooldown khatam, restarting.\n")
                        start_app_process(user, name, db)
                        changed = True

            if changed:
                save_db(db)
        except Exception:
            pass
        time.sleep(30)

def resume_apps_after_restart():
    """On server process restart, previously-running apps are NOT force-resumed
    automatically unless their auto_restart/auto_on flags say so — avoids
    surprising behavior, but we do clear stale start_times so the dashboard
    doesn't show a 'running' app that no longer has a process."""
    db = load_db()
    changed = False
    for tkey in list(db.get("start_times", {}).keys()):
        if "_" not in tkey:
            continue
        user, name = tkey.split("_", 1)
        key = (user, name)
        if key not in processes or processes[key].poll() is not None:
            del db["start_times"][tkey]
            settings = get_app_settings(db, user, name)
            settings["offline_at"] = time.time()
            changed = True
    if changed:
        save_db(db)

_scheduler_started = False
def ensure_scheduler():
    global _scheduler_started
    if not _scheduler_started:
        _scheduler_started = True
        resume_apps_after_restart()
        t = threading.Thread(target=scheduler_loop, daemon=True)
        t.start()

# ============================================================
# LOGIN PAGE
# ============================================================
LOGIN_HTML = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="theme-color" content="#080a12"><title>Account | SOURAJITVFX HOSTING</title><link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css"><style>
:root{color-scheme:dark;--bg:#080a12;--surface:rgba(22,25,40,.7);--line:rgba(255,255,255,.12);--text:#f3f5ff;--muted:#a1a8bb;--cyan:#a5efff;--violet:#c6a3ff}*{box-sizing:border-box}body{margin:0;min-height:100vh;padding:20px;display:grid;place-items:center;color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;background:radial-gradient(ellipse at 15% 0,rgba(91,112,229,.24),transparent 42%),radial-gradient(ellipse at 95% 95%,rgba(125,76,184,.2),transparent 36%),var(--bg)}body:before,body:after{content:"";position:fixed;z-index:-1;width:300px;height:300px;border-radius:50%;filter:blur(80px);opacity:.34;pointer-events:none}body:before{top:20%;left:-180px;background:#43cfe0}body:after{right:-180px;bottom:5%;background:#8d5be2}.card{width:min(430px,100%);padding:30px;border:1px solid var(--line);border-radius:28px;background:var(--surface);backdrop-filter:blur(26px) saturate(145%);box-shadow:0 30px 100px rgba(0,0,0,.4)}.brand{display:flex;align-items:center;gap:12px;margin-bottom:26px}.mark{width:47px;height:47px;display:grid;place-items:center;border-radius:17px;border:1px solid rgba(199,226,255,.32);background:linear-gradient(145deg,rgba(183,224,255,.25),rgba(152,113,255,.17));color:#dff8ff;font-size:18px}.brand b{display:block;font-size:11px;letter-spacing:.13em}.brand small{display:block;margin-top:5px;color:var(--muted);font-size:9px;letter-spacing:.12em;text-transform:uppercase}.eyebrow{color:#c5d7ff;font-size:9px;font-weight:700;letter-spacing:.16em;text-transform:uppercase}.eyebrow i{color:var(--cyan);margin-right:6px}h1{margin:12px 0 8px;font-size:29px;letter-spacing:-.04em}.sub{margin:0 0 19px;color:var(--muted);font-size:11px;line-height:1.6}.tabs{display:grid;grid-template-columns:1fr 1fr;gap:5px;margin:0 0 17px;padding:4px;border:1px solid rgba(255,255,255,.07);border-radius:14px;background:rgba(0,0,0,.16)}.tabs a{padding:10px;text-align:center;border-radius:10px;color:var(--muted);font-size:10px;text-decoration:none}.tabs a.active{background:rgba(255,255,255,.1);color:#fff}.error{margin:0 0 13px;padding:10px 12px;border-radius:12px;border:1px solid rgba(255,120,145,.25);background:rgba(255,92,118,.09);color:#ffc0c7;font-size:10px;line-height:1.5}.field{margin:11px 0}.field label{display:block;margin:0 0 6px;color:#cdd2e0;font-size:9px}.field input{width:100%;height:44px;padding:0 12px;border:1px solid rgba(255,255,255,.12);border-radius:13px;outline:none;background:rgba(255,255,255,.045);color:white;font-size:12px}.field input:focus{border-color:rgba(165,239,255,.58);box-shadow:0 0 0 3px rgba(165,239,255,.08)}.submit{width:100%;min-height:45px;margin-top:9px;border:0;border-radius:14px;background:linear-gradient(110deg,#b2f3ff,#bcb2ff);color:#101421;font-size:11px;font-weight:750;cursor:pointer;box-shadow:0 8px 25px rgba(145,188,255,.15)}.hint{margin:15px 0 0;color:#8f97ac;text-align:center;font-size:9px;line-height:1.6}.hint a{color:#c8d7ff}.foot{margin-top:24px;color:#727b91;text-align:center;font-size:8px;letter-spacing:.05em}@media(max-width:480px){.card{padding:24px 20px;border-radius:24px}h1{font-size:26px}}
</style></head><body><main class="card"><div class="brand"><span class="mark"><i class="fa-solid fa-cubes-stacked"></i></span><span><b>SOURAJITVFX HOSTING</b><small>Secure server control panel</small></span></div><span class="eyebrow"><i class="fa-solid fa-sparkles"></i> Your projects, one dashboard</span><h1>{{ 'Create your account' if mode|default('login') == 'register' else 'Welcome back' }}</h1><p class="sub">Manage Python, Node.js, and HTML servers from a clean, mobile-friendly control panel.</p><div class="tabs"><a href="/login" class="{{ 'active' if mode|default('login') == 'login' else '' }}">Sign in</a><a href="/register" class="{{ 'active' if mode|default('login') == 'register' else '' }}">Create account</a></div>{% if error %}<div class="error"><i class="fa-solid fa-circle-exclamation"></i> {{ error }}</div>{% endif %}<form method="post" action="{{ '/register' if mode|default('login') == 'register' else '/login' }}"><div class="field"><label for="email">Email address</label><input id="email" type="email" name="email" placeholder="you@example.com" required maxlength="120" autocomplete="email"></div><div class="field"><label for="password">Password{% if mode|default('login') == 'register' %} · at least 8 characters{% endif %}</label><input id="password" type="password" name="password" placeholder="Enter your password" required maxlength="128" minlength="{{ 8 if mode|default('login') == 'register' else 4 }}" autocomplete="{{ 'new-password' if mode|default('login') == 'register' else 'current-password' }}"></div><button class="submit" type="submit">{{ 'Create account' if mode|default('login') == 'register' else 'Sign in' }} <i class="fa-solid fa-arrow-right"></i></button></form><p class="hint">New email addresses can also be created on first sign-in. Admin access: <a href="/admin">/admin</a>.</p><div class="foot">SOURAJITVFX HOSTING · PYTHON · NODE.JS · HTML</div></main></body></html>'''

ADMIN_LOGIN_HTML = '''
<!DOCTYPE html>
<html>
<head>
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Admin | SOURAJITVFX HOSTING </title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
    <style>
        :root { --bg: #030508; --primary: #00ffff; --sec: #7000ff; --glass: rgba(255, 255, 255, 0.03); }
        body { background: var(--bg); color: white; font-family: 'Segoe UI', sans-serif; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; }
        .login-card { background: var(--glass); padding: 40px 30px; border-radius: 25px; width: 320px; max-width: 90vw; text-align: center; border: 1px solid rgba(255,0,100,0.2); backdrop-filter: blur(20px); }
        .lock-container { width: 80px; height: 80px; background: rgba(255,0,100,0.1); border-radius: 50%; display: flex; align-items: center; justify-content: center; margin: 0 auto 20px; border: 2px solid #ff0064; }
        .lock-icon { font-size: 35px; color: #ff0064; }
        h2 { font-size: 18px; letter-spacing: 3px; text-transform: uppercase; color: #fff; }
        .err { background: rgba(255,60,60,0.15); border: 1px solid #ff4757; color: #ff9a9a; padding: 10px; border-radius: 10px; font-size: 13px; margin-bottom: 10px; }
        input { width: 100%; padding: 14px; margin: 8px 0; border-radius: 12px; border: 1px solid rgba(255,255,255,0.1); background: rgba(255,255,255,0.05); color: #fff; outline: none; font-size: 14px; box-sizing: border-box; text-align: center; letter-spacing: 4px; }
        button { width: 100%; padding: 15px; border-radius: 12px; border: none; background: linear-gradient(45deg, #ff0064, #ff7a00); color: #fff; font-weight: bold; font-size: 15px; cursor: pointer; margin-top: 10px; text-transform: uppercase; letter-spacing: 2px; }
    </style>
</head>
<body>
    <div class="login-card">
        <div class="lock-container"><i class="fa-solid fa-shield-halved lock-icon"></i></div>
        <h2>Root Access</h2>
        {% if error %}<div class="err">{{ error }}</div>{% endif %}
        <form method="post" action="/admin">
            <input type="password" name="password" placeholder="••••••" required maxlength="50" autofocus>
            <button type="submit">Unlock</button>
        </form>
    </div>
</body>
</html>
'''

# ============================================================
# ADMIN PANEL
# ============================================================
ADMIN_HTML = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Admin Root | SOURAJITVFX HOSTING </title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
    <script src="https://cdn.jsdelivr.net/npm/sweetalert2@11"></script>
    <style>
        :root { --bg: #030508; --card: rgba(22, 27, 34, 0.85); --accent: #00ffff; --text: #e6edf3; --glass: rgba(255, 255, 255, 0.05); }
        * { box-sizing: border-box; }
        body { background: var(--bg); color: var(--text); font-family: 'Segoe UI', sans-serif; margin: 0; padding: 15px; min-height: 100vh; padding-bottom: 60px; }
        .header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; padding: 12px; background: var(--glass); border-radius: 15px; border: 1px solid rgba(0, 255, 255, 0.2); }
        .header h2 { font-size: 18px; color: var(--accent); margin: 0; }
        .stats-grid { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 10px; margin-bottom: 20px; }
        .stat-card { background: var(--card); padding: 12px; border-radius: 15px; border: 1px solid rgba(255,255,255,0.05); text-align: center; }
        .stat-card p { font-size: 11px; margin: 4px 0; opacity: 0.7; }
        .stat-card div.val { font-size: 17px; font-weight: bold; color: var(--accent); }
        .card { background: var(--card); padding: 15px; border-radius: 20px; border: 1px solid rgba(255,255,255,0.08); margin-bottom: 18px; }
        h3 { margin-top: 0; font-size: 15px; color: var(--accent); display: flex; align-items: center; gap: 8px; }
        .input-group { display: flex; flex-direction: column; gap: 10px; margin-top: 10px; }
        input, select { width: 100%; padding: 10px; border-radius: 10px; border: 1px solid #333; background: rgba(0,0,0,0.3); color: white; outline: none; font-size: 13px; box-sizing: border-box; }
        .btn { padding: 10px; border-radius: 10px; border: none; font-weight: bold; cursor: pointer; text-align: center; text-decoration: none; display: inline-flex; align-items: center; justify-content: center; gap: 6px; font-size: 13px; }
        .btn-primary { background: linear-gradient(45deg, #00ffff, #7000ff); color: #000; }
        .btn-logout { background: #ff4757; color: white; padding: 8px 14px; }
        .btn-danger { background: #ff4757; color: white; }
        .btn-gold { background: linear-gradient(45deg, #ffd700, #ff9500); color: #000; }
        .btn-small { padding: 6px 10px; font-size: 11px; }
        .user-item, .proxy-item { background: rgba(255,255,255,0.03); border-radius: 12px; padding: 12px; margin-bottom: 8px; border: 1px solid rgba(255,255,255,0.05); }
        .row { display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; }
        .username { font-weight: bold; color: var(--accent); font-size: 13px; word-break: break-all; }
        .tag { padding: 3px 8px; border-radius: 6px; font-size: 10px; border: 1px solid; }
        .tag-green { color: #2ecc71; border-color: #2ecc71; background: rgba(46,204,113,0.1); }
        .tag-red { color: #ff4757; border-color: #ff4757; background: rgba(255,71,87,0.1); }
        .tag-gold { color: #ffd700; border-color: #ffd700; background: rgba(255,215,0,0.1); }
        .action-row { display: flex; gap: 6px; margin-top: 8px; flex-wrap: wrap; }
        .toggle-switch { position: relative; width: 44px; height: 24px; flex-shrink: 0; }
        .toggle-switch input { opacity: 0; width: 0; height: 0; }
        .slider { position: absolute; cursor: pointer; inset: 0; background: #444; border-radius: 24px; transition: .3s; }
        .slider:before { content: ""; position: absolute; height: 18px; width: 18px; left: 3px; bottom: 3px; background: white; border-radius: 50%; transition: .3s; }
        input:checked + .slider { background: #ffd700; }
        input:checked + .slider:before { transform: translateX(20px); }
        .small-text { font-size: 11px; opacity: 0.6; }
        .upload-mini { border: 2px dashed rgba(0,255,255,0.3); border-radius: 14px; padding: 15px; text-align: center; }
    </style>
</head>
<body>
    <div class="header"><h2><i class="fa-solid fa-shield-halved"></i> SOURAJITVFX HOSTING · ROOT</h2><a href="/logout" class="btn btn-logout"><i class="fa-solid fa-power-off"></i></a></div>
    {% if notice %}<div class="card" style="color:#a9f2d0">{{ notice }}</div>{% endif %}{% if error %}<div class="card" style="color:#ff9a9a">{{ error }}</div>{% endif %}

    <div class="stats-grid">
        <div class="stat-card"><p>Users</p><div class="val">{{ users|length }}</div></div>
        <div class="stat-card"><p>Running Apps</p><div class="val">{{ running_count }}</div></div>
        <div class="stat-card"><p>RAM Used</p><div class="val">{{ ram_percent }}%</div></div>
    </div>

    <div class="card">
        <h3><i class="fa-solid fa-infinity"></i> Admin Unlimited Apps (no 4h sleep)</h3>
        <div class="upload-mini">
            <input type="file" id="adminFileInput" accept=".zip" style="display:none;">
            <input type="file" id="adminHtmlInput" accept=".html,.htm" style="display:none;">
            <button class="btn btn-primary" onclick="document.getElementById('adminFileInput').click()"><i class="fa-solid fa-upload"></i> Upload Admin ZIP</button>
            <button class="btn btn-primary" onclick="document.getElementById('adminHtmlInput').click()"><i class="fa-brands fa-html5"></i> Create HTML site</button>
            <div id="adminUploadStatus" class="small-text" style="margin-top:8px;"></div>
        </div>
        {% for a in admin_apps %}
        <div class="user-item" style="margin-top:10px;">
            <div class="row">
                <span><b>{{ a.name }}</b></span>
                {% if a.running %}<span class="tag tag-green">RUNNING</span>{% else %}<span class="tag tag-red">OFFLINE</span>{% endif %}
            </div>
            <div class="small-text">Device: {{ a.device or "—" }} | Unlimited runtime</div>
            <div class="action-row">
                {% if a.static %}
                <a href="/preview/{{ a.name }}/" target="_blank" class="btn btn-primary btn-small">Preview</a>
                {% elif a.running %}
                <button class="btn btn-danger btn-small" onclick="adminServerAction('stop','__admin__','{{ a.name }}')">Stop</button>
                {% else %}
                <button class="btn btn-primary btn-small" onclick="adminServerAction('start','__admin__','{{ a.name }}')">Run</button>
                {% endif %}
                {% if not a.static %}<button class="btn btn-primary btn-small" onclick="adminSetPort('__admin__','{{ a.name }}',{{ a.port }})">Port {{ a.port }}</button>{% endif %}
                {% if not a.static %}<button class="btn btn-primary btn-small" onclick="adminEditEnvironment('{{ a.name }}')">Environment</button>{% endif %}
                <button class="btn btn-primary btn-small" onclick="getAdminPublicLink('{{ a.name }}')"><i class="fa-solid fa-link"></i> Public Link</button>
                <button class="btn btn-danger btn-small" onclick="adminServerAction('delete','__admin__','{{ a.name }}')">Delete</button>
            </div>
        </div>
        {% endfor %}
        {% if not admin_apps %}<p class="small-text">Koi admin app upload nahi hui abhi tak.</p>{% endif %}
    </div>

    <div class="card">
        <h3><i class="fa-solid fa-sliders"></i> Global Limits</h3>
        <form action="/admin/update_config" method="post" class="input-group">
            <label class="small-text">Max apps per normal user (concurrent)</label>
            <input type="number" name="max_concurrent_per_user" value="{{ config.max_concurrent_per_user }}">
            <label class="small-text">Max apps per VIP user (concurrent)</label>
            <input type="number" name="max_concurrent_vip" value="{{ config.max_concurrent_vip }}">
            <label class="small-text">Max apps server-wide (concurrent)</label>
            <input type="number" name="max_concurrent_global" value="{{ config.max_concurrent_global }}">
            <label class="small-text">Auto-sleep after (hours)</label>
            <input type="number" step="0.1" name="sleep_after_hours" value="{{ config.sleep_after_hours }}">
            <label class="small-text">Auto-wake after (minutes)</label>
            <input type="number" name="auto_wake_after_minutes" value="{{ config.auto_wake_after_minutes }}">
            <button type="submit" class="btn btn-primary">Save Config</button>
        </form>
    </div>

    <div class="card">
        <h3><i class="fa-brands fa-telegram"></i> Telegram bot & chat ID</h3>
        <p class="small-text">{% if telegram_configured %}Bot configured. The token is hidden; leave it blank to keep the saved token.{% else %}Add a BotFather token and the target user/group chat ID.{% endif %}</p>
        <form action="/admin/update_telegram" method="post" class="input-group">
            <input type="password" name="bot_token" placeholder="Telegram bot token{% if telegram_configured %} (saved — blank keeps it){% endif %}" autocomplete="new-password" maxlength="256">
            <input type="text" name="chat_id" value="{{ config.telegram_chat_id }}" placeholder="Telegram chat ID" maxlength="128">
            <label class="small-text"><input type="checkbox" name="notifications" {% if config.telegram_notifications %}checked{% endif %}> Enable admin notifications</label>
            <button type="submit" class="btn btn-primary">Save Telegram settings</button>
        </form>
        <div class="action-row"><button class="btn btn-primary btn-small" onclick="testTelegram()"><i class="fa-solid fa-paper-plane"></i> Send test message</button><button class="btn btn-danger btn-small" onclick="clearTelegram()">Clear saved bot config</button></div>
        <p class="small-text">The test sends one message to the configured chat. The bot must be started or added to that chat first.</p>
    </div>

    <div class="card">
        <h3><i class="fa-solid fa-user-plus"></i> Create a user</h3>
        <form action="/admin/create_user" method="post" class="input-group">
            <input type="email" name="email" placeholder="User email" required maxlength="120">
            <input type="password" name="password" placeholder="Temporary password (8+ characters)" required minlength="8" maxlength="128" autocomplete="new-password">
            <button type="submit" class="btn btn-primary">Create account</button>
        </form>
    </div>

    <div class="card">
        <h3><i class="fa-solid fa-user-gear"></i> User Management</h3>
        {% for u in users %}
        <div class="user-item">
            <div class="row">
                <span class="username"><i class="fa-solid fa-circle-user"></i> {{ u.email }}</span>
                <label class="toggle-switch" title="VIP">
                    <input type="checkbox" {% if u.vip %}checked{% endif %} onchange="toggleVip('{{ u.email }}', this)">
                    <span class="slider"></span>
                </label>
            </div>
            {% if u.vip %}<span class="tag tag-gold">VIP</span>{% endif %}
            <div class="action-row">
                <a href="/admin/login_as/{{ u.email }}" class="btn btn-primary btn-small"><i class="fa-solid fa-sign-in"></i> Login as</a>
                <form action="/admin/change_pw" method="post" style="display:flex; gap:5px; flex:1;">
                    <input type="hidden" name="email" value="{{ u.email }}">
                    <input type="password" name="new_pw" placeholder="New password (8+ characters)" minlength="8" maxlength="128" autocomplete="new-password">
                    <button type="submit" class="btn btn-primary btn-small"><i class="fa-solid fa-save"></i></button>
                </form>
                <button class="btn btn-danger btn-small" onclick="deleteUser('{{ u.email }}')"><i class="fa-solid fa-user-xmark"></i> Delete account + all servers</button>
            </div>
        </div>
        {% endfor %}
        {% if not users %}<p class="small-text">Koi user nahi bana abhi tak.</p>{% endif %}
    </div>

    <div class="card">
        <h3><i class="fa-solid fa-server"></i> All User Apps</h3>
        {% for a in all_apps %}
        <div class="user-item">
            <div class="row">
                <span style="font-size:12px;"><b>{{ a.user }}</b> / {{ a.name }}</span>
                {% if a.running %}<span class="tag tag-green">RUNNING</span>{% else %}<span class="tag tag-red">OFFLINE</span>{% endif %}
            </div>
            <div class="small-text">Device: {{ a.device or "—" }} | Port: {{ a.port or "—" }} | Auto-On: {{ "Yes" if a.auto_on else "No" }} | Auto-Restart: {{ "Yes" if a.auto_restart else "No" }}</div>
            <div class="action-row">
                {% if a.static %}<a href="/admin/server_preview/{{ a.user_key }}/{{ a.name }}/" target="_blank" class="btn btn-primary btn-small">Preview</a>{% elif a.running %}<button class="btn btn-danger btn-small" onclick="adminServerAction('stop','{{ a.user_key }}','{{ a.name }}')">Stop</button>{% else %}<button class="btn btn-primary btn-small" onclick="adminServerAction('start','{{ a.user_key }}','{{ a.name }}')">Start</button>{% endif %}
                {% if not a.static %}<button class="btn btn-primary btn-small" onclick="adminSetPort('{{ a.user_key }}','{{ a.name }}',{{ a.port }})">Port {{ a.port }}</button>{% endif %}
                <button class="btn btn-danger btn-small" onclick="adminServerAction('delete','{{ a.user_key }}','{{ a.name }}')">Delete server</button>
            </div>
        </div>
        {% endfor %}
        {% if not all_apps %}<p class="small-text">Koi app upload nahi hui abhi tak.</p>{% endif %}
    </div>

<script>
function toggleVip(email, checkbox) {
    const fd = new FormData();
    fd.append('email', email);
    fetch('/admin/toggle_vip', { method: 'POST', body: fd })
        .then(r => r.json()).then(res => {
            if (!res.ok) { checkbox.checked = !checkbox.checked; }
            else { setTimeout(() => location.reload(), 300); }
        });
}

document.getElementById('adminHtmlInput').addEventListener('change', function(e) {
    const file=e.target.files[0];e.target.value='';if(!file)return;
    const fd=new FormData();fd.append('file',file,file.name);
    fetch('/admin/upload_admin_html',{method:'POST',body:fd}).then(r=>r.json()).then(res=>{if(res.ok){document.getElementById('adminUploadStatus').textContent='HTML site created.';setTimeout(()=>location.reload(),500)}else Swal.fire('HTML upload failed',res.error||'Try again.','error')}).catch(()=>Swal.fire('Upload failed','Could not create the HTML site.','error'));
});

document.getElementById('adminFileInput').addEventListener('change', function(e) {
    const file = e.target.files[0];
    if (!file) return;
    const statusDiv = document.getElementById('adminUploadStatus');
    statusDiv.textContent = 'Uploading...';
    const fd = new FormData();
    fd.append('file', file, file.name);
    fetch('/admin/upload_admin_app', { method: 'POST', body: fd })
        .then(r => r.json()).then(res => {
            if (res.ok) { statusDiv.textContent = 'Deployed!'; setTimeout(() => location.reload(), 700); }
            else { statusDiv.textContent = ''; Swal.fire('Error', res.error || 'Upload fail', 'error'); }
        });
});

async function adminServerAction(action, userKey, name) {
    if (action === 'delete') {
        const confirm = await Swal.fire({title:'Delete this server?',text:name+' and its files will be removed.',icon:'warning',showCancelButton:true,confirmButtonText:'Delete server'});
        if (!confirm.isConfirmed) return;
    }
    const fd = new FormData(); fd.append('action', action); fd.append('user_key', userKey); fd.append('name', name);
    const res = await fetch('/admin/server_action', {method:'POST', body:fd}).then(r=>r.json()).catch(()=>({ok:false,error:'Request failed'}));
    if (!res.ok) return Swal.fire('Action failed',res.error||'Could not update the server.','error');
    if (action === 'start' && !res.ok) return;
    location.reload();
}
async function adminSetPort(userKey,name,currentPort) {
    const answer=await Swal.fire({title:'Server port',text:'Passed to the project process as PORT. Public routing is configured separately.',input:'number',inputValue:currentPort,inputAttributes:{min:1024,max:65535,step:1},showCancelButton:true,confirmButtonText:'Save port'});
    if(!answer.isConfirmed)return;
    const port=Number(answer.value);if(!Number.isInteger(port)||port<1024||port>65535)return Swal.fire('Invalid port','Use a value from 1024 to 65535.','error');
    const fd=new FormData();fd.append('action','port');fd.append('user_key',userKey);fd.append('name',name);fd.append('port',String(port));
    const res=await fetch('/admin/server_action',{method:'POST',body:fd}).then(r=>r.json()).catch(()=>({ok:false,error:'Request failed'}));
    if(!res.ok)return Swal.fire('Port was not saved',res.error||'Choose another port.','error');location.reload();
}
async function deleteUser(email) {
    const confirm = await Swal.fire({title:'Delete user and all servers?',text:email+' projects, files, and virtual environments will be permanently deleted.',icon:'warning',showCancelButton:true,confirmButtonText:'Delete everything',confirmButtonColor:'#c95368'});
    if (!confirm.isConfirmed) return;
    const fd = new FormData(); fd.append('email', email);
    const res = await fetch('/admin/delete_user',{method:'POST',body:fd}).then(r=>r.json()).catch(()=>({ok:false,error:'Request failed'}));
    if (!res.ok) return Swal.fire('Could not delete user',res.error||'Try again.','error');
    location.reload();
}
async function testTelegram() {
    const res = await fetch('/admin/test_telegram',{method:'POST'}).then(r=>r.json()).catch(()=>({ok:false,error:'Request failed'}));
    Swal.fire(res.ok?'Test sent':'Telegram test failed',res.ok?'A test message was sent to the configured chat.':(res.error||'Check the bot token and chat ID.'),res.ok?'success':'error');
}
async function clearTelegram() {
    const confirm = await Swal.fire({title:'Clear Telegram settings?',icon:'warning',showCancelButton:true,confirmButtonText:'Clear settings'});
    if (!confirm.isConfirmed) return;
    const fd = new FormData(); fd.append('clear_telegram','true');
    const res = await fetch('/admin/update_telegram',{method:'POST',body:fd});
    if (res.ok) location.reload();
}

async function adminEditEnvironment(name) {
    const endpoint='/environment/'+encodeURIComponent(name);
    const loaded=await fetch(endpoint).then(r=>r.json()).catch(()=>({ok:false,error:'Request failed'}));
    if(!loaded.ok)return Swal.fire('Could not load environment',loaded.error||'Try again.','error');
    const answer=await Swal.fire({title:'Raw environment · '+name,input:'textarea',inputValue:loaded.content||'',inputAttributes:{'aria-label':'One KEY=value assignment per line'},showCancelButton:true,confirmButtonText:'Save environment',width:620});
    if(!answer.isConfirmed)return;
    const saved=await fetch(endpoint,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({content:answer.value})}).then(r=>r.json()).catch(()=>({ok:false,error:'Request failed'}));
    if(!saved.ok)return Swal.fire('Could not save environment',saved.error||'Check the KEY=value format.','error');
    Swal.fire('Environment saved',saved.restart_required?'Restart the server to apply these values.':'Values apply on the next start.','success');
}
function getAdminPublicLink(name) {
    fetch('/admin/get_public_link/' + encodeURIComponent(name), { method: 'POST' })
        .then(r => r.json()).then(res => {
            if (res.ok) {
                Swal.fire({
                    title: 'Public Link',
                    html: '<input readonly style="width:100%;padding:8px;" value="' + res.url + '" onclick="this.select()">' + (res.site_url ? '<p><a href="' + res.site_url + '" target="_blank" rel="noopener">Open public HTML site</a></p>' : ''),
                    confirmButtonText: 'Close'
                });
            } else {
                Swal.fire('Error', res.error || 'Link nahi ban paya', 'error');
            }
        });
}
</script>
</body>
</html>
'''

# ============================================================
# PUBLIC SHARE PAGE (no login — status, start/stop, logs only)
# ============================================================
PUBLIC_HTML = '''
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{{ name or "Not found" }} | SOURAJITVFX HOSTING  Public</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
    <script src="https://cdn.jsdelivr.net/npm/sweetalert2@11"></script>
    <style>
        :root { --bg: #030508; --primary: #00ffff; --card: rgba(22,27,34,0.85); --text: #e6edf3; }
        * { box-sizing: border-box; }
        body { background: var(--bg); color: var(--text); font-family: 'Segoe UI', sans-serif; margin: 0; padding: 15px; }
        .card { background: var(--card); border-radius: 18px; padding: 20px; border: 1px solid rgba(255,255,255,0.08); max-width: 500px; margin: 20px auto; }
        h2 { color: var(--primary); font-size: 18px; margin-top: 0; }
        .status-pill { font-size: 11px; padding: 5px 12px; border-radius: 20px; border: 1px solid; }
        .status-run { color: #2ecc71; border-color: #2ecc71; background: rgba(46,204,113,0.1); }
        .status-off { color: #ff4757; border-color: #ff4757; background: rgba(255,71,87,0.1); }
        .btn { padding: 12px; border-radius: 10px; border: none; font-weight: bold; cursor: pointer; font-size: 14px; width: 100%; margin-top: 10px; color: #fff; }
        .btn-primary { background: linear-gradient(45deg, #00ffff, #7000ff); color: #000; }
        .btn-danger { background: #ff4757; }
        #logBox { background: #000; color: #0f0; font-family: monospace; font-size: 11px; padding: 10px; border-radius: 8px; max-height: 300px; overflow-y: auto; white-space: pre-wrap; word-break: break-all; margin-top: 15px; }
        .small-text { font-size: 11px; opacity: 0.6; margin-top: 10px; }
    </style>
</head>
<body>
    {% if valid %}
    <div class="card">
        <div style="display:flex; justify-content:space-between; align-items:center;">
            <h2><i class="fa-solid fa-server"></i> {{ name }}</h2>
            <span class="status-pill {% if running %}status-run{% else %}status-off{% endif %}" id="statusPill">{% if running %}RUNNING{% else %}OFFLINE{% endif %}</span>
        </div>
        <p class="small-text">Public control link — sirf start/stop/logs. File edit ke liye account se login karo.</p>
        <button class="btn btn-primary" id="startBtn" onclick="doAction('start')" {% if running %}style="display:none;"{% endif %}><i class="fa-solid fa-play"></i> Start</button>
        <button class="btn btn-danger" id="stopBtn" onclick="doAction('stop')" {% if not running %}style="display:none;"{% endif %}><i class="fa-solid fa-stop"></i> Stop</button>
        <div id="logBox">Loading logs...</div>
    </div>
    <script>
        const token = "{{ token }}";
        function refresh() {
            fetch('/public/' + token + '/status').then(r => r.json()).then(res => {
                if (!res.ok) return;
                document.getElementById('logBox').textContent = res.log || '(Koi log nahi hai)';
                const pill = document.getElementById('statusPill');
                pill.textContent = res.running ? 'RUNNING' : 'OFFLINE';
                pill.className = 'status-pill ' + (res.running ? 'status-run' : 'status-off');
                document.getElementById('startBtn').style.display = res.running ? 'none' : 'block';
                document.getElementById('stopBtn').style.display = res.running ? 'block' : 'none';
            });
        }
        function doAction(action) {
            fetch('/public/' + token + '/' + action, { method: 'POST' }).then(r => r.json()).then(res => {
                if (!res.ok) Swal.fire('Error', res.error || 'Action fail ho gaya', 'error');
                setTimeout(refresh, 500);
            });
        }
        refresh();
        setInterval(refresh, 4000);
    </script>
    {% else %}
    <div class="card">
        <h2><i class="fa-solid fa-triangle-exclamation"></i> Link Invalid</h2>
        <p class="small-text">Ye public link expire ho chuka hai ya kabhi valid nahi tha.</p>
    </div>
    {% endif %}
</body>
</html>
'''

# ============================================================
# ROUTES — AUTH
# ============================================================
@app.before_request
def _boot():
    ensure_scheduler()

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        pw = request.form.get("password", "").strip()

        if not is_valid_email(email):
            error = "Sahi email address daalo (jaise you@example.com)."
            return render_template_string(LOGIN_HTML, error=error, mode='login')
        if not pw or len(pw) < 4:
            error = "Password kam se kam 4 characters ka hona chahiye."
            return render_template_string(LOGIN_HTML, error=error, mode='login')

        if is_locked_out(email):
            error = "Bohot zyada galat attempts. 1 minute baad try karo."
            return render_template_string(LOGIN_HTML, error=error, mode='login')

        db = load_db()
        folder_id = user_folder_id(email)

        if email not in db["users"]:
            # first time seeing this email -> register it now
            db["users"][email] = {"pw_hash": generate_password_hash(pw), "vip": False, "created": int(time.time() * 1000)}
            save_db(db)
            notify_admin_telegram(db, f"SOURAJITVFX HOSTING: new account registered: {email}.")
            session['is_admin'], session['username'], session['user_folder'] = False, email, folder_id
            reset_login_attempts(email)
            return redirect(url_for("index"))

        if check_password_hash(db["users"][email]["pw_hash"], pw):
            session['is_admin'], session['username'], session['user_folder'] = False, email, folder_id
            reset_login_attempts(email)
            return redirect(url_for("index"))

        register_failed_login(email)
        error = "Galat password is email ke liye."
    return render_template_string(LOGIN_HTML, error=error, mode='login')

@app.route("/register", methods=["GET", "POST"])
def register():
    error = None
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if not is_valid_email(email):
            error = "Enter a valid email address."
        elif len(password) < 8:
            error = "Use a password with at least 8 characters."
        else:
            db = load_db()
            if email in db["users"]:
                error = "An account with this email already exists. Sign in instead."
            else:
                db["users"][email] = {"pw_hash": generate_password_hash(password), "vip": False, "created": int(time.time() * 1000)}
                save_db(db)
                notify_admin_telegram(db, f"SOURAJITVFX HOSTING: new account registered: {email}.")
                session["is_admin"], session["username"], session["user_folder"] = False, email, user_folder_id(email)
                reset_login_attempts(email)
                return redirect(url_for("index"))
    return render_template_string(LOGIN_HTML, error=error, mode="register")

@app.route("/admin", methods=["GET", "POST"])
def admin_login():
    # already-logged-in-this-session admins go straight to the panel
    if session.get('is_admin'):
        return redirect(url_for("admin_panel"))

    db = load_db()
    trusted_cookie = request.cookies.get("admin_trust")
    if trusted_cookie and trusted_cookie in db.get("admin_device_tokens", {}):
        session['is_admin'], session['username'] = True, ADMIN_INTERNAL_ID
        return redirect(url_for("admin_panel"))

    error = None
    if request.method == "POST":
        pw = request.form.get("password", "").strip()
        if not ADMIN_PASS_ENV:
            error = "Admin access is disabled. Set the ADMIN_PASS environment variable first."
        elif is_locked_out("__admin_pw__"):
            error = "Bohot zyada galat attempts. 1 minute baad try karo."
        elif pw == ADMIN_PASS_ENV:
            reset_login_attempts("__admin_pw__")
            session['is_admin'], session['username'] = True, ADMIN_INTERNAL_ID
            token = generate_secret_token()
            db.setdefault("admin_device_tokens", {})[token] = True
            save_db(db)
            resp = redirect(url_for("admin_panel"))
            resp.set_cookie("admin_trust", token, max_age=60 * 60 * 24 * 365, httponly=True, samesite="Lax")
            return resp
        else:
            register_failed_login("__admin_pw__")
            error = "Galat password."
    return render_template_string(ADMIN_LOGIN_HTML, error=error)

@app.route("/logout")
def logout():
    was_admin = session.get('is_admin', False)
    session.clear()
    if was_admin:
        resp = redirect(url_for("login"))
        resp.delete_cookie("admin_trust")
        return resp
    return redirect(url_for("login"))

def require_login():
    return 'username' in session

def require_admin():
    return session.get('is_admin', False)

def current_user_key():
    """Returns the filesystem-safe folder key for whoever is logged in:
    the admin gets a fixed internal id, normal users get a hash of their email."""
    if session.get('is_admin'):
        return ADMIN_INTERNAL_ID
    return session.get('user_folder') or user_folder_id(session.get('username', ''))

# ============================================================
# ROUTES — DASHBOARD
# ============================================================
@app.route("/")
def index():
    if not require_login():
        return redirect(url_for("login"))
    user_name = current_user_key()
    user_dir = safe_join(UPLOAD_FOLDER, user_name)
    os.makedirs(user_dir, exist_ok=True)
    db = load_db()
    apps_list = []
    for name in sorted(os.listdir(user_dir)):
        if not os.path.isdir(os.path.join(user_dir, name)):
            continue
        _, runtime_kind = find_entry_file(os.path.join(user_dir, name, "extracted"))
        p = processes.get((user_name, name))
        settings = get_app_settings(db, user_name, name)
        running = True if runtime_kind == "html" else bool(p and p.poll() is None)
        start_ms = db["start_times"].get(app_settings_key(user_name, name), 0)
        elapsed = (time.time() - start_ms / 1000.0) if start_ms else 0
        sleep_hours = get_config(db, "sleep_after_hours")
        wake_minutes = get_config(db, "auto_wake_after_minutes")
        remaining_run = max(0, sleep_hours * 3600 - elapsed) if running else 0
        remaining_wake = 0
        if not running and settings.get("offline_at") and settings.get("auto_on") and not settings.get("manual_stop"):
            remaining_wake = max(0, wake_minutes * 60 - (time.time() - settings["offline_at"]))
        apps_list.append({
            "name": name,
            "runtime": "Node.js" if runtime_kind == "node" else "Python" if runtime_kind == "python" else "HTML / Static" if runtime_kind == "html" else "Unknown runtime",
            "static": runtime_kind == "html",
            "port": settings.get("port"),
            "running": running,
            "auto_on": settings.get("auto_on", False),
            "auto_restart": settings.get("auto_restart", False),
            "device": settings.get("device_platform"),
            "remaining_run_min": round(remaining_run / 60, 1),
            "remaining_wake_min": round(remaining_wake / 60, 1),
        })
    display_name = "Admin" if session.get('is_admin') else session.get('username', user_name)
    return render_template("index.html", apps=apps_list, username=display_name)

@app.route("/health")
def health():
    return jsonify({"status": "ok", "service": "SOURAJITVFX HOSTING"}), 200

# ============================================================
# ROUTES — UPLOAD / VALIDATE / DEPLOY
# ============================================================
def _do_upload(user_name, mark_unlimited=False):
    file = request.files.get("file")
    overwrite = request.form.get("overwrite") == "true"

    if not file or not file.filename:
        return jsonify({"ok": False, "error": "Koi file nahi mili."}), 400
    if not file.filename.lower().endswith(".zip"):
        return jsonify({"ok": False, "error": "Sirf .zip files allowed hain."}), 400

    app_name = re.sub(r"[^A-Za-z0-9_\-]", "_", file.filename.rsplit('.', 1)[0])[:50]
    if not app_name:
        return jsonify({"ok": False, "error": "App ka naam invalid hai."}), 400

    user_dir = safe_join(UPLOAD_FOLDER, user_name, app_name)
    already_exists = os.path.exists(user_dir)
    if already_exists and not overwrite:
        return jsonify({"ok": False, "needs_confirm": True, "error": f"'{app_name}' pehle se maujood hai. Overwrite karna hai?"}), 200

    tmp_zip = os.path.join(BASE_DIR, f"_tmp_{user_name}_{app_name}_{int(time.time())}.zip")
    file.save(tmp_zip)

    if not zipfile.is_zipfile(tmp_zip):
        os.remove(tmp_zip)
        return jsonify({"ok": False, "error": "Ye zip file corrupt hai ya invalid hai, dobara try karo."}), 400

    db = load_db()
    key = (user_name, app_name)
    if key in processes and processes[key].poll() is None:
        stop_app_process(user_name, app_name, db, manual=True)

    if os.path.exists(user_dir):
        shutil.rmtree(user_dir, ignore_errors=True)
    os.makedirs(user_dir, exist_ok=True)
    extract_dir = os.path.join(user_dir, "extracted")

    try:
        with zipfile.ZipFile(tmp_zip, 'r') as zip_ref:
            bad_file = zip_ref.testzip()
            if bad_file:
                raise zipfile.BadZipFile(f"Corrupt entry: {bad_file}")
            extract_root = os.path.abspath(extract_dir)
            for member in zip_ref.namelist():
                member_path = os.path.abspath(os.path.join(extract_root, member))
                if os.path.commonpath([extract_root, member_path]) != extract_root:
                    raise ValueError("Zip me suspicious path mila (path traversal attempt), upload block kiya gaya.")
            zip_ref.extractall(extract_dir)
            top = os.listdir(extract_dir)
            if len(top) == 1 and os.path.isdir(os.path.join(extract_dir, top[0])):
                wrapped = os.path.join(extract_dir, top[0])
                inner = os.listdir(wrapped)
                markers = ENTRY_FILES_PY + ENTRY_FILES_JS + ["package.json", "index.html"]
                if any(name in inner for name in markers):
                    for child in inner:
                        shutil.move(os.path.join(wrapped, child), os.path.join(extract_dir, child))
                    os.rmdir(wrapped)
    except (zipfile.BadZipFile, ValueError) as e:
        shutil.rmtree(user_dir, ignore_errors=True)
        os.remove(tmp_zip)
        return jsonify({"ok": False, "error": str(e)}), 400
    except Exception as e:
        shutil.rmtree(user_dir, ignore_errors=True)
        if os.path.exists(tmp_zip):
            os.remove(tmp_zip)
        return jsonify({"ok": False, "error": f"Extract karte waqt error: {e}"}), 400
    finally:
        if os.path.exists(tmp_zip):
            os.remove(tmp_zip)

    if not os.path.exists(extract_dir) or not os.listdir(extract_dir):
        shutil.rmtree(user_dir, ignore_errors=True)
        return jsonify({"ok": False, "error": "Extraction ke baad koi file nahi mili, zip khali thi shayad."}), 400

    if mark_unlimited:
        settings = get_app_settings(db, user_name, app_name)
        settings["unlimited"] = True
        save_db(db)

    entry, kind = find_entry_file(extract_dir)
    if not entry:
        return jsonify({
            "ok": True,
            "warning": f"Upload ho gaya lekin entry file nahi mili. Inme se ek honi chahiye: {', '.join(ENTRY_FILES_PY + ENTRY_FILES_JS)} ya index.html",
            "app_name": app_name
        })

    notify_admin_telegram(db, f"SOURAJITVFX HOSTING: new project '{app_name}' uploaded for {user_name} ({kind}).")
    return jsonify({"ok": True, "app_name": app_name, "entry": entry, "kind": kind})

def _clean_upload_name(filename):
    name = os.path.basename((filename or "").replace("\\", "/"))
    name = re.sub(r"[^A-Za-z0-9_.-]", "_", name).strip(".")
    if not name or name in (".", ".."):
        raise ValueError("File name is not valid")
    return name[:180]

def _safe_relative_file(filename):
    raw = (filename or "").replace("\\", "/").strip()
    if not raw or raw.startswith("/") or "\x00" in raw:
        raise ValueError("Choose a valid relative file path")
    parts = raw.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError("File path must not contain empty, '.' or '..' segments")
    safe_parts = [_clean_upload_name(part) for part in parts]
    return "/".join(safe_parts)

@app.route("/upload_file", methods=["POST"])
def upload_project_file():
    if not require_login():
        return jsonify({"ok": False, "error": "Login required"}), 401
    project = request.form.get("project", "")
    file = request.files.get("file")
    if not is_safe_component(project) or not file or not file.filename:
        return jsonify({"ok": False, "error": "Project aur file select karo."}), 400
    try:
        rel_path = _safe_relative_file(request.form.get("path") or file.filename)
        target = _resolve_project_file(current_user_key(), project, rel_path)
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    _, extract_dir, _ = app_dirs(current_user_key(), project)
    if not os.path.isdir(extract_dir):
        return jsonify({"ok": False, "error": "Project not found."}), 404
    os.makedirs(os.path.dirname(target), exist_ok=True)
    if os.path.exists(target) and request.form.get("overwrite") != "true":
        return jsonify({"ok": False, "needs_confirm": True, "error": f"{rel_path} already exists. Replace it?"}), 200
    temp_target = target + ".upload-" + generate_secret_token(6)
    try:
        total = 0
        with open(temp_target, "wb") as out:
            while True:
                chunk = file.stream.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > 50 * 1024 * 1024:
                    raise ValueError("Single-file limit is 50 MB.")
                out.write(chunk)
        os.replace(temp_target, target)
        return jsonify({"ok": True, "filename": rel_path, "bytes": total})
    except Exception as exc:
        try:
            if os.path.exists(temp_target):
                os.remove(temp_target)
        except OSError:
            pass
        if isinstance(exc, ValueError):
            return jsonify({"ok": False, "error": str(exc)}), 413
        return jsonify({"ok": False, "error": f"Upload failed: {exc}"}), 500

@app.route("/upload_html", methods=["POST"])
def upload_html_project():
    if not require_login():
        return jsonify({"ok": False, "error": "Login required"}), 401
    file = request.files.get("file")
    if not file or not file.filename or not file.filename.lower().endswith((".html", ".htm")):
        return jsonify({"ok": False, "error": "Choose a .html or .htm file."}), 400
    app_name = re.sub(r"[^A-Za-z0-9_-]", "_", os.path.splitext(os.path.basename(file.filename))[0])[:50].strip("_")
    if not app_name:
        return jsonify({"ok": False, "error": "Project name is not valid."}), 400
    project_dir = safe_join(UPLOAD_FOLDER, current_user_key(), app_name)
    overwrite = request.form.get("overwrite") == "true"
    if os.path.exists(project_dir) and not overwrite:
        return jsonify({"ok": False, "needs_confirm": True, "error": f"'{app_name}' already exists. Replace the project?"}), 200
    if os.path.exists(project_dir):
        db = load_db()
        stop_app_process(current_user_key(), app_name, db, manual=True)
        shutil.rmtree(project_dir, ignore_errors=True)
    extract_dir = os.path.join(project_dir, "extracted")
    os.makedirs(extract_dir, exist_ok=True)
    try:
        total = 0
        target = os.path.join(extract_dir, "index.html")
        with open(target, "wb") as out:
            while True:
                chunk = file.stream.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > 50 * 1024 * 1024:
                    out.close()
                    shutil.rmtree(project_dir, ignore_errors=True)
                    return jsonify({"ok": False, "error": "HTML file limit is 50 MB."}), 413
                out.write(chunk)
        db = load_db()
        notify_admin_telegram(db, f"SOURAJITVFX HOSTING: HTML site '{app_name}' created for {session.get('username', 'admin')}.")
        return jsonify({"ok": True, "app_name": app_name, "kind": "html"})
    except Exception as exc:
        shutil.rmtree(project_dir, ignore_errors=True)
        return jsonify({"ok": False, "error": f"Could not create HTML project: {exc}"}), 500

@app.route("/upload", methods=["POST"])
def upload():
    if not require_login():
        return jsonify({"ok": False, "error": "Login required"}), 401
    return _do_upload(current_user_key())

@app.route("/settings/<name>", methods=["POST"])
def update_project_settings(name):
    if not require_login():
        return jsonify({"ok": False, "error": "Login required"}), 401
    if not is_safe_component(name):
        return jsonify({"ok": False, "error": "Invalid project name"}), 400
    payload = request.get_json(silent=True) or {}
    try:
        port = int(payload.get("port", 0))
    except (TypeError, ValueError):
        return jsonify({"ok": False, "error": "Port must be a number between 1024 and 65535."}), 400
    if not 1024 <= port <= 65535:
        return jsonify({"ok": False, "error": "Port must be between 1024 and 65535."}), 400
    panel_port = int(os.environ.get("PORT", "3522"))
    if port == panel_port:
        return jsonify({"ok": False, "error": "Project port cannot match the panel's own listening port."}), 400
    user_key = current_user_key()
    user_dir = safe_join(UPLOAD_FOLDER, user_key)
    db = load_db()
    for owner in os.listdir(UPLOAD_FOLDER):
        owner_dir = os.path.join(UPLOAD_FOLDER, owner)
        if not os.path.isdir(owner_dir):
            continue
        for other in os.listdir(owner_dir):
            if (owner, other) == (user_key, name) or not os.path.isdir(os.path.join(owner_dir, other)):
                continue
            if get_app_settings(db, owner, other).get("port") == port:
                return jsonify({"ok": False, "error": f"Port {port} is already assigned to {other}."}), 409
    _, extract_dir, _ = app_dirs(user_key, name)
    if not os.path.isdir(extract_dir):
        return jsonify({"ok": False, "error": "Project not found."}), 404
    settings = get_app_settings(db, user_key, name)
    settings["port"] = port
    save_db(db)
    return jsonify({"ok": True, "port": port, "restart_required": bool(processes.get((user_key, name)) and processes[(user_key, name)].poll() is None)})

@app.route("/preview/<name>/", defaults={"filename": "index.html"})
@app.route("/preview/<name>/<path:filename>")
def preview_static_project(name, filename):
    if not require_login():
        return redirect(url_for("login"))
    if not is_safe_component(name):
        return "Invalid project name", 400
    _, extract_dir, _ = app_dirs(current_user_key(), name)
    entry, kind = find_entry_file(extract_dir)
    if kind != "html":
        return "This project is not a static HTML project", 404
    if is_private_static_path(filename):
        return "Not found", 404
    if not filename or filename.endswith("/"):
        filename += "index.html"
    static_root = os.path.join(extract_dir, os.path.dirname(entry))
    return send_from_directory(static_root, filename, conditional=True)

@app.route("/admin/server_preview/<user_key>/<name>/", defaults={"filename": "index.html"})
@app.route("/admin/server_preview/<user_key>/<name>/<path:filename>")
def admin_preview_static_project(user_key, name, filename):
    if not require_admin():
        return redirect(url_for("admin_login"))
    if not is_safe_component(user_key) or not is_safe_component(name):
        return "Invalid project", 400
    _, extract_dir, _ = app_dirs(user_key, name)
    entry, kind = find_entry_file(extract_dir)
    if kind != "html":
        return "This project is not a static HTML project", 404
    if is_private_static_path(filename):
        return "Not found", 404
    if not filename or filename.endswith("/"):
        filename += "index.html"
    return send_from_directory(os.path.join(extract_dir, os.path.dirname(entry)), filename, conditional=True)

@app.route("/validate/<name>")
def validate_app(name):
    if not require_login():
        return jsonify({"ok": False, "error": "Login required"}), 401
    user_name = current_user_key()
    if not is_safe_component(name):
        return jsonify({"ok": False, "error": "Invalid app name"}), 400
    try:
        _, extract_dir, _ = app_dirs(user_name, name)
    except ValueError:
        return jsonify({"ok": False, "error": "Invalid path"}), 400
    if not os.path.exists(extract_dir):
        return jsonify({"ok": False, "error": "App nahi mili."}), 404
    result = validate_project(extract_dir)
    return jsonify(result)

@app.route("/run/<name>")
def run_app_route(name):
    if not require_login():
        return redirect(url_for("login"))
    user_name = current_user_key()
    if not is_safe_component(name):
        return jsonify({"ok": False, "error": "Invalid app name"}), 400
    db = load_db()
    result = start_app_process(user_name, name, db)
    if request.args.get("json") == "1":
        return jsonify(result)
    return redirect(url_for("index"))

@app.route("/stop/<name>", methods=["GET", "POST"])
def stop_app_route(name):
    if not require_login():
        return redirect(url_for("login"))
    user_name = current_user_key()
    if not is_safe_component(name):
        return jsonify({"ok": False, "error": "Invalid app name"}), 400
    db = load_db()
    stop_app_process(user_name, name, db, manual=True)
    activity.clear_pause(f"{user_name}_{name}")
    if request.args.get("json") == "1":
        return jsonify({"ok": True})
    return redirect(url_for("index"))

@app.route("/restart/<name>")
def restart_app_route(name):
    if not require_login():
        return redirect(url_for("login"))
    user_name = current_user_key()
    if not is_safe_component(name):
        return jsonify({"ok": False, "error": "Invalid app name"}), 400
    db = load_db()
    stop_app_process(user_name, name, db, manual=False)
    time.sleep(0.5)
    result = start_app_process(user_name, name, db)
    if request.args.get("json") == "1":
        return jsonify(result)
    return redirect(url_for("index"))

@app.route("/delete/<name>")
def delete_app_route(name):
    if not require_login():
        return redirect(url_for("login"))
    user_name = current_user_key()
    if not is_safe_component(name):
        return jsonify({"ok": False, "error": "Invalid app name"}), 400
    db = load_db()
    stop_app_process(user_name, name, db, manual=True)
    app_dir, _, _ = app_dirs(user_name, name)
    if os.path.exists(app_dir):
        shutil.rmtree(app_dir, ignore_errors=True)
    venv_dir = venv_path_for(user_name, name)
    if os.path.exists(venv_dir):
        shutil.rmtree(venv_dir, ignore_errors=True)
    key = app_settings_key(user_name, name)
    db.get("app_settings", {}).pop(key, None)
    db.get("start_times", {}).pop(key, None)
    save_db(db)
    return redirect(url_for("index"))

@app.route("/toggle_auto_on/<name>", methods=["POST"])
def toggle_auto_on(name):
    if not require_login():
        return jsonify({"ok": False}), 401
    user_name = current_user_key()
    if not is_safe_component(name):
        return jsonify({"ok": False, "error": "Invalid app name"}), 400
    db = load_db()
    settings = get_app_settings(db, user_name, name)
    settings["auto_on"] = not settings.get("auto_on", False)
    save_db(db)
    return jsonify({"ok": True, "auto_on": settings["auto_on"]})

@app.route("/toggle_auto_restart/<name>", methods=["POST"])
def toggle_auto_restart(name):
    if not require_login():
        return jsonify({"ok": False}), 401
    user_name = current_user_key()
    if not is_safe_component(name):
        return jsonify({"ok": False, "error": "Invalid app name"}), 400
    db = load_db()
    settings = get_app_settings(db, user_name, name)
    settings["auto_restart"] = not settings.get("auto_restart", False)
    save_db(db)
    return jsonify({"ok": True, "auto_restart": settings["auto_restart"]})

@app.route("/get_log/<name>")
def get_log(name):
    if not require_login():
        return jsonify({"log": "", "status": "OFFLINE"}), 401
    user_name = current_user_key()
    if not is_safe_component(name):
        return jsonify({"log": "", "status": "OFFLINE"}), 400
    _, _, log_path = app_dirs(user_name, name)
    log_content = ""
    if os.path.exists(log_path):
        with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
            log_content = f.read()[-4000:]
    p = processes.get((user_name, name))
    db = load_db()
    is_running = bool(p and p.poll() is None)
    settings = get_app_settings(db, user_name, name)
    return jsonify({
        "log": log_content,
        "status": "RUNNING" if is_running else "OFFLINE",
        "start_time": db["start_times"].get(app_settings_key(user_name, name), 0),
        "device": settings.get("device_platform")
    })

@app.route("/download/<name>")
def download_app(name):
    if not require_login():
        return redirect(url_for("login"))
    user_name = current_user_key()
    if not is_safe_component(name):
        return "Invalid app name", 400
    _, extract_dir, _ = app_dirs(user_name, name)
    if not os.path.exists(extract_dir):
        return "App not found", 404
    memory_file = io.BytesIO()
    with zipfile.ZipFile(memory_file, 'w', zipfile.ZIP_DEFLATED) as zf:
        for root, dirs, files in os.walk(extract_dir):
            dirs[:] = [d for d in dirs if d not in ("venv", "__pycache__", "node_modules")]
            for f in files:
                fpath = os.path.join(root, f)
                zf.write(fpath, os.path.relpath(fpath, extract_dir))
    memory_file.seek(0)
    return send_file(memory_file, download_name=f"{name}.zip", as_attachment=True)

# ============================================================
# ROUTES — PUBLIC SHARE LINK (no login needed: view status, start/stop, logs only)
# ============================================================
@app.route("/get_public_link/<name>", methods=["POST"])
def get_public_link(name):
    if not require_login():
        return jsonify({"ok": False}), 401
    if not is_safe_component(name):
        return jsonify({"ok": False, "error": "Invalid name"}), 400
    user_name = current_user_key()
    _, extract_dir, _ = app_dirs(user_name, name)
    if not os.path.exists(extract_dir):
        return jsonify({"ok": False, "error": "App not found"}), 404
    db = load_db()
    token = ensure_public_token(db, user_name, name)
    _, kind = find_entry_file(extract_dir)
    site_url = url_for("public_static_site", token=token, filename="index.html", _external=True) if kind == "html" else None
    return jsonify({"ok": True, "token": token, "url": url_for("public_view", token=token, _external=True), "site_url": site_url})

@app.route("/revoke_public_link/<name>", methods=["POST"])
def revoke_public_link_route(name):
    if not require_login():
        return jsonify({"ok": False}), 401
    if not is_safe_component(name):
        return jsonify({"ok": False, "error": "Invalid name"}), 400
    db = load_db()
    revoke_public_token(db, current_user_key(), name)
    return jsonify({"ok": True})

def _lookup_public_token(token):
    db = load_db()
    tkey = db.get("public_tokens", {}).get(token)
    if not tkey or "_" not in tkey:
        return None, None, None
    user, name = tkey.split("_", 1)
    return db, user, name

@app.route("/public/<token>")
def public_view(token):
    db, user, name = _lookup_public_token(token)
    if not user:
        return render_template_string(PUBLIC_HTML, valid=False, name=None, running=False, token=token)
    p = processes.get((user, name))
    _, extract_dir, _ = app_dirs(user, name)
    _, kind = find_entry_file(extract_dir)
    if kind == "html":
        return redirect(url_for("public_static_site", token=token, filename="index.html"))
    running = True if kind == "html" else bool(p and p.poll() is None)
    return render_template_string(PUBLIC_HTML, valid=True, name=name, running=running, static=kind == "html", token=token)

@app.route("/public/<token>/status")
def public_status(token):
    db, user, name = _lookup_public_token(token)
    if not user:
        return jsonify({"ok": False, "error": "Invalid or revoked link"}), 404
    p = processes.get((user, name))
    _, extract_dir, _ = app_dirs(user, name)
    _, kind = find_entry_file(extract_dir)
    running = True if kind == "html" else bool(p and p.poll() is None)
    _, _, log_path = app_dirs(user, name)
    log_content = ""
    if os.path.exists(log_path):
        with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
            log_content = f.read()[-3000:]
    return jsonify({"ok": True, "running": running, "log": log_content, "name": name})

@app.route("/public/<token>/start", methods=["POST"])
def public_start(token):
    db, user, name = _lookup_public_token(token)
    if not user:
        return jsonify({"ok": False, "error": "Invalid or revoked link"}), 404
    result = start_app_process(user, name, db)
    return jsonify(result)

@app.route("/public/<token>/stop", methods=["POST"])
def public_stop(token):
    db, user, name = _lookup_public_token(token)
    if not user:
        return jsonify({"ok": False, "error": "Invalid or revoked link"}), 404
    stop_app_process(user, name, db, manual=True)
    return jsonify({"ok": True})

@app.route("/public/<token>/site/", defaults={"filename": "index.html"})
@app.route("/public/<token>/site/<path:filename>")
def public_static_site(token, filename):
    db, user, name = _lookup_public_token(token)
    if not user:
        return "Invalid or revoked link", 404
    _, extract_dir, _ = app_dirs(user, name)
    entry, kind = find_entry_file(extract_dir)
    if kind != "html":
        return "This shared project is not a static HTML site", 404
    if is_private_static_path(filename):
        return "Not found", 404
    if not filename or filename.endswith("/"):
        filename += "index.html"
    static_root = os.path.join(extract_dir, os.path.dirname(entry))
    return send_from_directory(static_root, filename, conditional=True)

# ============================================================
# ROUTES — FILE MANAGER
# ============================================================
@app.route("/environment/<name>", methods=["GET", "POST"])
def project_environment(name):
    if not require_login():
        return jsonify({"ok": False, "error": "Login required"}), 401
    if not is_safe_component(name):
        return jsonify({"ok": False, "error": "Invalid project name"}), 400
    user_key = current_user_key()
    _, extract_dir, _ = app_dirs(user_key, name)
    if not os.path.isdir(extract_dir):
        return jsonify({"ok": False, "error": "Project not found."}), 404
    if request.method == "GET":
        try:
            return jsonify({"ok": True, "content": read_project_env(user_key, name)})
        except OSError:
            return jsonify({"ok": False, "error": "Could not read project environment settings."}), 500
    payload = request.get_json(silent=True) or {}
    content = payload.get("content", "")
    try:
        write_project_env(user_key, name, content)
    except (ValueError, OSError) as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    running = bool(processes.get((user_key, name)) and processes[(user_key, name)].poll() is None)
    return jsonify({"ok": True, "restart_required": running})

@app.route("/list_files/<name>")
def list_files(name):
    if not require_login():
        return jsonify({"files": []}), 401
    user_name = current_user_key()
    if not is_safe_component(name):
        return jsonify({"files": []}), 400
    _, extract_dir, _ = app_dirs(user_name, name)
    files = []
    if os.path.exists(extract_dir):
        for root, dirs, filenames in os.walk(extract_dir):
            dirs[:] = [d for d in dirs if d not in ("venv", "__pycache__", "node_modules", ".git")]
            for f in filenames:
                files.append(os.path.relpath(os.path.join(root, f), extract_dir))
    return jsonify({"files": sorted(files)})

def _resolve_project_file(user_name, project, filename):
    if not is_safe_component(project):
        raise ValueError("Invalid project name")
    if not isinstance(filename, str) or not filename or "\x00" in filename:
        raise ValueError("Choose a valid file name")
    _, extract_dir, _ = app_dirs(user_name, project)
    base = os.path.realpath(extract_dir)
    target = os.path.realpath(os.path.join(base, filename))
    if target != base and not target.startswith(base + os.sep):
        raise ValueError("Path traversal blocked")
    return target

@app.route("/read_file", methods=["POST"])
def read_content():
    if not require_login():
        return jsonify({"content": ""}), 401
    data = request.json or {}
    try:
        path = _resolve_project_file(current_user_key(), data.get('project', ''), data.get('filename', ''))
    except ValueError as e:
        return jsonify({"content": "", "error": str(e)}), 400
    if os.path.exists(path) and os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                return jsonify({"content": f.read()})
        except Exception as e:
            return jsonify({"content": "", "error": str(e)}), 500
    return jsonify({"content": "", "error": "File not found"}), 404

@app.route("/save_file", methods=["POST"])
def save_content():
    if not require_login():
        return jsonify({"status": "error"}), 401
    data = request.json or {}
    try:
        path = _resolve_project_file(current_user_key(), data.get('project', ''), data.get('filename', ''))
    except ValueError as e:
        return jsonify({"status": "error", "error": str(e)}), 400
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(data.get('content', ''))
        return jsonify({"status": "success"})
    except Exception as e:
        return jsonify({"status": "error", "error": str(e)}), 500

@app.route("/delete_file", methods=["POST"])
def delete_file_api():
    if not require_login():
        return jsonify({"status": "error"}), 401
    data = request.json or {}
    try:
        path = _resolve_project_file(current_user_key(), data.get('project', ''), data.get('filename', ''))
    except ValueError as e:
        return jsonify({"status": "error", "error": str(e)}), 400
    if os.path.exists(path):
        os.remove(path)
        return jsonify({"status": "deleted"})
    return jsonify({"status": "error", "error": "File not found"}), 404

# ============================================================
# TELEGRAM AND ADMIN UTILITIES
# ============================================================
def send_telegram_message(token, chat_id, text):
    if not token or not chat_id:
        return {"ok": False, "error": "Set both bot token and chat ID first."}
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    body = json.dumps({"chat_id": chat_id, "text": text}).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=12) as response:
            result = json.loads(response.read().decode("utf-8", errors="replace"))
        if result.get("ok"):
            return {"ok": True}
        return {"ok": False, "error": result.get("description", "Telegram rejected the message.")}
    except urllib.error.HTTPError as exc:
        try:
            payload = json.loads(exc.read().decode("utf-8", errors="replace"))
            message = payload.get("description", "Telegram request failed.")
        except Exception:
            message = "Telegram request failed. Check token, chat ID, and bot permissions."
        return {"ok": False, "error": message}
    except Exception:
        return {"ok": False, "error": "Could not connect to Telegram. Check network access and bot settings."}

def notify_admin_telegram(db, text):
    cfg = db.get("config", {})
    if cfg.get("telegram_notifications") and cfg.get("telegram_bot_token") and cfg.get("telegram_chat_id"):
        threading.Thread(target=send_telegram_message, args=(cfg["telegram_bot_token"], cfg["telegram_chat_id"], text), daemon=True).start()

def cleanup_user_storage(user_key, db):
    user_dir = safe_join(UPLOAD_FOLDER, user_key)
    for app_name in os.listdir(user_dir) if os.path.isdir(user_dir) else []:
        if is_safe_component(app_name):
            stop_app_process(user_key, app_name, db, manual=True)
    shutil.rmtree(user_dir, ignore_errors=True)
    venv_dir = safe_join(VENV_FOLDER, f"{user_key}__")
    if os.path.isdir(VENV_FOLDER):
        for item in os.listdir(VENV_FOLDER):
            if item.startswith(f"{user_key}__"):
                shutil.rmtree(safe_join(VENV_FOLDER, item), ignore_errors=True)
    for key in list(db.get("app_settings", {})):
        if key.startswith(f"{user_key}_"):
            settings = db["app_settings"].pop(key, {})
            token = settings.get("public_token")
            if token:
                db.get("public_tokens", {}).pop(token, None)
            db.get("start_times", {}).pop(key, None)

# ============================================================
# ROUTES — ADMIN
# ============================================================
@app.route("/admin/create_user", methods=["POST"])
def admin_create_user():
    if not require_admin():
        return redirect(url_for("admin_login"))
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")
    if not is_valid_email(email) or len(password) < 8:
        return redirect(url_for("admin_panel", error="Enter a valid email and a password with at least 8 characters."))
    db = load_db()
    if email in db["users"]:
        return redirect(url_for("admin_panel", error="That account already exists."))
    db["users"][email] = {"pw_hash": generate_password_hash(password), "vip": False, "created": int(time.time() * 1000)}
    save_db(db)
    notify_admin_telegram(db, f"SOURAJITVFX HOSTING: administrator created account {email}.")
    return redirect(url_for("admin_panel", notice="User account created."))

@app.route("/admin/delete_user", methods=["POST"])
def admin_delete_user():
    if not require_admin():
        return jsonify({"ok": False, "error": "Admin login required"}), 401
    email = request.form.get("email", "").strip().lower()
    db = load_db()
    if email not in db.get("users", {}):
        return jsonify({"ok": False, "error": "User not found"}), 404
    user_key = user_folder_id(email)
    cleanup_user_storage(user_key, db)
    db["users"].pop(email, None)
    save_db(db)
    return jsonify({"ok": True})

@app.route("/admin/server_action", methods=["POST"])
def admin_server_action():
    if not require_admin():
        return jsonify({"ok": False, "error": "Admin login required"}), 401
    user_key = request.form.get("user_key", "")
    name = request.form.get("name", "")
    action = request.form.get("action", "")
    if not is_safe_component(user_key) or not is_safe_component(name):
        return jsonify({"ok": False, "error": "Invalid server target"}), 400
    db = load_db()
    _, extract_dir, _ = app_dirs(user_key, name)
    if not os.path.isdir(extract_dir):
        return jsonify({"ok": False, "error": "Server not found"}), 404
    if action == "start":
        result = start_app_process(user_key, name, db)
        return jsonify(result)
    if action == "stop":
        stop_app_process(user_key, name, db, manual=True)
        return jsonify({"ok": True})
    if action == "port":
        try:
            port = int(request.form.get("port", "0"))
        except ValueError:
            return jsonify({"ok": False, "error": "Port must be a number."}), 400
        if not 1024 <= port <= 65535:
            return jsonify({"ok": False, "error": "Port must be between 1024 and 65535."}), 400
        if port == int(os.environ.get("PORT", "3522")):
            return jsonify({"ok": False, "error": "Port cannot match the panel's own listening port."}), 400
        for owner in os.listdir(UPLOAD_FOLDER):
            owner_dir = os.path.join(UPLOAD_FOLDER, owner)
            if not os.path.isdir(owner_dir):
                continue
            for other in os.listdir(owner_dir):
                if (owner, other) == (user_key, name) or not os.path.isdir(os.path.join(owner_dir, other)):
                    continue
                if get_app_settings(db, owner, other).get("port") == port:
                    return jsonify({"ok": False, "error": f"Port {port} is already assigned to {other}."}), 409
        settings = get_app_settings(db, user_key, name)
        settings["port"] = port
        save_db(db)
        return jsonify({"ok": True, "port": port, "restart_required": bool(processes.get((user_key, name)) and processes[(user_key, name)].poll() is None)})
    if action == "delete":
        stop_app_process(user_key, name, db, manual=True)
        app_dir, _, _ = app_dirs(user_key, name)
        shutil.rmtree(app_dir, ignore_errors=True)
        venv_dir = venv_path_for(user_key, name)
        shutil.rmtree(venv_dir, ignore_errors=True)
        key = app_settings_key(user_key, name)
        settings = db.get("app_settings", {}).pop(key, {})
        if settings.get("public_token"):
            db.get("public_tokens", {}).pop(settings["public_token"], None)
        db.get("start_times", {}).pop(key, None)
        save_db(db)
        return jsonify({"ok": True})
    return jsonify({"ok": False, "error": "Unknown action"}), 400

@app.route("/admin/update_telegram", methods=["POST"])
def admin_update_telegram():
    if not require_admin():
        return redirect(url_for("admin_login"))
    db = load_db()
    cfg = db.setdefault("config", {})
    if request.form.get("clear_telegram") == "true":
        cfg["telegram_bot_token"] = ""
        cfg["telegram_chat_id"] = ""
    else:
        token = request.form.get("bot_token", "").strip()
        chat_id = request.form.get("chat_id", "").strip()
        if token:
            cfg["telegram_bot_token"] = token
        if chat_id:
            cfg["telegram_chat_id"] = chat_id
    cfg["telegram_notifications"] = request.form.get("notifications") == "on"
    save_db(db)
    return redirect(url_for("admin_panel", notice="Telegram settings saved."))

@app.route("/admin/test_telegram", methods=["POST"])
def admin_test_telegram():
    if not require_admin():
        return jsonify({"ok": False, "error": "Admin login required"}), 401
    db = load_db()
    cfg = db.get("config", {})
    result = send_telegram_message(cfg.get("telegram_bot_token", ""), cfg.get("telegram_chat_id", ""), "SOURAJITVFX HOSTING test alert: Telegram bot and chat ID are connected.")
    return jsonify(result)

@app.route("/admin/panel")
def admin_panel():
    if not require_admin():
        return redirect(url_for("admin_login"))
    db = load_db()
    running_count = count_running_global()
    try:
        import psutil
        ram_percent = psutil.virtual_memory().percent
    except Exception:
        ram_percent = "N/A"

    all_apps = []
    admin_apps = []
    if os.path.exists(UPLOAD_FOLDER):
        for user in sorted(os.listdir(UPLOAD_FOLDER)):
            user_dir = os.path.join(UPLOAD_FOLDER, user)
            if not os.path.isdir(user_dir):
                continue
            for name in sorted(os.listdir(user_dir)):
                if not os.path.isdir(os.path.join(user_dir, name)):
                    continue
                p = processes.get((user, name))
                settings = get_app_settings(db, user, name)
                runtime_entry, runtime_kind = find_entry_file(os.path.join(user_dir, name, "extracted"))
                running = True if runtime_kind == "html" else bool(p and p.poll() is None)
                matching_email = next((email for email in db.get("users", {}) if user_folder_id(email) == user), None)
                entry = {
                    "user": matching_email or user, "user_key": user, "name": name, "running": running,
                    "static": runtime_kind == "html", "port": settings.get("port"),
                    "device": settings.get("device_platform"),
                    "auto_on": settings.get("auto_on"),
                    "auto_restart": settings.get("auto_restart"),
                }
                if user == ADMIN_INTERNAL_ID:
                    admin_apps.append(entry)
                else:
                    all_apps.append(entry)

    users_list = []
    for email, rec in db.get("users", {}).items():
        users_list.append({"email": email, "vip": rec.get("vip", False), "created": rec.get("created", 0)})

    config = db.get("config", default_db()["config"])
    telegram_configured = bool(config.get("telegram_bot_token") and config.get("telegram_chat_id"))
    return render_template_string(ADMIN_HTML, users=users_list,
                                   config=config, telegram_configured=telegram_configured,
                                   notice=request.args.get("notice"), error=request.args.get("error"),
                                   running_count=running_count, ram_percent=ram_percent,
                                   all_apps=all_apps, admin_apps=admin_apps)

@app.route("/admin/update_config", methods=["POST"])
def admin_update_config():
    if not require_admin():
        return redirect(url_for("admin_login"))
    db = load_db()
    cfg = db.setdefault("config", {})
    for field, cast in [("max_concurrent_per_user", int), ("max_concurrent_vip", int),
                         ("max_concurrent_global", int),
                         ("sleep_after_hours", float), ("auto_wake_after_minutes", int)]:
        val = request.form.get(field)
        if val is not None:
            try:
                cfg[field] = cast(val)
            except ValueError:
                pass
    save_db(db)
    return redirect(url_for("admin_panel"))

@app.route("/admin/toggle_vip", methods=["POST"])
def admin_toggle_vip():
    if not require_admin():
        return jsonify({"ok": False}), 401
    email = request.form.get("email", "").strip().lower()
    db = load_db()
    if email in db["users"]:
        db["users"][email]["vip"] = not db["users"][email].get("vip", False)
        save_db(db)
        return jsonify({"ok": True, "vip": db["users"][email]["vip"]})
    return jsonify({"ok": False, "error": "User not found"}), 404

@app.route("/admin/change_pw", methods=["POST"])
def change_pw():
    if not require_admin():
        return redirect(url_for("admin_login"))
    email, new_pw = request.form.get("email", "").strip().lower(), request.form.get("new_pw", "").strip()
    db = load_db()
    if email in db["users"] and len(new_pw) >= 8:
        db["users"][email]["pw_hash"] = generate_password_hash(new_pw)
        save_db(db)
    return redirect(url_for("admin_panel"))

@app.route("/admin/login_as/<path:email>")
def login_as(email):
    if not require_admin():
        return redirect(url_for("admin_login"))
    db = load_db()
    email = email.strip().lower()
    if email not in db["users"]:
        return redirect(url_for("admin_panel"))
    session['username'], session['is_admin'] = email, False
    session['user_folder'] = user_folder_id(email)
    return redirect(url_for("index"))

@app.route("/admin/upload_admin_app", methods=["POST"])
def admin_upload_app():
    """Admin's own apps get uploaded through the same pipeline as user uploads,
    just stored under the internal admin folder and flagged unlimited (no 4h sleep)."""
    if not require_admin():
        return jsonify({"ok": False, "error": "Login required"}), 401
    return _do_upload(ADMIN_INTERNAL_ID, mark_unlimited=True)

@app.route("/admin/upload_admin_html", methods=["POST"])
def admin_upload_html():
    if not require_admin():
        return jsonify({"ok": False, "error": "Login required"}), 401
    return upload_html_project()

@app.route("/admin/get_public_link/<name>", methods=["POST"])
def admin_get_public_link(name):
    if not require_admin():
        return jsonify({"ok": False}), 401
    if not is_safe_component(name):
        return jsonify({"ok": False, "error": "Invalid name"}), 400
    _, extract_dir, _ = app_dirs(ADMIN_INTERNAL_ID, name)
    if not os.path.isdir(extract_dir):
        return jsonify({"ok": False, "error": "App not found"}), 404
    db = load_db()
    token = ensure_public_token(db, ADMIN_INTERNAL_ID, name)
    _, kind = find_entry_file(extract_dir)
    site_url = url_for("public_static_site", token=token, filename="index.html", _external=True) if kind == "html" else None
    return jsonify({"ok": True, "token": token, "url": url_for("public_view", token=token, _external=True), "site_url": site_url})

if __name__ == "__main__":
    ensure_scheduler()
    port = int(os.environ.get("PORT", 3522))
    app.run(host="0.0.0.0", port=port, debug=False)
