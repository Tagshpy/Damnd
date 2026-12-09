import hashlib
import hmac
import json
import os
import secrets
import sqlite3
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

DATA_DIR = os.environ.get("DATA_DIR", ".")
DB_PATH = os.path.join(DATA_DIR, "oesarang.db")


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120000)
    return f"pbkdf2${salt}${dk.hex()}"


def verify_password(stored: str, password: str) -> bool:
    if stored.startswith("pbkdf2$"):
        parts = stored.split("$", 2)
        if len(parts) != 3:
            return False
        _, salt, expected = parts
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120000).hex()
        return hmac.compare_digest(dk, expected)
    return hmac.compare_digest(stored, password)


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def get_db():
    os.makedirs(DATA_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                nickname TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                note TEXT NOT NULL DEFAULT '',
                real_name TEXT NOT NULL DEFAULT '',
                discord_name TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            )
            """
        )
        cols = [r["name"] for r in conn.execute("PRAGMA table_info(users)").fetchall()]
        if "real_name" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN real_name TEXT NOT NULL DEFAULT ''")
        if "discord_name" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN discord_name TEXT NOT NULL DEFAULT ''")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS members (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                tag TEXT NOT NULL DEFAULT '',
                description TEXT NOT NULL,
                sort_order INTEGER NOT NULL DEFAULT 0,
                image_data TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            )
            """
        )
        mcols = [r["name"] for r in conn.execute("PRAGMA table_info(members)").fetchall()]
        if "image_data" not in mcols:
            conn.execute("ALTER TABLE members ADD COLUMN image_data TEXT NOT NULL DEFAULT ''")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )
        seeded = conn.execute("SELECT value FROM meta WHERE key = 'seeded'").fetchone()
        if not seeded:
            samples = [
                ("여우", "1번째 인원", "여우님에 대한 설명을 관리자 탭에서 입력해 주세요.", 1),
                ("Anymous", "2번째 인원", "Anymous님에 대한 설명을 관리자 탭에서 입력해 주세요.", 2),
                ("유설하", "3번째 인원", "유설하님에 대한 설명을 관리자 탭에서 입력해 주세요.", 3),
                ("딸기", "4번째 인원", "딸기님에 대한 설명을 관리자 탭에서 입력해 주세요.", 4),
                ("새싹햄찌", "5번째 인원", "새싹햄찌님에 대한 설명을 관리자 탭에서 입력해 주세요.", 5),
                ("렘", "6번째 인원", "렘님에 대한 설명을 관리자 탭에서 입력해 주세요.", 6),
                ("유우시", "7번째 인원", "유우시님에 대한 설명을 관리자 탭에서 입력해 주세요.", 7),
                ("???", "8번째 인원", "???님에 대한 설명을 관리자 탭에서 입력해 주세요.", 8),
                ("하민", "9번째 인원", "하민님에 대한 설명을 관리자 탭에서 입력해 주세요.", 9),
                ("네코", "10번째 인원", "네코님에 대한 설명을 관리자 탭에서 입력해 주세요.", 10),
                ("망고", "11번째 인원", "망고님에 대한 설명을 관리자 탭에서 입력해 주세요.", 11),
                ("째째", "12번째 인원", "째째님에 대한 설명을 관리자 탭에서 입력해 주세요.", 12),
            ]
            for name, tag, desc, order in samples:
                conn.execute(
                    "INSERT INTO members (name, tag, description, sort_order, created_at) VALUES (?, ?, ?, ?, ?)",
                    (name, tag, desc, order, now_iso()),
                )
            conn.execute("INSERT INTO meta (key, value) VALUES ('seeded', '1')")

        admin_user = conn.execute("SELECT id FROM users WHERE username = 'Anymous'").fetchone()
        if not admin_user:
            conn.execute(
                """
                INSERT INTO users (username, nickname, password_hash, status, note, created_at)
                VALUES (?, ?, ?, 'approved', '관리자 계정', ?)
                """,
                ("Anymous", "Anymous", hash_password("qldhxudi@@"), now_iso()),
            )


def get_session_user(conn, token: str):
    if not token:
        return None
    row = conn.execute(
        """
        SELECT u.id, u.username, u.nickname, u.status
        FROM sessions s
        JOIN users u ON u.username = s.username
        WHERE s.token = ?
        """,
        (token,),
    ).fetchone()
    if not row or row["status"] != "approved":
        return None
    return row


def is_admin_user(user_row) -> bool:
    return bool(user_row and user_row["username"] == "Anymous")


INDEX_HTML = "<!DOCTYPE html>\n<html lang=\"ko\" data-wide>\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1, viewport-fit=cover\">\n<title>외사랑</title>\n<style>\n  :root {\n    --bg: #090A0F;\n    --bg-accent: radial-gradient(ellipse 80% 50% at 50% -10%, rgba(88, 101, 242, 0.22), transparent 65%);\n    --surface: #11131B;\n    --surface-2: #181B26;\n    --surface-3: #1E2230;\n    --ink: #F5F7FA;\n    --ink-muted: #8E95A8;\n    --ink-soft: #B9C0D0;\n    --line: rgba(255, 255, 255, 0.08);\n    --line-strong: rgba(255, 255, 255, 0.14);\n    --brand: #5865F2;\n    --brand-hover: #6D79FF;\n    --brand-soft: rgba(88, 101, 242, 0.14);\n    --ok: #22C55E;\n    --ok-soft: rgba(34, 197, 94, 0.14);\n    --danger: #EF4444;\n    --danger-soft: rgba(239, 68, 68, 0.14);\n    --warn: #F59E0B;\n    --warn-soft: rgba(245, 158, 11, 0.14);\n    --font-sans: 'Pretendard', -apple-system, BlinkMacSystemFont, sans-serif;\n    --font-mono: 'JetBrains Mono', monospace;\n  }\n\n  * {\n    box-sizing: border-box;\n  }\n\n  html, body {\n    margin: 0;\n    padding: 0;\n    background-color: var(--bg);\n    background-image: var(--bg-accent);\n    background-attachment: fixed;\n    color: var(--ink);\n    font-family: var(--font-sans);\n    -webkit-font-smoothing: antialiased;\n    min-height: 100%;\n  }\n\n  body {\n    padding: 18px 16px calc(38px + env(safe-area-inset-bottom));\n    display: flex;\n    flex-direction: column;\n    align-items: center;\n  }\n\n  .shell {\n    width: 100%;\n    max-width: 560px;\n    display: flex;\n    flex-direction: column;\n    gap: 16px;\n  }\n\n  /* Header Bar */\n  .navbar {\n    display: flex;\n    align-items: center;\n    justify-content: space-between;\n    gap: 12px;\n    padding: 12px 16px;\n    background: rgba(17, 19, 27, 0.85);\n    backdrop-filter: blur(16px);\n    -webkit-backdrop-filter: blur(16px);\n    border: 1px solid var(--line);\n    border-radius: 16px;\n  }\n\n  .brand {\n    display: flex;\n    align-items: center;\n    gap: 10px;\n    min-width: 0;\n  }\n\n  .brand-mark {\n    width: 34px;\n    height: 34px;\n    border-radius: 10px;\n    background: linear-gradient(135deg, #5865F2 0%, #8B5CF6 100%);\n    display: flex;\n    align-items: center;\n    justify-content: center;\n    font-weight: 800;\n    font-size: 16px;\n    color: #fff;\n    flex-shrink: 0;\n    box-shadow: 0 4px 14px rgba(88, 101, 242, 0.35);\n  }\n\n  .brand-text {\n    display: flex;\n    flex-direction: column;\n    min-width: 0;\n  }\n\n  .brand-title {\n    margin: 0;\n    font-size: 16px;\n    font-weight: 800;\n    letter-spacing: -0.02em;\n    color: var(--ink);\n    line-height: 1.2;\n  }\n\n  .brand-sub {\n    font-family: var(--font-mono);\n    font-size: 11px;\n    color: var(--ink-muted);\n    white-space: nowrap;\n    overflow: hidden;\n    text-overflow: ellipsis;\n  }\n\n  .nav-actions {\n    display: flex;\n    align-items: center;\n    gap: 8px;\n    flex-wrap: wrap;\n    justify-content: flex-end;\n  }\n\n  .nav-btn {\n    appearance: none;\n    border: 1px solid var(--line);\n    background: var(--surface-2);\n    color: var(--ink-soft);\n    font-family: inherit;\n    font-size: 12.5px;\n    font-weight: 600;\n    padding: 7px 12px;\n    border-radius: 10px;\n    cursor: pointer;\n    display: inline-flex;\n    align-items: center;\n    gap: 6px;\n    transition: all 0.15s ease;\n  }\n\n  .nav-btn.active {\n    background: var(--brand-soft);\n    border-color: rgba(88, 101, 242, 0.45);\n    color: #93A0FF;\n  }\n\n  .badge-count {\n    background: var(--brand);\n    color: #fff;\n    font-family: var(--font-mono);\n    font-size: 10px;\n    font-weight: 700;\n    padding: 1px 6px;\n    border-radius: 999px;\n  }\n\n  /* Hero Banner */\n  .hero {\n    background: linear-gradient(135deg, rgba(88, 101, 242, 0.14) 0%, rgba(17, 19, 27, 0.95) 70%);\n    border: 1px solid var(--line);\n    border-radius: 18px;\n    padding: 20px;\n    display: flex;\n    flex-direction: column;\n    gap: 8px;\n  }\n\n  .hero-kicker {\n    display: inline-flex;\n    align-items: center;\n    gap: 6px;\n    font-family: var(--font-mono);\n    font-size: 11px;\n    font-weight: 600;\n    color: #93A0FF;\n    text-transform: uppercase;\n    letter-spacing: 0.06em;\n  }\n\n  .hero-dot {\n    width: 6px;\n    height: 6px;\n    border-radius: 999px;\n    background: var(--ok);\n    box-shadow: 0 0 8px var(--ok);\n  }\n\n  .hero-title {\n    margin: 0;\n    font-size: 21px;\n    font-weight: 800;\n    letter-spacing: -0.02em;\n  }\n\n  .hero-desc {\n    margin: 0;\n    font-size: 13.5px;\n    line-height: 1.55;\n    color: var(--ink-muted);\n  }\n\n  /* Panels */\n  .panel {\n    background: var(--surface);\n    border: 1px solid var(--line);\n    border-radius: 18px;\n    padding: 22px 20px;\n  }\n\n  .panel-title {\n    margin: 0 0 4px;\n    font-size: 17px;\n    font-weight: 700;\n    letter-spacing: -0.01em;\n  }\n\n  .panel-sub {\n    margin: 0 0 18px;\n    font-size: 13px;\n    color: var(--ink-muted);\n    line-height: 1.5;\n  }\n\n  .field {\n    display: flex;\n    flex-direction: column;\n    gap: 6px;\n    margin-bottom: 14px;\n  }\n\n  .field label {\n    font-size: 12.5px;\n    font-weight: 600;\n    color: var(--ink-soft);\n  }\n\n  .field input, .field textarea {\n    width: 100%;\n    font-family: inherit;\n    font-size: 14.5px;\n    color: var(--ink);\n    background: var(--surface-2);\n    border: 1px solid var(--line);\n    border-radius: 11px;\n    padding: 11px 13px;\n    outline: none;\n    transition: border-color 0.15s ease, box-shadow 0.15s ease;\n  }\n\n  .field input:focus, .field textarea:focus {\n    border-color: var(--brand);\n    box-shadow: 0 0 0 3px rgba(88, 101, 242, 0.18);\n  }\n\n  .field textarea {\n    min-height: 96px;\n    resize: vertical;\n    line-height: 1.55;\n  }\n\n  .btn-primary {\n    width: 100%;\n    appearance: none;\n    border: 0;\n    background: var(--brand);\n    color: #fff;\n    font-family: inherit;\n    font-size: 14.5px;\n    font-weight: 700;\n    padding: 13px 16px;\n    border-radius: 11px;\n    cursor: pointer;\n    box-shadow: 0 6px 18px rgba(88, 101, 242, 0.3);\n    transition: background 0.15s ease;\n  }\n\n  .btn-primary:hover {\n    background: var(--brand-hover);\n  }\n\n  .btn-primary:disabled {\n    opacity: 0.55;\n    cursor: default;\n  }\n\n  .btn-secondary {\n    width: 100%;\n    appearance: none;\n    border: 1px solid var(--line-strong);\n    background: var(--surface-2);\n    color: var(--ink);\n    font-family: inherit;\n    font-size: 14px;\n    font-weight: 600;\n    padding: 12px 14px;\n    border-radius: 11px;\n    cursor: pointer;\n  }\n\n  .divider {\n    display: flex;\n    align-items: center;\n    gap: 10px;\n    margin: 16px 0 12px;\n    font-size: 12px;\n    color: var(--ink-muted);\n  }\n\n  .divider-line {\n    flex: 1;\n    height: 1px;\n    background: var(--line);\n  }\n\n  .notice {\n    border-radius: 11px;\n    padding: 11px 13px;\n    font-size: 13px;\n    line-height: 1.5;\n    margin-bottom: 14px;\n    border: 1px solid transparent;\n  }\n\n  .notice.error {\n    background: var(--danger-soft);\n    border-color: rgba(239, 68, 68, 0.25);\n    color: #FCA5A5;\n  }\n\n  .notice.ok {\n    background: var(--ok-soft);\n    border-color: rgba(34, 197, 94, 0.25);\n    color: #86EFAC;\n  }\n\n  .notice.warn {\n    background: var(--warn-soft);\n    border-color: rgba(245, 158, 11, 0.25);\n    color: #FCD34D;\n  }\n\n  /* Member Viewer */\n  .viewer-top {\n    display: flex;\n    align-items: center;\n    justify-content: space-between;\n    margin-bottom: 12px;\n  }\n\n  .count-chip {\n    font-family: var(--font-mono);\n    font-size: 12px;\n    font-weight: 700;\n    color: #93A0FF;\n    background: var(--brand-soft);\n    border: 1px solid rgba(88, 101, 242, 0.3);\n    padding: 4px 10px;\n    border-radius: 999px;\n  }\n\n  .user-tag {\n    font-size: 12px;\n    color: var(--ink-muted);\n  }\n\n  .progress-track {\n    width: 100%;\n    height: 4px;\n    background: var(--surface-3);\n    border-radius: 999px;\n    overflow: hidden;\n    margin-bottom: 20px;\n  }\n\n  .progress-fill {\n    height: 100%;\n    background: linear-gradient(90deg, #5865F2, #8B5CF6);\n    border-radius: 999px;\n    transition: width 0.2s ease;\n  }\n\n  .profile-head {\n    display: flex;\n    align-items: center;\n    gap: 14px;\n    margin-bottom: 16px;\n  }\n\n  .avatar-box {\n    width: 56px;\n    height: 56px;\n    border-radius: 14px;\n    background: linear-gradient(135deg, rgba(88, 101, 242, 0.25), rgba(139, 92, 246, 0.25));\n    border: 1px solid rgba(88, 101, 242, 0.35);\n    color: #C7D0FF;\n    font-size: 22px;\n    font-weight: 800;\n    display: flex;\n    align-items: center;\n    justify-content: center;\n    flex-shrink: 0;\n    overflow: hidden;\n  }\n\n  .avatar-box img {\n    width: 100%;\n    height: 100%;\n    object-fit: cover;\n    display: block;\n  }\n\n  .img-row {\n    display: flex;\n    align-items: center;\n    gap: 10px;\n    flex-wrap: wrap;\n  }\n\n  .img-thumb {\n    width: 44px;\n    height: 44px;\n    border-radius: 10px;\n    object-fit: cover;\n    border: 1px solid var(--line-strong);\n    background: var(--surface-2);\n  }\n\n  .row-thumb {\n    width: 24px;\n    height: 24px;\n    border-radius: 6px;\n    object-fit: cover;\n    border: 1px solid var(--line);\n    vertical-align: middle;\n  }\n\n  .member-name {\n    margin: 0 0 3px;\n    font-size: 22px;\n    font-weight: 800;\n    letter-spacing: -0.02em;\n  }\n\n  .member-role {\n    margin: 0;\n    font-size: 12.5px;\n    color: var(--ink-muted);\n  }\n\n  .member-bio {\n    background: var(--surface-2);\n    border: 1px solid var(--line);\n    border-radius: 14px;\n    padding: 16px;\n    font-size: 14.5px;\n    line-height: 1.7;\n    color: var(--ink-soft);\n    white-space: pre-wrap;\n    min-height: 132px;\n    margin-bottom: 18px;\n  }\n\n  .nav-grid {\n    display: grid;\n    grid-template-columns: 1fr 1fr;\n    gap: 10px;\n  }\n\n  .btn-step {\n    appearance: none;\n    border: 1px solid var(--line);\n    background: var(--surface-2);\n    color: var(--ink);\n    font-family: inherit;\n    font-size: 13.5px;\n    font-weight: 600;\n    padding: 12px;\n    border-radius: 11px;\n    cursor: pointer;\n  }\n\n  .btn-step:disabled {\n    opacity: 0.35;\n    cursor: default;\n  }\n\n  .dots {\n    display: flex;\n    justify-content: center;\n    gap: 6px;\n    margin-top: 16px;\n    flex-wrap: wrap;\n  }\n\n  .dot {\n    width: 7px;\n    height: 7px;\n    border-radius: 999px;\n    background: var(--surface-3);\n    border: 0;\n    padding: 0;\n    cursor: pointer;\n    transition: width 0.15s ease;\n  }\n\n  .dot.active {\n    width: 20px;\n    background: var(--brand);\n  }\n\n  /* Admin */\n  .seg-tabs {\n    display: grid;\n    grid-template-columns: 1fr 1fr;\n    background: var(--surface-2);\n    padding: 4px;\n    border-radius: 12px;\n    border: 1px solid var(--line);\n    margin-bottom: 18px;\n  }\n\n  .seg-tab {\n    appearance: none;\n    border: 0;\n    background: transparent;\n    color: var(--ink-muted);\n    font-family: inherit;\n    font-size: 13px;\n    font-weight: 600;\n    padding: 9px 10px;\n    border-radius: 9px;\n    cursor: pointer;\n  }\n\n  .seg-tab.active {\n    background: var(--surface-3);\n    color: var(--ink);\n  }\n\n  .section-label {\n    font-size: 12.5px;\n    font-weight: 700;\n    color: var(--ink-muted);\n    margin: 18px 0 10px;\n    display: flex;\n    align-items: center;\n    justify-content: space-between;\n  }\n\n  .section-label:first-child {\n    margin-top: 0;\n  }\n\n  .stack {\n    display: flex;\n    flex-direction: column;\n    gap: 10px;\n  }\n\n  .row-card {\n    background: var(--surface-2);\n    border: 1px solid var(--line);\n    border-radius: 13px;\n    padding: 13px 14px;\n    display: flex;\n    flex-direction: column;\n    gap: 7px;\n  }\n\n  .row-head {\n    display: flex;\n    align-items: baseline;\n    justify-content: space-between;\n    gap: 8px;\n    flex-wrap: wrap;\n  }\n\n  .row-title {\n    font-size: 14.5px;\n    font-weight: 700;\n  }\n\n  .row-meta {\n    font-family: var(--font-mono);\n    font-size: 11px;\n    color: var(--ink-muted);\n  }\n\n  .row-body {\n    font-size: 13.5px;\n    line-height: 1.5;\n    color: var(--ink-soft);\n    white-space: pre-wrap;\n  }\n\n  .row-actions {\n    display: flex;\n    gap: 8px;\n    flex-wrap: wrap;\n    margin-top: 2px;\n  }\n\n  .btn-xs {\n    appearance: none;\n    border: 1px solid var(--line-strong);\n    background: var(--surface-3);\n    color: var(--ink);\n    font-family: inherit;\n    font-size: 12px;\n    font-weight: 600;\n    padding: 6px 11px;\n    border-radius: 8px;\n    cursor: pointer;\n  }\n\n  .btn-xs.ok {\n    background: var(--ok);\n    border-color: var(--ok);\n    color: #052e16;\n  }\n\n  .btn-xs.danger {\n    color: #FCA5A5;\n    border-color: rgba(239, 68, 68, 0.35);\n  }\n\n  .empty {\n    text-align: center;\n    padding: 24px 12px;\n    font-size: 13px;\n    color: var(--ink-muted);\n    background: var(--surface-2);\n    border: 1px dashed var(--line);\n    border-radius: 13px;\n  }\n</style>\n</head>\n<body>\n  <div class=\"shell\">\n    <header class=\"navbar\">\n      <div class=\"brand\">\n        <div class=\"brand-mark\">외</div>\n        <div class=\"brand-text\">\n          <h1 class=\"brand-title\">외사랑</h1>\n          <span class=\"brand-sub\">loveinthediscord.com</span>\n        </div>\n      </div>\n      <div class=\"nav-actions\" id=\"navActions\"></div>\n    </header>\n\n    <section class=\"hero\">\n      <div class=\"hero-kicker\">\n        <span class=\"hero-dot\"></span>\n        <span>OESARANG SERVER · 12 MEMBERS</span>\n      </div>\n      <h2 class=\"hero-title\">외사랑 인원 소개</h2>\n      <p class=\"hero-desc\">로그인 후 외사랑 서버의 멤버 12명을 한 명씩 넘겨 보며 확인할 수 있습니다.</p>\n    </section>\n\n    <main id=\"mainArea\"></main>\n  </div>\n\n<script>\n(function () {\n  const TOKEN_KEY = \"oesarang_session_token\";\n  const state = {\n    token: sessionStorage.getItem(TOKEN_KEY) || \"\",\n    loggedIn: false,\n    user: null,\n    isAdmin: false,\n    pendingCount: 0,\n    view: \"auth\", // 'auth' | 'viewer' | 'admin'\n    authTab: \"login\", // 'login' | 'signup'\n    adminTab: \"members\", // 'members' | 'requests'\n    members: [],\n    memberIdx: 0,\n    adminData: { users: [], members: [] },\n    editingMemberId: null,\n    openMenuMemberId: null,\n    banner: null,\n    loading: true\n  };\n\n  function apiHeaders(extra) {\n    const h = Object.assign({ \"Content-Type\": \"application/json\" }, extra || {});\n    if (state.token) h[\"X-Session-Token\"] = state.token;\n    return h;\n  }\n\n  async function api(path, opts) {\n    try {\n      const res = await fetch(path, Object.assign({\n        headers: apiHeaders(opts && opts.headers)\n      }, opts || {}));\n      const data = await res.json().catch(() => ({}));\n      return { status: res.status, ok: res.ok, data };\n    } catch (err) {\n      return { status: 0, ok: false, networkError: true, data: { error: \"서버에 연결할 수 없어요. python app.py 실행 후 http://localhost:5000 으로 접속해 주세요.\" } };\n    }\n  }\n\n  function el(tag, attrs, children) {\n    const node = document.createElement(tag);\n    if (attrs) {\n      for (const k of Object.keys(attrs)) {\n        if (k === \"class\") node.className = attrs[k];\n        else if (k === \"text\") node.textContent = attrs[k];\n        else if (k.startsWith(\"on\") && typeof attrs[k] === \"function\") {\n          node.addEventListener(k.slice(2).toLowerCase(), attrs[k]);\n        } else {\n          node.setAttribute(k, attrs[k]);\n        }\n      }\n    }\n    if (children) {\n      for (const ch of Array.isArray(children) ? children : [children]) {\n        if (ch == null) continue;\n        node.appendChild(typeof ch === \"string\" ? document.createTextNode(ch) : ch);\n      }\n    }\n    return node;\n  }\n\n  async function refreshSession() {\n    try {\n      const r = await api(\"api/me\");\n      if (r.ok && r.data) {\n        state.loggedIn = Boolean(r.data.loggedIn);\n        state.user = r.data.user || null;\n        state.isAdmin = Boolean(r.data.isAdmin);\n        state.pendingCount = r.data.pendingCount || 0;\n        if (!state.loggedIn && state.token) {\n          state.token = \"\";\n          sessionStorage.removeItem(TOKEN_KEY);\n        }\n        if (state.loggedIn) {\n          if (state.view === \"auth\") state.view = \"viewer\";\n          await loadMembers();\n        } else {\n          state.view = \"auth\";\n        }\n      } else {\n        state.loggedIn = false;\n        state.view = \"auth\";\n        if (r.networkError) {\n          setBanner(\"warn\", \"서버와 연결되지 않았어요. (보기 전용 링크에서는 로그인·회원가입이 동작하지 않으며, 직접 실행 시 http://localhost:5000 으로 접속해 주세요.)\");\n        }\n      }\n    } catch (_) {\n      state.loggedIn = false;\n      state.view = \"auth\";\n    } finally {\n      state.loading = false;\n      render();\n    }\n  }\n\n  async function loadMembers() {\n    const r = await api(\"api/members\");\n    if (r.ok && r.data.members) {\n      state.members = r.data.members;\n      if (state.memberIdx >= state.members.length) {\n        state.memberIdx = Math.max(0, state.members.length - 1);\n      }\n    }\n  }\n\n  async function loadAdmin() {\n    const r = await api(\"api/admin/overview\");\n    if (r.ok && r.data) {\n      state.adminData = {\n        users: r.data.users || [],\n        members: r.data.members || []\n      };\n      state.pendingCount = state.adminData.users.filter(u => u.status === \"pending\").length;\n    }\n  }\n\n  function setBanner(type, text) {\n    state.banner = text ? { type, text } : null;\n  }\n\n  function readImageAsDataUrl(file) {\n    return new Promise((resolve, reject) => {\n      const reader = new FileReader();\n      reader.onerror = () => reject(new Error(\"read_error\"));\n      reader.onload = () => {\n        const img = new Image();\n        img.onerror = () => reject(new Error(\"img_error\"));\n        img.onload = () => {\n          const maxSide = 400;\n          let w = img.width;\n          let h = img.height;\n          if (w > maxSide || h > maxSide) {\n            if (w >= h) {\n              h = Math.round((h * maxSide) / w);\n              w = maxSide;\n            } else {\n              w = Math.round((w * maxSide) / h);\n              h = maxSide;\n            }\n          }\n          const canvas = document.createElement(\"canvas\");\n          canvas.width = w;\n          canvas.height = h;\n          const ctx = canvas.getContext(\"2d\");\n          ctx.drawImage(img, 0, 0, w, h);\n          resolve(canvas.toDataURL(\"image/jpeg\", 0.85));\n        };\n        img.src = reader.result;\n      };\n      reader.readAsDataURL(file);\n    });\n  }\n\n  function makeImageField(initialData, onChange) {\n    let current = initialData || \"\";\n    const preview = el(\"img\", { class: \"img-thumb\", alt: \"미리보기\" });\n    const clearBtn = el(\"button\", {\n      class: \"btn-xs danger\",\n      type: \"button\",\n      text: \"사진 삭제\",\n      onClick: () => {\n        current = \"\";\n        fileIn.value = \"\";\n        syncPreview();\n        onChange(current);\n      }\n    });\n    const fileIn = el(\"input\", {\n      type: \"file\",\n      accept: \"image/*\",\n      onChange: async (e) => {\n        const f = e.target.files && e.target.files[0];\n        if (!f) return;\n        try {\n          current = await readImageAsDataUrl(f);\n          syncPreview();\n          onChange(current);\n        } catch (_) {\n          setBanner(\"error\", \"이미지 파일을 읽지 못했어요.\");\n          render();\n        }\n      }\n    });\n    function syncPreview() {\n      if (current) {\n        preview.src = current;\n        preview.style.display = \"block\";\n        clearBtn.style.display = \"inline-block\";\n      } else {\n        preview.style.display = \"none\";\n        clearBtn.style.display = \"none\";\n      }\n    }\n    syncPreview();\n    return el(\"div\", { class: \"field\" }, [\n      el(\"label\", { text: \"프로필 사진 (선택)\" }),\n      el(\"div\", { class: \"img-row\" }, [preview, fileIn, clearBtn])\n    ]);\n  }\n\n  function renderNavbar() {\n    const bar = document.getElementById(\"navActions\");\n    bar.textContent = \"\";\n\n    if (state.loggedIn) {\n      bar.appendChild(el(\"button\", {\n        class: \"nav-btn\" + (state.view === \"viewer\" ? \" active\" : \"\"),\n        text: \"인원 보기\",\n        onClick: async () => {\n          setBanner(null, \"\");\n          state.view = \"viewer\";\n          await loadMembers();\n          render();\n        }\n      }));\n    }\n\n    if (state.isAdmin) {\n      const btn = el(\"button\", {\n        class: \"nav-btn\" + (state.view === \"admin\" ? \" active\" : \"\"),\n        onClick: async () => {\n          setBanner(null, \"\");\n          state.view = \"admin\";\n          await loadAdmin();\n          render();\n        }\n      }, [document.createTextNode(\"관리자\")]);\n      if (state.pendingCount > 0) {\n        btn.appendChild(el(\"span\", { class: \"badge-count\", text: String(state.pendingCount) }));\n      }\n      bar.appendChild(btn);\n    }\n\n    if (state.loggedIn) {\n      bar.appendChild(el(\"button\", {\n        class: \"nav-btn\",\n        text: \"로그아웃\",\n        onClick: async () => {\n          await api(\"api/logout\", { method: \"POST\" });\n          state.token = \"\";\n          state.loggedIn = false;\n          state.isAdmin = false;\n          state.user = null;\n          state.members = [];\n          sessionStorage.removeItem(TOKEN_KEY);\n          state.view = \"auth\";\n          setBanner(\"ok\", \"로그아웃되었습니다.\");\n          render();\n        }\n      }));\n    }\n  }\n\n  function renderBanner() {\n    if (!state.banner) return null;\n    return el(\"div\", { class: \"notice \" + state.banner.type, text: state.banner.text });\n  }\n\n  function renderAuth() {\n    const panel = el(\"div\", { class: \"panel\" });\n    const banner = renderBanner();\n    if (banner) panel.appendChild(banner);\n\n    if (state.authTab === \"login\") {\n      panel.appendChild(el(\"h3\", { class: \"panel-title\", text: \"로그인\" }));\n      panel.appendChild(el(\"p\", { class: \"panel-sub\", text: \"계정으로 로그인하여 외사랑 인원들을 확인하세요.\" }));\n\n      const idInput = el(\"input\", { type: \"text\", placeholder: \"아이디 입력\", autocomplete: \"username\" });\n      const pwInput = el(\"input\", { type: \"password\", placeholder: \"비밀번호 입력\", autocomplete: \"current-password\" });\n      const submitBtn = el(\"button\", { class: \"btn-primary\", text: \"로그인\", type: \"submit\" });\n\n      const form = el(\"form\", {\n        onSubmit: async (e) => {\n          e.preventDefault();\n          submitBtn.disabled = true;\n          const r = await api(\"api/login\", {\n            method: \"POST\",\n            body: JSON.stringify({ username: idInput.value, password: pwInput.value })\n          });\n          submitBtn.disabled = false;\n          if (!r.ok) {\n            setBanner(r.data.status === \"pending\" ? \"warn\" : \"error\", r.data.error || \"로그인에 실패했어요.\");\n            render();\n            return;\n          }\n          state.token = r.data.token;\n          sessionStorage.setItem(TOKEN_KEY, state.token);\n          state.loggedIn = true;\n          state.user = r.data.user;\n          state.isAdmin = Boolean(r.data.user && r.data.user.isAdmin);\n          state.view = \"viewer\";\n          setBanner(null, \"\");\n          await loadMembers();\n          if (state.isAdmin) await loadAdmin();\n          render();\n        }\n      }, [\n        el(\"div\", { class: \"field\" }, [el(\"label\", { text: \"아이디\" }), idInput]),\n        el(\"div\", { class: \"field\" }, [el(\"label\", { text: \"비밀번호\" }), pwInput]),\n        submitBtn\n      ]);\n      panel.appendChild(form);\n\n      panel.appendChild(el(\"div\", { class: \"divider\" }, [\n        el(\"span\", { class: \"divider-line\" }),\n        el(\"span\", { text: \"처음이신가요?\" }),\n        el(\"span\", { class: \"divider-line\" })\n      ]));\n\n      panel.appendChild(el(\"button\", {\n        class: \"btn-secondary\",\n        type: \"button\",\n        text: \"회원가입\",\n        onClick: () => {\n          state.authTab = \"signup\";\n          setBanner(null, \"\");\n          render();\n        }\n      }));\n\n      panel.appendChild(el(\"button\", {\n        class: \"btn-secondary\",\n        type: \"button\",\n        style: \"margin-top:8px;\",\n        text: \"외사랑 멤버 신청하기\",\n        onClick: () => {\n          state.authTab = \"apply\";\n          setBanner(null, \"\");\n          render();\n        }\n      }));\n    } else if (state.authTab === \"apply\") {\n      panel.appendChild(el(\"h3\", { class: \"panel-title\", text: \"외사랑 멤버 신청\" }));\n      panel.appendChild(el(\"p\", { class: \"panel-sub\", text: \"본명과 디스코드 활동명을 작성한 뒤, 디스코드 t7to. 으로 디엠(DM)을 보내 주시면 수락해 드립니다.\" }));\n\n      const realInput = el(\"input\", { type: \"text\", placeholder: \"본명 입력\" });\n      const dcInput = el(\"input\", { type: \"text\", placeholder: \"디스코드 활동명 입력\" });\n      const copyBtn = el(\"button\", { class: \"btn-primary\", type: \"submit\", text: \"신청 문구 복사하기\" });\n\n      const applyForm = el(\"form\", {\n        onSubmit: async (e) => {\n          e.preventDefault();\n          const rn = realInput.value.trim();\n          const dc = dcInput.value.trim();\n          if (!rn || !dc) {\n            setBanner(\"error\", \"본명과 디스코드 활동명을 모두 입력해 주세요.\");\n            render();\n            return;\n          }\n          const msg = \"[외사랑 멤버 신청]\\n본명: \" + rn + \"\\n디스코드 활동명: \" + dc;\n          setBanner(\"ok\", \"아래 문구를 복사해서 디스코드 t7to. 으로 디엠 보내 주세요!\\n\" + msg);\n          render();\n        }\n      }, [\n        el(\"div\", { class: \"field\" }, [el(\"label\", { text: \"본명\" }), realInput]),\n        el(\"div\", { class: \"field\" }, [el(\"label\", { text: \"디스코드 활동명\" }), dcInput]),\n        copyBtn\n      ]);\n      panel.appendChild(applyForm);\n\n      panel.appendChild(el(\"button\", {\n        class: \"btn-secondary\",\n        type: \"button\",\n        style: \"margin-top:10px;\",\n        text: \"← 로그인으로 돌아가기\",\n        onClick: () => {\n          state.authTab = \"login\";\n          setBanner(null, \"\");\n          render();\n        }\n      }));\n    } else {\n      panel.appendChild(el(\"h3\", { class: \"panel-title\", text: \"회원가입\" }));\n      panel.appendChild(el(\"p\", { class: \"panel-sub\", text: \"계정을 만들면 바로 로그인되어 인원 정보를 볼 수 있습니다.\" }));\n\n      const idInput = el(\"input\", { type: \"text\", placeholder: \"아이디 입력 (2~40자)\", autocomplete: \"username\" });\n      const discordInput = el(\"input\", { type: \"text\", placeholder: \"활동명 / 닉네임 (선택)\" });\n      const pwInput = el(\"input\", { type: \"password\", placeholder: \"비밀번호 (4자 이상)\", autocomplete: \"new-password\" });\n      const submitBtn = el(\"button\", { class: \"btn-primary\", text: \"회원가입 완료\", type: \"submit\" });\n\n      const form = el(\"form\", {\n        onSubmit: async (e) => {\n          e.preventDefault();\n          submitBtn.disabled = true;\n          const r = await api(\"api/signup\", {\n            method: \"POST\",\n            body: JSON.stringify({\n              username: idInput.value,\n              discord_name: discordInput.value,\n              password: pwInput.value\n            })\n          });\n          submitBtn.disabled = false;\n          if (!r.ok) {\n            setBanner(\"error\", r.data.error || \"회원가입에 실패했어요.\");\n            render();\n            return;\n          }\n          state.token = r.data.token;\n          sessionStorage.setItem(TOKEN_KEY, state.token);\n          state.loggedIn = true;\n          state.user = r.data.user;\n          state.isAdmin = false;\n          state.view = \"viewer\";\n          setBanner(null, \"\");\n          await loadMembers();\n          render();\n        }\n      }, [\n        el(\"div\", { class: \"field\" }, [el(\"label\", { text: \"아이디\" }), idInput]),\n        el(\"div\", { class: \"field\" }, [el(\"label\", { text: \"활동명 (선택)\" }), discordInput]),\n        el(\"div\", { class: \"field\" }, [el(\"label\", { text: \"비밀번호\" }), pwInput]),\n        submitBtn\n      ]);\n      panel.appendChild(form);\n\n      panel.appendChild(el(\"div\", { class: \"divider\" }, [\n        el(\"span\", { class: \"divider-line\" }),\n        el(\"span\", { text: \"이미 계정이 있나요?\" }),\n        el(\"span\", { class: \"divider-line\" })\n      ]));\n\n      panel.appendChild(el(\"button\", {\n        class: \"btn-secondary\",\n        type: \"button\",\n        text: \"← 로그인으로 돌아가기\",\n        onClick: () => {\n          state.authTab = \"login\";\n          setBanner(null, \"\");\n          render();\n        }\n      }));\n    }\n\n    return panel;\n  }\n\n  function renderViewer() {\n    const panel = el(\"div\", { class: \"panel\" });\n    const banner = renderBanner();\n    if (banner) panel.appendChild(banner);\n\n    const total = state.members.length;\n    if (total === 0) {\n      panel.appendChild(el(\"div\", {\n        class: \"empty\",\n        text: \"등록된 인원이 없습니다.\" + (state.isAdmin ? \" 관리자 탭에서 인원을 추가해 주세요.\" : \"\")\n      }));\n      return panel;\n    }\n\n    const idx = Math.max(0, Math.min(state.memberIdx, total - 1));\n    const person = state.members[idx];\n    const initial = (person.name || \"?\").trim().charAt(0);\n    const pct = Math.round(((idx + 1) / total) * 100);\n\n    panel.appendChild(el(\"div\", { class: \"viewer-top\" }, [\n      el(\"span\", {\n        class: \"count-chip\",\n        text: String(idx + 1).padStart(2, \"0\") + \" / \" + String(total).padStart(2, \"0\")\n      }),\n      el(\"span\", {\n        class: \"user-tag\",\n        text: state.user ? (state.user.nickname + \"님 접속 중\") : \"\"\n      })\n    ]));\n\n    panel.appendChild(el(\"div\", { class: \"progress-track\" }, [\n      el(\"div\", { class: \"progress-fill\", style: \"width:\" + pct + \"%\" })\n    ]));\n\n    panel.appendChild(el(\"div\", { class: \"profile-head\" }, [\n      el(\"div\", { class: \"avatar-box\" }, [\n        person.image_data\n          ? el(\"img\", { src: person.image_data, alt: person.name })\n          : document.createTextNode(initial)\n      ]),\n      el(\"div\", null, [\n        el(\"h3\", { class: \"member-name\", text: person.name }),\n        person.tag ? el(\"p\", { class: \"member-role\", text: person.tag }) : null\n      ])\n    ]));\n\n    panel.appendChild(el(\"div\", { class: \"member-bio\", text: person.description }));\n\n    panel.appendChild(el(\"div\", { class: \"nav-grid\" }, [\n      el(\"button\", {\n        class: \"btn-step\",\n        text: \"← 이전 인원\",\n        ...(idx === 0 ? { disabled: \"disabled\" } : {}),\n        onClick: () => {\n          if (state.memberIdx > 0) {\n            state.memberIdx -= 1;\n            render();\n          }\n        }\n      }),\n      el(\"button\", {\n        class: \"btn-step\",\n        text: \"다음 인원 →\",\n        ...(idx >= total - 1 ? { disabled: \"disabled\" } : {}),\n        onClick: () => {\n          if (state.memberIdx < total - 1) {\n            state.memberIdx += 1;\n            render();\n          }\n        }\n      })\n    ]));\n\n    if (total > 1) {\n      const dots = el(\"div\", { class: \"dots\" });\n      for (let i = 0; i < total; i++) {\n        dots.appendChild(el(\"button\", {\n          class: \"dot\" + (i === idx ? \" active\" : \"\"),\n          \"aria-label\": String(i + 1) + \"번 인원\",\n          onClick: () => {\n            state.memberIdx = i;\n            render();\n          }\n        }));\n      }\n      panel.appendChild(dots);\n    }\n\n    return panel;\n  }\n\n  function renderAdmin() {\n    const panel = el(\"div\", { class: \"panel\" });\n    const tabs = el(\"div\", { class: \"seg-tabs\" }, [\n      el(\"button\", {\n        class: \"seg-tab\" + (state.adminTab === \"members\" ? \" active\" : \"\"),\n        text: \"인원 관리 (\" + state.adminData.members.length + \")\",\n        onClick: async () => { state.adminTab = \"members\"; await loadAdmin(); render(); }\n      }),\n      el(\"button\", {\n        class: \"seg-tab\" + (state.adminTab === \"requests\" ? \" active\" : \"\"),\n        text: \"회원 관리 (\" + state.adminData.users.length + \")\",\n        onClick: async () => { state.adminTab = \"requests\"; await loadAdmin(); render(); }\n      })\n    ]);\n    panel.appendChild(tabs);\n\n    const banner = renderBanner();\n    if (banner) panel.appendChild(banner);\n\n    if (state.adminTab === \"requests\") {\n      const users = state.adminData.users;\n      panel.appendChild(el(\"div\", { class: \"section-label\", text: \"가입된 회원 (\" + users.length + \")\" }));\n      if (users.length === 0) {\n        panel.appendChild(el(\"div\", { class: \"empty\", text: \"가입된 회원이 없습니다.\" }));\n      } else {\n        const list = el(\"div\", { class: \"stack\" });\n        for (const u of users) {\n          list.appendChild(el(\"div\", { class: \"row-card\" }, [\n            el(\"div\", { class: \"row-head\" }, [\n              el(\"span\", { class: \"row-title\", text: (u.discord_name || u.nickname) + \" (@\" + u.username + \")\" }),\n              el(\"span\", { class: \"row-meta\", text: u.created_at })\n            ]),\n            el(\"div\", { class: \"row-actions\" }, [\n              el(\"button\", {\n                class: \"btn-xs danger\",\n                text: \"계정 삭제\",\n                onClick: async () => {\n                  await api(\"api/admin/users/\" + u.id, { method: \"DELETE\" });\n                  setBanner(\"warn\", (u.discord_name || u.nickname) + \" 계정을 삭제했습니다.\");\n                  await loadAdmin();\n                  render();\n                }\n              })\n            ])\n          ]));\n        }\n        panel.appendChild(list);\n      }\n    } else {\n      panel.appendChild(el(\"div\", {\n        class: \"section-label\",\n        text: \"새 인원 추가\"\n      }));\n\n      const addNameIn = el(\"input\", { type: \"text\", placeholder: \"이름\" });\n      const addTagIn = el(\"input\", { type: \"text\", placeholder: \"한 줄 소개 / 역할 (선택)\" });\n      const addDescIn = el(\"textarea\", { placeholder: \"이 인원에 대한 설명을 적어 주세요.\" });\n      let addImageData = \"\";\n      const addImgField = makeImageField(\"\", (val) => { addImageData = val; });\n\n      const addBtn = el(\"button\", {\n        class: \"btn-primary\",\n        type: \"submit\",\n        text: \"인원 추가\"\n      });\n\n      const addForm = el(\"form\", {\n        onSubmit: async (e) => {\n          e.preventDefault();\n          addBtn.disabled = true;\n          const r = await api(\"api/admin/members\", {\n            method: \"POST\",\n            body: JSON.stringify({\n              name: addNameIn.value,\n              tag: addTagIn.value,\n              description: addDescIn.value,\n              image_data: addImageData\n            })\n          });\n          addBtn.disabled = false;\n          if (!r.ok) {\n            setBanner(\"error\", r.data.error || \"추가하지 못했어요.\");\n            render();\n            return;\n          }\n          setBanner(\"ok\", \"새 인원을 추가했습니다.\");\n          await loadAdmin();\n          await loadMembers();\n          render();\n        }\n      }, [\n        el(\"div\", { class: \"field\" }, [el(\"label\", { text: \"이름\" }), addNameIn]),\n        el(\"div\", { class: \"field\" }, [el(\"label\", { text: \"한 줄 소개 (선택)\" }), addTagIn]),\n        addImgField,\n        el(\"div\", { class: \"field\" }, [el(\"label\", { text: \"설명\" }), addDescIn]),\n        addBtn\n      ]);\n      panel.appendChild(addForm);\n\n      panel.appendChild(el(\"div\", { class: \"section-label\", text: \"등록된 인원 목록 (\" + state.adminData.members.length + \")\" }));\n      if (state.adminData.members.length === 0) {\n        panel.appendChild(el(\"div\", { class: \"empty\", text: \"등록된 인원이 없습니다.\" }));\n      } else {\n        const list = el(\"div\", { class: \"stack\" });\n        const mList = state.adminData.members;\n        for (let i = 0; i < mList.length; i++) {\n          const m = mList[i];\n          if (state.editingMemberId === m.id) {\n            const eName = el(\"input\", { type: \"text\", value: m.name, placeholder: \"이름\" });\n            const eTag = el(\"input\", { type: \"text\", value: m.tag || \"\", placeholder: \"한 줄 소개 / 역할 (선택)\" });\n            const eDesc = el(\"textarea\", { placeholder: \"소개글을 입력해 주세요.\" });\n            eDesc.value = m.description || \"\";\n            let eImageData = m.image_data || \"\";\n            const eImgField = makeImageField(eImageData, (val) => { eImageData = val; });\n            const saveBtn = el(\"button\", { class: \"btn-xs ok\", type: \"submit\", text: \"저장\" });\n            const editForm = el(\"form\", {\n              onSubmit: async (ev) => {\n                ev.preventDefault();\n                saveBtn.disabled = true;\n                const r = await api(\"api/admin/members/\" + m.id, {\n                  method: \"PUT\",\n                  body: JSON.stringify({\n                    name: eName.value,\n                    tag: eTag.value,\n                    description: eDesc.value,\n                    image_data: eImageData\n                  })\n                });\n                saveBtn.disabled = false;\n                if (!r.ok) {\n                  setBanner(\"error\", r.data.error || \"수정하지 못했어요.\");\n                  render();\n                  return;\n                }\n                state.editingMemberId = null;\n                setBanner(\"ok\", m.name + \" 정보를 수정했습니다.\");\n                await loadAdmin();\n                await loadMembers();\n                render();\n              }\n            }, [\n              el(\"div\", { class: \"field\" }, [el(\"label\", { text: \"이름\" }), eName]),\n              el(\"div\", { class: \"field\" }, [el(\"label\", { text: \"한 줄 소개 (선택)\" }), eTag]),\n              eImgField,\n              el(\"div\", { class: \"field\" }, [el(\"label\", { text: \"소개글\" }), eDesc]),\n              el(\"div\", { class: \"row-actions\" }, [\n                saveBtn,\n                el(\"button\", {\n                  class: \"btn-xs\",\n                  type: \"button\",\n                  text: \"취소\",\n                  onClick: () => {\n                    state.editingMemberId = null;\n                    render();\n                  }\n                })\n              ])\n            ]);\n            list.appendChild(el(\"div\", { class: \"row-card\" }, [editForm]));\n            continue;\n          }\n\n          const menuOpen = state.openMenuMemberId === m.id;\n          const rowChildren = [\n            el(\"div\", { class: \"row-head\" }, [\n              el(\"div\", { style: \"display:flex; align-items:center; gap:8px; flex-wrap:wrap;\" }, [\n                m.image_data ? el(\"img\", { class: \"row-thumb\", src: m.image_data, alt: m.name }) : null,\n                el(\"span\", { class: \"row-title\", text: (i + 1) + \". \" + m.name }),\n                m.tag ? el(\"span\", { class: \"row-meta\", text: m.tag }) : null\n              ]),\n              el(\"button\", {\n                class: \"btn-xs\",\n                type: \"button\",\n                text: \"⋮\",\n                \"aria-label\": \"순서 변경\",\n                onClick: () => {\n                  state.openMenuMemberId = menuOpen ? null : m.id;\n                  render();\n                }\n              })\n            ]),\n            menuOpen ? el(\"div\", { class: \"row-actions\" }, [\n              el(\"button\", {\n                class: \"btn-xs\",\n                type: \"button\",\n                text: \"↑ 위로\",\n                ...(i === 0 ? { disabled: \"disabled\" } : {}),\n                onClick: async () => {\n                  await api(\"api/admin/members/\" + m.id + \"/move\", {\n                    method: \"POST\",\n                    body: JSON.stringify({ direction: \"up\" })\n                  });\n                  await loadAdmin();\n                  await loadMembers();\n                  render();\n                }\n              }),\n              el(\"button\", {\n                class: \"btn-xs\",\n                type: \"button\",\n                text: \"↓ 아래로\",\n                ...(i === mList.length - 1 ? { disabled: \"disabled\" } : {}),\n                onClick: async () => {\n                  await api(\"api/admin/members/\" + m.id + \"/move\", {\n                    method: \"POST\",\n                    body: JSON.stringify({ direction: \"down\" })\n                  });\n                  await loadAdmin();\n                  await loadMembers();\n                  render();\n                }\n              })\n            ]) : null,\n            el(\"div\", { class: \"row-body\", text: m.description }),\n            el(\"div\", { class: \"row-actions\" }, [\n              el(\"button\", {\n                class: \"btn-xs\",\n                type: \"button\",\n                text: \"수정\",\n                onClick: () => {\n                  state.openMenuMemberId = null;\n                  state.editingMemberId = m.id;\n                  render();\n                }\n              }),\n              el(\"button\", {\n                class: \"btn-xs danger\",\n                type: \"button\",\n                text: \"삭제\",\n                onClick: async () => {\n                  await api(\"api/admin/members/\" + m.id, { method: \"DELETE\" });\n                  if (state.editingMemberId === m.id) state.editingMemberId = null;\n                  if (state.openMenuMemberId === m.id) state.openMenuMemberId = null;\n                  setBanner(\"warn\", m.name + \" 항목을 삭제했습니다.\");\n                  await loadAdmin();\n                  await loadMembers();\n                  render();\n                }\n              })\n            ])\n          ];\n          list.appendChild(el(\"div\", { class: \"row-card\" }, rowChildren));\n        }\n        panel.appendChild(list);\n      }\n    }\n\n    return panel;\n  }\n\n  function render() {\n    renderNavbar();\n    const main = document.getElementById(\"mainArea\");\n    main.textContent = \"\";\n    if (state.loading) {\n      main.appendChild(el(\"div\", { class: \"panel\" }, [\n        el(\"div\", { class: \"empty\", text: \"불러오는 중...\" })\n      ]));\n      return;\n    }\n    if (state.view === \"admin\" && state.isAdmin) {\n      main.appendChild(renderAdmin());\n    } else if (state.view === \"viewer\" && state.loggedIn) {\n      main.appendChild(renderViewer());\n    } else {\n      main.appendChild(renderAuth());\n    }\n  }\n\n  refreshSession();\n})();\n</script>\n</body>\n</html>\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def _send_json(self, status: int, payload: dict):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, status: int, html: str):
        body = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length") or "0")
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8")) or {}
        except Exception:
            return {}

    def _token(self) -> str:
        return (self.headers.get("X-Session-Token") or "").strip()

    def do_GET(self):
        init_db()
        path = urlparse(self.path).path

        if path == "/":
            return self._send_html(200, INDEX_HTML)

        if path == "/api/load":
            with get_db() as conn:
                member_count = conn.execute("SELECT COUNT(*) AS c FROM members").fetchone()["c"]
            return self._send_json(200, {"ok": True, "memberCount": member_count})

        if path == "/api/me":
            with get_db() as conn:
                user = get_session_user(conn, self._token())
                if not user:
                    return self._send_json(200, {"ok": True, "loggedIn": False, "isAdmin": False, "pendingCount": 0})
                admin = is_admin_user(user)
                pending_count = 0
                if admin:
                    pending_count = conn.execute("SELECT COUNT(*) AS c FROM users WHERE status = 'pending'").fetchone()["c"]
                return self._send_json(
                    200,
                    {
                        "ok": True,
                        "loggedIn": True,
                        "isAdmin": admin,
                        "pendingCount": pending_count,
                        "user": {
                            "username": user["username"],
                            "nickname": user["nickname"],
                            "isAdmin": admin,
                        },
                    },
                )

        if path == "/api/members":
            with get_db() as conn:
                user = get_session_user(conn, self._token())
                if not user:
                    return self._send_json(401, {"ok": False, "error": "로그인이 필요해요."})
                rows = conn.execute(
                    "SELECT id, name, tag, description, sort_order, image_data FROM members ORDER BY sort_order ASC, id ASC"
                ).fetchall()
            return self._send_json(
                200,
                {
                    "ok": True,
                    "members": [
                        {
                            "id": r["id"],
                            "name": r["name"],
                            "tag": r["tag"],
                            "description": r["description"],
                            "image_data": r["image_data"],
                        }
                        for r in rows
                    ],
                },
            )

        if path == "/api/admin/overview":
            with get_db() as conn:
                user = get_session_user(conn, self._token())
                if not is_admin_user(user):
                    return self._send_json(403, {"ok": False, "error": "관리자 계정으로 로그인해야 접근할 수 있어요."})
                users = conn.execute(
                    "SELECT id, username, nickname, real_name, discord_name, status, note, created_at FROM users WHERE username != 'Anymous' ORDER BY id DESC"
                ).fetchall()
                members = conn.execute(
                    "SELECT id, name, tag, description, sort_order, image_data FROM members ORDER BY sort_order ASC, id ASC"
                ).fetchall()
            return self._send_json(
                200,
                {
                    "ok": True,
                    "users": [dict(u) for u in users],
                    "members": [dict(m) for m in members],
                },
            )

        return self._send_json(404, {"ok": False, "error": "Not found"})

    def do_POST(self):
        init_db()
        path = urlparse(self.path).path
        data = self._read_json()

        if path == "/api/signup":
            username = str(data.get("username", "")).strip()
            discord_name = str(data.get("discord_name", "")).strip() or username
            password = str(data.get("password", ""))
            if not username or len(username) < 2 or len(username) > 40:
                return self._send_json(400, {"ok": False, "error": "아이디는 2~40자로 입력해 주세요."})
            if username.lower() == "anymous":
                return self._send_json(400, {"ok": False, "error": "사용할 수 없는 아이디예요."})
            if len(password) < 4:
                return self._send_json(400, {"ok": False, "error": "비밀번호는 4자 이상으로 입력해 주세요."})
            with get_db() as conn:
                existing = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
                if existing:
                    return self._send_json(409, {"ok": False, "error": "이미 사용 중인 아이디예요."})
                conn.execute(
                    """
                    INSERT INTO users (username, nickname, password_hash, status, note, real_name, discord_name, created_at)
                    VALUES (?, ?, ?, 'approved', '', '', ?, ?)
                    """,
                    (username, discord_name, hash_password(password), discord_name, now_iso()),
                )
                token = secrets.token_urlsafe(32)
                conn.execute("INSERT INTO sessions (token, username, created_at) VALUES (?, ?, ?)", (token, username, now_iso()))
            return self._send_json(
                200,
                {
                    "ok": True,
                    "token": token,
                    "user": {"username": username, "nickname": discord_name, "isAdmin": False},
                    "message": "회원가입이 완료되었어요!",
                },
            )

        if path == "/api/login":
            username = str(data.get("username", "")).strip()
            password = str(data.get("password", ""))
            if not username or not password:
                return self._send_json(400, {"ok": False, "error": "아이디와 비밀번호를 입력해 주세요."})
            with get_db() as conn:
                row = conn.execute(
                    "SELECT username, nickname, password_hash, status FROM users WHERE username = ?",
                    (username,),
                ).fetchone()
                if not row or not verify_password(row["password_hash"], password):
                    return self._send_json(401, {"ok": False, "error": "아이디 또는 비밀번호가 맞지 않아요."})
                if row["status"] == "pending":
                    return self._send_json(403, {"ok": False, "status": "pending", "error": "관리자 승인이 아직 대기 중이에요."})
                if row["status"] == "rejected":
                    return self._send_json(403, {"ok": False, "status": "rejected", "error": "가입 요청이 거절된 계정이에요."})
                token = secrets.token_urlsafe(32)
                conn.execute("INSERT INTO sessions (token, username, created_at) VALUES (?, ?, ?)", (token, row["username"], now_iso()))
                admin = row["username"] == "Anymous"
            return self._send_json(
                200,
                {
                    "ok": True,
                    "token": token,
                    "user": {"username": row["username"], "nickname": row["nickname"], "isAdmin": admin},
                },
            )

        if path == "/api/logout":
            token = self._token()
            if token:
                with get_db() as conn:
                    conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            return self._send_json(200, {"ok": True})

        if path == "/api/admin/members":
            name = str(data.get("name", "")).strip()
            tag = str(data.get("tag", "")).strip()
            description = str(data.get("description", "")).strip()
            image_data = str(data.get("image_data", "")).strip()
            if image_data and not image_data.startswith("data:image/"):
                return self._send_json(400, {"ok": False, "error": "올바른 이미지 형식이 아니에요."})
            if len(image_data) > 1500000:
                return self._send_json(400, {"ok": False, "error": "이미지 크기가 너무 커요."})
            if not name or not description:
                return self._send_json(400, {"ok": False, "error": "이름과 설명을 모두 입력해 주세요."})
            with get_db() as conn:
                if not is_admin_user(get_session_user(conn, self._token())):
                    return self._send_json(403, {"ok": False, "error": "관리자만 추가할 수 있어요."})
                max_order = conn.execute("SELECT COALESCE(MAX(sort_order), 0) AS m FROM members").fetchone()["m"]
                cur = conn.execute(
                    "INSERT INTO members (name, tag, description, sort_order, image_data, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (name, tag, description, max_order + 1, image_data, now_iso()),
                )
                member_id = cur.lastrowid
            return self._send_json(200, {"ok": True, "id": member_id})

        if path.startswith("/api/admin/members/") and path.endswith("/move"):
            try:
                member_id = int(path.split("/")[4])
            except Exception:
                return self._send_json(400, {"ok": False, "error": "잘못된 요청이에요."})
            direction = data.get("direction")
            if direction not in ("up", "down"):
                return self._send_json(400, {"ok": False, "error": "잘못된 이동 방향이에요."})
            with get_db() as conn:
                if not is_admin_user(get_session_user(conn, self._token())):
                    return self._send_json(403, {"ok": False, "error": "관리자만 순서를 바꿀 수 있어요."})
                rows = conn.execute("SELECT id FROM members ORDER BY sort_order ASC, id ASC").fetchall()
                ids = [r["id"] for r in rows]
                if member_id not in ids:
                    return self._send_json(404, {"ok": False, "error": "인원을 찾을 수 없어요."})
                idx = ids.index(member_id)
                if direction == "up" and idx > 0:
                    ids[idx - 1], ids[idx] = ids[idx], ids[idx - 1]
                elif direction == "down" and idx < len(ids) - 1:
                    ids[idx + 1], ids[idx] = ids[idx], ids[idx + 1]
                for order_idx, mid in enumerate(ids, start=1):
                    conn.execute("UPDATE members SET sort_order = ? WHERE id = ?", (order_idx, mid))
            return self._send_json(200, {"ok": True})

        if path.startswith("/api/admin/users/") and path.endswith("/decision"):
            try:
                user_id = int(path.split("/")[4])
            except Exception:
                return self._send_json(400, {"ok": False, "error": "잘못된 요청이에요."})
            decision = data.get("decision")
            if decision not in ("approved", "rejected"):
                return self._send_json(400, {"ok": False, "error": "잘못된 요청이에요."})
            with get_db() as conn:
                if not is_admin_user(get_session_user(conn, self._token())):
                    return self._send_json(403, {"ok": False, "error": "관리자만 처리할 수 있어요."})
                row = conn.execute("SELECT username FROM users WHERE id = ?", (user_id,)).fetchone()
                if not row or row["username"] == "Anymous":
                    return self._send_json(404, {"ok": False, "error": "사용자를 찾을 수 없어요."})
                conn.execute("UPDATE users SET status = ? WHERE id = ?", (decision, user_id))
                if decision == "rejected":
                    conn.execute("DELETE FROM sessions WHERE username = ?", (row["username"],))
            return self._send_json(200, {"ok": True, "status": decision})

        return self._send_json(404, {"ok": False, "error": "Not found"})

    def do_PUT(self):
        init_db()
        path = urlparse(self.path).path
        data = self._read_json()

        if path.startswith("/api/admin/members/"):
            try:
                member_id = int(path.split("/")[4])
            except Exception:
                return self._send_json(400, {"ok": False, "error": "잘못된 요청이에요."})
            name = str(data.get("name", "")).strip()
            tag = str(data.get("tag", "")).strip()
            description = str(data.get("description", "")).strip()
            image_data = str(data.get("image_data", "")).strip()
            if image_data and not image_data.startswith("data:image/"):
                return self._send_json(400, {"ok": False, "error": "올바른 이미지 형식이 아니에요."})
            if len(image_data) > 1500000:
                return self._send_json(400, {"ok": False, "error": "이미지 크기가 너무 커요."})
            if not name or not description:
                return self._send_json(400, {"ok": False, "error": "이름과 설명을 모두 입력해 주세요."})
            with get_db() as conn:
                if not is_admin_user(get_session_user(conn, self._token())):
                    return self._send_json(403, {"ok": False, "error": "관리자만 수정할 수 있어요."})
                conn.execute(
                    "UPDATE members SET name = ?, tag = ?, description = ?, image_data = ? WHERE id = ?",
                    (name, tag, description, image_data, member_id),
                )
            return self._send_json(200, {"ok": True})

        return self._send_json(404, {"ok": False, "error": "Not found"})

    def do_DELETE(self):
        init_db()
        path = urlparse(self.path).path

        if path.startswith("/api/admin/users/"):
            try:
                user_id = int(path.split("/")[4])
            except Exception:
                return self._send_json(400, {"ok": False, "error": "잘못된 요청이에요."})
            with get_db() as conn:
                if not is_admin_user(get_session_user(conn, self._token())):
                    return self._send_json(403, {"ok": False, "error": "관리자만 삭제할 수 있어요."})
                row = conn.execute("SELECT username FROM users WHERE id = ?", (user_id,)).fetchone()
                if row and row["username"] != "Anymous":
                    conn.execute("DELETE FROM sessions WHERE username = ?", (row["username"],))
                    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
            return self._send_json(200, {"ok": True})

        if path.startswith("/api/admin/members/"):
            try:
                member_id = int(path.split("/")[4])
            except Exception:
                return self._send_json(400, {"ok": False, "error": "잘못된 요청이에요."})
            with get_db() as conn:
                if not is_admin_user(get_session_user(conn, self._token())):
                    return self._send_json(403, {"ok": False, "error": "관리자만 삭제할 수 있어요."})
                conn.execute("DELETE FROM members WHERE id = ?", (member_id,))
            return self._send_json(200, {"ok": True})

        return self._send_json(404, {"ok": False, "error": "Not found"})


if __name__ == "__main__":
    init_db()
    port = int(os.environ.get("PORT", 5000))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print(f"Oesarang server running on http://0.0.0.0:{port}")
    server.serve_forever()
