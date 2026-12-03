"""M5 账号体系：注册 / 登录 / PBKDF2 口令哈希 / 会话 token / 防爆破（文档第17章 M5）"""
import hashlib
import hmac
import re
import secrets
import time

from . import channel, db

PBKDF2_ROUNDS = 120_000
SESSION_TTL = 7 * 24 * 3600  # 7 天
_MAX_FAIL = 8          # 单账号/IP 窗口内最大失败次数
_WINDOW = 300          # 5 分钟
_fail = {}             # key -> [窗口起始, 失败次数]

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_\-\.]{3,32}$")


# ---------------- 防爆破 ----------------
def _throttled(key, now):
    win, cnt = _fail.get(key, (now, 0))
    if now - win > _WINDOW:
        _fail.pop(key, None)
        return False
    return cnt >= _MAX_FAIL


def _bump(key, now):
    win, cnt = _fail.get(key, (now, 0))
    if now - win > _WINDOW:
        win, cnt = now, 0
    _fail[key] = (win, cnt + 1)


def _clear(key):
    _fail.pop(key, None)


# ---------------- 口令 ----------------
def hash_password(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                               bytes.fromhex(salt), PBKDF2_ROUNDS).hex()


def _create_user(username, password, role="admin", phone="", email=""):
    salt = secrets.token_hex(16)
    now = time.time()
    with db._lock, db.conn() as c:
        cur = c.execute(
            "INSERT INTO users(username,password_hash,salt,role,created_at,phone,email) VALUES(?,?,?,?,?,?,?)",
            (username, hash_password(password, salt), salt, role, now, phone, email))
        return cur.lastrowid


def register(username, password, ip="", phone="", email=""):
    """开放注册：首个用户为 admin，之后的用户受 allow_register 开关控制"""
    username = (username or "").strip()
    if not USERNAME_RE.match(username):
        return None, "用户名需为 3-32 位字母/数字/_-."
    if not password or len(password) < 8:
        return None, "密码至少 8 位"
    phone = (phone or "").strip()
    email = (email or "").strip()
    if phone and not channel.PHONE_RE.match(phone):
        return None, "手机号格式无效（11 位国内手机号）"
    if email and not channel.EMAIL_RE.match(email):
        return None, "邮箱格式无效"
    if _throttled(f"reg.{ip}", time.time()):
        return None, "操作过于频繁，请稍后再试"
    with db.conn() as c:
        total = c.execute("SELECT COUNT(*) n FROM users").fetchone()["n"]
        exists = c.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()
    if exists:
        _bump(f"reg.{ip}", time.time())
        return None, "用户名已存在"
    if total > 0 and db.get_setting("auth.allow_register", "1") != "1":
        return None, "注册已关闭，请联系管理员"
    uid = _create_user(username, password, "admin" if total == 0 else "user", phone, email)
    db.append_audit(username, "auth.register", f"user:{uid}", f"ip={ip}")
    _clear(f"reg.{ip}")
    # 触发条件：注册通知（短信 / 邮件，后台异步发送）
    for ch, target in (("sms", phone), ("email", email)):
        if target and channel.trigger_enabled("register", ch) and channel.channel_ready(ch):
            channel.notify(ch, "register", username, target, ip)
    return {"id": uid, "username": username}, ""


def _login_code_err(u, verify_channel, code, ip, now, fail_key):
    """登录验证码校验：开启且账号已绑定时必须通过；未绑定则跳过并审计。返回 None 表示放行"""
    need = []
    if channel.trigger_enabled("login_code", "sms") and (u["phone"] or ""):
        need.append("sms")
    if channel.trigger_enabled("login_code", "email") and (u["email"] or ""):
        need.append("email")
    any_on = channel.trigger_enabled("login_code", "sms") or channel.trigger_enabled("login_code", "email")
    if not need:
        if any_on and not (u["phone"] or u["email"]):
            db.append_audit(u["username"], "auth.login_code_skip", ip,
                            "已开启登录验证码，但账号未绑定手机号/邮箱，跳过校验")
        return None
    ch = verify_channel if verify_channel in need else need[0]
    target = u["phone"] if ch == "sms" else u["email"]
    if not code:
        return f"请输入{'短信' if ch == 'sms' else '邮件'}验证码"
    if not channel.verify_code(ch, "login_code", target, code):
        _bump(fail_key, now)
        db.append_audit(u["username"], "auth.login_code_fail", ip, f"channel={ch}", "fail")
        return "验证码错误或已过期"
    _clear(fail_key)
    return None


def login(username, password, ip="", verify_channel="", code=""):
    username = (username or "").strip()
    key = f"login.{ip}.{username}"
    now = time.time()
    if _throttled(key, now) or _throttled(f"login.{ip}", now):
        db.append_audit(username or "?", "auth.login_throttle", ip, "限速拦截", "fail")
        return None, "失败次数过多，请 5 分钟后再试"
    with db.conn() as c:
        u = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if not u or not hmac.compare_digest(u["password_hash"], hash_password(password or "", u["salt"])):
        _bump(key, now)
        _bump(f"login.{ip}", now)
        db.append_audit(username or "?", "auth.login_fail", ip, "用户名或密码错误", "fail")
        return None, "用户名或密码错误"
    # 密码通过后再校验登录验证码（后台开启后生效）
    err = _login_code_err(u, verify_channel, code, ip, now, key)
    if err:
        return None, err
    token = secrets.token_hex(32)
    with db._lock, db.conn() as c:
        c.execute("UPDATE users SET last_login=? WHERE id=?", (now, u["id"]))
        c.execute("INSERT INTO auth_sessions(token,user_id,created_at,expires_at,ip) VALUES(?,?,?,?,?)",
                  (token, u["id"], now, now + SESSION_TTL, ip))
        # 清理过期会话
        c.execute("DELETE FROM auth_sessions WHERE expires_at<?", (now,))
    db.append_audit(username, "auth.login", ip, "登录成功")
    # 触发条件：登录通知（短信 / 邮件，后台异步发送）
    for ch, target in (("sms", u["phone"] or ""), ("email", u["email"] or "")):
        if target and channel.trigger_enabled("login", ch) and channel.channel_ready(ch):
            channel.notify(ch, "login", u["username"], target, ip)
    return {"token": token, "username": u["username"], "role": u["role"], "uid": u["id"]}, ""


def verify(token):
    """返回 {"uid","username","role"} 或 None"""
    if not token:
        return None
    with db.conn() as c:
        r = c.execute(
            "SELECT u.id uid, u.username, u.role FROM auth_sessions s "
            "JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.expires_at>?",
            (token, time.time())).fetchone()
    return dict(r) if r else None


def logout(token, user=""):
    if token:
        with db._lock, db.conn() as c:
            c.execute("DELETE FROM auth_sessions WHERE token=?", (token,))
    if user:
        db.append_audit(user, "auth.logout", "", "退出登录")


def me(token):
    u = verify(token)
    if not u:
        return None
    return {"username": u["username"], "role": u["role"],
            "allow_register": db.get_setting("auth.allow_register", "1") == "1"}
