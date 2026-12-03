"""SQLite 存储层（WAL 模式，独立于任何面板数据库）"""
import json
import os
import sqlite3
import threading
import time

DB_PATH = os.environ.get("SECPANEL_DB", os.path.join(os.path.dirname(__file__), "..", "data", "secpanel.db"))
_lock = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  check_id TEXT NOT NULL,
  cve_id TEXT,
  category TEXT,
  severity TEXT,
  status TEXT DEFAULT 'open',
  title TEXT,
  evidence TEXT,
  suggestion TEXT,
  first_seen REAL,
  last_seen REAL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_findings_check ON findings(check_id);
CREATE TABLE IF NOT EXISTS scan_runs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  started_at REAL, finished_at REAL, score INTEGER, counts TEXT
);
CREATE TABLE IF NOT EXISTS settings(
  key TEXT PRIMARY KEY, value TEXT
);
CREATE TABLE IF NOT EXISTS agent_traces(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id TEXT, role TEXT, step INTEGER, thought TEXT,
  action TEXT, args TEXT, result TEXT, created_at REAL,
  tokens INTEGER DEFAULT 0, duration_ms INTEGER DEFAULT 0, risk_level TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS agent_sessions(
  session_id TEXT PRIMARY KEY,
  role TEXT, title TEXT, steps INTEGER DEFAULT 0,
  tokens INTEGER DEFAULT 0, status TEXT,
  created_at REAL, updated_at REAL
);
CREATE TABLE IF NOT EXISTS vulnerabilities(
  cve_id TEXT PRIMARY KEY,
  title TEXT, description TEXT, cvss REAL, cwe TEXT,
  kev INTEGER DEFAULT 0, epss REAL, affected TEXT, fixed_version TEXT,
  refs TEXT, source TEXT, fetched_at REAL, last_sync REAL
);
CREATE TABLE IF NOT EXISTS vulnerabilities_staging(
  cve_id TEXT PRIMARY KEY,
  title TEXT, description TEXT, cvss REAL, cwe TEXT,
  kev INTEGER DEFAULT 0, epss REAL, affected TEXT, fixed_version TEXT,
  refs TEXT, source TEXT, fetched_at REAL, last_sync REAL
);
CREATE TABLE IF NOT EXISTS intel_sync(
  source TEXT PRIMARY KEY, last_run REAL, status TEXT, detail TEXT, records INTEGER
);
CREATE TABLE IF NOT EXISTS yara_rules(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL, source TEXT DEFAULT 'inhouse', category TEXT,
  pattern TEXT NOT NULL, severity TEXT DEFAULT 'high',
  description TEXT, enabled INTEGER DEFAULT 1, updated_at REAL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_rules_name ON yara_rules(name);
CREATE TABLE IF NOT EXISTS ioc_entries(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  type TEXT, value TEXT, source TEXT, confidence REAL,
  first_seen REAL, expired_at REAL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_ioc ON ioc_entries(type, value);
CREATE TABLE IF NOT EXISTS quarantine(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  file_path TEXT, sha256 TEXT, rule_matched TEXT, action TEXT, detected_at REAL
);
CREATE TABLE IF NOT EXISTS sites(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  path TEXT UNIQUE, name TEXT, added_at REAL
);
CREATE TABLE IF NOT EXISTS playbooks(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  check_id TEXT NOT NULL, cve_id TEXT, risk_key TEXT,
  title TEXT, risk TEXT DEFAULT 'medium',
  steps_json TEXT, verify_json TEXT,
  builtin INTEGER DEFAULT 1, enabled INTEGER DEFAULT 1,
  verified INTEGER DEFAULT 0, hit_count INTEGER DEFAULT 0,
  created_at REAL, updated_at REAL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_pb_check ON playbooks(check_id);
CREATE TABLE IF NOT EXISTS snapshots(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  type TEXT, path TEXT, backup_path TEXT, checksum TEXT,
  created_by TEXT, created_at REAL, restored_at REAL, fix_record_id INTEGER
);
CREATE TABLE IF NOT EXISTS fix_records(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_id INTEGER, check_id TEXT, playbook_id INTEGER,
  plan_json TEXT, risk TEXT, status TEXT DEFAULT 'planned',
  approval_by TEXT, approval_at REAL, reason TEXT,
  executor TEXT, started_at REAL, finished_at REAL,
  result TEXT, output TEXT,
  snapshot_id INTEGER, rollback_of INTEGER, created_at REAL
);
CREATE TABLE IF NOT EXISTS audit_logs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at REAL, actor TEXT, action TEXT, target TEXT,
  detail TEXT, result TEXT
);
CREATE TABLE IF NOT EXISTS tasks(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT, task_type TEXT, schedule TEXT,
  target TEXT, enabled INTEGER DEFAULT 1,
  last_run REAL, last_status TEXT,
  last_detail TEXT, fail_streak INTEGER DEFAULT 0,
  next_run REAL, created_at REAL
);
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL, salt TEXT NOT NULL,
  role TEXT DEFAULT 'admin', created_at REAL, last_login REAL
);
CREATE TABLE IF NOT EXISTS auth_sessions(
  token TEXT PRIMARY KEY,
  user_id INTEGER, created_at REAL, expires_at REAL, ip TEXT
);
CREATE TABLE IF NOT EXISTS fw_alerts(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at REAL, level TEXT, kind TEXT, title TEXT, detail TEXT, action TEXT, source TEXT
);
CREATE TABLE IF NOT EXISTS fw_bans(
  ip TEXT PRIMARY KEY,
  reason TEXT, actor TEXT, auto INTEGER DEFAULT 0, created_at REAL
);
CREATE TABLE IF NOT EXISTS verify_codes(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  channel TEXT, scene TEXT, target TEXT, code TEXT,
  created_at REAL, expires_at REAL,
  attempts INTEGER DEFAULT 0, used INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_vcode ON verify_codes(channel, scene, target);
"""


def conn():
    os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=10)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA synchronous=NORMAL")
    return c


def init():
    with _lock, conn() as c:
        c.executescript(SCHEMA)
        # 旧库迁移：agent_traces 补列
        for col, ddl in (("tokens", "INTEGER DEFAULT 0"), ("duration_ms", "INTEGER DEFAULT 0"),
                         ("risk_level", "TEXT DEFAULT ''")):
            try:
                c.execute(f"ALTER TABLE agent_traces ADD COLUMN {col} {ddl}")
            except sqlite3.OperationalError:
                pass
        # 旧库迁移：users 补手机号 / 邮箱（短信/邮件通道与触发条件）
        for col, ddl in (("phone", "TEXT DEFAULT ''"), ("email", "TEXT DEFAULT ''")):
            try:
                c.execute(f"ALTER TABLE users ADD COLUMN {col} {ddl}")
            except sqlite3.OperationalError:
                pass
    try:
        from . import intel
        intel.seed_rules()
    except Exception:
        pass


def upsert_findings(items, scanned_at=None):
    """按 check_id 幂等更新本次扫描结果"""
    ts = scanned_at or time.time()
    with _lock, conn() as c:
        for it in items:
            c.execute(
                """INSERT INTO findings(check_id,cve_id,category,severity,status,title,evidence,suggestion,first_seen,last_seen)
                   VALUES(?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(check_id) DO UPDATE SET cve_id=excluded.cve_id, category=excluded.category,
                     severity=excluded.severity, title=excluded.title, evidence=excluded.evidence,
                     suggestion=excluded.suggestion, last_seen=excluded.last_seen,
                     status=CASE WHEN findings.status IN ('ignored','fixed','false_positive') THEN findings.status ELSE 'open' END""",
                (it["check_id"], it.get("cve_id"), it.get("category"), it["severity"],
                 "open", it["title"], it.get("evidence", ""), it.get("suggestion", ""), ts, ts),
            )


def list_findings(status=None, severity=None, category=None):
    q, args = "SELECT * FROM findings", []
    conds = []
    if status:
        conds.append("status=?"); args.append(status)
    if severity:
        conds.append("severity=?"); args.append(severity)
    if category:
        conds.append("category=?"); args.append(category)
    if conds:
        q += " WHERE " + " AND ".join(conds)
    q += " ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 WHEN 'low' THEN 2 ELSE 3 END, last_seen DESC"
    with conn() as c:
        return [dict(r) for r in c.execute(q, args)]


def get_finding(fid):
    with conn() as c:
        r = c.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
        return dict(r) if r else None


def set_status(fid, status):
    with _lock, conn() as c:
        c.execute("UPDATE findings SET status=? WHERE id=?", (status, fid))
        return c.total_changes > 0


def counts_by_severity(status="open"):
    with conn() as c:
        rows = c.execute("SELECT severity, COUNT(*) n FROM findings WHERE status=? GROUP BY severity", (status,)).fetchall()
    out = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for r in rows:
        out[r["severity"]] = r["n"]
    return out


def add_scan_run(started, finished, score, counts):
    import json
    with _lock, conn() as c:
        c.execute("INSERT INTO scan_runs(started_at,finished_at,score,counts) VALUES(?,?,?,?)",
                  (started, finished, score, json.dumps(counts)))


def last_scan():
    with conn() as c:
        r = c.execute("SELECT * FROM scan_runs ORDER BY id DESC LIMIT 1").fetchone()
        if not r:
            return None
        import json
        d = dict(r)
        d["counts"] = json.loads(d.get("counts") or "{}")
        return d


def get_setting(key, default=None):
    with conn() as c:
        r = c.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return r["value"] if r else default


def set_setting(key, value):
    with _lock, conn() as c:
        c.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                  (key, value))


def user_count():
    with conn() as c:
        return c.execute("SELECT COUNT(*) n FROM users").fetchone()["n"]


# ---------------- 短信 / 邮件通道：验证码存取 ----------------
CODE_TTL = 300        # 验证码有效期 5 分钟
CODE_MAX_ATTEMPTS = 5 # 同一验证码最大校验次数


def add_verify_code(channel, scene, target, code, ttl=CODE_TTL):
    """写入验证码；同 (channel,scene,target) 的旧码立即作废（一码有效）"""
    now = time.time()
    with _lock, conn() as c:
        c.execute("DELETE FROM verify_codes WHERE channel=? AND scene=? AND target=?",
                  (channel, scene, target))
        c.execute(
            "INSERT INTO verify_codes(channel,scene,target,code,created_at,expires_at,attempts,used) "
            "VALUES(?,?,?,?,?,?,0,0)",
            (channel, scene, target, code, now, now + ttl))


def check_verify_code(channel, scene, target, code):
    """校验验证码：通过返回 True（并作废），失败计数超限或过期返回 False"""
    now = time.time()
    code = str(code or "").strip()
    with _lock, conn() as c:
        r = c.execute(
            "SELECT * FROM verify_codes WHERE channel=? AND scene=? AND target=? "
            "ORDER BY id DESC LIMIT 1", (channel, scene, target)).fetchone()
        if not r:
            return False
        if r["used"] or r["expires_at"] < now or r["attempts"] >= CODE_MAX_ATTEMPTS:
            c.execute("DELETE FROM verify_codes WHERE id=?", (r["id"],))
            return False
        if not hmac_compare(r["code"], code):
            c.execute("UPDATE verify_codes SET attempts=attempts+1 WHERE id=?", (r["id"],))
            return False
        c.execute("UPDATE verify_codes SET used=1 WHERE id=?", (r["id"],))
        return True


def hmac_compare(a, b):
    import hmac as _hmac
    return _hmac.compare_digest(str(a or ""), str(b or ""))


def clean_verify_codes():
    with _lock, conn() as c:
        c.execute("DELETE FROM verify_codes WHERE expires_at<? OR used=1", (time.time(),))


def get_user_contact(username):
    with conn() as c:
        r = c.execute("SELECT phone,email FROM users WHERE username=?", (username,)).fetchone()
    return {"phone": (r["phone"] or "") if r else "", "email": (r["email"] or "") if r else ""}


def set_user_contact(username, phone=None, email=None):
    with _lock, conn() as c:
        if phone is not None:
            c.execute("UPDATE users SET phone=? WHERE username=?", (phone, username))
        if email is not None:
            c.execute("UPDATE users SET email=? WHERE username=?", (email, username))


def save_trace(session_id, role, step, thought, action, args, result, tokens=0, duration_ms=0, risk_level=""):
    import json
    with _lock, conn() as c:
        c.execute("INSERT INTO agent_traces(session_id,role,step,thought,action,args,result,tokens,duration_ms,risk_level,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                  (session_id, role, step, thought, action, json.dumps(args, ensure_ascii=False),
                   str(result)[:4000], int(tokens or 0), int(duration_ms or 0), str(risk_level or ""),
                   time.time()))


def save_session(session_id, role, title, steps=0, tokens=0, status=""):
    with _lock, conn() as c:
        c.execute("""INSERT INTO agent_sessions(session_id,role,title,steps,tokens,status,created_at,updated_at)
                     VALUES(?,?,?,?,?,?,?,?)
                     ON CONFLICT(session_id) DO UPDATE SET role=excluded.role, title=excluded.title,
                       steps=excluded.steps, tokens=excluded.tokens, status=excluded.status,
                       updated_at=excluded.updated_at""",
                  (session_id, role, (title or "")[:200], int(steps or 0), int(tokens or 0),
                   status, time.time(), time.time()))


def list_sessions(limit=50):
    with conn() as c:
        return [dict(r) for r in c.execute(
            "SELECT * FROM agent_sessions ORDER BY updated_at DESC LIMIT ?", (limit,))]


def list_traces(session_id, limit=100):
    import json as _json
    with conn() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT * FROM agent_traces WHERE session_id=? ORDER BY step LIMIT ?",
            (session_id, limit))]
    for d in rows:
        try:
            d["args"] = _json.loads(d.get("args") or "{}")
        except _json.JSONDecodeError:
            d["args"] = {}
        # 前端 trace 字段名对齐（历史查看与实时 trace 一致）
        d["latency_ms"] = d.get("duration_ms") or 0
        d["result_brief"] = (d.get("result") or "")[:600]
        d["risk_level"] = d.get("risk_level") or ""
    return rows


def merge_vulnerabilities(recs, source=None):
    """staging 数据校验通过后合并入正式表（UPSERT，按 cve_id 去重）"""
    import json as _json
    now = time.time()
    n = 0
    with _lock, conn() as c:
        for r in recs:
            cur = c.execute(
                """INSERT INTO vulnerabilities(cve_id,title,description,cvss,cwe,kev,epss,affected,fixed_version,refs,source,fetched_at,last_sync)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(cve_id) DO UPDATE SET
                     title=COALESCE(excluded.title, vulnerabilities.title),
                     description=CASE WHEN excluded.description!='' THEN excluded.description ELSE vulnerabilities.description END,
                     cvss=COALESCE(excluded.cvss, vulnerabilities.cvss),
                     cwe=COALESCE(excluded.cwe, vulnerabilities.cwe),
                     kev=MAX(excluded.kev, vulnerabilities.kev),
                     epss=COALESCE(excluded.epss, vulnerabilities.epss),
                     refs=CASE WHEN excluded.refs!='[]' THEN excluded.refs ELSE vulnerabilities.refs END,
                     source=excluded.source, last_sync=excluded.last_sync""",
                (r["cve_id"], r.get("title"), r.get("description") or "", r.get("cvss"),
                 r.get("cwe"), int(r.get("kev") or 0), r.get("epss"),
                 r.get("affected") or "[]", r.get("fixed_version") or "",
                 r.get("refs") or "[]", r.get("source") or source or "", now, now))
            n += cur.rowcount
    return n


def record_sync(source, status, detail, records):
    with _lock, conn() as c:
        c.execute("""INSERT INTO intel_sync(source,last_run,status,detail,records) VALUES(?,?,?,?,?)
                     ON CONFLICT(source) DO UPDATE SET last_run=excluded.last_run, status=excluded.status,
                     detail=excluded.detail, records=excluded.records""",
                  (source, time.time(), status, detail, records))


# ---------------- 站点 / 木马 / 隔离（M2） ----------------
def add_site(path, name=None):
    import json as _j
    with _lock, conn() as c:
        c.execute("INSERT INTO sites(path,name,added_at) VALUES(?,?,?) ON CONFLICT(path) DO NOTHING",
                  (path, name or os.path.basename(path), time.time()))
    return list_sites()


def list_sites():
    with conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM sites ORDER BY id")]


def remove_site(sid):
    with _lock, conn() as c:
        c.execute("DELETE FROM sites WHERE id=?", (sid,))
        return c.total_changes > 0


def add_quarantine(path, sha256, rule, action):
    with _lock, conn() as c:
        c.execute("INSERT INTO quarantine(file_path,sha256,rule_matched,action,detected_at) VALUES(?,?,?,?,?)",
                  (path, sha256, rule, action, time.time()))


def list_quarantine():
    with conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM quarantine ORDER BY id DESC")]


# ---------------- 剧本 / 快照 / 修复记录 / 审计 / 任务（M3） ----------------
def upsert_playbook(pb):
    now = time.time()
    with _lock, conn() as c:
        c.execute(
            """INSERT INTO playbooks(check_id,cve_id,risk_key,title,risk,steps_json,verify_json,builtin,enabled,verified,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(check_id) DO UPDATE SET title=excluded.title, risk=excluded.risk,
                 cve_id=COALESCE(excluded.cve_id, playbooks.cve_id),
                 risk_key=COALESCE(excluded.risk_key, playbooks.risk_key),
                 steps_json=excluded.steps_json, verify_json=excluded.verify_json,
                 updated_at=excluded.updated_at""",
            (pb["check_id"], pb.get("cve_id"), pb.get("risk_key"), pb["title"], pb.get("risk", "medium"),
             json.dumps(pb.get("steps", []), ensure_ascii=False),
             json.dumps(pb.get("verify", []), ensure_ascii=False),
             int(pb.get("builtin", 1)), int(pb.get("enabled", 1)), int(pb.get("verified", 0)), now, now))


def list_playbooks(enabled_only=True):
    q = "SELECT * FROM playbooks"
    if enabled_only:
        q += " WHERE enabled=1"
    q += " ORDER BY id"
    with conn() as c:
        rows = [dict(r) for r in c.execute(q)]
    for r in rows:
        r["steps"] = json.loads(r.pop("steps_json") or "[]")
        r["verify"] = json.loads(r.pop("verify_json") or "[]")
    return rows


def get_playbook(pid):
    with conn() as c:
        r = c.execute("SELECT * FROM playbooks WHERE id=?", (pid,)).fetchone()
    if not r:
        return None
    d = dict(r)
    d["steps"] = json.loads(d.pop("steps_json") or "[]")
    d["verify"] = json.loads(d.pop("verify_json") or "[]")
    return d


def playbook_by_check(check_id):
    with conn() as c:
        r = c.execute("SELECT * FROM playbooks WHERE check_id=?", (check_id,)).fetchone()
    if not r:
        return None
    d = dict(r)
    d["steps"] = json.loads(d.pop("steps_json") or "[]")
    d["verify"] = json.loads(d.pop("verify_json") or "[]")
    return d


def bump_playbook_hit(pid):
    with _lock, conn() as c:
        c.execute("UPDATE playbooks SET hit_count=hit_count+1 WHERE id=?", (pid,))


def set_playbook_verified(pid, verified=1):
    with _lock, conn() as c:
        c.execute("UPDATE playbooks SET verified=? WHERE id=?", (int(verified), pid))


def add_snapshot(type_, path, backup_path, checksum, created_by, fix_record_id=None):
    with _lock, conn() as c:
        cur = c.execute(
            "INSERT INTO snapshots(type,path,backup_path,checksum,created_by,created_at,fix_record_id) VALUES(?,?,?,?,?,?,?)",
            (type_, path, backup_path, checksum, created_by, time.time(), fix_record_id))
        return cur.lastrowid


def get_snapshot(sid):
    with conn() as c:
        r = c.execute("SELECT * FROM snapshots WHERE id=?", (sid,)).fetchone()
        return dict(r) if r else None


def mark_snapshot_restored(sid):
    with _lock, conn() as c:
        c.execute("UPDATE snapshots SET restored_at=? WHERE id=?", (time.time(), sid))


def list_snapshots(limit=50):
    with conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM snapshots ORDER BY id DESC LIMIT ?", (limit,))]


def add_fix_record(finding_id, check_id, playbook_id, plan, risk, snapshot_id=None, rollback_of=None, executor=None):
    with _lock, conn() as c:
        cur = c.execute(
            """INSERT INTO fix_records(finding_id,check_id,playbook_id,plan_json,risk,status,executor,snapshot_id,rollback_of,created_at)
               VALUES(?,?,?,?,?,'planned',?,?,?,?)""",
            (finding_id, check_id, playbook_id, json.dumps(plan, ensure_ascii=False), risk,
             executor, snapshot_id, rollback_of, time.time()))
        return cur.lastrowid


def get_fix_record(fid):
    with conn() as c:
        r = c.execute("SELECT * FROM fix_records WHERE id=?", (fid,)).fetchone()
    if not r:
        return None
    d = dict(r)
    d["plan"] = json.loads(d.pop("plan_json") or "{}")
    return d


def update_fix_record(fid, **fields):
    if not fields:
        return
    cols = ", ".join(f"{k}=?" for k in fields)
    with _lock, conn() as c:
        c.execute(f"UPDATE fix_records SET {cols} WHERE id=?", (*fields.values(), fid))


def list_fix_records(status=None, limit=100):
    q = "SELECT * FROM fix_records"
    args = []
    if status:
        q += " WHERE status=?"
        args.append(status)
    q += " ORDER BY id DESC LIMIT ?"
    args.append(limit)
    with conn() as c:
        rows = [dict(r) for r in c.execute(q, args)]
    for d in rows:
        d["plan"] = json.loads(d.pop("plan_json") or "{}")
    return rows


def append_audit(actor, action, target="", detail="", result="ok"):
    """审计日志只追加"""
    with _lock, conn() as c:
        c.execute("INSERT INTO audit_logs(at,actor,action,target,detail,result) VALUES(?,?,?,?,?,?)",
                  (time.time(), actor, action, str(target), str(detail)[:4000], result))


def list_audit(action=None, target=None, limit=200):
    q = "SELECT * FROM audit_logs"
    conds, args = [], []
    if action:
        conds.append("action=?")
        args.append(action)
    if target:
        conds.append("target=?")
        args.append(str(target))
    if conds:
        q += " WHERE " + " AND ".join(conds)
    q += " ORDER BY id DESC LIMIT ?"
    args.append(limit)
    with conn() as c:
        return [dict(r) for r in c.execute(q, args)]


def add_fw_alert(level, kind, title, detail="", action="", source="rule"):
    with _lock, conn() as c:
        cur = c.execute(
            "INSERT INTO fw_alerts(at,level,kind,title,detail,action,source) VALUES(?,?,?,?,?,?,?)",
            (time.time(), level, kind, str(title)[:400], str(detail)[:4000],
             str(action)[:2000], source))
        return cur.lastrowid


def list_fw_alerts(limit=50):
    with conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM fw_alerts ORDER BY id DESC LIMIT ?", (limit,))]


def add_fw_ban(ip, reason="", actor="system", auto=0):
    with _lock, conn() as c:
        c.execute("INSERT OR REPLACE INTO fw_bans(ip,reason,actor,auto,created_at) VALUES(?,?,?,?,?)",
                  (ip, str(reason)[:400], actor, int(auto), time.time()))


def del_fw_ban(ip):
    with _lock, conn() as c:
        c.execute("DELETE FROM fw_bans WHERE ip=?", (ip,))


def exist_fw_ban(ip):
    with conn() as c:
        return c.execute("SELECT 1 FROM fw_bans WHERE ip=?", (ip,)).fetchone() is not None


def list_fw_bans():
    with conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM fw_bans ORDER BY created_at DESC")]


def add_task(name, task_type, schedule, target="", enabled=1):
    with _lock, conn() as c:
        cur = c.execute(
            "INSERT INTO tasks(name,task_type,schedule,target,enabled,created_at) VALUES(?,?,?,?,?,?)",
            (name, task_type, schedule, target, int(enabled), time.time()))
        return cur.lastrowid


def list_tasks():
    with conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM tasks ORDER BY id")]


def get_task(tid):
    with conn() as c:
        r = c.execute("SELECT * FROM tasks WHERE id=?", (tid,)).fetchone()
        return dict(r) if r else None


def update_task(tid, **fields):
    if not fields:
        return
    cols = ", ".join(f"{k}=?" for k in fields)
    with _lock, conn() as c:
        c.execute(f"UPDATE tasks SET {cols} WHERE id=?", (*fields.values(), tid))


def remove_task(tid):
    with _lock, conn() as c:
        c.execute("DELETE FROM tasks WHERE id=?", (tid,))
        return c.total_changes > 0
