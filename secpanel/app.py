"""HTTP 服务：REST API + 静态前端（Python 标准库，零第三方依赖）"""
import json
import mimetypes
import os
import random
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from . import ai, auth as AUTH, channel as CH, db, engine, metrics

PORT = int(os.environ.get("SECPANEL_PORT", "18443"))
HOST = os.environ.get("SECPANEL_HOST", "0.0.0.0")
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
_scan_lock = threading.Lock()

# M5：无需登录即可访问的接口（其余 /api/* 均需 Bearer token）
PUBLIC_PATHS = {"/api/v1/auth/register", "/api/v1/auth/login", "/api/v1/auth/me",
                "/api/v1/auth/signup-config", "/api/v1/auth/send-code"}


# ---------------- API handlers ----------------
def h_summary(h, m):
    last = db.last_scan()
    h.j({
        "system": engine.system_info(),
        "score": last["score"] if last else None,
        "last_scan": last,
        "counts": db.counts_by_severity(),
        "recent": db.list_findings(status="open")[:6],
    })


def h_system_info(h, m):
    h.j(engine.system_info())


def h_scan(h, m):
    if not _scan_lock.acquire(blocking=False):
        h.j({"error": "扫描进行中"}, 409)
        return
    try:
        import time
        t0 = time.time()
        findings, score = engine.run_scan()
        db.upsert_findings(findings, scanned_at=t0)
        counts = db.counts_by_severity()
        db.add_scan_run(t0, time.time(), score, counts)
        fails = [f for f in findings if f["status"] == "fail"]
        h.j({"score": score, "counts": counts, "duration_ms": int((time.time() - t0) * 1000),
             "run": db.last_scan(), "results": findings, "fails": fails})
    finally:
        _scan_lock.release()


def h_findings(h, m):
    q = parse_qs(urlparse(h.path).query)
    h.j({"items": db.list_findings(status=(q.get("status") or [None])[0],
                                   severity=(q.get("severity") or [None])[0],
                                   category=(q.get("type") or [None])[0])})


def h_ai_get(h, m):
    cfg = ai.load_ai_config()
    h.j({"base_url": cfg["base_url"], "api_key_masked": ai.mask_key(cfg["api_key"]),
         "chat_model": cfg["chat_model"], "embed_model": cfg["embed_model"],
         "has_key": bool(cfg["api_key"])})
    # 注意：密钥不回传原文


def h_ai_put(h, m):
    body = h.body()
    cfg = ai.load_ai_config()
    for k in ("base_url", "chat_model", "embed_model"):
        if k in body:
            cfg[k] = str(body[k])
    key = str(body.get("api_key") or "")
    if key and "*" not in key:  # 含 * 即掩码值，视为未修改
        cfg["api_key"] = key
    ai.save_ai_config(cfg)
    h.j({"ok": True, "api_key_masked": ai.mask_key(cfg["api_key"])})


def h_ai_test(h, m):
    h.j(ai.test_connection(ai.load_ai_config()))


def h_chat(h, m):
    body = h.body()
    msg = (body.get("message") or "").strip()
    if not msg:
        h.j({"error": "message required"}, 400)
        return
    h.j(ai.agent_chat(body.get("role", "sys_senior_ops"), msg, body.get("session_id")))


def h_agent_sessions(h, m):
    h.j({"items": db.list_sessions()})


def h_agent_traces(h, m):
    q = parse_qs(urlparse(h.path).query)
    h.j({"items": db.list_traces(q.get("session_id", [""])[0])})


# ---------------- M2：系统 CVE / 站点 / 木马 / 情报 / 规则 / 报告 ----------------
def h_scan_cve(h, m):
    from . import cve
    findings, stats = cve.scan()
    db.upsert_findings(findings)
    h.j({"stats": stats, "results": findings,
         "lib": cve.lib_stats(), "counts": db.counts_by_severity()})


def h_scan_site(h, m):
    from . import site
    body = h.body()
    roots = body.get("roots") or None
    findings, stats = site.scan(roots)
    db.upsert_findings(findings)
    h.j({"stats": stats, "results": findings, "counts": db.counts_by_severity()})


def h_scan_malware(h, m):
    from . import malware
    body = h.body()
    findings, stats = malware.scan(body.get("roots") or None)
    db.upsert_findings(findings)
    h.j({"stats": stats, "results": findings, "engines": malware.engine_status()})


def h_intel_sources(h, m):
    from . import intel
    h.j(intel.sources_status())


def h_intel_sync(h, m):
    from . import intel
    body = h.body()
    results = intel.sync(body.get("sources"))
    h.j({"results": results, "status": intel.sources_status()})


def h_intel_vulns(h, m):
    from . import intel
    q = parse_qs(urlparse(h.path).query)
    h.j(intel.list_vulns(q.get("q", [None])[0],
                         limit=int(q.get("limit", ["50"])[0]),
                         offset=int(q.get("offset", ["0"])[0])))


def h_rules(h, m):
    from . import intel
    h.j({"items": intel.list_rules()})


def h_rule_toggle(h, m, enabled):
    from . import intel
    h.j({"ok": intel.toggle_rule(int(m.group(1)), enabled)})


def h_finding(h, m):
    f = db.get_finding(int(m.group(1)))
    if not f:
        return h.j({"error": "not found"}, 404)
    extra = {}
    if f.get("cve_id"):
        from . import intel
        extra["vuln"] = intel.get_vuln(f["cve_id"]) or intel.enrich_from_osv(f["cve_id"])
    h.j({"item": f, **extra})


def h_finding_status(h, m, status):
    ok = db.set_status(int(m.group(1)), status)
    h.j({"ok": ok})


def h_report_html(h, m):
    from . import report
    data = report.to_html().encode()
    h.send_response(200)
    h.send_header("Content-Type", "text/html; charset=utf-8")
    h.send_header("Content-Length", str(len(data)))
    h.send_header("Content-Disposition", 'attachment; filename="secpanel-report.html"')
    h.end_headers()
    h.wfile.write(data)


def h_report_json(h, m):
    from . import report
    data = report.to_json().encode()
    h.send_response(200)
    h.send_header("Content-Type", "application/json; charset=utf-8")
    h.send_header("Content-Length", str(len(data)))
    h.send_header("Content-Disposition", 'attachment; filename="secpanel-report.json"')
    h.end_headers()
    h.wfile.write(data)


def h_sites(h, m):
    from . import site
    h.j({"items": db.list_sites(), "discovered": site.discover_dirs()})


def h_site_add(h, m):
    body = h.body()
    path = str(body.get("path") or "").strip()
    if not path:
        return h.j({"error": "path required"}, 400)
    h.j({"items": db.add_site(path, body.get("name"))})


def h_site_remove(h, m):
    h.j({"ok": db.remove_site(int(m.group(1)))})


def h_quarantine_list(h, m):
    h.j({"items": db.list_quarantine()})


def h_quarantine_add(h, m):
    from . import malware
    body = h.body()
    path = str(body.get("path") or "").strip()
    ok, detail = malware.quarantine(path, rule=str(body.get("rule") or "manual"))
    h.j({"ok": ok, "detail": detail}, 200 if ok else 400)


# ---------------- M3：修复中心 / 审计 / 定时巡检 ----------------
def h_fix_plan(h, m):
    from . import fix
    rec = fix.plan(int(m.group(1)), actor=h.body().get("actor") or "panel")
    h.j(rec, 400 if rec.get("error") else 200)


def h_fix_approve(h, m):
    from . import fix
    body = h.body()
    rec = fix.approve_and_execute(int(m.group(1)), actor=body.get("actor") or "panel",
                                  reason=body.get("reason") or "",
                                  confirm=bool(body.get("confirm")))
    h.j(rec, 400 if rec.get("error") else 200)


def h_fix_rollback(h, m):
    from . import fix
    body = h.body()
    rec = fix.rollback(int(m.group(1)), actor=body.get("actor") or "panel",
                       reason=body.get("reason") or "")
    h.j(rec, 400 if rec.get("error") else 200)


def h_fix_list(h, m):
    q = parse_qs(urlparse(h.path).query)
    h.j({"items": db.list_fix_records(q.get("status", [None])[0])})


def h_playbooks(h, m):
    h.j({"items": db.list_playbooks()})


def h_snapshots(h, m):
    h.j({"items": db.list_snapshots()})


def h_audit(h, m):
    q = parse_qs(urlparse(h.path).query)
    h.j({"items": db.list_audit(q.get("action", [None])[0], q.get("target", [None])[0],
                                limit=int(q.get("limit", ["200"])[0]))})


def h_tasks(h, m):
    h.j({"items": db.list_tasks()})


def h_task_add(h, m):
    body = h.body()
    name = str(body.get("name") or "").strip()
    task_type = str(body.get("task_type") or "").strip()
    schedule = str(body.get("schedule") or "").strip()
    if not name or task_type not in ("health", "scan_cve", "scan_site", "scan_malware", "fix") or not schedule:
        return h.j({"error": "name/task_type/schedule 必填，task_type 无效"}, 400)
    from . import tasks as T
    if T.next_run_of(schedule) is None:
        return h.j({"error": "schedule 无法解析（分钟数字或 5 段 cron）"}, 400)
    tid = db.add_task(name, task_type, schedule, str(body.get("target") or ""),
                      int(body.get("enabled", 1)))
    db.update_task(tid, next_run=T.next_run_of(schedule))
    db.append_audit("panel", "task.create", f"task:{tid}", f"{name} {schedule}", "ok")
    h.j({"id": tid, "items": db.list_tasks()})


def h_task_toggle(h, m, enabled):
    from . import tasks as T
    tid = int(m.group(1))
    task = db.get_task(tid)
    nr = T.next_run_of(task["schedule"]) if enabled else None
    db.update_task(tid, enabled=int(enabled), next_run=nr)
    h.j({"items": db.list_tasks()})


def h_task_remove(h, m):
    h.j({"ok": db.remove_task(int(m.group(1))), "items": db.list_tasks()})


def h_task_run(h, m):
    from . import tasks as T
    r = T.execute_task(int(m.group(1)), actor="manual")
    h.j(r, 400 if r.get("error") else 200)


# ---------------- M6：防火墙主动防御 ----------------
def h_fw_status(h, m):
    from . import firewall
    h.j(firewall.status())


def h_fw_toggle(h, m):
    from . import firewall
    body = h.body()
    action = str(body.get("action") or "")
    try:
        if action == "enable":
            r = firewall.enable_protection()
            db.append_audit(h.user.get("username"), "fw.enable", "firewall", "启用主动防御", "ok")
        elif action == "disable":
            r = firewall.disable_protection()
            db.append_audit(h.user.get("username"), "fw.disable", "firewall", "停用主动防御", "ok")
        else:
            return h.j({"error": "action 必须为 enable/disable"}, 400)
        h.j(r)
    except RuntimeError as e:
        h.j({"error": str(e)}, 400)


def h_fw_ban(h, m):
    from . import firewall
    body = h.body()
    ip = str(body.get("ip") or "").strip()
    try:
        h.j(firewall.ban_ip(ip, reason=str(body.get("reason") or "手动封禁"),
                            actor=h.user.get("username")))
    except RuntimeError as e:
        h.j({"error": str(e)}, 400)


def h_fw_unban(h, m):
    from . import firewall
    ip = str(h.body().get("ip") or "").strip()
    try:
        h.j(firewall.unban_ip(ip, actor=h.user.get("username")))
    except RuntimeError as e:
        h.j({"error": str(e)}, 400)


def h_fw_analyze(h, m):
    """立即执行一轮 规则 + AI 研判"""
    from . import firewall
    r = firewall.analyze_once(with_ai=str(h.body().get("ai", "1")) != "0")
    h.j(r)


def h_fw_settings(h, m):
    body = h.body()
    if "auto_ban" in body:
        db.set_setting("fw_auto_ban", "1" if body.get("auto_ban") else "0")
    if "ai_enabled" in body:
        db.set_setting("fw_ai_enabled", "1" if body.get("ai_enabled") else "0")
    from . import firewall
    h.j(firewall.status())


# ---------------- M5：账号注册 / 登录 / 设置 ----------------
def _token_of(h):
    a = h.headers.get("Authorization") or ""
    if a.startswith("Bearer "):
        return a[7:].strip()
    return (h.headers.get("X-Auth-Token") or "").strip()


def _client_ip(h):
    return (h.headers.get("X-Forwarded-For") or "").split(",")[0].strip() or (h.client_address[0] if h.client_address else "")


def h_register(h, m):
    body = h.body()
    u, err = AUTH.register(body.get("username"), body.get("password"), _client_ip(h),
                           body.get("phone"), body.get("email"))
    if not u:
        return h.j({"error": err}, 400)
    h.j({"ok": True, "username": u["username"]})


def h_login(h, m):
    body = h.body()
    r, err = AUTH.login(body.get("username"), body.get("password"), _client_ip(h),
                        str(body.get("verify_channel") or ""), str(body.get("code") or ""))
    if not r:
        return h.j({"error": err}, 401)
    h.j(r)


def h_logout(h, m):
    AUTH.logout(_token_of(h), (h.user or {}).get("username", ""))
    h.j({"ok": True})


def h_me(h, m):
    u = AUTH.me(_token_of(h))
    h.j({"logged_in": bool(u), "user": u})


AUTH_BOOL_KEYS = ("allow_register", "sms_verify", "email_verify",
                  "sms_on_register", "sms_on_login", "email_on_register", "email_on_login")


def h_auth_config_get(h, m):
    h.j({**h_auth_config_values(),
         "sms_ready": CH.sms_ready(),
         "email_ready": CH.email_ready(),
         "user_count": db.user_count()})


def h_auth_config_put(h, m):
    if (h.user or {}).get("role") != "admin":
        return h.j({"error": "仅管理员可修改设置"}, 403)
    body = h.body()
    for k in AUTH_BOOL_KEYS:
        if k in body:
            db.set_setting("auth." + k, "1" if body[k] else "0")
    db.append_audit(h.user.get("username"), "settings.update", "auth",
                    json.dumps({k: body.get(k) for k in AUTH_BOOL_KEYS},
                               ensure_ascii=False))
    h.j({"ok": True, **h_auth_config_values(),
         "sms_ready": CH.sms_ready(), "email_ready": CH.email_ready(),
         "user_count": db.user_count()})


def h_auth_config_values():
    return {k: db.get_setting("auth." + k, "1" if k == "allow_register" else "0") == "1"
            for k in AUTH_BOOL_KEYS}


def h_signup_config(h, m):
    """公开：登录/注册页读取验证方式与通道就绪状态（不含任何密钥）"""
    h.j(h_auth_config_values() | {"sms_ready": CH.sms_ready(), "email_ready": CH.email_ready()})


def h_send_code(h, m):
    """公开：登录前发送验证码（限速 + 60s 重发间隔）"""
    body = h.body()
    ch = str(body.get("channel") or "")
    username = str(body.get("username") or "").strip()
    scene = str(body.get("scene") or "login_code")
    if scene not in ("login_code", "test"):
        scene = "login_code"
    if scene == "test":
        target = str(body.get("target") or "").strip()
    else:
        if not username:
            return h.j({"error": "请输入用户名"}, 400)
        ct = db.get_user_contact(username)
        target = ct["phone"] if ch == "sms" else ct["email"]
        if not target:
            return h.j({"error": "该账号未绑定手机号/邮箱，无法接收验证码"}, 400)
    ok, err = CH.issue_code(ch, scene, target, username)
    if not ok:
        return h.j({"error": err}, 400)
    h.j({"ok": True, "message": f"验证码已发送至 {target[:3]}****{target[-4:]}" if len(target) > 7 else "验证码已发送"})


def h_profile_get(h, m):
    ct = db.get_user_contact((h.user or {}).get("username", ""))
    h.j({"phone": ct["phone"], "email": ct["email"]})


def h_profile_put(h, m):
    """绑定当前账号的手机号 / 邮箱（登录验证码与触发通知的接收目标）"""
    body = h.body()
    username = (h.user or {}).get("username", "")
    phone = str(body.get("phone") or "").strip()
    email = str(body.get("email") or "").strip()
    if phone and not CH.PHONE_RE.match(phone):
        return h.j({"error": "手机号格式无效（11 位国内手机号）"}, 400)
    if email and not CH.EMAIL_RE.match(email):
        return h.j({"error": "邮箱格式无效"}, 400)
    db.set_user_contact(username, phone=phone, email=email)
    db.append_audit(username, "settings.update", "profile",
                    json.dumps({"phone": phone, "email": email}, ensure_ascii=False))
    h.j({"ok": True, "phone": phone, "email": email})


# ---------------- 短信通道 / 邮件通道配置 ----------------
def _channel_values():
    return {"sms": CH.sms_cfg(), "email": CH.email_cfg(),
            "sms_ready": CH.sms_ready(), "email_ready": CH.email_ready(),
            "providers": CH.PROVIDERS}


def h_channel_get(h, m):
    h.j(_channel_values())


def h_channel_put(h, m):
    if (h.user or {}).get("role") != "admin":
        return h.j({"error": "仅管理员可修改通道配置"}, 403)
    body = h.body()
    saved = {}
    for kind, keys, prefix in (("sms", CH.SMS_KEYS, "sms."), ("email", CH.EMAIL_KEYS, "email.")):
        cfg = body.get(kind)
        if not isinstance(cfg, dict):
            continue
        for k in keys:
            if k in cfg:
                v = str(cfg.get(k) or "").strip()
                if k in ("port", "timeout") and v and not v.isdigit():
                    return h.j({"error": f"{prefix}{k} 必须是数字"}, 400)
                db.set_setting(prefix + k, v)
                saved[kind + "." + k] = v
    # 密钥仅存本机 SQLite，审计只记录字段名不记录值
    db.append_audit(h.user.get("username"), "settings.update", "channel",
                    json.dumps({k: "***" for k in saved}, ensure_ascii=False))
    h.j({"ok": True, **_channel_values()})


def h_channel_test(h, m):
    """连通性测试：向指定手机号 / 邮箱发送一条测试消息"""
    if (h.user or {}).get("role") != "admin":
        return h.j({"error": "仅管理员可测试通道"}, 403)
    body = h.body()
    ch = str(body.get("channel") or "")
    target = str(body.get("target") or "").strip()
    if ch == "sms":
        ok, msg = CH.send_sms(target, f"{random.SystemRandom().randint(0, 999999):06d}")
    elif ch == "email":
        ok, msg = CH.send_mail(target, "SecPanel 通道测试",
                               "这是一封来自 SecPanel 的 SMTP 通道测试邮件。\n"
                               f"发送时间：{time.strftime('%Y-%m-%d %H:%M:%S')}")
    else:
        return h.j({"error": "channel 必须是 sms 或 email"}, 400)
    db.append_audit(h.user.get("username"), "channel.test", f"{ch}:{target}",
                    "ok" if ok else msg[:200], "ok" if ok else "fail")
    h.j({"ok": ok, "message": msg if not ok else "发送成功"})


# ---------------- 系统运行指标（仪表盘：CPU/内存/磁盘/网络/进程） ----------------
def h_metrics(h, m):
    h.j(metrics.snapshot())


# ---------------- 面板设置：域名绑定 + 在线升级通道（官方仓库 Tao9208/hysspanl） ----------------
_DOMAIN_RE = re.compile(r"^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$", re.I)


def _panel_values():
    from . import updater
    return {
        "domain": db.get_setting("panel.domain", ""),
        "upgrade_channel": db.get_setting("panel.upgrade_channel", "stable"),
        "upgrade_url": db.get_setting("panel.upgrade_url", ""),
        "upgrade_ready": True,           # 在线升级通道已接入官方更新源
        "version": updater.local_version(),
    }


def h_panel_settings_get(h, m):
    h.j(_panel_values())


def h_panel_settings_put(h, m):
    if (h.user or {}).get("role") != "admin":
        return h.j({"error": "仅管理员可修改设置"}, 403)
    body = h.body()
    if "domain" in body:
        d = str(body.get("domain") or "").strip().lower()
        if d and not _DOMAIN_RE.match(d):
            return h.j({"error": "域名格式无效（如 panel.example.com）"}, 400)
        db.set_setting("panel.domain", d)
    if "upgrade_channel" in body:
        ch = str(body.get("upgrade_channel") or "")
        if ch not in ("stable", "beta", "nightly"):
            return h.j({"error": "upgrade_channel 无效"}, 400)
        db.set_setting("panel.upgrade_channel", ch)
    if "upgrade_url" in body:
        u = str(body.get("upgrade_url") or "").strip()
        if u and not u.startswith(("http://", "https://")):
            return h.j({"error": "升级地址必须是 http(s) URL"}, 400)
        db.set_setting("panel.upgrade_url", u)
    db.append_audit(h.user.get("username"), "settings.update", "panel",
                    json.dumps({k: str(v)[:200] for k, v in body.items()}, ensure_ascii=False))
    h.j({"ok": True, **_panel_values()})


def _require_admin(h):
    if (h.user or {}).get("role") != "admin":
        h.j({"error": "仅管理员可执行此操作"}, 403)
        return False
    return True


def h_panel_update_check(h, m):
    if not _require_admin(h):
        return
    from . import updater
    h.j(updater.check())


def h_panel_upgrade(h, m):
    if not _require_admin(h):
        return
    from . import updater
    rec = updater.upgrade(actor=h.user.get("username") or "panel")
    h.j(rec, 200 if rec.get("ok") else 400)


ROUTES = [
    # M5 账号体系
    ("POST", r"/api/v1/auth/register", h_register),
    ("POST", r"/api/v1/auth/login", h_login),
    ("POST", r"/api/v1/auth/logout", h_logout),
    ("GET", r"/api/v1/auth/me", h_me),
    ("GET", r"/api/v1/auth/config", h_auth_config_get),
    ("PUT", r"/api/v1/auth/config", h_auth_config_put),
    ("GET", r"/api/v1/auth/signup-config", h_signup_config),
    ("POST", r"/api/v1/auth/send-code", h_send_code),
    ("GET", r"/api/v1/auth/profile", h_profile_get),
    ("PUT", r"/api/v1/auth/profile", h_profile_put),
    ("GET", r"/api/v1/settings/channel", h_channel_get),
    ("PUT", r"/api/v1/settings/channel", h_channel_put),
    ("POST", r"/api/v1/settings/channel/test", h_channel_test),
    ("GET", r"/api/v1/system/metrics", h_metrics),
    ("GET", r"/api/v1/settings/panel", h_panel_settings_get),
    ("PUT", r"/api/v1/settings/panel", h_panel_settings_put),
    ("POST", r"/api/v1/settings/panel/check", h_panel_update_check),
    ("POST", r"/api/v1/settings/panel/upgrade", h_panel_upgrade),
    ("GET", r"/api/v1/dashboard/summary", h_summary),
    ("GET", r"/api/v1/system/info", h_system_info),
    ("POST", r"/api/v1/scan/system", h_scan),
    ("POST", r"/api/v1/scan/cve", h_scan_cve),
    ("POST", r"/api/v1/scan/site", h_scan_site),
    ("POST", r"/api/v1/scan/malware", h_scan_malware),
    ("GET", r"/api/v1/findings", h_findings),
    ("GET", r"/api/v1/findings/(\d+)", h_finding),
    ("POST", r"/api/v1/findings/(\d+)/ignore", lambda h, m: h_finding_status(h, m, "ignored")),
    ("POST", r"/api/v1/findings/(\d+)/reopen", lambda h, m: h_finding_status(h, m, "open")),
    ("POST", r"/api/v1/findings/(\d+)/fix", lambda h, m: h_finding_status(h, m, "fixed")),
    ("POST", r"/api/v1/findings/(\d+)/false_positive", lambda h, m: h_finding_status(h, m, "false_positive")),
    ("GET", r"/api/v1/intel/sources", h_intel_sources),
    ("POST", r"/api/v1/intel/sync", h_intel_sync),
    ("GET", r"/api/v1/intel/vulns", h_intel_vulns),
    ("GET", r"/api/v1/rules", h_rules),
    ("POST", r"/api/v1/rules/(\d+)/enable", lambda h, m: h_rule_toggle(h, m, True)),
    ("POST", r"/api/v1/rules/(\d+)/disable", lambda h, m: h_rule_toggle(h, m, False)),
    ("GET", r"/api/v1/sites", h_sites),
    ("POST", r"/api/v1/sites", h_site_add),
    ("POST", r"/api/v1/sites/(\d+)/remove", lambda h, m: h_site_remove(h, m)),
    ("GET", r"/api/v1/quarantine", h_quarantine_list),
    ("POST", r"/api/v1/quarantine", h_quarantine_add),
    ("GET", r"/api/v1/report/html", h_report_html),
    ("GET", r"/api/v1/report/json", h_report_json),
    ("GET", r"/api/v1/ai/config", h_ai_get),
    ("PUT", r"/api/v1/ai/config", h_ai_put),
    ("POST", r"/api/v1/ai/test", h_ai_test),
    ("POST", r"/api/v1/agents/chat", h_chat),
    ("GET", r"/api/v1/agents/sessions", h_agent_sessions),
    ("GET", r"/api/v1/agents/traces", h_agent_traces),
    # M3 修复中心
    ("POST", r"/api/v1/fix/(\d+)/plan", h_fix_plan),
    ("POST", r"/api/v1/fix/(\d+)/approve", h_fix_approve),
    ("POST", r"/api/v1/fix/(\d+)/rollback", h_fix_rollback),
    ("GET", r"/api/v1/fix/records", h_fix_list),
    ("GET", r"/api/v1/playbooks", h_playbooks),
    ("GET", r"/api/v1/snapshots", h_snapshots),
    ("GET", r"/api/v1/audit", h_audit),
    # M3 定时巡检
    ("GET", r"/api/v1/tasks", h_tasks),
    ("POST", r"/api/v1/tasks", h_task_add),
    ("POST", r"/api/v1/tasks/(\d+)/enable", lambda h, m: h_task_toggle(h, m, 1)),
    ("POST", r"/api/v1/tasks/(\d+)/disable", lambda h, m: h_task_toggle(h, m, 0)),
    ("POST", r"/api/v1/tasks/(\d+)/run", h_task_run),
    ("POST", r"/api/v1/tasks/(\d+)/remove", h_task_remove),
    # M6 防火墙主动防御
    ("GET", r"/api/v1/firewall/status", h_fw_status),
    ("POST", r"/api/v1/firewall/toggle", h_fw_toggle),
    ("POST", r"/api/v1/firewall/ban", h_fw_ban),
    ("POST", r"/api/v1/firewall/unban", h_fw_unban),
    ("POST", r"/api/v1/firewall/analyze", h_fw_analyze),
    ("POST", r"/api/v1/firewall/settings", h_fw_settings),
]


# ---------------- HTTP server ----------------
class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "SecPanel/0.1"

    def log_message(self, fmt, *args):
        # log_error 等场景 args[0] 可能是 int/HTTPStatus，需判类型
        first = args[0] if args else ""
        if not isinstance(first, str) or "/static/" not in first:
            try:
                super().log_message(fmt, *args)
            except Exception:
                pass

    def j(self, obj, code=200):
        data = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if not n:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode() or "{}")
        except json.JSONDecodeError:
            return {}

    def _dispatch(self, method):
        path = urlparse(self.path).path
        if not path.startswith("/api/"):
            return self._static(path)
        # M5 鉴权：非公开接口必须携带有效 token
        self.user = None
        if path not in PUBLIC_PATHS:
            u = AUTH.verify(_token_of(self))
            if not u:
                # 先排空请求体，避免残留字节被当作下一个请求（连接复用时报 HTTP/0.9）
                try:
                    n = int(self.headers.get("Content-Length") or 0)
                    if n:
                        self.rfile.read(n)
                except Exception:
                    pass
                return self.j({"error": "未登录或会话已过期", "code": "unauthorized"}, 401)
            self.user = u
        for m, pattern, fn in ROUTES:
            if m != method:
                continue
            g = re.fullmatch(pattern, path)
            if g:
                try:
                    return fn(self, g)
                except Exception as e:
                    return self.j({"error": str(e)}, 500)
        self.j({"error": "not found"}, 404)

    def _static(self, path):
        rel = "index.html" if path in ("/", "") else path.lstrip("/")
        if rel.startswith("static/"):
            rel = rel[len("static/"):]
        fp = os.path.realpath(os.path.join(STATIC_DIR, rel))
        if not fp.startswith(STATIC_DIR) or not os.path.isfile(fp):
            return self.j({"error": "not found"}, 404)
        ctype = mimetypes.guess_type(fp)[0] or "application/octet-stream"
        if fp.endswith(".js"):
            ctype = "application/javascript"
        data = open(fp, "rb").read()
        self.send_response(200)
        self.send_header("Content-Type", ctype + ("; charset=utf-8" if ctype.startswith("text/") or ctype == "application/javascript" else ""))
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def do_PUT(self):
        self._dispatch("PUT")


def main():
    db.init()
    metrics.start()
    try:
        from . import fix, tasks
        fix.seed_playbooks()
        tasks.start()
    except Exception as e:
        print(f"[warn] M3 init: {e}")
    try:
        from . import firewall
        firewall.start()  # 每 5 分钟 AI 流量/硬件研判
    except Exception as e:
        print(f"[warn] firewall init: {e}")
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"SecPanel listening on http://{HOST}:{PORT}  (db={os.path.abspath(db.DB_PATH)})")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
