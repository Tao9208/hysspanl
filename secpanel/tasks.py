"""M3 定时巡检：任务表 + 进程内调度线程 + 失败连续 3 次告警（文档 5.5）
schedule 支持：interval 分钟（如 "60"）或 5 段 cron（分 时 日 月 周，支持 * , - */n）"""
import re
import threading
import time

from . import db

_tick = 20
_thread = None
_stop = threading.Event()
_running_lock = threading.Lock()
_current = {}  # task_id -> True 正在执行


def _field_match(field, val, lo, hi):
    if field == "*":
        return True
    for part in field.split(","):
        part = part.strip()
        step = 1
        if "/" in part:
            part, s = part.split("/", 1)
            try:
                step = max(1, int(s))
            except ValueError:
                return False
        if part == "*":
            rng = range(lo, hi + 1, step)
        elif "-" in part:
            a, b = part.split("-", 1)
            try:
                rng = range(int(a), int(b) + 1, step)
            except ValueError:
                return False
        else:
            try:
                n = int(part)
            except ValueError:
                return False
            if step == 1:
                if val == n:
                    return True
                continue
            rng = range(n, hi + 1, step)
        if val in rng:
            return True
    return False


def cron_match(expr, t):
    """5 段 cron：分 时 日 月 周"""
    fields = (expr or "").split()
    if len(fields) != 5:
        return False
    return (_field_match(fields[0], t.tm_min, 0, 59) and
            _field_match(fields[1], t.tm_hour, 0, 23) and
            _field_match(fields[2], t.tm_mday, 1, 31) and
            _field_match(fields[3], t.tm_mon, 1, 12) and
            _field_match(fields[4], t.tm_wday, 0, 6))


def next_run_of(schedule, now=None):
    now = now or time.time()
    s = (schedule or "").strip()
    if not s:
        return None
    if re.fullmatch(r"\d+", s):  # interval 分钟
        return now + int(s) * 60
    # cron：从下一分钟起扫描 31 天
    base = now + 60 - (now + 60) % 60  # 对齐到整分钟
    for i in range(60 * 24 * 31):
        ts = base + i * 60
        if cron_match(s, time.localtime(ts)):
            return ts
    return None


def _run_task(task):
    """执行任务体，返回 (status, detail)"""
    t = task["task_type"]
    target = task.get("target") or ""
    try:
        if t == "health":
            from . import engine
            fs, score = engine.run_scan()
            db.upsert_findings(fs)
            fails = [f for f in fs if f["status"] == "fail"]
            db.append_audit("scheduler", "task.health", f"task:{task['id']}",
                            f"score={score} fails={len(fails)}", "ok")
            return "ok", f"score={score}, fail={len(fails)}"
        if t == "scan_cve":
            from . import cve
            findings, stats = cve.scan()
            db.upsert_findings(findings)
            return "ok", f"hits={len(findings)}"
        if t == "scan_site":
            from . import site
            findings, stats = site.scan(target or None)
            db.upsert_findings(findings)
            return "ok", f"findings={len(findings)}"
        if t == "scan_malware":
            from . import malware
            findings, stats = malware.scan(target or None)
            db.upsert_findings(findings)
            return "ok", f"findings={len(findings)}"
        if t == "fix":
            from . import fix
            rec = db.get_fix_record(int(target)) if target.isdigit() else None
            if not rec:
                return "fail", "修复记录不存在"
            if rec["plan"].get("approval") != "auto":
                return "skip", "非低危自动剧本，跳过定时执行"
            r = fix.approve_and_execute(rec["id"], actor="scheduler")
            return ("ok" if r.get("status") == "succeeded" else "fail"), str(r.get("status") or r.get("error"))
        return "fail", f"未知任务类型 {t}"
    except Exception as e:
        return "fail", str(e)[:500]


def execute_task(tid, actor="manual"):
    task = db.get_task(tid)
    if not task:
        return {"error": "任务不存在"}
    if not _running_lock.acquire(blocking=False):
        return {"error": "已有任务在执行"}
    try:
        _current[tid] = True
        status, detail = _run_task(task)
        now = time.time()
        streak = task.get("fail_streak", 0) or 0
        streak = streak + 1 if status == "fail" else 0
        db.update_task(tid, last_run=now, last_status=status, last_detail=detail,
                       fail_streak=streak, next_run=next_run_of(task["schedule"], now))
        if streak >= 3:
            db.append_audit("scheduler", "task.alert", f"task:{tid}",
                            f"连续失败 {streak} 次：{detail}", "alert")
        db.append_audit(actor, "task.execute", f"task:{tid}", f"{task['name']} {status}: {detail}",
                        "ok" if status != "fail" else "fail")
        return {"status": status, "detail": detail, "fail_streak": streak}
    finally:
        _current.pop(tid, None)
        _running_lock.release()


def _loop():
    while not _stop.is_set():
        try:
            now = time.time()
            for t in db.list_tasks():
                if not t["enabled"] or t["id"] in _current:
                    continue
                nr = t.get("next_run")
                if nr is None:
                    db.update_task(t["id"], next_run=next_run_of(t["schedule"], now))
                    continue
                if now >= nr:
                    execute_task(t["id"], actor="scheduler")
        except Exception:
            pass
        _stop.wait(_tick)


def start():
    global _thread
    if _thread and _thread.is_alive():
        return
    _stop.clear()
    _thread = threading.Thread(target=_loop, daemon=True, name="secpanel-scheduler")
    _thread.start()


def stop():
    _stop.set()
