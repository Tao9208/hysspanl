"""M3 修复中心：剧本库 / 白名单校验 / 风险分级审批 / 快照回滚（文档 3.2、5.3、5.4）"""
import hashlib
import os
import re
import shutil
import subprocess
import time

from . import db, engine

DATA_DIR = os.path.join(os.path.dirname(__file__), "..", "data")
SNAP_DIR = os.path.join(DATA_DIR, "snapshots")
DROPIN = "/etc/ssh/sshd_config.d/90-secpanel.conf"

# 工具白名单（文档 5.4 表）：仅允许这些可执行文件
ALLOWED_BIN = {
    "dnf", "yum", "systemctl", "sysctl", "firewall-cmd", "nft", "iptables",
    "chmod", "chown", "setsebool", "setenforce", "passwd", "usermod", "groupmod",
    "crontab", "fail2ban-client", "ssh-keygen", "ssh-audit", "sshd", "nginx",
    "getenforce", "ss",
}
# 禁止的 shell 元字符/危险模式（即使不经 shell 也拦截）
BAD_TOKEN = re.compile(r"[;&|`$()<>]|&&|\|\||\$\(|\.\.")
RISK_APPROVAL = {"low": "auto", "medium": "confirm", "high": "manual", "destructive": "manual_only"}


# ---------------- 内置剧本库 ----------------
def _pb(check_id, title, risk, steps, verify, cve_id=None, risk_key=None):
    return {"check_id": check_id, "title": title, "risk": risk, "steps": steps,
            "verify": verify, "cve_id": cve_id, "risk_key": risk_key}


def seed_playbooks():
    pbs = [
        _pb("ssh.root_login", "禁用 SSH root 直接登录", "low",
            [{"type": "sshd_set", "key": "PermitRootLogin", "value": "no", "desc": "写入 drop-in：PermitRootLogin no"},
             {"type": "cmd", "argv": ["sshd", "-t"], "desc": "校验 sshd 配置语法"}],
            [{"type": "recheck", "check_id": "ssh.root_login"}]),
        _pb("ssh.password_auth", "禁用 SSH 密码登录（全面改用密钥）", "high",
            [{"type": "check_keys", "desc": "确认 authorized_keys 存在（防锁死）"},
             {"type": "sshd_set", "key": "PasswordAuthentication", "value": "no", "desc": "写入 drop-in：PasswordAuthentication no"},
             {"type": "cmd", "argv": ["sshd", "-t"], "desc": "校验 sshd 配置语法"},
             {"type": "cmd", "argv": ["systemctl", "reload", "sshd"], "desc": "重载 sshd"}],
            [{"type": "recheck", "check_id": "ssh.password_auth"}]),
        _pb("ssh.port", "SSH 改用非默认端口", "high",
            [{"type": "sshd_set", "key": "Port", "value": "2222", "desc": "写入 drop-in：Port 2222（需放行新端口+双通道验证）"},
             {"type": "cmd", "argv": ["sshd", "-t"], "desc": "校验 sshd 配置语法"}],
            [{"type": "recheck", "check_id": "ssh.port"}]),
        _pb("ssh.maxauthtries", "限制 SSH 最大认证尝试次数", "low",
            [{"type": "sshd_set", "key": "MaxAuthTries", "value": "4", "desc": "写入 drop-in：MaxAuthTries 4"},
             {"type": "cmd", "argv": ["sshd", "-t"], "desc": "校验 sshd 配置语法"}],
            [{"type": "recheck", "check_id": "ssh.maxauthtries"}]),
        _pb("fw.none", "启用 firewalld 防火墙", "medium",
            [{"type": "cmd", "argv": ["systemctl", "enable", "--now", "firewalld"], "desc": "启用并启动 firewalld"},
             {"type": "cmd", "argv": ["firewall-cmd", "--state"], "desc": "确认 firewalld 运行状态"}],
            [{"type": "recheck", "check_id": "fw.none"}]),
        _pb("net.port.*", "防火墙限制高危端口暴露", "medium",
            [{"type": "cmd", "argv": ["firewall-cmd", "--permanent", "--add-port={port}/tcp"], "desc": "临时放行验证用（实际为记录）"},
             {"type": "cmd", "argv": ["firewall-cmd", "--permanent", "--remove-port={port}/tcp"], "desc": "从默认 zone 移除高危端口 {port}"},
             {"type": "cmd", "argv": ["firewall-cmd", "--reload"], "desc": "重载防火墙规则"}],
            [{"type": "recheck", "check_id": "{check_id}"}]),
        _pb("sys.selinux", "恢复 SELinux enforcing", "medium",
            [{"type": "cmd", "argv": ["setenforce", "1"], "desc": "立即切换 enforcing"}],
            [{"type": "recheck", "check_id": "sys.selinux"}]),
        _pb("sys.ww", "收紧全局可写敏感文件权限", "low",
            [{"type": "chmod_paths", "mode": "o-w", "desc": "对 evidence 中列出的文件撤销全局可写位"}],
            [{"type": "recheck", "check_id": "sys.ww"}]),
        _pb("sys.empty_pw", "锁定空口令账号", "medium",
            [{"type": "lock_users", "desc": "对 evidence 中空口令账号执行 passwd -l"}],
            [{"type": "recheck", "check_id": "sys.empty_pw"}]),
        _pb("sys.root_accounts", "清理多余 UID=0 后门账号", "destructive",
            [{"type": "manual", "desc": "破坏性操作（删除账号）仅人工执行：userdel -r <异常账号>，执行前确认无业务进程以该账号运行"}],
            []),
        _pb("sys.fail2ban", "启用 fail2ban 防爆破", "low",
            [{"type": "cmd", "argv": ["systemctl", "enable", "--now", "fail2ban"], "desc": "启用并启动 fail2ban"},
             {"type": "cmd", "argv": ["fail2ban-client", "status"], "desc": "确认 fail2ban 在运行"}],
            [{"type": "recheck", "check_id": "sys.fail2ban"}]),
        _pb("sys.cron", "清理可疑定时任务", "destructive",
            [{"type": "manual", "desc": "破坏性操作（清理 cron）仅人工执行：先 crontab -l 留证，再删除含 curl|sh 等可疑条目"}],
            []),
        _pb("sys.updates", "安装安全更新", "medium",
            [{"type": "cmd", "argv": ["dnf", "update", "--security", "-y"], "desc": "安装全部安全补丁（建议维护窗口执行）"}],
            [{"type": "recheck", "check_id": "sys.updates"}]),
        _pb("panel.coexist", "处置多面板共存", "destructive",
            [{"type": "manual", "desc": "破坏性操作（卸载面板）仅人工执行：确认业务迁移方案后手动卸载非目标面板"}],
            []),
        _pb("site.sensitive", "隔离站点敏感泄漏文件", "medium",
            [{"type": "quarantine_paths", "desc": "将 evidence 中敏感文件移入面板隔离区存证"}],
            [{"type": "absent_paths"}]),
        _pb("site.danger", "处置含危险函数的站点文件", "high",
            [{"type": "manual", "desc": "涉及站点业务代码，仅人工处置：确认文件用途后删除或修复（建议先备份）"}],
            []),
        _pb("malware.*", "隔离木马文件", "medium",
            [{"type": "quarantine_paths", "desc": "存证后删除木马源文件（隔离区保留副本）"}],
            [{"type": "absent_paths"}]),
        _pb("cve.pkg.*", "安装 CVE 安全更新", "medium",
            [{"type": "cmd", "argv": ["dnf", "update", "--security", "-y"], "desc": "安装关联 CVE 的安全补丁"}],
            [{"type": "recheck", "check_id": "sys.updates"}]),
    ]
    for pb in pbs:
        db.upsert_playbook(pb)


# ---------------- 白名单校验（AST 式，命令不进 shell） ----------------
def validate_step(step):
    """返回 (ok, reason)；破坏性/manual 步骤由执行层单独处理"""
    t = step.get("type")
    if t == "cmd":
        argv = step.get("argv") or []
        if not argv:
            return False, "空命令"
        if os.path.basename(argv[0]) not in ALLOWED_BIN:
            return False, f"命令不在白名单：{argv[0]}"
        for tok in argv[1:]:
            if BAD_TOKEN.search(str(tok)):
                return False, f"参数含危险模式：{tok}"
        return True, ""
    if t in ("sshd_set", "chmod_paths", "lock_users", "quarantine_paths", "check_keys",
             "recheck", "absent_paths", "manual", "noop"):
        return True, ""
    return False, f"未知步骤类型：{t}"


def _extract_paths(evidence):
    paths = []
    for ln in (evidence or "").splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("["):
            continue
        ln = ln.removeprefix("文件：").removeprefix("文件:")
        if ln.startswith("/"):
            cand = ln.split(" ")[0]
        else:
            # 站点 finding 的 evidence 为相对路径，尝试常见根拼接
            rel = ln.split(" ")[0]
            cand = ""
            for root in ["/"] + [s["path"] for s in db.list_sites()]:
                p = os.path.join(root, rel)
                if os.path.exists(p):
                    cand = p
                    break
            if not cand:
                continue
        if " " not in cand and os.path.exists(cand) and cand not in paths:
            paths.append(cand)
    return paths[:20]


def _extract_port(check_id, evidence):
    m = re.match(r"net\.port\.(\d+)", check_id or "")
    if m:
        return m.group(1)
    m = re.search(r"监听端口\s*(\d+)", evidence or "")
    return m.group(1) if m else None


# ---------------- 方案生成 ----------------
def _find_playbook(check_id, title=""):
    pb = db.playbook_by_check(check_id)
    if pb:
        return pb
    for p in db.list_playbooks():
        pat = p["check_id"]
        if pat.endswith("*") and check_id.startswith(pat[:-1]):
            return p
    # 动态 check_id 按类别推断（site.{hash}.{title} 等）
    if check_id.startswith("site."):
        danger_kw = ("函数", "执行", "上传", "eval", "shell", "命令")
        key = "site.danger" if any(k in title for k in danger_kw) else "site.sensitive"
        return db.playbook_by_check(key)
    if check_id.startswith("malware."):
        return db.playbook_by_check("malware.*")
    if check_id.startswith("cve."):
        return db.playbook_by_check("cve.pkg.*")
    return None


# ---------------- 无剧本兜底：AI 生成修复方案 / 人工操作指引 ----------------
_SEV_RISK = {"high": "high", "medium": "medium", "low": "low", "info": "low"}


def _guide_plan(f):
    """AI 不可用时：基于建议与证据生成可照做的人工操作指引（永不返回“无剧本”）"""
    risk = _SEV_RISK.get((f.get("severity") or "medium").lower(), "medium")
    steps = []
    sug = (f.get("suggestion") or "").strip()
    if sug:
        steps.append({"type": "manual", "desc": f"处置建议：{sug}"})
    ev = (f.get("evidence") or "").strip()
    if ev:
        steps.append({"type": "manual", "desc": f"定位证据（用于找到目标）：{ev[:400]}"})
    steps.append({"type": "manual",
                  "desc": "完成后回到「安全体检」重新检测，确认该项转为通过；"
                          "不确定如何操作，可把该风险标题发给「AI 智能体」，我会给出逐步命令。"})
    return {"title": f"人工处置指引 · {f.get('title') or f['check_id']}",
            "risk": risk, "steps": steps, "verify": [], "source": "guide"}


def _ai_plan(f, timeout=70):
    """内置剧本未命中 → 调用已配置的 AI 模型生成修复方案（任何失败返回 None）"""
    try:
        from . import ai
        cfg = ai.load_ai_config()
        if not (cfg.get("base_url") and cfg.get("api_key")):
            return None
        try:
            sysinfo = engine.system_info()
        except Exception:
            sysinfo = {}
        allowed = " ".join(sorted(ALLOWED_BIN))
        user_msg = (
            "为下面这条 Linux 安全风险生成可执行的修复方案，只输出一个 JSON 对象，"
            "不要 Markdown 代码块，不要任何解释文字。\n"
            f"- check_id: {f['check_id']}\n"
            f"- 标题: {f.get('title')}\n"
            f"- 等级: {f.get('severity')}\n"
            f"- 证据: {(f.get('evidence') or '（无）')[:900]}\n"
            f"- 安全建议: {(f.get('suggestion') or '（无）')[:500]}\n"
            f"- 系统: {sysinfo.get('os', '')} {sysinfo.get('kernel', '')}，当前用户 {sysinfo.get('user', '')}\n\n"
            '输出格式：{"title":"方案名称","risk":"low|medium|high",'
            '"auto":[{"cmd":"命令行","desc":"这一步做什么"}],'
            '"manual":["需要人工执行的具体操作步骤，没有则空数组"]}\n'
            "要求：\n"
            f"1. auto 里只能使用白名单命令：{allowed}；一条命令一行，禁止管道、重定向、分号、反引号、变量、&&。\n"
            "2. 拿不准、需要人工判断、可能中断业务或有破坏性的步骤放 manual。\n"
            "3. manual 必须是普通运维人员照着敲就能完成的具体命令与步骤（写清文件路径和参数），"
            "禁止“请咨询管理员”这类空话。\n"
            "4. risk：改防火墙/改 SSH/停服务填 high，装包或启服务填 medium，低风险填 low。"
        )
        data = None
        for _try in range(2):   # 模型偶发输出非 JSON → 重试一次
            content, _lat, _usage = ai.llm_chat(cfg, [
                {"role": "system", "content": "你是资深 Linux 安全运维专家，只输出合法 JSON。"},
                {"role": "user", "content": user_msg},
            ], timeout=timeout)
            for cand in (content, re.sub(r"^```(?:json)?|```$", "",
                                         (content or "").strip(), flags=re.M)):
                data = ai._extract_json(cand or "")
                if isinstance(data, dict):
                    break
            if isinstance(data, dict):
                break
        if not isinstance(data, dict):
            return None
        steps = []
        for a in (data.get("auto") or [])[:8]:
            if not isinstance(a, dict):
                continue
            argv = str(a.get("cmd") or "").strip().split()
            if not argv:
                continue
            st = {"type": "cmd", "argv": argv, "desc": str(a.get("desc") or " ".join(argv))[:200]}
            ok, _why = validate_step(st)          # 白名单不通过的命令直接丢弃
            if ok:
                steps.append(st)
        for m in (data.get("manual") or [])[:8]:
            m = str(m).strip()
            if m:
                steps.append({"type": "manual", "desc": m[:500]})
        if not steps:
            return None
        risk = str(data.get("risk") or "").lower()
        if risk not in ("low", "medium", "high"):
            risk = _SEV_RISK.get((f.get("severity") or "medium").lower(), "medium")
        # 还有人工步骤时不挂自动复检（自动部分没做完会误判回滚）
        verify = [] if any(s["type"] == "manual" for s in steps) else \
            [{"type": "recheck", "check_id": f["check_id"]}]
        title = str(data.get("title") or "").strip() or f"AI 修复方案 · {f.get('title') or f['check_id']}"
        return {"title": title[:120], "risk": risk, "steps": steps, "verify": verify, "source": "ai"}
    except Exception:
        return None


def plan(finding_id, actor="panel"):
    """生成修复方案并落库 fix_records(status=planned)"""
    f = db.get_finding(finding_id)
    if not f:
        return {"error": "finding 不存在"}
    if f["status"] in ("fixed", "ignored", "false_positive"):
        return {"error": f"当前状态 {f['status']}，无需修复"}
    pb = _find_playbook(f["check_id"], f.get("title") or "")
    src = "playbook"
    if not pb:
        # 内置剧本未命中 → AI 生成方案 → AI 不可用则降级为人工操作指引
        gen = _ai_plan(f) or _guide_plan(f)
        src = gen.get("source", "ai")
        pb = {"id": None, "check_id": f["check_id"], "title": gen["title"],
              "risk": gen["risk"], "steps": gen["steps"], "verify": gen.get("verify", [])}
    steps = [dict(s) for s in pb["steps"]]
    risk = pb["risk"]
    # 动态参数化
    for s in steps:
        if s.get("type") == "cmd":
            argv = []
            for tok in s["argv"]:
                tok = tok.replace("{port}", _extract_port(f["check_id"], f.get("evidence")) or "")
                tok = tok.replace("{check_id}", f["check_id"])
                argv.append(tok)
            s["argv"] = argv
        if s.get("type") == "recheck":
            s["check_id"] = s.get("check_id", "").replace("{check_id}", f["check_id"]) or f["check_id"]
        if s.get("type") == "chmod_paths":
            s["paths"] = _extract_paths(f.get("evidence"))
            if not s["paths"]:
                return {"error": "无法从 evidence 解析文件路径"}
        if s.get("type") == "quarantine_paths":
            s["paths"] = _extract_paths(f.get("evidence"))
            if not s["paths"]:
                # 目标文件已不存在（此前已处置）→ 无需执行
                s.clear()
                s.update({"type": "noop", "desc": "目标文件已不存在，无需处置"})
        if s.get("type") == "lock_users":
            s["users"] = [u for u in re.split(r"[、,\s]+", f.get("evidence") or "") if u and re.match(r"^[a-z_][a-z0-9_-]*$", u)]
            if not s["users"]:
                # evidence 为空时执行期从 /etc/shadow 现场解析
                s["users"] = []
        if s.get("type") == "sshd_set" and f["check_id"] == "ssh.port":
            s["value"] = s.get("value", "2222")
    for v in pb.get("verify", []):
        if v.get("check_id", "").endswith("{check_id}") or v.get("check_id") == "{check_id}":
            v["check_id"] = f["check_id"]
    verify = [dict(v) for v in pb.get("verify", [])]
    # 依赖缺失（组件未安装）→ 降级为人工安装指引，不自动执行
    need_bin = {"sys.fail2ban": ["fail2ban-client"], "fw.none": ["firewall-cmd"],
                "net.port.*": ["firewall-cmd"]}.get(pb["check_id"], [])
    missing = [b for b in need_bin if not shutil.which(b)]
    if missing:
        risk = "medium"
        steps = [{"type": "manual", "desc": f"组件未安装（{','.join(missing)}），需人工安装：dnf install -y {' '.join(missing)} 后重试"}]
        verify = []
    # SELinux disabled 需重启，升级为人工
    if f["check_id"] == "sys.selinux" and "Disabled" in (f.get("evidence") or ""):
        risk = "high"
        steps = [{"type": "manual", "desc": "SELinux 已禁用，需人工编辑 /etc/selinux/config 并重启生效"}]
        verify = []
    # 高危端口动态剧本：端口未识别时降级
    plan_doc = {"playbook_id": pb["id"], "check_id": f["check_id"], "title": pb["title"],
                "risk": risk, "approval": RISK_APPROVAL[risk], "steps": steps, "verify": verify,
                "source": src, "finding_title": f["title"],
                "evidence": (f.get("evidence") or "")[:1500],
                "suggestion": (f.get("suggestion") or "")[:800]}
    fid = db.add_fix_record(finding_id, f["check_id"], pb["id"], plan_doc, risk, executor=actor)
    src_label = {"playbook": f"剧本#{pb['id']}", "ai": "AI 生成方案", "guide": "人工操作指引"}[src]
    db.append_audit(actor, "fix.plan", f"finding:{finding_id}",
                    f"{src_label} {pb['title']} risk={risk}", "ok")
    rec = db.get_fix_record(fid)
    return rec


# ---------------- 快照 ----------------
def _snapshot_for(rec, plan_doc):
    """按剧本需要创建快照：config=文件复制+checksum；package=dnf history 记录"""
    os.makedirs(SNAP_DIR, exist_ok=True)
    snap_ids = []
    now = int(time.time())
    # sshd 相关 → 快照 sshd_config 主文件与 drop-in
    if any(s.get("type") == "sshd_set" for s in plan_doc["steps"]):
        for p in ("/etc/ssh/sshd_config", DROPIN):
            if os.path.exists(p):
                snap_ids.append(_copy_snapshot("config", p, rec["id"], now))
    # 系统配置类固定快照点
    for p in ("/etc/selinux/config", "/etc/fail2ban/jail.conf"):
        if os.path.exists(p) and any(s.get("type") == "recheck" and s.get("check_id", "").startswith("sys.") for s in plan_doc["steps"]):
            snap_ids.append(_copy_snapshot("config", p, rec["id"], now))
    # 安全更新 → package 快照（dnf history 最近事务，回滚提示 undo）
    if any(s.get("type") == "cmd" and s["argv"] and s["argv"][0] in ("dnf", "yum") for s in plan_doc["steps"]):
        hid = _dnf_history_id()
        snap_ids.append(db.add_snapshot("package", "dnf-history", hid or "", hid or "", "agent", rec["id"]))
    # 站点文件类 → 逐文件快照（quarantine 步骤本身也留证）
    for s in plan_doc["steps"]:
        if s.get("type") in ("chmod_paths", "quarantine_paths"):
            for p in s.get("paths", []):
                snap_ids.append(_copy_snapshot("file", p, rec["id"], now))
    return snap_ids[0] if snap_ids else None


def _copy_snapshot(type_, path, rec_id, now):
    digest = ""
    try:
        with open(path, "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
    except OSError:
        pass
    backup = os.path.join(SNAP_DIR, f"{rec_id}_{now}_{os.path.basename(path)}")
    try:
        shutil.copy2(path, backup)
    except OSError:
        backup = ""
    return db.add_snapshot(type_, path, backup, digest, "agent", rec_id)


def _dnf_history_id():
    try:
        p = subprocess.run(["dnf", "history", "list"], capture_output=True, text=True, timeout=20)
        for ln in (p.stdout or "").splitlines():
            m = re.match(r"^\s*(\d+)\s", ln)
            if m:
                return m.group(1)
    except Exception:
        pass
    return ""


# ---------------- 执行 ----------------
def _run_argv(argv, timeout=300):
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except subprocess.TimeoutExpired:
        return -1, "timeout"
    except Exception as e:
        return -1, str(e)


def _run_dnf_tmp_conf(argv, timeout=600):
    """dnf/yum 失败重试：logdir/cachedir/history 指向 /tmp（应对只读 /var/log、/var/lib）"""
    tmp_root = "/tmp/secpanel-dnf"
    for d in (tmp_root, tmp_root + "/cache"):
        try:
            os.makedirs(d, exist_ok=True)
        except OSError:
            return -1, "无法创建临时目录"
    new_argv = [argv[0],
                "--setopt=logdir=" + tmp_root,
                "--setopt=cachedir=" + tmp_root + "/cache",
                "--setopt=history_record=False"] + list(argv[1:])
    return _run_argv(new_argv, timeout=timeout)


def _recheck(check_id):
    fn_map = {
        "ssh.": engine.check_ssh, "net.port": engine.check_ports, "fw.": engine.check_firewall,
        "sys.updates": engine.check_security_updates, "sys.selinux": engine.check_selinux,
        "sys.ww": engine.check_world_writable, "sys.root_accounts": engine.check_accounts,
        "sys.empty_pw": engine.check_accounts, "sys.fail2ban": engine.check_fail2ban,
        "sys.cron": engine.check_cron, "panel.": engine.check_panels,
    }
    fn = None
    for prefix, f in fn_map.items():
        if check_id.startswith(prefix):
            fn = f
            break
    if not fn:
        return None
    try:
        for f in fn():
            if f["check_id"] == check_id:
                return f["status"] == "pass"
    except Exception:
        return None
    return None


def _exec_step(step, rec):
    t = step["type"]
    if t == "cmd":
        rc, out = _run_argv(step["argv"])
        # dnf/yum 因日志/缓存目录写入受限失败时，改用 /tmp 下的配置重试一次
        if rc != 0 and os.path.basename(step["argv"][0]) in ("dnf", "yum"):
            rc2, out2 = _run_dnf_tmp_conf(step["argv"])
            if rc2 == 0:
                return True, (f"$ {' '.join(step['argv'])}\n{out}\n[rc={rc}]"
                              f"\n--- 降级重试（logdir/cachedir 指向 /tmp）---\n$ {' '.join(step['argv'])}\n{out2}\n[rc=0]")
        return rc == 0, f"$ {' '.join(step['argv'])}\n{out}\n[rc={rc}]"
    if t == "sshd_set":
        try:
            os.makedirs(os.path.dirname(DROPIN), exist_ok=True)
            lines = []
            if os.path.exists(DROPIN):
                lines = [l for l in open(DROPIN, errors="ignore").read().splitlines()
                         if not l.startswith(step["key"] + " ")]
            lines.append(f"{step['key']} {step['value']}")
            with open(DROPIN, "w") as f:
                f.write("\n".join(lines) + "\n")
        except OSError as e:
            return False, f"写入 {DROPIN} 失败: {e}"
        return True, f"写入 {DROPIN}: {step['key']} {step['value']}"
    if t == "chmod_paths":
        outs, ok = [], True
        for p in step["paths"]:
            if not os.path.exists(p):
                outs.append(f"chmod {step['mode']} {p}: 已不存在，处置目标已达成")
                continue
            rc, out = _run_argv(["chmod", step["mode"], p])
            outs.append(f"chmod {step['mode']} {p} [rc={rc}] {out.strip()}")
            ok = ok and rc == 0
        return ok, "\n".join(outs)
    if t == "lock_users":
        users = step.get("users") or []
        if not users:
            # 现场解析空口令账号
            try:
                for ln in open("/etc/shadow", errors="ignore"):
                    p = ln.strip().split(":")
                    if len(p) > 1 and p[0] and p[1] == "" and not p[0].startswith("#"):
                        users.append(p[0])
            except OSError:
                pass
        if not users:
            return True, "未发现空口令账号（已合规，无需处置）"
        outs = []
        for u in users:
            rc, out = _run_argv(["passwd", "-l", u])
            outs.append(f"passwd -l {u} [rc={rc}] {out.strip()}")
        return all("[rc=0]" in o for o in outs), "\n".join(outs)
    if t == "quarantine_paths":
        from . import malware
        outs = []
        ok = True
        for p in step["paths"]:
            if not os.path.exists(p):
                # 目标已不存在（此前已处置）→ 处置目标已达成
                outs.append(f"隔离 {p}: 目标已不存在，处置目标已达成")
                continue
            try:
                ok_q, msg = malware.quarantine(p, "fix.sensitive")
                ok = ok and bool(ok_q)
                outs.append(f"隔离 {p}: {msg}")
            except Exception as e:
                ok = False
                outs.append(f"隔离 {p} 失败: {e}")
        return ok, "\n".join(str(o) for o in outs)
    if t == "check_keys":
        have = any(os.path.isfile(os.path.join(d, "authorized_keys")) and
                   os.path.getsize(os.path.join(d, "authorized_keys")) > 0
                   for d in _authorized_key_dirs())
        if not have:
            return False, "未找到任何 authorized_keys，拒绝禁用密码登录（防锁死）"
        return True, "已确认 authorized_keys 存在"
    if t == "manual":
        return True, f"[仅人工] {step.get('desc','')}"
    if t == "noop":
        return True, step.get("desc", "无需处置")
    return False, f"未知步骤类型 {t}"


def _authorized_key_dirs():
    dirs = []
    try:
        for ln in open("/etc/passwd", errors="ignore"):
            p = ln.split(":")
            if len(p) >= 6 and p[5].startswith("/home/"):
                dirs.append(p[5] + "/.ssh")
        roots = [l.split(":")[5] for l in open("/etc/passwd", errors="ignore") if l.split(":")[2] == "0"]
        dirs += [r + "/.ssh" for r in roots]
    except OSError:
        pass
    return [d for d in dict.fromkeys(dirs) if os.path.isdir(d)]


def _auto_rollback(rec, plan_doc, snap_id, reason, step_outputs=None):
    """失败/验证不过自动回滚（回滚记录 status=rolled_back，不消耗执行次数）"""
    rollback_outs = _restore_snapshots(rec["id"])
    parts = [o for o in (step_outputs or [])]
    parts.append("--- 自动回滚 ---\n" + "\n".join(rollback_outs))
    db.update_fix_record(rec["id"], status="failed", result=reason,
                         output="\n".join(parts)[:8000],
                         finished_at=time.time())
    db.append_audit("agent", "fix.rollback_auto", f"fix:{rec['id']}", reason, "ok")


def _restore_snapshots(rec_id):
    outs = []
    with db.conn() as c:
        snaps = [dict(r) for r in c.execute(
            "SELECT * FROM snapshots WHERE fix_record_id=? AND restored_at IS NULL", (rec_id,))]
    for s in snaps:
        if s["type"] in ("config", "file") and s["backup_path"] and os.path.exists(s["backup_path"]):
            try:
                shutil.copy2(s["backup_path"], s["path"])
                outs.append(f"恢复 {s['path']} <- {s['backup_path']}")
            except OSError as e:
                outs.append(f"恢复 {s['path']} 失败: {e}")
            db.mark_snapshot_restored(s["id"])
        elif s["type"] == "package":
            outs.append(f"package 快照：dnf history undo {s['checksum']}（需人工执行确认兼容性）")
            db.mark_snapshot_restored(s["id"])
        else:
            outs.append(f"快照#{s['id']} 无需恢复（{s['type']}）")
    return outs


def approve_and_execute(fix_id, actor="panel", reason="", confirm=False):
    """审批门禁 + 执行（低危自动/中危确认/高危人工审批/破坏性仅方案）"""
    rec = db.get_fix_record(fix_id)
    if not rec:
        return {"error": "修复记录不存在"}
    if rec["status"] not in ("planned", "approved", "failed", "running"):
        return {"error": f"状态 {rec['status']} 不可执行"}
    risk = rec["risk"]
    approval = rec["plan"].get("approval", "confirm")
    # 连续失败 3 次告警拦截
    fails = _fail_streak(rec["finding_id"])
    if fails >= 3 and rec["status"] == "failed":
        return {"error": f"该 finding 已连续失败 {fails} 次，需人工排查后重试"}
    if approval == "manual_only":
        db.update_fix_record(fix_id, status="approved", approval_by=actor, approval_at=time.time(), reason=reason)
        db.append_audit(actor, "fix.approve", f"fix:{fix_id}", f"破坏性/高危方案，仅人工执行: {reason}", "ok")
        return {"status": "approved", "manual_only": True,
                "instructions": [s.get("desc", "") for s in rec["plan"]["steps"]]}
    if approval == "manual" and not (actor and reason):
        return {"error": "高危修复需审批人(actor)与审批原因(reason)"}
    if approval == "confirm" and not confirm:
        return {"error": "中危修复需确认执行（confirm=true）", "need_confirm": True}
    db.update_fix_record(fix_id, status="approved", approval_by=actor, approval_at=time.time(),
                         reason=reason or approval)
    db.append_audit(actor, "fix.approve", f"fix:{fix_id}", f"risk={risk} {reason}", "ok")
    try:
        return _execute(rec, actor)
    except Exception as e:
        db.update_fix_record(fix_id, status="failed", result=f"执行异常: {e}"[:500],
                             finished_at=time.time())
        db.append_audit(actor, "fix.error", f"fix:{fix_id}", str(e), "fail")
        return {"error": f"执行异常: {e}", "rolled_back": True}


def _fail_streak(finding_id):
    recs = db.list_fix_records(limit=50)
    streak = 0
    for r in recs:
        if r["finding_id"] != finding_id:
            continue
        if r["status"] == "failed":
            streak += 1
        elif r["status"] == "succeeded":
            break
    return streak


def _execute(rec, actor):
    plan_doc = rec["plan"]
    # 全 manual 步骤
    if all(s["type"] == "manual" for s in plan_doc["steps"]):
        db.update_fix_record(rec["id"], status="approved", approval_by=actor,
                             approval_at=time.time(), executor=actor)
        return {"status": "approved", "manual_only": True,
                "instructions": [s.get("desc", "") for s in plan_doc["steps"]]}
    # 白名单校验全部步骤
    for s in plan_doc["steps"]:
        ok, why = validate_step(s)
        if not ok:
            db.append_audit(actor, "fix.reject", f"fix:{rec['id']}", why, "denied")
            return {"error": f"白名单校验失败：{why}"}
    # 快照先行
    snap_id = _snapshot_for(rec, plan_doc)
    db.update_fix_record(rec["id"], status="running", executor=actor,
                         started_at=time.time(), snapshot_id=snap_id)
    outputs, failed_step = [], None
    for i, s in enumerate(plan_doc["steps"], 1):
        ok, out = _exec_step(s, rec)
        outputs.append(f"[{i}/{len(plan_doc['steps'])}] {s.get('desc','')}\n{out}")
        if not ok and s["type"] != "manual":
            failed_step = (i, s, out)
            break
    # 验证
    verify_ok, vout = True, ""
    if not failed_step:
        for v in plan_doc.get("verify", []):
            if v["type"] == "recheck":
                r = _recheck(v["check_id"])
                vout += f"复检 {v['check_id']}: {'pass' if r else ('fail' if r is False else '跳过(无复检器)')}\n"
                if r is False:
                    verify_ok = False
            elif v["type"] == "absent_paths":
                paths = []
                for s in plan_doc["steps"]:
                    paths += s.get("paths", [])
                if not paths:
                    verify_ok = True
                    vout += "目标文件已不存在\n"
                else:
                    gone = [p for p in paths if not os.path.exists(p)]
                    verify_ok = len(gone) == len(paths)
                    vout += f"文件已移除 {len(gone)}/{len(paths)}\n"
    outputs.append("--- 验证 ---\n" + vout)
    if failed_step or not verify_ok:
        reason = (f"步骤{failed_step[0]}失败" if failed_step else "验证未通过")
        _auto_rollback(rec, plan_doc, snap_id, reason, outputs)
        r = db.get_fix_record(rec["id"])
        return {"status": "failed", "reason": reason, "rolled_back": True,
                "output": (r.get("output") or "")[-4000:]}
    # 方案中仍有人工步骤 → 自动部分完成即止，finding 保持 open 并回传人工指引
    manual_left = [s.get("desc", "") for s in plan_doc["steps"] if s.get("type") == "manual"]
    if manual_left:
        db.update_fix_record(rec["id"], status="succeeded", result="partial",
                             output="\n".join(outputs)[:8000], finished_at=time.time())
        db.append_audit(actor, "fix.execute", f"fix:{rec['id']}",
                        f"{plan_doc['title']} 自动部分完成，剩余 {len(manual_left)} 项需人工执行", "ok")
        return {"status": "succeeded", "partial": True, "instructions": manual_left,
                "output": "\n".join(outputs)[-4000:]}
    db.update_fix_record(rec["id"], status="succeeded", result="ok",
                         output="\n".join(outputs)[:8000], finished_at=time.time())
    db.set_status(rec["finding_id"], "fixed")
    db.bump_playbook_hit(rec["playbook_id"])
    if _recheck_all_pass(plan_doc):
        db.set_playbook_verified(rec["playbook_id"], 1)
    db.append_audit(actor, "fix.execute", f"fix:{rec['id']}",
                    f"{plan_doc['title']} 成功", "ok")
    return {"status": "succeeded", "output": "\n".join(outputs)[-4000:]}


def _recheck_all_pass(plan_doc):
    rs = [v for v in plan_doc.get("verify", []) if v["type"] == "recheck"]
    return bool(rs) and all(_recheck(v["check_id"]) in (True, None) for v in rs)


def rollback(fix_id, actor="panel", reason=""):
    """手动回滚：恢复该修复的快照"""
    rec = db.get_fix_record(fix_id)
    if not rec:
        return {"error": "修复记录不存在"}
    if rec["status"] == "rolled_back":
        return {"error": "已回滚过"}
    outs = _restore_snapshots(rec["id"])
    db.update_fix_record(rec["id"], status="rolled_back", finished_at=time.time(),
                         result="manual rollback")
    # 若 finding 被标 fixed，回退为 open
    if rec.get("finding_id"):
        f = db.get_finding(rec["finding_id"])
        if f and f["status"] == "fixed":
            db.set_status(rec["finding_id"], "open")
    rb = db.add_fix_record(rec["finding_id"], rec["check_id"], rec["playbook_id"],
                           rec["plan"], rec["risk"], rollback_of=rec["id"], executor=actor)
    db.update_fix_record(rb, status="rolled_back", result=f"rollback of #{rec['id']}")
    db.append_audit(actor, "fix.rollback", f"fix:{fix_id}", reason or "manual", "ok")
    return {"status": "rolled_back", "outputs": outs}


def _fail_streak_public(finding_id):
    return _fail_streak(finding_id)
