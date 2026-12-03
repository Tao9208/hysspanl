"""系统安全检测引擎（M1：SSH / 端口 / 防火墙 / 更新 / 基线 / 账号 / 定时任务 / 共存探测）"""
import glob
import os
import re
import shutil
import subprocess

HIGH, MED, LOW = "high", "medium", "low"


def _run(cmd, timeout=15):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout or "", p.stderr or ""
    except subprocess.TimeoutExpired:
        return -1, "", "timeout"
    except Exception as e:
        return -1, "", str(e)


def F(check_id, category, severity, status, title, evidence="", suggestion="", cve_id=None):
    return {"check_id": check_id, "category": category, "severity": severity, "status": status,
            "title": title, "evidence": str(evidence)[:4000], "suggestion": suggestion, "cve_id": cve_id}


# ---------- 系统信息（仪表盘） ----------
def system_info():
    info = {}
    try:
        info["hostname"] = os.uname().nodename
        info["kernel"] = os.uname().release
    except Exception:
        pass
    try:
        for ln in open("/etc/os-release", errors="ignore"):
            if ln.startswith("PRETTY_NAME="):
                info["os"] = ln.split("=", 1)[1].strip().strip('"')
    except Exception:
        pass
    try:
        up = float(open("/proc/uptime").read().split()[0])
        info["uptime_days"] = round(up / 86400, 2)
    except Exception:
        pass
    try:
        info["cpu_count"] = os.cpu_count()
        info["loadavg"] = list(os.getloadavg())
        mem = {}
        for ln in open("/proc/meminfo", errors="ignore"):
            k = ln.split(":")[0]
            if k in ("MemTotal", "MemAvailable"):
                mem[k] = int(ln.split()[1]) // 1024
        info["mem_total_mb"] = mem.get("MemTotal")
        info["mem_available_mb"] = mem.get("MemAvailable")
    except Exception:
        pass
    try:
        st = os.statvfs("/")
        total = st.f_blocks * st.f_frsize
        free = st.f_bavail * st.f_frsize
        info["disk_total_gb"] = round(total / 1024 ** 3, 1)
        info["disk_used_pct"] = round((total - free) / total * 100, 1)
    except Exception:
        pass
    info["is_root"] = os.geteuid() == 0
    return info


# ---------- SSH 加固 ----------
def _sshd_config():
    """按 sshd 语义解析：Include 处展开子文件，第一个出现的值生效"""
    cfg = {}

    def _parse(f):
        try:
            for ln in open(f, errors="ignore"):
                ln = ln.strip()
                if not ln or ln.startswith("#"):
                    continue
                m = re.match(r"^Include\s+(\S+)", ln, re.I)
                if m:
                    for sub in sorted(glob.glob(m.group(1))):
                        _parse(sub)
                    continue
                m = re.match(r"^(\S+)\s+(.+)$", ln)
                if m and m.group(1).lower() not in cfg:
                    cfg[m.group(1).lower()] = m.group(2).split()[0]
        except OSError:
            return

    _parse("/etc/ssh/sshd_config")
    return cfg


def check_ssh():
    out = []
    cfg = _sshd_config()
    if not cfg:
        return [F("ssh.config", "system", LOW, "info", "未找到 sshd 配置（可能未安装 OpenSSH）")]
    rl = cfg.get("permitrootlogin", "yes").lower()  # sshd 默认允许 root 登录
    if rl == "yes":
        out.append(F("ssh.root_login", "system", HIGH, "fail", "SSH 允许 root 直接登录",
                     f"PermitRootLogin {rl}", "设置 PermitRootLogin no（或 prohibit-password），改用普通用户 + sudo"))
    else:
        out.append(F("ssh.root_login", "system", LOW, "pass", f"SSH root 登录已限制（{rl}）"))
    if cfg.get("passwordauthentication", "yes").lower() == "yes":
        out.append(F("ssh.password_auth", "system", MED, "fail", "SSH 允许密码登录（易被爆破）",
                     "PasswordAuthentication yes", "改为 PasswordAuthentication no，全面使用密钥登录"))
    else:
        out.append(F("ssh.password_auth", "system", LOW, "pass", "SSH 已禁用密码登录"))
    port = cfg.get("port", "22")
    if port == "22":
        out.append(F("ssh.port", "system", LOW, "fail", "SSH 使用默认端口 22",
                     "Port 22", "改为非标准端口（仅降低扫描噪音，不替代 fail2ban/密钥）"))
    else:
        out.append(F("ssh.port", "system", LOW, "pass", f"SSH 已使用非默认端口 {port}"))
    try:
        if int(cfg.get("maxauthtries", "6")) > 4:
            out.append(F("ssh.maxauthtries", "system", LOW, "fail", "SSH 最大认证尝试次数过高",
                         f"MaxAuthTries {cfg.get('maxauthtries')}", "设置 MaxAuthTries 4"))
    except ValueError:
        pass
    return out


# ---------- 端口暴露面 ----------
RISKY_PORTS = {
    21: ("FTP", HIGH), 23: ("Telnet 明文", HIGH), 25: ("SMTP", LOW), 69: ("TFTP", HIGH),
    110: ("POP3 明文", MED), 143: ("IMAP 明文", MED), 2375: ("Docker API 未加密", HIGH),
    3306: ("MySQL", MED), 5432: ("PostgreSQL", MED), 6379: ("Redis", HIGH),
    873: ("Rsync", MED), 9200: ("Elasticsearch", HIGH), 11211: ("Memcached", HIGH),
    27017: ("MongoDB", HIGH),
}


def _listen_ports():
    ports = set()
    for f in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = open(f).read().splitlines()[1:]
        except OSError:
            continue
        for ln in lines:
            p = ln.split()
            if len(p) > 3 and p[3] == "0A":
                try:
                    ports.add(int(p[1].split(":")[1], 16))
                except (ValueError, IndexError):
                    pass
    return sorted(ports)


def _port_names():
    names = {}
    rc, out, _ = _run(["ss", "-tulpn"], timeout=5)
    if rc == 0:
        for ln in out.splitlines()[1:]:
            m = re.search(r"users:\(\(\"([^\"]+)\"", ln)
            pm = re.search(r":(\d+)\s", ln)
            if m and pm:
                names[int(pm.group(1))] = m.group(1)
    return names


def check_ports():
    ports = _listen_ports()
    names = _port_names()
    risky = [(p, RISKY_PORTS[p]) for p in ports if p in RISKY_PORTS]
    out = []
    for p, (svc, sev) in risky:
        out.append(F(f"net.port.{p}", "network", sev, "fail", f"高危服务端口暴露：{svc} ({p})",
                     f"监听端口 {p}，进程：{names.get(p, '未知')}",
                     f"确认业务需要后关闭 {svc}，或用防火墙限制来源 IP"))
    if not risky:
        out.append(F("net.port.safe", "network", LOW, "pass", "未发现已知高危服务端口",
                     f"监听端口：{','.join(map(str, ports)) or '无'}"))
    return out


# ---------- 防火墙 ----------
def check_firewall():
    rc, out, _ = _run(["systemctl", "is-active", "firewalld"], timeout=5)
    if rc == 0 and out.strip() == "active":
        return [F("fw.firewalld", "network", LOW, "pass", "firewalld 已启用")]
    rc, out, _ = _run(["nft", "list", "ruleset"], timeout=5)
    if rc == 0 and "hook" in out:
        return [F("fw.nft", "network", LOW, "pass", "nftables 规则集已存在")]
    rc, out, _ = _run(["iptables", "-S"], timeout=5)
    if rc == 0 and len([l for l in out.splitlines() if l.startswith("-A")]) > 1:
        return [F("fw.iptables", "network", LOW, "pass", "iptables 存在规则")]
    return [F("fw.none", "network", MED, "fail", "未检测到启用的防火墙",
             "firewalld/nftables/iptables 均无生效规则",
             "启用 firewalld 并仅放行业务端口（与面板端口）")]


# ---------- 安全更新（漏洞） ----------
def check_security_updates():
    if not shutil.which("dnf") and not shutil.which("yum"):
        return [F("sys.updates", "system", LOW, "info", "非 dnf/yum 系统，跳过安全更新检测")]
    rc, out, err = _run([shutil.which("dnf") or "yum", "-q", "updateinfo", "list", "security"], timeout=30)
    if rc != 0:
        return [F("sys.updates", "system", LOW, "info", "安全更新源不可用（离线或仓库未配置）",
                 (err or out)[:500])]
    cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", out)))
    pkgs = [l.split()[-1] for l in out.splitlines() if re.match(r"^\S+\s+\S+\s+\S+$", l) and "CVE-" not in l and l.strip()]
    if cves:
        ev = "关联 CVE：" + ", ".join(cves[:20]) + (" 等" if len(cves) > 20 else "")
        ev += f"\n待修复包（示例）：{', '.join(pkgs[:10])}"
        return [F("sys.updates", "system", MED, "fail", f"存在 {len(cves)} 个安全更新待安装",
                  ev, "执行 dnf update --security 修复（建议先在维护窗口验证）")]
    return [F("sys.updates", "system", LOW, "pass", "系统安全补丁已是最新")]


# ---------- SELinux ----------
def check_selinux():
    rc, out, _ = _run(["getenforce"], timeout=5)
    if rc != 0:
        return [F("sys.selinux", "system", LOW, "info", "无法获取 SELinux 状态")]
    mode = out.strip()
    if mode.lower() == "disabled":
        return [F("sys.selinux", "system", LOW, "fail", "SELinux 已禁用",
                  "getenforce: Disabled", "逐步启用 SELinux（enforcing→按需布尔值），提升纵深防御")]
    return [F("sys.selinux", "system", LOW, "pass", f"SELinux 状态：{mode}")]


# ---------- 全局可写文件 ----------
def check_world_writable():
    rc, out, _ = _run(["find", "/etc", "-xdev", "-perm", "-0002", "-type", "f"], timeout=20)
    if rc != 0:
        return [F("sys.ww", "system", LOW, "info", "全局可写文件检测未完成", out[:300])]
    files = [l for l in out.splitlines() if l.strip()][:50]
    if files:
        return [F("sys.ww", "system", MED, "fail", f"发现 {len(files)} 个全局可写的敏感配置文件",
                  "\n".join(files), "执行 chmod o-w 或 chown root:root 修复权限")]
    return [F("sys.ww", "system", LOW, "pass", "/etc 下无全局可写文件")]


# ---------- 账号安全 ----------
def check_accounts():
    out = []
    try:
        roots = [l.split(":")[0] for l in open("/etc/passwd", errors="ignore")
                 if int(l.split(":")[2]) == 0 and not l.startswith("#")]
        if len(roots) > 1:
            out.append(F("sys.root_accounts", "account", HIGH, "fail",
                         f"存在 {len(roots)} 个 UID=0 账号（后门高发特征）",
                         "、".join(roots), "删除多余 UID 0 账号，仅保留 root"))
        else:
            out.append(F("sys.root_accounts", "account", LOW, "pass", "仅 root 拥有 UID=0"))
    except Exception as e:
        out.append(F("sys.root_accounts", "account", LOW, "info", "账号检测受限", str(e)))
    try:
        empties = []
        for l in open("/etc/shadow", errors="ignore"):
            p = l.strip().split(":")
            if len(p) > 1 and p[0] and p[1] == "" and not p[0].startswith("#"):
                empties.append(p[0])
        if empties:
            out.append(F("sys.empty_pw", "account", HIGH, "fail", "存在空口令账号",
                         "、".join(empties), "锁定或设置强口令：passwd -l <user>"))
        else:
            out.append(F("sys.empty_pw", "account", LOW, "pass", "无空口令账号"))
    except PermissionError:
        out.append(F("sys.empty_pw", "account", LOW, "info", "无权限读取 /etc/shadow，跳过空口令检测（需 root）"))
    return out


# ---------- fail2ban ----------
def check_fail2ban():
    rc, out, _ = _run(["systemctl", "is-active", "fail2ban"], timeout=5)
    if rc == 0 and out.strip() == "active":
        return [F("sys.fail2ban", "account", LOW, "pass", "fail2ban 已启用")]
    return [F("sys.fail2ban", "account", LOW, "fail", "fail2ban 未运行",
              out.strip() or "not installed",
              "安装并启用 fail2ban 保护 SSH（jail=sshd）")]


# ---------- 可疑定时任务 ----------
SUSPECT_RE = re.compile(r"(curl|wget)[^|;\n]*\|\s*(ba)?sh|base64\s+(-d|--decode)[^|;\n]*\|\s*(ba)?sh|/dev/tcp/", re.I)


def check_cron():
    files = ["/etc/crontab"] + glob.glob("/etc/cron.d/*") + glob.glob("/var/spool/cron/*") + glob.glob("/var/spool/cron/crontabs/*")
    hits = []
    for f in files:
        try:
            for ln in open(f, errors="ignore"):
                if ln.strip() and not ln.lstrip().startswith("#") and SUSPECT_RE.search(ln):
                    hits.append(f"{f}: {ln.strip()[:200]}")
        except OSError:
            continue
    if hits:
        return [F("sys.cron", "persistence", HIGH, "fail", "发现可疑定时任务（疑似后门/挖矿）",
                  "\n".join(hits[:10]), "核实任务来源，删除恶意条目并排查入口")]
    return [F("sys.cron", "persistence", LOW, "pass", "定时任务未发现可疑命令")]


# ---------- 面板共存探测 ----------
def check_panels():
    found = []
    if os.path.exists("/www/server/panel"):
        found.append("宝塔面板(/www/server/panel)")
    if os.path.exists("/opt/1panel"):
        found.append("1Panel(/opt/1panel)")
    if found:
        return [F("panel.coexist", "compat", LOW, "info",
                  "检测到共存面板：" + "、".join(found),
                  "本面板端口/路径/数据库完全独立，站点资产只读发现",
                  "无需处理；修复站点配置时会生成待应用补丁避免覆盖")]
    return [F("panel.coexist", "compat", LOW, "info", "未检测到宝塔/1Panel，独立运行模式")]


ALL_CHECKS = [check_ssh, check_ports, check_firewall, check_security_updates, check_selinux,
              check_world_writable, check_accounts, check_fail2ban, check_cron, check_panels]

SEVERITY_WEIGHT = {HIGH: 15, MED: 8, LOW: 3}


def run_scan():
    findings = []
    errors = []
    for fn in ALL_CHECKS:
        try:
            findings.extend(fn())
        except Exception as e:
            errors.append(f"{fn.__name__}: {e}")
    if errors:
        findings.append(F("sys.scan_error", "system", LOW, "info", "部分检测项执行异常",
                          "\n".join(errors), "以 root 运行可获得完整检测覆盖"))
    score = 100
    for f in findings:
        if f["status"] == "fail":
            score -= SEVERITY_WEIGHT.get(f["severity"], 3)
    score = max(0, score)
    return findings, score
