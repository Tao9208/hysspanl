"""站点安全扫描（M2 5.4/5.6）：资产发现、敏感信息泄漏、危险函数、组件指纹"""
import hashlib
import os
import re
import time

from . import db

HIGH, MED, LOW = "high", "medium", "low"
DEFAULT_DIRS = ["/www/wwwroot", "/opt/1panel/www", "/var/www/html", "/home/www", "/srv/www"]
SCAN_EXTS = {".php", ".phtml", ".php3", ".php4", ".php5", ".php7", ".inc", ".jsp", ".asp", ".aspx", ".py", ".pl", ".cgi", ".js"}
SKIP_DIRS = {"node_modules", ".svn", "vendor", "__pycache__", ".venv", "dist", "build"}  # 不跳过 .git（需检测仓库泄漏）
MAX_FILES_PER_SITE = 4000
MAX_SIZE = 2 * 1024 * 1024  # 单文件 2MB 上限（超大文件只查文件名不查内容）

SENSITIVE_PATTERNS = [
    (r"(^|/)\.env(\.|$)", HIGH, "环境配置文件暴露", "删除或移出 web 根目录，改用不可访问路径存放密钥"),
    (r"(^|/)\.git/(HEAD|config)$", HIGH, "Git 仓库元数据暴露", "禁止 .git 目录被 Web 访问（nginx location 隐藏或删除）"),
    (r"\.(sql|db|sqlite|bak|old|orig|swp|tar\.gz|tgz|zip|rar)$", MED, "备份/数据库文件暴露", "移出站点目录或限制访问，确认无敏感信息"),
    (r"(^|/)(id_rsa|id_dsa|\.htpasswd|\.htaccess\.bak)$", HIGH, "私钥/凭据文件暴露", "立即移除并轮换相关密钥"),
    (r"\.(pem|key)$", MED, "密钥类文件在站点目录", "确认是否为证书私钥，是则移出 web 根目录"),
    (r"(^|/)phpinfo\.php$", MED, "phpinfo 信息泄露", "删除，攻击者可获取路径/版本/模块信息"),
    (r"(^|/)\.DS_Store$", LOW, "macOS 目录信息泄露", "删除并禁止该文件类型访问"),
    (r"(^|/)\.user\.ini$", MED, "user.ini 自动包含配置", "检查 auto_prepend_file/auto_append_file 是否被植入后门"),
]

DANGER_PATTERNS = [
    (r"eval\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)\s*\[", HIGH, "eval 接收超全局输入（一句话木马）", "删除该代码并排查上传入口"),
    (r"(system|exec|passthru|shell_exec|popen|proc_open)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)\s*\[", HIGH, "命令执行函数接收外部输入", "删除后门代码，排查文件上传点"),
    (r"assert\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)\s*\[", HIGH, "assert 后门", "删除该代码"),
    (r"eval\s*\(\s*base64_decode\s*\(", HIGH, "eval+base64 混淆执行", "确认来源，多为 webshell，建议删除"),
    (r"preg_replace\s*\([^\)]*['\"][^'\"]*e[^'\"]*['\"]\s*,", HIGH, "preg_replace /e 执行", "改用 preg_replace_callback 或删除"),
    (r"move_uploaded_file\s*\(\s*\$_(FILES|POST|GET)", MED, "任意文件上传落盘", "校验扩展名与内容，限制上传目录执行权限"),
    (r"unserialize\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)", MED, "反序列化外部输入", "禁止对不可信输入反序列化"),
    (r"\bcreate_function\s*\(", MED, "动态函数创建", "静态化代码，动态执行易被利用"),
    (r"child_process\s*\.\s*(exec|spawn)\s*\(\s*[^;]{0,80}\$\{", MED, "Node 命令拼接执行", "使用参数化调用，避免模板字符串拼命令"),
    (r"os\.(system|popen)\s*\(\s*[^)]*(request|form|args|input)", MED, "Python 请求数据进入命令执行", "白名单校验参数"),
]

HIDDEN_EXT_RE = re.compile(r"\.(php|phtml|jsp|asp)\.(jpg|png|gif|jpeg|txt|bak)$", re.I)
HIDDEN_NAME_RE = re.compile(r"/\.[A-Za-z0-9_\-]{1,30}\.(php|phtml|jsp|asp)$", re.I)


def _hash(s):
    return hashlib.sha1(s.encode()).hexdigest()[:8]


def discover_dirs():
    """默认目录 + 用户登记站点"""
    dirs = []
    for d in DEFAULT_DIRS:
        if os.path.isdir(d) and os.access(d, os.R_OK):
            for sub in sorted(os.listdir(d))[:50]:
                p = os.path.join(d, sub)
                if os.path.isdir(p):
                    dirs.append(p)
    for s in db.list_sites():
        if os.path.isdir(s["path"]) and s["path"] not in dirs:
            dirs.append(s["path"])
    return dirs


def _walk_files(root):
    n = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and (not d.startswith(".") or d == ".git")]  # .git 需纳入泄漏检测
        for fn in filenames:
            if n >= MAX_FILES_PER_SITE:
                return
            n += 1
            fp = os.path.join(dirpath, fn)
            try:
                st = os.stat(fp)
            except OSError:
                continue
            if st.st_size > MAX_SIZE:
                continue
            ext = os.path.splitext(fn)[1].lower()
            yield fp, fn, ext, st


def _read(fp):
    try:
        with open(fp, "rb") as f:
            return f.read().decode("utf-8", "ignore")
    except OSError:
        return ""


def _fp(rel, severity, status, title, evidence="", suggestion=""):
    return {"check_id": f"site.{_hash(rel)}.{title[:20]}", "category": "site",
            "severity": severity, "status": status, "title": title,
            "evidence": f"{rel}\n{evidence}" if evidence else rel,
            "suggestion": suggestion, "cve_id": None}


def fingerprint(root):
    """组件指纹：WordPress / phpinfo / 常见框架"""
    out = []
    wp = os.path.join(root, "wp-includes", "version.php")
    if os.path.isfile(wp):
        m = re.search(r"\$wp_version\s*=\s*['\"]([^'\"]+)", _read(wp))
        ver = m.group(1) if m else "未知"
        out.append(_fp(wp, LOW, "info", f"WordPress 指纹（版本 {ver}）",
                       suggestion="核对该版本是否有已知 CVE，及时升级"))
    for cand in ("composer.json", "package.json"):
        p = os.path.join(root, cand)
        if os.path.isfile(p):
            out.append(_fp(p, LOW, "info", f"依赖清单 {cand} 存在",
                           suggestion="可接入依赖漏洞扫描（OSV）比对组件版本"))
    return out


def scan_site(root):
    findings = []
    findings += fingerprint(root)
    counts = {"files": 0, "php": 0}
    for fp, fn, ext, st in _walk_files(root):
        counts["files"] += 1
        rel = os.path.relpath(fp, root)
        # 1) 敏感文件名匹配
        for pat, sev, title, sug in SENSITIVE_PATTERNS:
            if re.search(pat, rel, re.I):
                findings.append(_fp(rel, sev, "fail", title, f"文件：{fp}", sug))
        # 2) 隐藏/双扩展名木马载体
        if HIDDEN_EXT_RE.search(fn) or HIDDEN_NAME_RE.search("/" + fn):
            findings.append(_fp(rel, MED, "fail", "隐藏/双扩展名可执行脚本",
                                f"文件：{fp}", "确认用途，木马常用双扩展绕过上传检查"))
        # 3) 危险函数（仅脚本类，且跳过明显的库/框架目录）
        if ext in SCAN_EXTS:
            counts["php"] += 1
            if any(s in fp for s in ("/vendor/", "/wp-includes/", "/wp-admin/", "/node_modules/")):
                continue
            text = _read(fp)
            if not text:
                continue
            for pat, sev, title, sug in DANGER_PATTERNS:
                m = re.search(pat, text)
                if m:
                    line_no = text[:m.start()].count("\n") + 1
                    snippet = text[max(0, m.start() - 60):m.end() + 60].replace("\n", " ")
                    findings.append(_fp(rel, sev, "fail", title,
                                        f"{fp}:{line_no} …{snippet.strip()}…", sug))
            # 4) 全局可写脚本
            if st.st_mode & 0o002:
                findings.append(_fp(rel, MED, "fail", "脚本文件全局可写",
                                    f"{fp} 权限 {oct(st.st_mode & 0o777)}", "chmod o-w，收紧至属主可写"))
    if not findings:
        findings.append(_fp(root, LOW, "pass", "站点未发现敏感泄漏/危险函数",
                            evidence=f"扫描文件 {counts['files']} 个（脚本 {counts['php']}）"))
    return findings, counts


def scan(roots=None):
    """站点扫描主入口 → (findings, stats)"""
    t0 = time.time()
    roots = roots or discover_dirs()
    all_f, stats = [], {"sites": 0, "files": 0, "scripts": 0}
    for root in roots:
        fs, counts = scan_site(root)
        for f in fs:
            f["evidence"] = f"[{root}]\n" + f["evidence"]
        all_f += fs
        stats["sites"] += 1
        stats["files"] += counts["files"]
        stats["scripts"] += counts["php"]
    if not roots:
        all_f.append({"check_id": "site.none", "category": "site", "severity": "info", "status": "info",
                      "title": "未发现可扫描的站点目录",
                      "evidence": "探测：" + ", ".join(DEFAULT_DIRS) + "（均为空/不存在）",
                      "suggestion": "在「站点安全」中手动登记站点目录", "cve_id": None})
    stats["duration_ms"] = int((time.time() - t0) * 1000)
    return all_f, stats
