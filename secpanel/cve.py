"""系统 CVE 扫描（M2 第 7 章）：
通道 A：dnf/yum updateinfo（发行版 tracker 权威信号，CVE↔待修包）
通道 B：本地漏洞库 affected 版本区间 × 已安装包（避免"关键字匹配"误报）
"""
import json
import os
import re
import shutil
import subprocess
import time

from . import intel

HIGH, MED, LOW = "high", "medium", "low"
DNF_CONF = "/tmp/dnf-secpanel.conf"  # 沙箱/最小权限：日志与缓存不写系统目录


def _run(cmd, timeout=60):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout or "", p.stderr or ""
    except subprocess.TimeoutExpired:
        return -1, "", "timeout"
    except Exception as e:
        return -1, "", str(e)


def _ensure_dnf_conf():
    """dnf 日志/缓存重定向到 /tmp（不污染系统目录，也不受系统目录写权限限制）"""
    if not os.path.exists(DNF_CONF):
        os.makedirs("/tmp/dnf-secpanel", exist_ok=True)
        os.makedirs("/tmp/dnf-sec-cache", exist_ok=True)
        with open(DNF_CONF, "w") as f:
            f.write("[main]\nlogdir=/tmp/dnf-secpanel\ncachedir=/tmp/dnf-sec-cache\nlogfilesize=0\n")
    return DNF_CONF


# ---------------- 通道 A：发行版安全更新通告 ----------------
def _updateinfo_cves():
    """返回 {cve_id: [pkg, ...]}；无数据返回 {}"""
    dnf = shutil.which("dnf") or shutil.which("yum")
    if not dnf:
        return {}
    conf = _ensure_dnf_conf()
    out_all, out_inst = "", ""
    for extra in (["all"], ["all", "--installed"]):
        rc, out, err = _run([dnf, "-q", "-c", conf, "updateinfo", "list", "security"] + extra)
        if rc == 0:
            if "--installed" in extra:
                out_inst = out
            else:
                out_all = out
    cves = {}
    for line in (out_all + "\n" + out_inst).splitlines():
        m = re.match(r"^(CVE-\d{4}-\d{4,7})\s+(\S+)", line.strip())
        if m:
            cves.setdefault(m.group(1), [])
            if m.group(2) not in cves[m.group(1)]:
                cves[m.group(1)].append(m.group(2))
    return cves


# ---------------- 通道 B：已安装包 × 版本区间 ----------------
def _installed_pkgs():
    """{pkg_name: (version, release)}"""
    rc, out, _ = _run(["rpm", "-qa", "--qf", "%{NAME} %{VERSION} %{RELEASE}\n"])
    pkgs = {}
    if rc == 0:
        for ln in out.splitlines():
            p = ln.split()
            if len(p) >= 3:
                pkgs[p[0]] = (p[1], p[2])
    return pkgs


def _ver_key(v):
    """rpmvercmp 简化版：'1.2.3' / '1.2.3~rc1' → 可比较的元组列表"""
    parts = re.split(r"[._\-~^+]", str(v))
    key = []
    for p in parts:
        if p.isdigit():
            key.append((0, int(p), ""))
        else:
            m = re.match(r"^(\d+)", p)
            key.append((1, int(m.group(1)) if m else 0, p))
    return key


def _ver_lt(a, b):
    try:
        return _ver_key(a) < _ver_key(b)
    except Exception:
        return False


def _ver_le(a, b):
    try:
        return _ver_key(a) <= _ver_key(b)
    except Exception:
        return False


def _sev_of(cvss, kev):
    if kev:
        return HIGH
    if cvss is None:
        return MED
    if cvss >= 9:
        return HIGH
    if cvss >= 4:
        return MED
    return LOW


def _match_local(pkgs):
    """本地漏洞库 affected 匹配已安装包 → [(cve, pkg, ver, rec)]"""
    hits = []
    with intel.db.conn() as c:
        rows = c.execute("SELECT * FROM vulnerabilities WHERE affected != '[]'").fetchall()
    for r in rows:
        try:
            aff = json.loads(r["affected"] or "[]")
        except json.JSONDecodeError:
            continue
        for a in aff:
            if not a.get("vulnerable", True):
                continue
            pkg = a.get("package")
            if pkg not in pkgs:
                continue
            ver, rel = pkgs[pkg]
            s, e = a.get("version_start"), a.get("version_end")
            ok = True
            if s:
                ok = _ver_le(s, ver)  # NVD versionStartIncluding 为闭区间
            if ok and e:
                ok = _ver_le(ver, e) if a.get("end_inclusive") else _ver_lt(ver, e)
            if ok:
                hits.append((r["cve_id"], pkg, f"{ver}-{rel}", dict(r)))
                break
    return hits


def scan(enrich_limit=8):
    """系统 CVE 扫描主入口 → (findings, stats)"""
    t0 = time.time()
    findings = []
    stats = {"updateinfo_cves": 0, "local_lib_cves": 0, "packages": 0, "osv_enriched": 0}

    # 通道 A
    ui = _updateinfo_cves()
    stats["updateinfo_cves"] = len(ui)
    for cid, pkgs in ui.items():
        rec = intel.get_vuln(cid) or intel.enrich_from_osv(cid)
        if rec:
            stats["osv_enriched"] += 1
        cvss = rec.get("cvss") if rec else None
        kev = rec.get("kev") if rec else 0
        desc = (rec or {}).get("description", "")
        findings.append({
            "check_id": f"cve.updateinfo.{cid}", "cve_id": cid, "category": "system",
            "severity": _sev_of(cvss, kev),
            "title": f"{cid} 安全更新可用" + (f"（CVSS {cvss}{'，KEV 在野利用' if kev else ''}）" if cvss else ""),
            "evidence": f"来源：发行版安全通告（dnf updateinfo）\n待修包：{', '.join(pkgs)}\n{(desc or '')[:400]}",
            "suggestion": f"dnf updateinfo cve-to-package {cid} 查看明细，维护窗口内 dnf update --security",
        })

    # 通道 B
    pkgs = _installed_pkgs()
    stats["packages"] = len(pkgs)
    hits = _match_local(pkgs)
    seen = set()
    for cid, pkg, evr, rec in hits:
        if cid in seen or f"cve.updateinfo.{cid}" in {f["check_id"] for f in findings}:
            continue
        seen.add(cid)
        stats["local_lib_cves"] += 1
        cvss, kev = rec.get("cvss"), rec.get("kev", 0)
        findings.append({
            "check_id": f"cve.pkg.{pkg}.{cid}", "cve_id": cid, "category": "system",
            "severity": _sev_by_cvss(cvss, kev),
            "title": f"{cid} 影响已安装包 {pkg} {evr}" + (f"（CVSS {cvss}{'，KEV' if kev else ''}）" if cvss else ""),
            "evidence": f"匹配方式：漏洞库版本区间 × rpm -qa\n受影响包：{pkg} {evr}\n来源：{rec.get('source')}\n{(rec.get('description') or '')[:400]}",
            "suggestion": f"dnf update {pkg} 升级至修复版本；核对上游公告后执行（先快照）",
        })
    stats["duration_ms"] = int((time.time() - t0) * 1000)
    return findings, stats


def _sev_by_cvss(cvss, kev):
    return _sev_of(cvss, kev)


def lib_stats():
    with intel.db.conn() as c:
        total = c.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0]
        kev = c.execute("SELECT COUNT(*) FROM vulnerabilities WHERE kev=1").fetchone()[0]
        with_aff = c.execute("SELECT COUNT(*) FROM vulnerabilities WHERE affected != '[]'").fetchone()[0]
        last = c.execute("SELECT MAX(last_sync) FROM vulnerabilities").fetchone()[0]
    return {"total": total, "kev": kev, "with_affected": with_aff, "last_sync": last}
