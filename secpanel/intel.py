"""漏洞情报中心（M2）：VulnSource 多源接入、staging 校验原子切换、按需补全（第 7 章）"""
import gzip
import json
import re
import time
import urllib.request

from . import db

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
UA = "SecPanel/0.5 (self-hosted security panel)"
TIMEOUT = 25


def _http(url, timeout=TIMEOUT, headers=None):
    req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read()
    if r.headers.get("Content-Encoding") == "gzip":
        data = gzip.decompress(data)
    return data


# ---------------- VulnSource 接口（7.4.1 插件化） ----------------
class VulnSource:
    name = "base"

    def health_check(self):
        return True, "ok"

    def fetch_incremental(self, since):
        raise NotImplementedError


class NvdSource(VulnSource):
    """NVD 2.0 增量（无 API key：约 5 次/30s，单窗口一页内）"""
    name = "nvd"
    BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def _parse(self, item):
        c = item.get("cve", {})
        cid = c.get("id", "")
        if not CVE_RE.match(cid):
            return None
        desc = next((d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), "")
        metrics = c.get("metrics", {})
        cvss = None
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(key):
                cvss = metrics[key][0].get("cvssData", {}).get("baseScore")
                break
        cwe = None
        for w in c.get("weaknesses", []):
            for d in w.get("description", []):
                if d.get("value", "").startswith("CWE-"):
                    cwe = d["value"]
        # 解析 CPE 版本区间（7.4.3：按 fixed/version range 精确匹配，避免关键字误报）
        affected = []
        for cfg in c.get("configurations", []):
            for node in cfg.get("nodes", []):
                for cm in node.get("cpeMatch", []):
                    if not cm.get("criteria", "").startswith("cpe:2.3:"):
                        continue
                    parts = cm["criteria"].split(":")
                    if len(parts) < 6 or parts[2] == "o":  # 跳过 OS 级 CPE（无法定位到包）
                        continue
                    affected.append({
                        "package": parts[3],
                        "vendor": parts[4],
                        "version_start": cm.get("versionStartIncluding") or cm.get("versionStartExcluding"),
                        "version_end": cm.get("versionEndIncluding") or cm.get("versionEndExcluding"),
                        "end_inclusive": bool(cm.get("versionEndIncluding")),
                        "vulnerable": cm.get("vulnerable", True),
                    })
        return {
            "cve_id": cid,
            "title": (desc.split(". ")[0] or cid)[:200],
            "description": desc[:2000],
            "cvss": cvss,
            "cwe": cwe,
            "kev": 0, "epss": None,
            "affected": json.dumps(affected[:10], ensure_ascii=False),
            "fixed_version": "",
            "refs": json.dumps([u["url"] for u in c.get("references", [])][:5], ensure_ascii=False),
            "source": "nvd",
        }

    def fetch_incremental(self, since):
        end_ts = time.time()
        start_ts = max(since, end_ts - 7 * 86400)
        # 按天截断后同日重复同步会出现 start==end → NVD 返回空；保证至少回看 1 天
        start_day = time.strftime("%Y-%m-%dT00:00:00.000", time.gmtime(start_ts))
        end_day = time.strftime("%Y-%m-%dT00:00:00.000", time.gmtime(end_ts))
        if start_day >= end_day:
            start_day = time.strftime("%Y-%m-%dT00:00:00.000", time.gmtime(end_ts - 86400))
        url = f"{self.BASE}?resultsPerPage=2000&lastModStartDate={start_day}&lastModEndDate={end_day}"
        out, page, total = [], 0, None
        while True:
            data = json.loads(_http(url + f"&startIndex={page * 2000}"))
            total = data.get("totalResults", 0)
            for item in data.get("vulnerabilities", []):
                rec = self._parse(item)
                if rec:
                    out.append(rec)
            page += 1
            if page * 2000 >= total or not data.get("vulnerabilities"):
                break
            time.sleep(6.2)  # 无 key 限速：5 次/30s
        return out


class KevSource(VulnSource):
    """CISA KEV 全量（小 JSON）；cisa.gov 对部分 IP 403 时回退官方 GitHub 镜像"""
    name = "kev"
    URLS = [
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
    ]

    def _fetch_json(self, timeout=12):
        last = None
        for url in self.URLS:
            try:
                return json.loads(_http(url, timeout=timeout))
            except Exception as e:  # noqa: BLE001
                last = e
        raise last

    def health_check(self):
        try:
            self._fetch_json()
            return True, "ok"
        except Exception as e:
            return False, f"KEV 源不可达（{e}），降级：不更新 KEV 标记，沿用本地数据"

    def fetch_incremental(self, since):
        data = self._fetch_json(timeout=TIMEOUT)
        out = []
        for v in data.get("vulnerabilities", []):
            cid = v.get("cveID", "")
            if not CVE_RE.match(cid):
                continue
            out.append({
                "cve_id": cid,
                "title": v.get("vulnerabilityName", cid)[:200],
                "description": v.get("shortDescription", "")[:2000],
                "cvss": None, "cwe": None, "kev": 1, "epss": None,
                "affected": json.dumps([], ensure_ascii=False),
                "fixed_version": "",
                "refs": json.dumps(v.get("vendorProject") and [] or [], ensure_ascii=False),
                "source": "cisa_kev",
            })
        return out


SOURCES = {"nvd": NvdSource(), "kev": KevSource()}


# ---------------- 同步引擎（7.4.3：staging → 校验 → 事务切换） ----------------
def _validate(records):
    """校验：CVE 正则、必填字段、空库保护；返回 (ok, detail)"""
    if not records:
        return False, "拉取结果为空，拒绝切换（防止清空本地库）"
    bad = [r for r in records if not CVE_RE.match(r.get("cve_id", ""))]
    if bad:
        return False, f"{len(bad)} 条 cve_id 非法（例：{bad[0].get('cve_id')}）"
    return True, f"{len(records)} 条通过校验"


def sync(source_names=None):
    """同步指定源（默认全部）；单源失败不影响其他源（故障隔离）"""
    names = source_names or list(SOURCES)
    results = []
    for name in names:
        src = SOURCES.get(name)
        if not src:
            results.append({"source": name, "status": "skipped", "detail": "未知源"})
            continue
        t0 = time.time()
        try:
            last = db.get_setting(f"intel.last_run.{name}")
            recs = src.fetch_incremental(float(last) if last else t0 - 7 * 86400)
            ok, detail = _validate(recs)
            if not ok:
                raise RuntimeError(detail)  # 校验不通过整源回滚，绝不出现半截数据
            # 数量突变检测（7.4.3）：新增量 > 本地存量 30% 视为异常，告警但不阻断增量源
            with db.conn() as c:
                prev = c.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0]
            warn = ""
            if prev > 500 and len(recs) > prev * 0.3:
                warn = f"⚠ 数量突变：新增 {len(recs)} 超过本地存量 {prev} 的 30%，请人工核对源"
            n = db.merge_vulnerabilities(recs, source=name)
            db.set_setting(f"intel.last_run.{name}", str(t0))
            db.record_sync(name, "ok", f"{detail}，入库更新 {n} 条（本地存量 {prev}）{('；' + warn) if warn else ''}", len(recs))
            results.append({"source": name, "status": "ok", "detail": detail, "records": len(recs),
                            "warning": warn, "elapsed_ms": int((time.time() - t0) * 1000)})
        except Exception as e:
            db.record_sync(name, "failed", str(e)[:500], 0)  # 沿用上期数据
            results.append({"source": name, "status": "failed", "detail": str(e)[:500]})
        time.sleep(0.5)
    return results


def sources_status():
    with db.conn() as c:
        sync_rows = {r["source"]: dict(r) for r in c.execute("SELECT * FROM intel_sync")}
        total = c.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0]
        kev = c.execute("SELECT COUNT(*) FROM vulnerabilities WHERE kev=1").fetchone()[0]
    out = []
    for name, src in SOURCES.items():
        row = sync_rows.get(name, {})
        ok, hdetail = (True, "未同步") if not row else (row["status"] == "ok", row.get("detail", ""))
        out.append({"source": name, "label": "NVD 2.0" if name == "nvd" else "CISA KEV",
                    "status": row.get("status", "pending"), "last_run": row.get("last_run"),
                    "records": row.get("records", 0), "detail": row.get("detail", ""),
                    "healthy": ok})
    return {"sources": out, "vuln_total": total, "kev_total": kev}


def get_vuln(cve_id):
    with db.conn() as c:
        r = c.execute("SELECT * FROM vulnerabilities WHERE cve_id=?", (cve_id,)).fetchone()
        return dict(r) if r else None


def list_vulns(q=None, limit=50, offset=0):
    sql, args = "SELECT * FROM vulnerabilities", []
    if q:
        sql += " WHERE cve_id LIKE ? OR title LIKE ? OR description LIKE ?"
        args += [f"%{q}%"] * 3
    sql += " ORDER BY kev DESC, cvss DESC NULLS LAST, fetched_at DESC LIMIT ? OFFSET ?"
    args += [limit, offset]
    with db.conn() as c:
        if q:
            sql = sql.replace("NULLS LAST", "")  # sqlite 不支持 NULLS LAST
        total = c.execute("SELECT COUNT(*) FROM vulnerabilities" + (" WHERE cve_id LIKE ? OR title LIKE ? OR description LIKE ?" if q else ""), args[:-2]).fetchone()[0]
        rows = [dict(r) for r in c.execute(sql, args)]
    return {"items": rows, "total": total}


# ---------------- OSV 按需补全（本地没有的 CVE 实时查询并缓存） ----------------
def enrich_from_osv(cve_id, cache=True):
    if not CVE_RE.match(cve_id or ""):
        return None
    local = get_vuln(cve_id)
    if local:
        return local
    try:
        req = urllib.request.Request(
            f"https://api.osv.dev/v1/vulns/{cve_id}",
            headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=15) as r:
            d = json.loads(r.read())
    except Exception:
        return None
    db_specific = d.get("database_specific", {}) or {}
    cvss = db_specific.get("cvss_score")
    rec = {
        "cve_id": cve_id,
        "title": (d.get("summary") or cve_id)[:200],
        "description": (d.get("details") or "")[:2000],
        "cvss": float(cvss) if cvss else None,
        "cwe": None,
        "kev": 1 if d.get("cisa_exploit_add") else 0,
        "epss": None,
        "affected": json.dumps([{"package": a.get("package", {})} for a in d.get("affected", [])][:5], ensure_ascii=False),
        "fixed_version": "",
        "refs": json.dumps([r.get("url") for r in d.get("references", [])][:5], ensure_ascii=False),
        "source": "osv",
    }
    if cache:
        db.merge_vulnerabilities([rec], source="osv")
    return rec


# ---------------- 内置特征规则种子（8.2 自研规则，随引擎发布） ----------------
BUILTIN_RULES = [
    # (name, category, pattern, severity, description)
    ("php.oneshot.eval", "webshell", r"eval\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)\s*\[", "high", "PHP 一句话木马：eval 接收超全局输入"),
    ("php.oneshot.assert", "webshell", r"assert\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)\s*\[", "high", "一句话木马 assert 变体"),
    ("php.oneshot.system", "webshell", r"(system|exec|passthru|shell_exec)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)\s*\[", "high", "命令执行型一句话木马"),
    ("php.eval.base64", "webshell", r"eval\s*\(\s*base64_decode\s*\(", "high", "eval + base64_decode 混淆木马"),
    ("php.eval.gzip", "webshell", r"eval\s*\(\s*(gzinflate|gzdecode|str_rot13)\s*\(\s*base64_decode", "high", "多层解码混淆 webshell"),
    ("php.preg_replace.e", "webshell", r"preg_replace\s*\([^\)]*['\"][^'\"]*e[^'\"]*['\"]\s*,", "high", "preg_replace /e 代码执行"),
    ("php.create_function", "webshell", r"create_function\s*\(", "medium", "create_function 动态代码执行（常见于混淆木马）"),
    ("php.chopper.cookie", "webshell", r"\$_COOKIE\s*\[[^\]]+\]\s*\(\s*\$_(COOKIE|POST|GET)", "high", "菜刀/哥斯拉型：COOKIE 回调执行"),
    ("php.c99.marker", "webshell", r"(c997sh|wsoshell|\$auth_pass\s*=|b374k)", "high", "已知 webshell 面板特征串（c99/WSO/b374k）"),
    ("php.behinder.ini", "webshell", r"@ini_set\s*\(\s*[\"']display_errors[\"']\s*,\s*[\"']0[\"']\s*\)\s*;", "medium", "冰蝎系特征：静默错误输出 + 后续执行链"),
    ("php.upload.exec", "webshell", r"move_uploaded_file\s*\(\s*\$_(FILES|POST|GET)", "medium", "接受任意上传的落盘执行点"),
    ("php.auto_prepend", "webshell", r"auto_prepend_file|auto_append_file", "medium", ".user.ini 后门持久化配置"),
    ("bash.revshell", "shell", r"bash\s+-i\s+>&\s*/dev/tcp/", "high", "bash 反弹 shell"),
    ("shell.nc.reversesh", "shell", r"(nc|ncat|netcat)\s+([^\n;]{0,60})\s+-e\s+/bin/(ba)?sh", "high", "netcat 反弹 shell"),
    ("py.exec.b64", "shell", r"exec\s*\(\s*(base64\.b64decode|codecs\.decode)\s*\(", "high", "Python base64 解码后 exec"),
    ("py.subprocess.shell", "shell", r"subprocess\.(Popen|call|run)\s*\([^\)]*shell\s*=\s*True[^\)]*(os\.system|getenv|b64decode)", "high", "Python 动态拼接命令执行"),
    ("perl.socket.exec", "shell", r"socket\s*\([^\)]*\)[\s\S]{0,200}exec\s*\(\s*[\"']/bin/(ba)?sh", "high", "Perl socket 反弹 shell"),
    ("js.eval.atob", "webshell", r"eval\s*\(\s*atob\s*\(", "high", "JS eval + atob 混淆"),
]


def seed_rules():
    """首次启动写入内置规则；已存在同名则跳过（支持热更新）"""
    now = time.time()
    with db.conn() as c:
        for name, cat, pat, sev, desc in BUILTIN_RULES:
            c.execute(
                """INSERT INTO yara_rules(name,source,category,pattern,severity,description,enabled,updated_at)
                   VALUES(?,?,?,?,?,?,1,?) ON CONFLICT(name) DO NOTHING""",
                (name, "inhouse", cat, pat, sev, desc, now))


def list_rules():
    with db.conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM yara_rules ORDER BY category, name")]


def toggle_rule(rid, enabled):
    with db.conn() as c:
        c.execute("UPDATE yara_rules SET enabled=?, updated_at=? WHERE id=?", (1 if enabled else 0, time.time(), rid))
        return c.total_changes > 0
