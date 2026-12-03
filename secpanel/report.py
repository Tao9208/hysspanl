"""报告导出（M2 5.7）：自包含 HTML + JSON"""
import html
import json
import time

from . import db

SEV_LABEL = {"high": "高危", "medium": "中危", "low": "低危", "info": "信息"}
CAT_LABEL = {"system": "系统", "network": "网络", "site": "站点", "malware": "木马", "hygiene": "合规"}


def _esc(s):
    return html.escape(str(s or ""))


def build():
    last = db.last_scan()
    counts = db.counts_by_severity()
    findings = db.list_findings()
    sysinfo = None
    try:
        from . import engine
        sysinfo = engine.system_info()
    except Exception:
        pass
    stats = {}
    try:
        from . import intel
        stats["intel"] = intel.sources_status()
    except Exception as e:
        stats["intel"] = {"error": str(e)}
    try:
        from . import cve
        stats["cve_lib"] = cve.lib_stats()
    except Exception as e:
        stats["cve_lib"] = {"error": str(e)}
    return {"generated_at": time.time(), "last_scan": last, "counts": counts,
            "findings": findings, "system": sysinfo, "intel": stats.get("intel"),
            "cve_lib": stats.get("cve_lib")}


def to_json():
    return json.dumps(build(), ensure_ascii=False, indent=2)


def to_html():
    d = build()
    score = d["last_scan"]["score"] if d["last_scan"] else "—"
    rows = []
    for f in d["findings"]:
        rows.append(
            f"<tr class='sev-{_esc(f['severity'])}'><td>{_esc(SEV_LABEL.get(f['severity'], f['severity']))}</td>"
            f"<td>{_esc(CAT_LABEL.get(f['category'], f['category']))}</td>"
            f"<td><b>{_esc(f['title'])}</b><div class='ev'>{_esc((f['evidence'] or '')[:600])}</div>"
            f"<div class='fix'>修复建议：{_esc(f['suggestion'])}</div></td>"
            f"<td>{_esc(f['status'])}</td></tr>")
    c = d["counts"]
    sysinfo = d["system"] or {}
    body = f"""<!DOCTYPE html><html lang="zh"><head><meta charset="utf-8">
<title>SecPanel 安全检测报告</title><style>
body{{font-family:-apple-system,"Noto Sans CJK SC",sans-serif;margin:2rem auto;max-width:1100px;color:#1f2937}}
h1{{border-bottom:3px solid #2563eb;padding-bottom:.4rem}}
.k{{display:inline-block;background:#f1f5f9;border-radius:8px;padding:.5rem 1rem;margin:.2rem .3rem .2rem 0}}
.sev-high td:first-child{{color:#dc2626;font-weight:700}} .sev-medium td:first-child{{color:#d97706;font-weight:700}}
.sev-low td:first-child{{color:#2563eb}} .sev-info td:first-child{{color:#64748b}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #e2e8f0;padding:.5rem .6rem;vertical-align:top;font-size:.9rem}}
th{{background:#f8fafc;text-align:left}} .ev{{color:#475569;font-family:ui-monospace,monospace;font-size:.8rem;margin-top:.3rem;white-space:pre-wrap}}
.fix{{color:#166534;font-size:.82rem;margin-top:.25rem}} .score{{font-size:3rem;font-weight:800;color:#2563eb}}
footer{{color:#94a3b8;font-size:.8rem;margin-top:2rem;border-top:1px solid #e2e8f0;padding-top:.6rem}}
</style></head><body>
<h1>SecPanel 安全检测报告</h1>
<p>生成时间：{time.strftime("%Y-%m-%d %H:%M:%S")}　主机：{_esc(sysinfo.get('hostname', ''))}　内核：{_esc(sysinfo.get('kernel', ''))}</p>
<div><span class="score">{score}</span> <span style="color:#64748b">安全评分（0-100）</span></div>
<p>
<span class="k">高危 {_esc(c.get('high', 0))}</span>
<span class="k">中危 {_esc(c.get('medium', 0))}</span>
<span class="k">低危 {_esc(c.get('low', 0))}</span>
<span class="k">信息 {_esc(c.get('info', 0))}</span>
<span class="k">漏洞库 {_esc((d.get('cve_lib') or {}).get('total', 0))} 条</span>
</p>
<h2>发现项（{len(d['findings'])}）</h2>
<table><tr><th style="width:70px">等级</th><th style="width:70px">维度</th><th>详情</th><th style="width:80px">状态</th></tr>
{''.join(rows) or '<tr><td colspan=4>暂无数据，请先执行体检</td></tr>'}</table>
<footer>SecPanel（Linux 安全运维面板）· 零依赖自托管 · 报告含证据片段，导出后请按需脱敏</footer>
</body></html>"""
    return body
