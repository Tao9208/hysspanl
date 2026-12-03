"""防火墙主动防御模块（iptables）

功能（文档 7.x）：
- 规则管理：SECPANEL 链（INPUT 挂载），查看/启停防御规则、封禁/解封 IP
- 主动防御：SYN 洪泛限速、连接数限制、端口扫描（NULL/XMAS）丢弃、ICMP 限速
- 流量预警：滚动窗口 z-score 检测流量突增；TCP 协议栈计数器增量检测
- 硬件联动：CPU/内存/磁盘越限告警（与 metrics 共用采样）
- AI 分析：每 5 分钟取流量+连接+硬件快照交大模型研判，输出结论与处置建议
- 自动封禁：单 IP 建连数超阈值时自动 iptables DROP（可开关）

零第三方依赖：subprocess 直接调 /usr/sbin/iptables（argv 数组，不进 shell）。
"""
import ipaddress
import os
import re
import subprocess
import threading
import time

from . import ai, db, metrics

IPT = "/usr/sbin/iptables"
CHAIN = "SECPANEL"          # 主防御链（只 DROP 恶意流量，正常流量回到 INPUT 继续走原链）
BAN_CHAIN = "SECPANEL-BAN"  # 封禁链

# ---------------- 阈值（安全算法参数，见开发文档 7.4） ----------------
TH = {
    "conn_limit": 150,        # 单 IP 并发连接上限（connlimit）
    "syn_rate": 60,           # SYN 包速率上限 /s（limit）
    "icmp_rate": 10,          # ICMP echo 速率上限 /s
    "conn_flood": 500,        # 全机 ESTABLISHED 连接数告警线
    "syn_recv_flood": 200,    # SYN-RECV 半连接告警线（SYN 攻击征兆）
    "top_talker": 60,         # 单 IP 建连数自动封禁线
    "traffic_floor": 2 * 1024 * 1024,  # 流量告警下限 2MB/s（避免低流量误报）
    "zscore": 3.0,            # 滚动 z-score 阈值
    "hw_pct": 92,             # 硬件使用率告警线
}
AUTO_BAN_DEFAULT = 1
_ai_lock = threading.Lock()
_thread = None


# ---------------- iptables 基础 ----------------
def _ipt(*args, timeout=10):
    """argv 数组直接执行，不经过 shell"""
    try:
        r = subprocess.run([IPT, "-w", *args], capture_output=True, text=True, timeout=timeout)
        return r.returncode == 0, (r.stdout + r.stderr).strip()
    except Exception as e:
        return False, str(e)


def available():
    return os.path.isfile(IPT)


def _valid_ip(ip):
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def _apply_protection_rules():
    """重建 SECPANEL 链防御规则（幂等）"""
    _ipt("-F", CHAIN)
    # 1) 封禁流量最先判定
    _ipt("-A", CHAIN, "-j", BAN_CHAIN)
    # 2) 端口扫描特征：XMAS / NULL 扫描
    _ipt("-A", CHAIN, "-p", "tcp", "--tcp-flags", "ALL", "ALL", "-j", "DROP")
    _ipt("-A", CHAIN, "-p", "tcp", "--tcp-flags", "ALL", "NONE", "-j", "DROP")
    # 3) 单 IP 连接数限制（防连接耗尽 / 爆破）
    _ipt("-A", CHAIN, "-p", "tcp", "-m", "connlimit",
         "--connlimit-above", str(TH["conn_limit"]), "--connlimit-mask", "32", "-j", "DROP")
    # 4) SYN 限速：限内 RETURN 回 INPUT 正常处理，超限丢弃（防 SYN 洪泛）
    _ipt("-A", CHAIN, "-p", "tcp", "--syn", "-m", "limit",
         "--limit", f"{TH['syn_rate']}/s", "--limit-burst", str(TH["syn_rate"]), "-j", "RETURN")
    _ipt("-A", CHAIN, "-p", "tcp", "--syn", "-j", "DROP")
    # 5) ICMP 限速（防 ping 洪泛）
    _ipt("-A", CHAIN, "-p", "icmp", "--icmp-type", "echo-request", "-m", "limit",
         "--limit", f"{TH['icmp_rate']}/s", "--limit-burst", "20", "-j", "RETURN")
    _ipt("-A", CHAIN, "-p", "icmp", "--icmp-type", "echo-request", "-j", "DROP")
    # 6) 其余流量隐式 RETURN，继续走原 INPUT 链（不绕过云厂商既有规则）


def enable_protection():
    if not available():
        raise RuntimeError("iptables 不可用")
    ok, out = _ipt("-N", CHAIN)
    if not ok and "Chain already exists" not in out and "File exists" not in out:
        # -N 失败但链已存在也继续
        if _ipt("-S", CHAIN)[0] is False:
            raise RuntimeError(f"创建链失败: {out}")
    ok, out = _ipt("-N", BAN_CHAIN)
    if not ok and not (_ipt("-S", BAN_CHAIN)[0]):
        raise RuntimeError(f"创建封禁链失败: {out}")
    # 挂到 INPUT 首位（仅判定 DROP，不 ACCEPT，不绕过后续规则）
    if not _ipt("-C", "INPUT", "-j", CHAIN)[0]:
        _ipt("-I", "INPUT", "1", "-j", CHAIN)
    _apply_protection_rules()
    # 恢复历史封禁
    for b in db.list_fw_bans():
        _ipt("-A", BAN_CHAIN, "-s", b["ip"], "-j", "DROP")
    db.set_setting("fw_protection", "1")
    return status()


def disable_protection():
    _ipt("-D", "INPUT", "-j", CHAIN)
    db.set_setting("fw_protection", "0")
    return status()


def protection_on():
    return db.get_setting("fw_protection") == "1"


def ban_ip(ip, reason="", actor="system", auto=False):
    if not _valid_ip(ip):
        raise RuntimeError("非法 IP 地址")
    if ip.startswith("127.") or ip in ("::1",):
        raise RuntimeError("禁止封禁本机回环地址")
    if not protection_on():
        raise RuntimeError("防御未启用，先启用主动防御")
    if not db.exist_fw_ban(ip):
        db.add_fw_ban(ip, reason, actor, auto)
        _ipt("-A", BAN_CHAIN, "-s", ip, "-j", "DROP")
    db.append_audit(actor, "fw.ban", ip, f"封禁 {ip}：{reason}", "ok")
    return status()


def unban_ip(ip, actor="admin"):
    db.del_fw_ban(ip)
    while _ipt("-D", BAN_CHAIN, "-s", ip, "-j", "DROP")[0]:
        pass
    db.append_audit(actor, "fw.unban", ip, f"解封 {ip}", "ok")
    return status()


# ---------------- 数据采集 ----------------
def _conn_stats():
    """连接统计：总数 / SYN-RECV / 单 IP 建连排行"""
    def run(args):
        try:
            r = subprocess.run(args, capture_output=True, text=True, timeout=8)
            return r.stdout
        except Exception:
            return ""

    out = run(["ss", "-Htan"])
    est = syn = 0
    peers = {}
    for ln in out.splitlines():
        f = ln.split()
        if len(f) < 5:
            continue
        state = f[0]
        if state == "ESTAB":
            est += 1
            peer = f[4].rsplit(":", 1)[0].strip("[]")
            peers[peer] = peers.get(peer, 0) + 1
        elif state == "SYN-RECV":
            syn += 1
    top = sorted(peers.items(), key=lambda x: -x[1])[:10]
    return {"established": est, "syn_recv": syn,
            "top_peers": [{"ip": ip, "conns": n} for ip, n in top]}


def _tcp_ext():
    """内核 TCP 计数器（累计值，调用方算增量）"""
    keys = ("SyncookiesSent", "SyncookiesRecv", "ListenOverflows", "ListenDrops",
            "TCPSynRetrans", "TCPTimeouts")
    vals = {}
    try:
        with open("/proc/net/netstat") as f:
            names = f.readline().split()
            nums = f.readline().split()
        for i, n in enumerate(names):
            if n in keys and i < len(nums):
                vals[n] = int(nums[i])
    except Exception:
        pass
    return vals


_prev_tcp_ext = {}


def _tcp_ext_delta():
    cur = _tcp_ext()
    delta = {}
    for k, v in cur.items():
        p = _prev_tcp_ext.get(k)
        delta[k] = max(0, v - p) if p is not None else 0
    _prev_tcp_ext.update(cur)
    return delta


def _hw():
    s = metrics.snapshot()
    return {"cpu": s["cpu"]["pct"], "mem": s["mem"]["pct"], "disk": s["disk"]["pct"],
            "rx_bps": s["net"]["rx_bps"], "tx_bps": s["net"]["tx_bps"],
            "history": s.get("history") or []}


def _traffic_zscore(hist):
    """滚动窗口 z-score：(当前总流量 - 均值) / 标准差"""
    if len(hist) < 10:
        return 0.0
    vals = [p.get("rx", 0) + p.get("tx", 0) for p in hist]
    cur = vals[-1]
    base = vals[:-1]
    mean = sum(base) / len(base)
    var = sum((v - mean) ** 2 for v in base) / len(base)
    std = var ** 0.5
    if std < 1:
        return 0.0
    return round((cur - mean) / std, 2)


# ---------------- 规则研判（本地规则引擎） ----------------
def local_analyze():
    """基于流量监控 + 硬件监控的规则研判，返回告警列表"""
    alerts = []
    hw = _hw()
    conn = _conn_stats()
    delta = _tcp_ext_delta()
    z = _traffic_zscore(hw["history"])
    total = hw["rx_bps"] + hw["tx_bps"]

    if total >= TH["traffic_floor"] and z >= TH["zscore"]:
        alerts.append({"level": "high", "kind": "traffic",
                       "title": "流量突增（疑似 DDoS / 大流量攻击）",
                       "detail": f"当前 {total / 1048576:.1f} MB/s（↓{hw['rx_bps'] / 1048576:.1f} ↑{hw['tx_bps'] / 1048576:.1f}），"
                                 f"滚动 z-score={z} ≥ {TH['zscore']}，偏离近 2 分钟基线",
                       "action": "已核对封禁名单与连接排行；如持续可对源 IP 限速或联系云厂商清洗"})
    if conn["established"] >= TH["conn_flood"]:
        alerts.append({"level": "high", "kind": "conn",
                       "title": "连接数洪泛告警",
                       "detail": f"ESTABLISHED={conn['established']} ≥ {TH['conn_flood']}，SYN-RECV={conn['syn_recv']}",
                       "action": "查看连接排行，超阈值源 IP 将被自动封禁"})
    if conn["syn_recv"] >= TH["syn_recv_flood"]:
        alerts.append({"level": "high", "kind": "syn",
                       "title": "SYN 半连接堆积（SYN Flood 征兆）",
                       "detail": f"SYN-RECV={conn['syn_recv']} ≥ {TH['syn_recv_flood']}，内核 syncookies 计数增长 {delta.get('SyncookiesSent', 0)}",
                       "action": "SYN 限速规则已生效；必要时收紧 --limit 并开启云 anti-DDoS"})
    if delta.get("ListenOverflows", 0) > 0 or delta.get("ListenDrops", 0) > 0:
        alerts.append({"level": "medium", "kind": "kernel",
                       "title": "监听队列溢出",
                       "detail": f"窗口内 ListenOverflows +{delta.get('ListenOverflows', 0)}，ListenDrops +{delta.get('ListenDrops', 0)}",
                       "action": "有连接因队列满被丢弃，检查业务并发与内核 somaxconn"})
    for name, v in (("CPU", hw["cpu"]), ("内存", hw["mem"]), ("磁盘", hw["disk"])):
        if v >= TH["hw_pct"]:
            alerts.append({"level": "medium", "kind": "hw",
                           "title": f"{name} 使用率越限",
                           "detail": f"{name}={v}% ≥ {TH['hw_pct']}%（基于硬件监控）",
                           "action": "结合进程 Top 排查资源占用，必要时扩容或限流"})
    # 自动封禁：单 IP 连接超阈值
    auto = db.get_setting("fw_auto_ban")
    auto = AUTO_BAN_DEFAULT if auto is None else int(auto)
    banned = []
    if auto and protection_on():
        for p in conn["top_peers"]:
            if p["conns"] >= TH["top_talker"] and not db.exist_fw_ban(p["ip"]):
                try:
                    ban_ip(p["ip"], f"自动封禁：并发连接 {p['conns']} ≥ {TH['top_talker']}",
                           actor="auto", auto=True)
                    banned.append(p["ip"])
                except RuntimeError:
                    pass
    if banned:
        alerts.append({"level": "high", "kind": "autoban",
                       "title": f"自动封禁 {len(banned)} 个异常源 IP",
                       "detail": "、".join(banned),
                       "action": "可在封禁名单中查看与解封"})
    return alerts, {"conn": conn, "z": z, "hw": hw, "delta": delta, "banned": banned}


# ---------------- AI 分析（每 5 分钟） ----------------
def _ai_analyze(ctx):
    try:
        cfg = ai.load_ai_config()
        if not (cfg.get("base_url") and cfg.get("api_key")):
            return None
        conn, hw = ctx["conn"], ctx["hw"]
        peers = ", ".join(f"{p['ip']}({p['conns']})" for p in conn["top_peers"]) or "无"
        msg = (
            "你是 Linux 运维安全专家。根据以下服务器 5 分钟监控快照研判是否存在异常，"
            '只输出一个 JSON 对象，不要 Markdown，不要解释：\n'
            f"- 流量: 下行 {hw['rx_bps'] / 1048576:.2f} MB/s, 上行 {hw['tx_bps'] / 1048576:.2f} MB/s, z-score {ctx['z']}\n"
            f"- 连接: ESTABLISHED {conn['established']}, SYN-RECV {conn['syn_recv']}, 连接排行: {peers}\n"
            f"- 硬件: CPU {hw['cpu']}%, 内存 {hw['mem']}%, 磁盘 {hw['disk']}%\n"
            f"- 内核计数增量: {ctx['delta']}\n"
            f"- 阈值: 流量 {TH['traffic_floor'] // 1048576}MB/s, 单IP连接 {TH['top_talker']}\n\n"
            '输出格式: {"anomaly": true/false, "level": "high|medium|low", '
            '"title": "一句话结论", "detail": "研判依据", "advice": "处置建议"}'
        )
        content, _, _ = ai.llm_chat(cfg, [{"role": "user", "content": msg}], timeout=45)
        data = ai._extract_json(content) or {}
        if isinstance(data, dict) and "anomaly" in data:
            return data
    except Exception:
        return None
    return None


def analyze_once(with_ai=True):
    """执行一轮研判：本地规则 + AI，落库告警，返回报告"""
    alerts, ctx = local_analyze()
    ai_res = None
    if with_ai:
        ai_res = _ai_analyze(ctx)
        if ai_res and ai_res.get("anomaly"):
            alerts.append({"level": ai_res.get("level") or "medium", "kind": "ai",
                           "title": f"AI 研判：{ai_res.get('title') or '发现异常'}",
                           "detail": (ai_res.get("detail") or "")[:900],
                           "action": (ai_res.get("advice") or "")[:900], "source": "ai"})
    for a in alerts:
        db.add_fw_alert(a.get("level", "low"), a.get("kind", "rule"), a["title"],
                        a.get("detail", ""), a.get("action", ""),
                        a.get("source") or ("ai" if a.get("kind") == "ai" else "rule"))
        db.append_audit("system", "fw.alert", a.get("kind", ""), a["title"], "warn")
    db.set_setting("fw_last_analyze", str(time.time()))
    if ai_res is not None:
        db.set_setting("fw_last_ai", json_dumps(ai_res))
    return {"alerts": alerts, "ai": ai_res, "ctx": {
        "conn": ctx["conn"], "z": ctx["z"], "hw": {k: v for k, v in ctx["hw"].items() if k != "history"},
        "delta": ctx["delta"], "banned": ctx["banned"]}}


def json_dumps(o):
    import json
    return json.dumps(o, ensure_ascii=False)


def _loop():
    while True:
        try:
            if db.get_setting("fw_ai_enabled") != "0":
                analyze_once(with_ai=True)
        except Exception as e:
            try:
                db.append_audit("system", "fw.analyze", "loop", f"分析线程异常: {e}", "error")
            except Exception:
                pass
        time.sleep(300)  # 每 5 分钟一次


def start():
    global _thread
    if _thread and _thread.is_alive():
        return
    if not available():
        return
    _thread = threading.Thread(target=_loop, daemon=True, name="fw-ai")
    _thread.start()


# ---------------- 状态 / 规则视图 ----------------
def _chain_rules(chain):
    ok, out = _ipt("-S", chain)
    if not ok:
        return []
    rules = []
    for ln in out.splitlines():
        if ln.startswith("-N "):
            continue
        rules.append(ln)
    return rules


def status():
    on = protection_on()
    bans = db.list_fw_bans()
    alerts = db.list_fw_alerts(limit=30)
    hw = _hw()
    conn = _conn_stats()
    last_ai = db.get_setting("fw_last_ai")
    import json as _json
    return {
        "available": available(),
        "protection": on,
        "chain": CHAIN,
        "rules": _chain_rules(CHAIN) if on else [],
        "ban_rules": _chain_rules(BAN_CHAIN) if on else [],
        "bans": bans,
        "alerts": alerts,
        "auto_ban": (db.get_setting("fw_auto_ban") or str(AUTO_BAN_DEFAULT)) == "1",
        "ai_enabled": db.get_setting("fw_ai_enabled") != "0",
        "last_analyze": float(db.get_setting("fw_last_analyze") or 0),
        "last_ai": _json.loads(last_ai) if last_ai else None,
        "conn": conn,
        "traffic": {"rx_bps": hw["rx_bps"], "tx_bps": hw["tx_bps"],
                    "z": _traffic_zscore(hw["history"])},
        "hw": {k: hw[k] for k in ("cpu", "mem", "disk")},
        "thresholds": TH,
        "updated_at": time.time(),
    }
