"""系统运行指标采样（仪表盘）：CPU / 内存 / 磁盘 / 网络流量 / 进程监控

零第三方依赖：直接读 /proc；后台线程每 2s 采样一次，保留最近 60 点历史（约 2 分钟）。
"""
import os
import threading
import time

_INTERVAL = 2.0
_MAX_HISTORY = 60
_lock = threading.Lock()
_thread = None
_history = []
_prev = {"cpu": None, "net": None, "t": 0.0}
_procs_prev = {}
_snapshot = {}


def _cpu_times():
    with open("/proc/stat") as f:
        v = [int(x) for x in f.readline().split()[1:]]
    idle = v[3] + (v[4] if len(v) > 4 else 0)
    return idle, sum(v)


def _net_bytes():
    rx = tx = 0
    with open("/proc/net/dev") as f:
        for ln in f:
            if ":" not in ln:
                continue
            if ln.split(":", 1)[0].strip() == "lo":
                continue
            x = ln.split(":", 1)[1].split()
            rx += int(x[0])
            tx += int(x[8])
    return rx, tx


def _mem():
    m = {}
    with open("/proc/meminfo") as f:
        for ln in f:
            k = ln.split(":")[0]
            if k in ("MemTotal", "MemAvailable"):
                m[k] = int(ln.split()[1])
    total = m.get("MemTotal") or 1
    return total, m.get("MemAvailable") or 0


def _disk():
    st = os.statvfs("/")
    total = st.f_blocks * st.f_frsize
    free = st.f_bavail * st.f_frsize
    return total, total - free


def _procs(n=8):
    """Top 进程：CPU% 用两次采样的 utime+stime 差值计算"""
    now = time.time()
    out = []
    try:
        pids = {p for p in os.listdir("/proc") if p.isdigit()}
    except OSError:
        return []
    try:
        clk = os.sysconf("SC_CLK_TCK")
        page = os.sysconf("SC_PAGE_SIZE")
    except (ValueError, OSError):
        clk, page = 100, 4096
    for pid in pids:
        try:
            with open(f"/proc/{pid}/stat") as f:
                stat = f.read()
            r = stat.rindex(")")
            comm = stat[stat.index("(") + 1:r]
            fl = stat[r + 2:].split()
            cpu_ticks = int(fl[11]) + int(fl[12])
            rss = int(fl[21])
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                cmd = f.read().replace(b"\0", b" ").decode(errors="ignore").strip()
        except (OSError, ValueError, IndexError):
            continue
        prev = _procs_prev.get(pid)
        cpu = 0.0
        if prev:
            dt = now - prev[1]
            if dt > 0.5:
                cpu = max(0.0, round((cpu_ticks - prev[0]) / clk / dt * 100, 1))
        _procs_prev[pid] = (cpu_ticks, now)
        out.append({"pid": int(pid), "name": comm, "cmd": (cmd or comm)[:90],
                    "cpu": cpu, "rss_mb": round(rss * page / 1048576, 1)})
    for dead in [p for p in _procs_prev if p not in pids]:
        _procs_prev.pop(dead, None)
    out.sort(key=lambda p: (-p["cpu"], -p["rss_mb"]))
    return out[:n]


def _sample():
    global _snapshot
    now = time.time()
    idle, total = _cpu_times()
    rx, tx = _net_bytes()
    cpu_pct = 0.0
    if _prev["cpu"] and now > _prev["t"]:
        d_total = total - _prev["cpu"][1]
        d_idle = idle - _prev["cpu"][0]
        if d_total > 0:
            cpu_pct = round((1 - d_idle / d_total) * 100, 1)
    rx_bps = tx_bps = 0.0
    if _prev["net"] and now > _prev["t"]:
        dt = now - _prev["t"]
        rx_bps = max(0.0, round((rx - _prev["net"][0]) / dt, 1))
        tx_bps = max(0.0, round((tx - _prev["net"][1]) / dt, 1))
    _prev["cpu"] = (idle, total)
    _prev["net"] = (rx, tx)
    _prev["t"] = now

    mem_total, mem_avail = _mem()
    mem_pct = round((mem_total - mem_avail) / mem_total * 100, 1)
    d_total, d_used = _disk()
    try:
        load = list(os.getloadavg())
    except OSError:
        load = [0, 0, 0]
    procs = _procs()
    with _lock:
        _history.append({"t": now, "cpu": cpu_pct, "mem": mem_pct,
                         "disk": round(d_used / d_total * 100, 1) if d_total else 0,
                         "rx": rx_bps, "tx": tx_bps})
        del _history[:-_MAX_HISTORY]
        _snapshot = {
            "cpu": {"pct": cpu_pct, "cores": os.cpu_count(), "load": load},
            "mem": {"pct": mem_pct, "total_mb": mem_total // 1024,
                    "used_mb": (mem_total - mem_avail) // 1024},
            "disk": {"pct": round(d_used / d_total * 100, 1) if d_total else 0,
                     "total_gb": round(d_total / 1024 ** 3, 1),
                     "used_gb": round(d_used / 1024 ** 3, 1)},
            "net": {"rx_bps": rx_bps, "tx_bps": tx_bps,
                    "rx_total": rx, "tx_total": tx},
            "procs": procs,
            "history": list(_history),
            "updated_at": now,
        }


def _loop():
    while True:
        try:
            _sample()
        except Exception:
            pass
        time.sleep(_INTERVAL)


def start():
    global _thread
    if _thread and _thread.is_alive():
        return
    _thread = threading.Thread(target=_loop, daemon=True, name="metrics")
    _thread.start()


def snapshot():
    if not _snapshot:
        _sample()
    with _lock:
        return dict(_snapshot)
