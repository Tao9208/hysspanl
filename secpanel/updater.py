"""在线更新：检查官方更新源版本并一键升级（本仓库 Tao9208/hysspanl 即更新通道）

流程：读远端 VERSION 比对本地 → 下载代码包 → 备份旧代码 → 替换程序文件 → 自动重启。
data/ 目录（数据库 / 隔离区 / 快照）永不参与替换。
"""
import os
import shutil
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request

from . import db

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # 项目根目录
DEFAULT_REPO = "Tao9208/hysspanl"
CHANNEL_BRANCH = {"stable": "main", "beta": "beta", "nightly": "nightly"}
REPLACE_FILES = ("server.py", "start.sh", "VERSION")   # 入口文件（随 secpanel/ 一并升级）
HTTP_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
           "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36")


def local_version():
    try:
        with open(os.path.join(ROOT, "VERSION"), encoding="utf-8") as f:
            return f.read().strip() or "0.0.0"
    except OSError:
        return "0.0.0"


def _ver(v):
    """版本号转可比较元组（x.y.z，非数字段按 0 处理）"""
    parts = []
    for x in str(v or "0").split("."):
        try:
            parts.append(int(x))
        except ValueError:
            parts.append(0)
    return tuple(parts)


def _source():
    """返回 (版本文件URL, 代码包URL)：优先自定义升级源，否则官方仓库对应分支"""
    custom = (db.get_setting("panel.upgrade_url", "") or "").strip().rstrip("/")
    channel = db.get_setting("panel.upgrade_channel", "stable") or "stable"
    if custom:
        return custom + "/VERSION", custom + "/secpanel.tar.gz"
    branch = CHANNEL_BRANCH.get(channel, "main")
    return (f"https://raw.githubusercontent.com/{DEFAULT_REPO}/{branch}/VERSION",
            f"https://codeload.github.com/{DEFAULT_REPO}/tar.gz/{branch}")


def _fetch(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": HTTP_UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def check():
    """检查更新：返回 {ok, current, latest, update_available, channel, branch, error}"""
    channel = db.get_setting("panel.upgrade_channel", "stable") or "stable"
    branch = CHANNEL_BRANCH.get(channel, "main")
    custom = (db.get_setting("panel.upgrade_url", "") or "").strip()
    version_url, _ = _source()
    current = local_version()
    try:
        latest = _fetch(version_url, timeout=20).decode("utf-8", "ignore").strip().splitlines()[0].strip()
    except Exception as e:
        return {"ok": False, "current": current, "latest": "", "update_available": False,
                "channel": channel, "branch": "" if custom else branch,
                "error": f"无法连接更新源：{e}"}
    return {"ok": True, "current": current, "latest": latest,
            "update_available": _ver(latest) > _ver(current),
            "channel": channel, "branch": "" if custom else branch, "error": ""}


def _download(url, path):
    req = urllib.request.Request(url, headers={"User-Agent": HTTP_UA})
    with urllib.request.urlopen(req, timeout=180) as r, open(path, "wb") as f:
        shutil.copyfileobj(r, f)


def _safe_extract(tar_path, dest):
    with tarfile.open(tar_path, "r:gz") as tf:
        members = tf.getmembers()
        for m in members:
            name = m.name or ""
            if name.startswith("/") or ".." in name.split("/"):
                raise RuntimeError(f"更新包含非法路径：{name}")
            if m.issym() or m.islnk():
                raise RuntimeError(f"更新包含链接文件，已拒绝：{name}")
        try:
            tf.extractall(dest, members=members, filter="data")
        except TypeError:  # Python < 3.12 无 filter 参数
            tf.extractall(dest, members=members)


def _payload_root(payload):
    entries = [e for e in os.listdir(payload) if not e.startswith(".")]
    if len(entries) == 1 and os.path.isdir(os.path.join(payload, entries[0])):
        return os.path.join(payload, entries[0])
    return payload


def _backup(old_sec):
    ts = time.strftime("%Y%m%d-%H%M%S")
    backup = os.path.join(ROOT, "data", "backups", f"update-{ts}")
    os.makedirs(backup, exist_ok=True)
    if os.path.isdir(old_sec):
        shutil.copytree(old_sec, os.path.join(backup, "secpanel"))
    for f in REPLACE_FILES:
        src = os.path.join(ROOT, f)
        if os.path.isfile(src):
            shutil.copy2(src, os.path.join(backup, f))
    return backup


def _restore(backup, old_sec):
    if not backup or not os.path.isdir(backup):
        return
    if os.path.exists(old_sec):
        shutil.rmtree(old_sec, ignore_errors=True)
    bsec = os.path.join(backup, "secpanel")
    if os.path.isdir(bsec):
        shutil.copytree(bsec, old_sec)
    for f in REPLACE_FILES:
        bf = os.path.join(backup, f)
        if os.path.isfile(bf):
            shutil.copy2(bf, os.path.join(ROOT, f))


def _restart_after():
    time.sleep(2)  # 等待 HTTP 响应发完
    try:
        import subprocess
        if shutil.which("systemctl"):
            r = subprocess.run(["systemctl", "is-active", "--quiet", "secpanel"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if r.returncode == 0:
                subprocess.Popen(["systemctl", "restart", "secpanel"],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return
    except Exception:
        pass
    try:  # 非 systemd：以当前解释器重新加载入口
        os.chdir(ROOT)
        os.execv(sys.executable, [sys.executable, os.path.join(ROOT, "server.py")])
    except Exception as e:
        print(f"[warn] auto restart failed: {e}", file=sys.stderr)


def upgrade(actor="panel"):
    """执行一键升级：下载 → 备份 → 替换 → 重启。返回 {ok, from, to, backup, message|error}"""
    res = check()
    if not res.get("ok"):
        return {"ok": False, "error": res.get("error") or "检查更新失败"}
    if not res.get("update_available"):
        return {"ok": False, "error": f"已是最新版本（v{res['current']}），无需升级"}
    _, package_url = _source()
    old_sec = os.path.join(ROOT, "secpanel")
    tmp = tempfile.mkdtemp(prefix="secpanel-update-")
    backup = None
    try:
        tar_path = os.path.join(tmp, "pkg.tar.gz")
        _download(package_url, tar_path)
        payload = os.path.join(tmp, "payload")
        os.makedirs(payload, exist_ok=True)
        _safe_extract(tar_path, payload)
        root = _payload_root(payload)
        new_ver_file = os.path.join(root, "VERSION")
        new_sec = os.path.join(root, "secpanel")
        if not (os.path.isfile(new_ver_file) and os.path.isdir(new_sec)
                and os.path.isfile(os.path.join(new_sec, "app.py"))):
            raise RuntimeError("更新包结构异常（缺少 VERSION / secpanel/app.py）")
        with open(new_ver_file, encoding="utf-8") as f:
            new_ver = f.read().strip() or "?"
        if _ver(new_ver) <= _ver(res["current"]):
            raise RuntimeError(f"更新包版本（v{new_ver}）不高于当前版本，已中止")

        backup = _backup(old_sec)                      # 1. 备份旧代码到 data/backups/
        if os.path.exists(old_sec):                    # 2. 替换程序包（含 __pycache__ 一并清理）
            shutil.rmtree(old_sec)
        shutil.copytree(new_sec, old_sec)
        for f in REPLACE_FILES:                        # 3. 替换入口文件
            src = os.path.join(root, f)
            if os.path.isfile(src):
                shutil.copy2(src, os.path.join(ROOT, f))
        db.append_audit(actor, "panel.upgrade", f"v{res['current']}->v{new_ver}",
                        f"source={package_url} backup={os.path.relpath(backup, ROOT)}", "ok")
        threading.Thread(target=_restart_after, daemon=True).start()  # 4. 自动重启
        return {"ok": True, "from": res["current"], "to": new_ver,
                "backup": os.path.relpath(backup, ROOT),
                "restarting": True,
                "message": f"升级完成 v{res['current']} → v{new_ver}，服务正在自动重启"}
    except Exception as e:
        try:
            _restore(backup, old_sec)                  # 失败回滚到备份
        except Exception:
            pass
        db.append_audit(actor, "panel.upgrade", f"v{res['current']}", str(e)[:200], "fail")
        return {"ok": False, "error": f"升级失败：{e}" + ("（已回滚）" if backup else "")}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
