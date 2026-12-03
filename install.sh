#!/usr/bin/env bash
# ============================================================
# SecPanel 中文引导式在线安装脚本
# 官方更新源：https://github.com/Tao9208/hysspanl
# 用法：
#   curl -fsSL https://raw.githubusercontent.com/Tao9208/hysspanl/main/install.sh | bash
#   curl -fsSL ... | bash -s -- --yes            # 非交互，全部默认值
#   ./install.sh --dir /opt/secpanel --port 18443 --yes
# ============================================================
set -euo pipefail

REPO_URL="https://github.com/Tao9208/hysspanl.git"
REPO_TARBALL="https://codeload.github.com/Tao9208/hysspanl/tar.gz/refs/heads/main"
BRANCH="main"
DEFAULT_DIR="/opt/secpanel"
DEFAULT_PORT="18443"

ASSUME_YES=0
INSTALL_DIR=""
PORT=""
WITH_SYSTEMD=""      # y/n，空=询问
OPEN_FIREWALL=""      # y/n，空=询问

# ---------- 颜色 ----------
if [ -t 1 ] || [ -e /dev/tty ]; then
  C_G=$'\033[32m'; C_Y=$'\033[33m'; C_R=$'\033[31m'; C_B=$'\033[1m'; C_0=$'\033[0m'
else
  C_G=""; C_Y=""; C_R=""; C_B=""; C_0=""
fi

info()  { echo "${C_B}[*]${C_0} $*"; }
ok()    { echo "${C_G}[√]${C_0} $*"; }
warn()  { echo "${C_Y}[!]${C_0} $*"; }
die()   { echo "${C_R}[×]${C_0} $*" >&2; exit 1; }

# ---------- 参数解析 ----------
for arg in "$@"; do
  case "$arg" in
    --yes|-y) ASSUME_YES=1 ;;
    --dir=*)  INSTALL_DIR="${arg#*=}" ;;
    --port=*) PORT="${arg#*=}" ;;
    --systemd=*) WITH_SYSTEMD="${arg#*=}" ;;
    --help|-h)
      echo "用法: $0 [--yes] [--dir=目录] [--port=端口] [--systemd=y|n]"
      echo "  --yes     非交互安装，全部使用默认值（管道安装时自动启用）"
      echo "  --dir=    安装目录（默认 $DEFAULT_DIR）"
      echo "  --port=   监听端口（默认 $DEFAULT_PORT）"
      echo "  --systemd=y|n  是否注册 systemd 服务（默认检测到 systemd 则为 y）"
      exit 0 ;;
    *) die "未知参数: $arg（用 --help 查看帮助）" ;;
  esac
done

# ---------- 中文引导问答（管道安装时读 /dev/tty，无终端则用默认值） ----------
ask() {  # ask "提示" "默认值" "结果变量名"
  local prompt="$1" def="$2" __var="$3" ans=""
  if [ "$ASSUME_YES" = 1 ]; then
    eval "$__var=\$def"; return
  fi
  if [ -r /dev/tty ] && [ -w /dev/tty ]; then
    printf '%s【%s】%s 默认(%s): ' "$C_B" "引导" "$prompt" "$def" > /dev/tty
    IFS= read -r ans < /dev/tty || ans=""
    ans="${ans:-$def}"
  else
    ans="$def"
    echo "[引导] $prompt：$ans（无交互终端，使用默认值）"
  fi
  eval "$__var=\$ans"
}

ask_yn() {  # ask_yn "提示" "y/n" "结果变量名"
  local prompt="$1" def="$2" __var="$3" ans=""
  if [ "$ASSUME_YES" = 1 ]; then
    eval "$__var=\$def"; return
  fi
  if [ -r /dev/tty ] && [ -w /dev/tty ]; then
    printf '%s【引导】%s (y/n，默认 %s): ' "$C_B" "$prompt" "$def" > /dev/tty
    IFS= read -r ans < /dev/tty || ans=""
    ans="${ans:-$def}"
  else
    ans="$def"
    echo "[引导] $prompt：$ans（无交互终端，使用默认值）"
  fi
  case "$ans" in y|Y|yes|是) ans=y ;; *) ans=n ;; esac
  eval "$__var=\$ans"
}

echo "${C_B}=====================================================${C_0}"
echo "${C_B}   SecPanel 安全运维面板 · 中文引导式安装${C_0}"
echo "${C_B}   官方更新源：Tao9208/hysspanl${C_0}"
echo "${C_B}=====================================================${C_0}"

# ---------- 1. 环境检查 ----------
info "第 1 步：检查运行环境"
command -v python3 >/dev/null 2>&1 || die "未检测到 python3，请先安装：dnf install -y python3 或 apt install -y python3"
PY_OK=$(python3 -c 'import sys; print(1 if sys.version_info >= (3, 9) else 0)')
[ "$PY_OK" = "1" ] || die "Python 版本过低（需 3.9+）：$(python3 --version 2>&1)"
ok "Python $(python3 --version 2>&1 | awk '{print $2}') 满足要求（3.9+，零第三方依赖）"
if [ "$(id -u)" != "0" ]; then
  warn "当前非 root 用户：防火墙放行与 systemd 注册可能失败，建议用 root 安装"
fi

# ---------- 2. 收集安装参数 ----------
info "第 2 步：设置安装参数"
[ -n "$INSTALL_DIR" ] || ask "安装目录" "$DEFAULT_DIR" INSTALL_DIR
INSTALL_DIR="${INSTALL_DIR%/}"
[ -n "$PORT" ] || ask "面板监听端口" "$DEFAULT_PORT" PORT
case "$PORT" in
  ''|*[!0-9]*) die "端口必须是数字：$PORT" ;;
esac
if ss -tln 2>/dev/null | grep -q ":${PORT} "; then
  warn "端口 $PORT 已被占用，安装后可能无法启动（可换端口或释放占用）"
fi

if [ -z "$WITH_SYSTEMD" ]; then
  if [ -d /run/systemd/system ]; then
    ask_yn "检测到 systemd，是否注册为系统服务（开机自启、崩溃自动拉起）" "y" WITH_SYSTEMD
  else
    WITH_SYSTEMD="n"
    info "未检测到 systemd，将直接后台启动"
  fi
fi

if [ -d "$INSTALL_DIR" ] && [ -n "$(ls -A "$INSTALL_DIR" 2>/dev/null)" ]; then
  if [ "$ASSUME_YES" = 1 ]; then
    die "安装目录已存在且非空：$INSTALL_DIR（为保护现有数据已中止，请换目录或先备份清理）"
  fi
  ask_yn "目录 $INSTALL_DIR 已存在且非空，继续安装会中止以保护数据，是否换一个目录" "y" CHANGE_DIR
  if [ "$CHANGE_DIR" = "y" ]; then
    if [ -r /dev/tty ]; then
      printf '【引导】新的安装目录（默认 %s-new）: ' "$INSTALL_DIR" > /dev/tty
      IFS= read -r nd < /dev/tty || nd=""
      INSTALL_DIR="${nd:-$INSTALL_DIR-new}"
    else
      INSTALL_DIR="$INSTALL_DIR-new"
    fi
    ok "安装目录调整为：$INSTALL_DIR"
  else
    die "安装已取消"
  fi
fi

# ---------- 3. 下载代码 ----------
info "第 3 步：下载项目代码（分支 $BRANCH）"
TMP_DL=$(mktemp -d)
trap 'rm -rf "$TMP_DL"' EXIT
if command -v git >/dev/null 2>&1; then
  ok "使用 git 克隆..."
  git clone --depth 1 -b "$BRANCH" "$REPO_URL" "$TMP_DL/repo" >/dev/null 2>&1 \
    || { warn "git 克隆失败，改用 tarball 下载"; command -v curl >/dev/null 2>&1 && curl -fsSL "$REPO_TARBALL" -o "$TMP_DL/repo.tgz" || wget -qO "$TMP_DL/repo.tgz" "$REPO_TARBALL"; }
else
  info "未安装 git，使用 tarball 下载..."
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$REPO_TARBALL" -o "$TMP_DL/repo.tgz" || die "下载失败，请检查网络"
  else
    wget -qO "$TMP_DL/repo.tgz" "$REPO_TARBALL" || die "下载失败，请检查网络（需要 curl 或 wget）"
  fi
  mkdir -p "$TMP_DL/repo" && tar -xzf "$TMP_DL/repo.tgz" -C "$TMP_DL/repo" --strip-components=1
fi
[ -f "$TMP_DL/repo/server.py" ] || die "下载内容异常：未找到 server.py"
SRC_DIR="$TMP_DL/repo"

# ---------- 4. 放置文件 ----------
info "第 4 步：安装到 $INSTALL_DIR"
mkdir -p "$INSTALL_DIR"
cp -a "$SRC_DIR/." "$INSTALL_DIR/"
mkdir -p "$INSTALL_DIR/data"
rm -rf "$INSTALL_DIR/.git"            # 仓库目录结构按在线更新设计：升级器只替换程序文件
chmod +x "$INSTALL_DIR/start.sh" "$INSTALL_DIR/install.sh" 2>/dev/null || true
VER=$(cat "$INSTALL_DIR/VERSION" 2>/dev/null || echo "未知")
ok "SecPanel v$VER 安装完成（数据目录 data/ 已就绪，升级永不覆盖）"

# ---------- 5. 防火墙放行（可选） ----------
if [ -z "$OPEN_FIREWALL" ] && { command -v firewall-cmd >/dev/null 2>&1 || command -v ufw >/dev/null 2>&1; }; then
  ask_yn "是否放行防火墙端口 $PORT/tcp（firewalld/ufw）" "y" OPEN_FIREWALL
fi
if [ "$OPEN_FIREWALL" = "y" ]; then
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --add-port="${PORT}/tcp" >/dev/null 2>&1 && firewall-cmd --reload >/dev/null 2>&1 \
      && ok "firewalld 已放行 $PORT/tcp" || warn "firewalld 放行失败，请手动执行：firewall-cmd --permanent --add-port=${PORT}/tcp && firewall-cmd --reload"
  elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "active"; then
    ufw allow "${PORT}/tcp" >/dev/null 2>&1 && ok "ufw 已放行 $PORT/tcp" || warn "ufw 放行失败，请手动执行：ufw allow ${PORT}/tcp"
  else
    info "未检测到生效中的防火墙，跳过（云服务器还需在安全组放行 $PORT）"
  fi
fi

# ---------- 6. 注册并启动 ----------
info "第 5 步：启动面板"
if [ "$WITH_SYSTEMD" = "y" ]; then
  PY_BIN=$(command -v python3)
  cat > /etc/systemd/system/secpanel.service <<EOF
[Unit]
Description=SecPanel Linux Security Ops Panel
After=network.target

[Service]
Type=simple
WorkingDirectory=$INSTALL_DIR
Environment=LD_LIBRARY_PATH=/lib64:/usr/lib64
Environment=SECPANEL_HOST=0.0.0.0
Environment=SECPANEL_PORT=$PORT
ExecStart=$PY_BIN server.py
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now secpanel >/dev/null 2>&1 || warn "systemd 启动失败，可查看：journalctl -u secpanel -n 50"
  sleep 2
  if systemctl is-active --quiet secpanel; then
    ok "systemd 服务 secpanel 已启动并设置开机自启"
  else
    warn "服务未处于 active 状态，排查：journalctl -u secpanel -n 50"
  fi
else
  # 非 systemd：后台启动（端口写入启动环境）
  cd "$INSTALL_DIR"
  if pgrep -f "python3 server.py" >/dev/null 2>&1; then
    warn "检测到已在运行的 SecPanel 进程，未重复启动"
  else
    (cd "$INSTALL_DIR" && SECPANEL_PORT="$PORT" setsid nohup bash start.sh > "$INSTALL_DIR/data/nohup.log" 2>&1 < /dev/null &)
    sleep 3
    ok "面板已在后台启动（日志：$INSTALL_DIR/data/nohup.log）"
    info "手动重启命令：cd $INSTALL_DIR && SECPANEL_PORT=$PORT bash start.sh"
  fi
fi

# ---------- 7. 完成摘要 ----------
IP=$(hostname -I 2>/dev/null | awk '{print $1}')
[ -n "$IP" ] || IP="服务器IP"
echo ""
echo "${C_G}${C_B}=====================================================${C_0}"
echo "${C_G}${C_B}   安装完成！${C_0}"
echo "${C_G}${C_B}=====================================================${C_0}"
echo "  版本：    SecPanel v$VER"
echo "  安装目录：$INSTALL_DIR"
echo "  监听地址：http://$IP:$PORT"
echo "  管理入口：浏览器打开上述地址，${C_B}首个注册的账号自动成为管理员${C_0}"
echo "  密码建议：≥ 12 位，注册后在「系统设置 → 账号安全」关闭开放注册"
echo ""
echo "  在线升级：登录后面板「系统设置 → 在线升级通道」可检查更新并一键升级"
echo "  数据位置：$INSTALL_DIR/data/（升级与重装均不覆盖）"
echo "${C_G}${C_B}=====================================================${C_0}"
