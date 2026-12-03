# SecPanel · Linux 安全运维面板

> 纯 Python 标准库实现的服务器安全运维面板：**零第三方依赖**（前端 Vue3 走本地文件，无 CDN），
> SQLite WAL 存储，单进程即可运行。适合快速部署在 Linux 服务器上做安全体检、漏洞跟踪、
> 防火墙主动防御、修复编排与审计留痕。

- **在线更新通道**：本仓库 `Tao9208/hysspanl` 即面板的官方更新源，面板内「系统设置 → 在线升级通道」
  可检查更新并一键升级（详见 [在线更新机制](#七在线更新机制)）。
- **在线安装**：一条命令中文引导式部署（详见 [快速安装](#二快速安装推荐)）。

---

## 一、功能特性

| 模块 | 说明 |
|---|---|
| 仪表盘 | CPU / 内存 / 磁盘图表 + 网络流量折线，系统运行状态置顶，AI 修复建议 |
| 安全体检 | 主机基线扫描（SSH / 口令 / 内核 / 服务 / 文件权限等），百分制评分 |
| 漏洞库 | CVE / KEV 情报同步、规则开关、关键词检索 |
| 站点安全 | 站点目录扫描、敏感文件 / 目录泄漏检测 |
| 木马查杀 | 特征扫描 + 隔离区管理（可回滚） |
| 防火墙 | iptables 规则管理、自动封禁、限速防 DDoS、每 5 分钟 AI 流量研判预警 |
| 修复中心 | 风险 → 修复方案 → 一键执行 → 快照回滚，全程审计 |
| 定时巡检 | 分钟级 / 5 段 cron 表达式，体检 / 扫描 / 修复任务编排 |
| 账号体系 | 开放注册（首个注册即管理员）、PBKDF2 口令、Token 会话 |
| 短信 / 邮件通道 | 阿里云 / 腾讯云 / 云片 / 自定义网关四通道，SMTP 三加密模式；注册、登录、登录验证码触发条件后台可配 |
| AI 智能体 | 多角色运维助手、ReAct 工具调用、会话与链路追踪 |
| 审计日志 | 登录、配置变更、修复执行、通道发送全量留痕 |

---

## 二、快速安装（推荐）

支持 **中文引导式** 交互安装（询问安装目录、端口、是否注册系统服务）：

```bash
curl -fsSL https://raw.githubusercontent.com/Tao9208/hysspanl/main/install.sh | bash
```

或下载后本地执行（可先阅读脚本内容）：

```bash
curl -fsSL -o install.sh https://raw.githubusercontent.com/Tao9208/hysspanl/main/install.sh
chmod +x install.sh
./install.sh
```

安装完成后按提示访问 `http://服务器IP:18443`，**首个注册的账号自动成为管理员**。

非交互安装（全部使用默认值）：

```bash
curl -fsSL https://raw.githubusercontent.com/Tao9208/hysspanl/main/install.sh | bash -s -- --yes
```

安装脚本会自动：检查 Python ≥ 3.9 → 下载本仓库 → 放置到安装目录 → 创建 `data/` 数据目录
→ 生成 systemd 服务（可选）→ 启动并输出访问地址。

---

## 三、手动部署

### 环境要求

- Linux（已在 OpenCloudOS 9 / 主流发行版验证）
- Python **3.9+**（仅标准库，无需 pip 安装任何依赖）
- root 或具备 `CAP_NET_ADMIN` 权限的账号（防火墙模块需要）

### 部署步骤

```bash
# 1. 获取代码
git clone https://github.com/Tao9208/hysspanl.git
cd hysspanl

# 2. 启动（自动创建 data/secpanel.db）
bash start.sh
#    或手动：python3 server.py
```

默认监听 `0.0.0.0:18443`（纯 HTTP）。可通过环境变量调整：

| 环境变量 | 默认值 | 说明 |
|---|---|---|
| `SECPANEL_PORT` | `18443` | 监听端口 |
| `SECPANEL_HOST` | `0.0.0.0` | 监听地址 |
| `SECPANEL_DB` | `./data/secpanel.db` | SQLite 数据库路径 |

> `start.sh` 会把系统 `/lib64:/usr/lib64` 置于 `LD_LIBRARY_PATH` 最前，
> 规避部分环境自带旧版 `libstdc++` 与系统库冲突导致的启动失败。

### 注册管理员

浏览器打开 `http://服务器IP:18443`，切换到「注册」，设置用户名与密码（≥ 8 位）。
**数据库中无任何用户时，首个注册账号自动成为 admin**；之后是否允许注册由
「系统设置 → 账号安全 → 开放注册」控制。

### 防火墙放行

```bash
# firewalld
firewall-cmd --permanent --add-port=18443/tcp && firewall-cmd --reload
# 或 ufw
ufw allow 18443/tcp
```

### 注册为系统服务（systemd）

```bash
cat > /etc/systemd/system/secpanel.service <<'EOF'
[Unit]
Description=SecPanel Linux Security Ops Panel
After=network.target

[Service]
Type=simple
WorkingDirectory=/opt/secpanel
ExecStart=/usr/bin/python3 server.py
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload && systemctl enable --now secpanel
```

> 服务方式运行时建议在服务文件中追加
> `Environment=LD_LIBRARY_PATH=/lib64:/usr/lib64`，作用与 `start.sh` 相同。

---

## 四、目录结构

```
hysspanl/
├── install.sh            # 中文引导式在线安装脚本
├── start.sh              # 启动脚本（修库路径 + 前台运行）
├── server.py             # 入口：python3 server.py
├── VERSION               # 当前版本号（在线更新的版本比对依据）
├── README.md             # 本文档：部署与运维说明
├── secpanel/             # 主程序包（Python 标准库，零依赖）
│   ├── app.py            # HTTP 服务：REST API + 静态前端 + 路由
│   ├── db.py             # SQLite WAL：建表、迁移、验证码与审计
│   ├── auth.py           # 注册 / 登录 / 会话 / 登录验证码
│   ├── channel.py        # 短信（阿里云/腾讯云/云片/自定义）+ 邮件 SMTP + 触发条件
│   ├── engine.py         # 安全体检引擎
│   ├── firewall.py       # iptables 主动防御 + AI 流量研判
│   ├── metrics.py        # CPU/内存/磁盘/网络指标采集
│   ├── fix.py            # 修复方案编排与回滚
│   ├── tasks.py          # 定时巡检调度
│   ├── cve.py / intel.py # 漏洞库与情报同步
│   ├── site.py / malware.py  # 站点安全 / 木马查杀
│   ├── report.py         # 报告导出
│   ├── ai.py             # AI 配置与 ReAct 智能体
│   ├── updater.py        # 在线更新：检查 GitHub 更新源 + 下载升级
│   └── static/           # 前端（Vue3 本地文件，免构建即改即生效）
│       ├── index.html
│       ├── app.js
│       └── vue.global.prod.js
└── data/                 # 运行数据（不入 git）
    ├── secpanel.db       # SQLite 数据库（WAL）
    ├── quarantine/       # 木马隔离区
    └── snapshots/        # 修复前快照（回滚用）
```

---

## 五、配置说明（系统设置页）

### 5.1 短信通道

服务商四选一，选中后展示对应配置项：

| 服务商 | 必填项 | 签名算法 |
|---|---|---|
| 阿里云 dysmsapi | AccessKey ID/Secret、短信签名、模板 CODE | POP 3.0 / HMAC-SHA1 |
| 腾讯云 SMS | SecretId/SecretKey、签名、模板 ID、SdkAppId | TC3-HMAC-SHA256 |
| 云片 | apikey、签名、正文模板（含 `{code}`） | apikey + 表单 |
| 自定义 HTTP 网关 | 接口 URL（占位符 `{phone}{code}{sign}{template}{app_id}`） | 透传 GET/POST |

卡片状态显示「已就绪」后可「发送测试短信」验证连通。**签名与模板需先在云服务商控制台审核通过。**

### 5.2 邮件通道（SMTP）

| 邮箱 | 主机 | 端口 | 加密 |
|---|---|---|---|
| QQ 邮箱 | smtp.qq.com | 465 | SSL |
| 163 邮箱 | smtp.163.com | 465 | SSL |
| Gmail | smtp.gmail.com | 587 | STARTTLS |
| 自建 postfix | 按域名解析 | 25 | 明文 |

国内邮箱请在邮箱设置中开启 SMTP 并生成**授权码**（不是登录密码）填入「密码 / 授权码」。

### 5.3 触发条件（须在后台开启）

「账号安全 · 触发条件」共 7 个开关，**开关开 + 通道就绪 + 账号已绑定** 三者同时满足才生效：

- 开放注册
- 短信：注册通知 / 登录通知 / **登录验证码**
- 邮件：注册通知 / 登录通知 / **登录验证码**

开启登录验证码后，登录页自动出现验证码行（6 位数字、5 分钟有效、错 5 次作废、
60 秒重发间隔、5 分钟 8 次限速；账号未绑定通道时跳过校验防锁死）。

### 5.4 AI 配置

面板 →「AI 配置」，填入 OpenAI 兼容接口的 `base_url`、`api_key` 与模型名即可
（支持本地 Ollama、DeepSeek、通义等兼容端点）。密钥仅存本机 SQLite，不回传、不入审计明文。

---

## 六、升级前注意

- 升级只替换 `secpanel/` 程序代码与入口文件，**`data/` 目录（数据库、隔离区、快照）永不覆盖**。
- 升级前自动把现有代码备份到 `data/backups/update-<时间戳>/`，失败可手动回滚。
- 数据库结构变更由 `db.init()` 幂等迁移，无需手工执行 SQL。

---

## 七、在线更新机制

本仓库即官方更新源，面板「系统设置 → 在线升级通道」已接入：

1. **版本比对**：面板读取远端 `VERSION` 文件与本地版本对比（`panel.upgrade_channel`
   决定跟随的分支：`stable`→main、`beta`→beta、`nightly`→nightly，分支不存在时回落 main）。
2. **自定义更新源**：`升级源地址` 可指向私有更新服务器（需提供 `VERSION` 与代码包），
   留空则默认使用本 GitHub 仓库。
3. **一键升级**：检查到新版本后点击「一键升级」→ 面板下载新版代码包 →
   备份旧代码 → 原子替换程序文件 → 自动重启服务。
4. **发布新版本**（维护者）：更新代码并修改根目录 `VERSION`（语义化 `x.y.z`）后推送到
   对应分支，所有跟随该通道的面板即可检查到更新。

---

## 八、常见问题

**Q：启动报 `ModuleNotFoundError: No module named 'secpanel'`？**
在项目根目录运行（`cd hysspanl && bash start.sh`），或用 `python3 server.py`。

**Q：启动报 `GLIBCXX_3.4.xx not found` / 库冲突？**
用 `bash start.sh` 启动，它会把系统库路径前置；或自行设置
`LD_LIBRARY_PATH=/lib64:/usr/lib64`。

**Q：忘记管理员密码？**
`data/secpanel.db` 执行：
`DELETE FROM auth_sessions; UPDATE users SET password_hash=..., salt=...;`
（建议直接删除 users 表后重新注册首个 admin。）

**Q：端口被占用 / 换端口？**
`SECPANEL_PORT=18444 bash start.sh`，或改 systemd 单元的 `Environment`。

**Q：数据会不会在升级时丢失？**
不会。`data/` 被 `.gitignore` 排除、升级脚本同样跳过，数据库升级走幂等迁移。

---

## 九、安全建议

- 面板默认纯 HTTP，公网暴露请自行加反向代理 + HTTPS（nginx/caddy + 证书）。
- 管理员口令 ≥ 12 位并定期更换；登录验证码建议开启（短信或邮件其一）。
- 「系统设置 → 账号安全 → 开放注册」在创建完所需账号后可关闭。
- 审计日志（面板 → 审计日志）建议定期导出留存。

---

## 十、许可证与声明

本项目仅供合法授权范围内的服务器安全运维使用。使用者的行为及后果自行负责。
