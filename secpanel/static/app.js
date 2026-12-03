const { createApp } = Vue;

createApp({
  data() {
    return {
      page: "dashboard",
      pages: [
        { id: "dashboard", icon: "◎", name: "仪表盘" },
        { id: "scan", icon: "▤", name: "安全体检" },
        { id: "intel", icon: "⌬", name: "漏洞库" },
        { id: "site", icon: "⊞", name: "站点安全" },
        { id: "malware", icon: "☣", name: "木马查杀" },
        { id: "findings", icon: "⚠", name: "风险列表" },
        { id: "fw", icon: "◈", name: "防火墙" },
        { id: "fix", icon: "⚒", name: "修复中心" },
        { id: "tasks", icon: "⏱", name: "定时巡检" },
        { id: "audit", icon: "☰", name: "审计日志" },
        { id: "report", icon: "↧", name: "报告导出" },
        { id: "agent", icon: "✦", name: "AI 智能体" },
        { id: "ai", icon: "⚙", name: "AI 配置" },
        { id: "settings", icon: "⚑", name: "系统设置" },
      ],
      auth: { user: null, checked: false, view: "login", username: "", password: "",
              busy: false, err: "", allowRegister: true, sending: false,
              code: "", channel: "", phone: "", email: "",
              cfg: { allow_register: true, sms_verify: false, email_verify: false,
                     sms_on_register: false, sms_on_login: false,
                     email_on_register: false, email_on_login: false,
                     sms_ready: false, email_ready: false },
              scfg: { allow_register: false, sms_verify: false, email_verify: false,
                      sms_on_register: false, sms_on_login: false,
                      email_on_register: false, email_on_login: false,
                      sms_ready: false, email_ready: false },
              cfgSaved: false },
      chan: { sms: {}, email: {}, smsReady: false, emailReady: false,
              saving: false, testing: "", msg: { sms: "", email: "" },
              testPhone: "", testEmail: "",
              profile: { phone: "", email: "" }, binding: false },
      roles: [
        { id: "auto", name: "自动路由（按意图分派角色）" },
        { id: "sys_senior_ops", name: "系统高级运维师" },
        { id: "web_senior_ops", name: "网站高级运维师" },
        { id: "server_senior_ops", name: "服务器高级运维师" },
        { id: "program_senior_engineer", name: "程序高级工程师" },
        { id: "system_senior_engineer", name: "系统高级工程师（总协调）" },
      ],
      summary: null,
      metrics: null,
      _metricsTimer: null,
      findings: [],
      fFilter: { severity: "", status: "open", type: "" },
      scanning: false,
      scanResult: null,
      intel: { sources: [], syncing: false, total: 0, kev: 0 },
      site: { items: [], discovered: [], path: "", newPath: "", scanning: false, result: null },
      malware: { engines: null, rules: [], quarantine: [], scanning: false, result: null,
                 disposing: false, disposeDone: 0 },
      fix: { records: [], openFindings: [], selectedFinding: null, plan: null, busy: false,
             detail: null, guide: null, showAll: false, expandedId: null },
      tasks: { items: [], form: { name: "", task_type: "health", schedule: "", target: "" } },
      audit: { items: [], action: "", showAll: false },
      fw: { status: null, busy: false, banIp: "", banReason: "", analyzing: false,
            lastRun: null, showRules: false },
      panel: { domain: "", upgrade_channel: "stable", upgrade_url: "", upgrade_ready: false,
               version: "0.2.0", busy: false, checking: false, upgrading: false,
               updState: "", updLabel: "未检查", latest: "" },
      quickCmds: ["执行一次安全体检", "最该先修的 3 个问题", "SSH 告警怎么修？",
                  "当前 CPU 最高的进程", "站点有敏感文件泄漏吗？", "木马查杀结果解读",
                  "给出本周巡检建议", "解释最近一次高危风险"],
      aiCfg: {},
      aiTesting: false,
      aiTestResult: null,
      chat: { role: "auto", messages: [], input: "", busy: false, sessionId: null,
              sessions: [], showHistory: false, traces: [] },
      toast: { show: false, text: "", err: false },
      sysLabels: { hostname: "主机名", os: "操作系统", kernel: "内核", uptime_days: "运行天数",
                   cpu_count: "CPU 核数", loadavg: "负载", mem: "内存", disk: "磁盘", is_root: "运行身份" },
    };
  },
  computed: {
    score() { return this.summary ? this.summary.score : null; },
    counts() { return this.summary ? this.summary.counts : { high: 0, medium: 0, low: 0, info: 0 }; },
    scoreColor() {
      const s = this.score ?? 0;
      return s >= 85 ? "var(--green)" : s >= 60 ? "var(--yellow)" : "var(--red)";
    },
    // 修复中心：红色(high)/黄色(medium) 待处理风险及其修复方案
    fixRisky() {
      return (this.fix.openFindings || [])
        .filter(f => f.severity === "high" || f.severity === "medium");
    },
    // 体检三色分列：红 = 失败且高危，黄 = 失败非高危，绿 = 通过/提示
    scanCols() {
      const rs = (this.scanResult && this.scanResult.results) || [];
      return {
        red: rs.filter(f => f.status === "fail" && f.severity === "high"),
        yellow: rs.filter(f => f.status === "fail" && f.severity !== "high"),
        green: rs.filter(f => f.status !== "fail"),
      };
    },
    fixVisible() {
      return this.fix.showAll ? this.fix.records : this.fix.records.slice(0, 10);
    },
    auditVisible() {
      return this.audit.showAll ? this.audit.items : this.audit.items.slice(0, 10);
    },
    malwareHits() {
      const rs = (this.malware.result && this.malware.result.results) || [];
      return rs.filter(f => f.category === "malware" && f.status !== "fixed");
    },
    sparkPeak() {
      const h = (this.metrics && this.metrics.history) || [];
      return h.length ? Math.max(...h.map(p => Math.round(Math.max(p.cpu, p.mem, (p.rx + p.tx) / 1048576)))) : 0;
    },
    // 登录页：是否需要输入验证码（后台开启且通道就绪）
    needLoginCode() {
      const s = this.auth.scfg;
      return this.auth.view === "login" &&
        ((s.sms_verify && s.sms_ready) || (s.email_verify && s.email_ready));
    },
    codeChannels() {
      const s = this.auth.scfg, out = [];
      if (s.sms_verify && s.sms_ready) out.push("sms");
      if (s.email_verify && s.email_ready) out.push("email");
      return out;
    },
    netScale() {
      const h = (this.metrics && this.metrics.history) || [];
      if (!h.length) return 65536;
      return Math.max(65536, ...h.map(p => Math.max(p.rx || 0, p.tx || 0)));
    },
  },
  methods: {
    fmt(ts) { return ts ? new Date(ts * 1000).toLocaleString("zh-CN") : "-"; },
    fmtSys(k) {
      const s = this.summary && this.summary.system; if (!s) return "-";
      if (k === "uptime_days") return s.uptime_days + " 天";
      if (k === "loadavg") return (s.loadavg || []).join(" / ");
      if (k === "mem") return `${Math.round((s.mem_total_mb - s.mem_available_mb) / 1024)}G / ${Math.round(s.mem_total_mb / 1024)}G`;
      if (k === "disk") return `${s.disk_used_pct}% 已用（${s.disk_total_gb}G）`;
      if (k === "is_root") return s.is_root ? "root" : "普通用户（部分检测受限）";
      return s[k] ?? "-";
    },
    toastMsg(text, err = false) {
      this.toast = { show: true, text, err };
      clearTimeout(this._t); this._t = setTimeout(() => (this.toast.show = false), 3200);
    },
    async api(url, opt = {}) {
      const tk = localStorage.getItem("secpanel_token");
      const r = await fetch(url, { headers: { "Content-Type": "application/json",
        ...(tk ? { "Authorization": "Bearer " + tk } : {}) }, ...opt });
      const d = await r.json().catch(() => ({}));
      if (r.status === 401 && d.code === "unauthorized") {
        this.auth.user = null;
        throw new Error("登录已过期，请重新登录");
      }
      if (!r.ok) throw new Error(d.error || r.status);
      return d;
    },
    // ---------------- M5 账号 ----------------
    async checkAuth() {
      this.loadSignupCfg();
      try {
        const d = await this.api("/api/v1/auth/me");
        if (d.logged_in) { this.auth.user = d.user; this.auth.allowRegister = d.user.allow_register; }
      } catch (e) { /* 未登录 */ }
      this.auth.checked = true;
      if (this.auth.user) {
        this.loadSummary(); this.loadFindings(); this.loadAi();
        if (this.page === "dashboard") this.startMetrics();
      }
    },
    // 公开接口：登录/注册页读取验证码方式与通道状态
    async loadSignupCfg() {
      try {
        this.auth.scfg = await this.api("/api/v1/auth/signup-config");
        const cs = this.codeChannels;
        if (cs.length && !cs.includes(this.auth.channel)) this.auth.channel = cs[0];
      } catch (e) { /* 忽略：登录页非必需 */ }
    },
    // 发送登录验证码
    async sendCode() {
      const u = this.auth.username.trim();
      if (!u) { this.auth.err = "请先输入用户名"; return; }
      this.auth.sending = true; this.auth.err = "";
      try {
        const d = await this.api("/api/v1/auth/send-code", { method: "POST",
          body: JSON.stringify({ channel: this.auth.channel || "sms", username: u, scene: "login_code" }) });
        this.toastMsg(d.message || "验证码已发送");
      } catch (e) { this.auth.err = e.message; }
      finally { this.auth.sending = false; }
    },
    async doAuth() {
      const u = this.auth.username.trim(), p = this.auth.password;
      if (!u || !p) { this.auth.err = "请输入用户名和密码"; return; }
      if (this.auth.view === "login" && this.needLoginCode && !this.auth.code.trim()) {
        this.auth.err = "请输入验证码"; return;
      }
      this.auth.busy = true; this.auth.err = "";
      try {
        if (this.auth.view === "register") {
          await this.api("/api/v1/auth/register", { method: "POST",
            body: JSON.stringify({ username: u, password: p,
              phone: this.auth.phone.trim(), email: this.auth.email.trim() }) });
        }
        const d = await this.api("/api/v1/auth/login", { method: "POST",
          body: JSON.stringify({ username: u, password: p,
            verify_channel: this.auth.channel, code: this.auth.code.trim() }) });
        localStorage.setItem("secpanel_token", d.token);
        this.auth.user = { username: d.username, role: d.role };
        this.auth.password = ""; this.auth.code = "";
        this.auth.phone = ""; this.auth.email = "";
        this.toastMsg(`欢迎，${d.username}`);
        this.loadSummary(); this.loadFindings(); this.loadAi();
        if (this.page === "dashboard") this.startMetrics();
      } catch (e) { this.auth.err = e.message; }
      finally { this.auth.busy = false; }
    },
    async doLogout() {
      try { await this.api("/api/v1/auth/logout", { method: "POST", body: "{}" }); } catch (e) {}
      localStorage.removeItem("secpanel_token");
      this.auth.user = null; this.auth.view = "login"; this.auth.err = "";
      this.page = "dashboard";
    },
    async loadAuthCfg() {
      try { this.auth.cfg = await this.api("/api/v1/auth/config"); }
      catch (e) { this.toastMsg(e.message, true); }
    },
    async saveAuthCfg() {
      try {
        this.auth.cfg = await this.api("/api/v1/auth/config", { method: "PUT",
          body: JSON.stringify(this.auth.cfg) });
        this.toastMsg("设置已保存");
      } catch (e) { this.toastMsg(e.message, true); }
    },
    // ---------- 短信通道 / 邮件通道 ----------
    async loadChannelCfg() {
      try {
        const d = await this.api("/api/v1/settings/channel");
        this.chan.sms = d.sms || {}; this.chan.email = d.email || {};
        this.chan.smsReady = !!d.sms_ready; this.chan.emailReady = !!d.email_ready;
      } catch (e) { this.toastMsg(e.message, true); }
    },
    async saveChannel(kind) {
      this.chan.saving = true;
      try {
        const body = {}; body[kind] = this.chan[kind];
        const d = await this.api("/api/v1/settings/channel", { method: "PUT",
          body: JSON.stringify(body) });
        this.chan.sms = d.sms || {}; this.chan.email = d.email || {};
        this.chan.smsReady = !!d.sms_ready; this.chan.emailReady = !!d.email_ready;
        this.auth.cfg.sms_ready = this.chan.smsReady;
        this.auth.cfg.email_ready = this.chan.emailReady;
        this.toastMsg(kind === "sms" ? "短信通道已保存" : "邮件通道已保存");
      } catch (e) { this.toastMsg(e.message, true); }
      finally { this.chan.saving = false; }
    },
    async testChannel(kind) {
      const target = (kind === "sms" ? this.chan.testPhone : this.chan.testEmail).trim();
      if (!target) { this.toastMsg(kind === "sms" ? "请输入测试手机号" : "请输入测试收件邮箱", true); return; }
      this.chan.testing = kind; this.chan.msg[kind] = "";
      try {
        const d = await this.api("/api/v1/settings/channel/test", { method: "POST",
          body: JSON.stringify({ channel: kind, target }) });
        const prefix = d.ok ? "✓ " : "✗ ";
        this.chan.msg[kind] = prefix + (d.message || (d.ok ? "发送成功" : "发送失败"));
        this.toastMsg(this.chan.msg[kind], !d.ok);
      } catch (e) { this.chan.msg[kind] = "✗ " + e.message; this.toastMsg(e.message, true); }
      finally { this.chan.testing = ""; }
    },
    async loadProfile() {
      try { this.chan.profile = await this.api("/api/v1/auth/profile"); } catch (e) { /* 静默 */ }
    },
    async saveProfile() {
      this.chan.binding = true;
      try {
        this.chan.profile = await this.api("/api/v1/auth/profile", { method: "PUT",
          body: JSON.stringify(this.chan.profile) });
        this.toastMsg("手机号 / 邮箱绑定已更新");
      } catch (e) { this.toastMsg(e.message, true); }
      finally { this.chan.binding = false; }
    },
    async loadSummary() { try { this.summary = await this.api("/api/v1/dashboard/summary"); } catch (e) { this.toastMsg(e.message, true); } },
    // ---------- 系统运行指标（仪表盘） ----------
    async loadMetrics() {
      try {
        const d = await this.api("/api/v1/system/metrics");
        // 防御：响应解析失败得到 {} 或字段不全时不写入，避免模板读 undefined 报错
        if (d && d.cpu && d.mem && d.disk && d.net) this.metrics = d;
      } catch (e) { /* 静默：仅仪表盘需要 */ }
    },
    startMetrics() {
      this.loadMetrics();
      clearInterval(this._metricsTimer);
      this._metricsTimer = setInterval(() => { if (this.page === "dashboard" && this.auth.user) this.loadMetrics(); }, 5000);
    },
    stopMetrics() { clearInterval(this._metricsTimer); this._metricsTimer = null; },
    barCls(p) { return p >= 85 ? "crit" : p >= 65 ? "warn" : ""; },
    fmtLoad(l) {
      const a = Array.isArray(l) ? l : [l];
      return a.map(x => Number(x).toFixed(2)).join(" / ");
    },
    fmtBps(b) {
      b = Number(b) || 0;
      if (b < 1024) return b.toFixed(0) + " B/s";
      if (b < 1048576) return (b / 1024).toFixed(1) + " KB/s";
      return (b / 1048576).toFixed(2) + " MB/s";
    },
    fmtSize(mb) {
      mb = Number(mb) || 0;
      if (mb < 1024) return mb.toFixed(0) + " MB";
      return (mb / 1024).toFixed(1) + " GB";
    },
    netBar(bps) {
      // 以 100 MB/s 为满量程
      const h = this.metrics && this.metrics.history;
      const peak = h && h.length ? Math.max(...h.map(p => Math.max(p.rx, p.tx)), 1048576) : 1048576;
      return Math.min(100, Math.round((bps / peak) * 100));
    },
    sparkH(p) {
      // 综合负载：CPU / 内存 / 网络(归一到 10MB/s) 三者最大
      const net = Math.min(100, ((p.rx + p.tx) / 1048576) / 10 * 100);
      return Math.max(4, Math.round(Math.max(p.cpu, p.mem, net)));
    },
    // 折线图：把 history 中 key 序列映射为 SVG polyline 点串（max=纵轴满量程）
    linePts(key, max, w = 100, h = 30) {
      const hist = (this.metrics && this.metrics.history) || [];
      if (hist.length < 2) return "";
      const mx = max || 1;
      const step = w / (hist.length - 1);
      return hist.map((p, i) => {
        const v = Math.max(0, Math.min(mx, Number(p[key]) || 0));
        const y = h - 1 - (v / mx) * (h - 2);
        return (i * step).toFixed(1) + "," + y.toFixed(1);
      }).join(" ");
    },
    // 取 history 最后一个采样点的指标值
    curVal(key) {
      const h = (this.metrics && this.metrics.history) || [];
      return h.length ? (Number(h[h.length - 1][key]) || 0) : 0;
    },
    // ---------- 系统设置：域名绑定 / 升级通道 ----------
    async loadPanelCfg() {
      try {
        const d = await this.api("/api/v1/settings/panel");
        this.panel = Object.assign({}, this.panel, d, { busy: false });
      } catch (e) { this.toastMsg(e.message, true); }
    },
    async savePanelCfg() {
      this.panel.busy = true;
      try {
        const d = await this.api("/api/v1/settings/panel", { method: "PUT",
          body: JSON.stringify({ domain: this.panel.domain,
            upgrade_channel: this.panel.upgrade_channel,
            upgrade_url: this.panel.upgrade_url }) });
        this.panel = Object.assign({}, this.panel, d, { busy: false });
        this.toastMsg(d.domain ? `✓ 已绑定域名 ${d.domain}` : "面板设置已保存");
      } catch (e) { this.panel.busy = false; this.toastMsg(e.message, true); }
    },
    async checkUpgrade() {
      this.panel.checking = true;
      try {
        const d = await this.api("/api/v1/settings/panel/check", { method: "POST",
          body: JSON.stringify({}) });
        if (d.update_available) {
          this.panel.updState = "update";
          this.panel.updLabel = `发现新版本 v${d.latest}`;
          this.panel.latest = d.latest;
          this.toastMsg(`发现新版本 v${d.latest}（当前 v${d.current}），可一键升级`);
        } else {
          this.panel.updState = "uptodate";
          this.panel.updLabel = "已是最新版本";
          this.panel.latest = "";
          this.toastMsg(`已是最新版本 v${d.current}`);
        }
      } catch (e) {
        this.panel.updState = "";
        this.panel.updLabel = "检查失败";
        this.toastMsg(e.message, true);
      } finally { this.panel.checking = false; }
    },
    async upgradePanel() {
      if (!confirm(`确认升级到 v${this.panel.latest}？\n升级前将自动备份当前代码，data/ 数据不受影响。`)) return;
      this.panel.upgrading = true;
      try {
        const d = await this.api("/api/v1/settings/panel/upgrade", { method: "POST",
          body: JSON.stringify({}) });
        this.panel.version = d.to || this.panel.version;
        this.panel.updState = "uptodate";
        this.panel.updLabel = "升级完成 · 重启中";
        this.toastMsg(`✓ ${d.message || "升级完成"}（备份：${d.backup || "-"}）`);
      } catch (e) {
        this.toastMsg(e.message, true);
      } finally { this.panel.upgrading = false; }
    },
    async loadFindings() {
      try {
        const q = new URLSearchParams();
        if (this.fFilter.severity) q.set("severity", this.fFilter.severity);
        if (this.fFilter.status) q.set("status", this.fFilter.status);
        if (this.fFilter.type) q.set("type", this.fFilter.type);
        this.findings = (await this.api("/api/v1/findings?" + q)).items;
      } catch (e) { this.toastMsg(e.message, true); }
    },
    async loadIntel() {
      try {
        const d = await this.api("/api/v1/intel/sources");
        this.intel.sources = d.sources; this.intel.total = d.vuln_total; this.intel.kev = d.kev_total;
        this.intel.sources.forEach(s => { s._t = s.last_run || 0; });
        // 超过 24 小时未同步则自动触发一次
        const last = Math.max(0, ...this.intel.sources.map(s => s._t));
        if (Date.now() / 1000 - last > 86400) {
          this.toastMsg("情报源超过 24 小时未同步，自动触发同步…");
          this.syncIntel();
        }
      } catch (e) { this.toastMsg(e.message, true); }
    },
    async syncIntel() {
      this.intel.syncing = true;
      try {
        const d = await this.api("/api/v1/intel/sync", { method: "POST", body: "{}" });
        const bad = d.results.filter(r => r.status !== "ok");
        this.toastMsg(bad.length ? `同步完成，${bad.length} 个源异常：${bad[0].detail}` : "情报同步完成");
        await this.loadIntel();
      } catch (e) { this.toastMsg("同步失败：" + e.message, true); }
      finally { this.intel.syncing = false; }
    },
    async loadSites() {
      try {
        const d = await this.api("/api/v1/sites");
        this.site.items = d.items; this.site.discovered = d.discovered;
      } catch (e) { this.toastMsg(e.message, true); }
    },
    async addSite() {
      try {
        const d = await this.api("/api/v1/sites", { method: "POST",
          body: JSON.stringify({ path: this.site.newPath.trim() }) });
        this.site.items = d.items; this.site.newPath = ""; this.toastMsg("站点已登记");
      } catch (e) { this.toastMsg(e.message, true); }
    },
    async removeSite(s) {
      try { await this.api(`/api/v1/sites/${s.id}/remove`, { method: "POST", body: "{}" });
        await this.loadSites(); }
      catch (e) { this.toastMsg(e.message, true); }
    },
    async scanSite() {
      this.site.scanning = true;
      try {
        const body = this.site.path.trim() ? { roots: [this.site.path.trim()] } : {};
        this.site.result = await this.api("/api/v1/scan/site", { method: "POST", body: JSON.stringify(body) });
        this.toastMsg(`站点扫描完成，命中 ${this.site.result.results.length} 项`);
        await this.loadFindings(); await this.loadSummary();
      } catch (e) { this.toastMsg("扫描失败：" + e.message, true); }
      finally { this.site.scanning = false; }
    },
    async loadMalware() {
      try {
        this.malware.rules = (await this.api("/api/v1/rules")).items;
        this.malware.quarantine = (await this.api("/api/v1/quarantine")).items;
      } catch (e) { this.toastMsg(e.message, true); }
    },
    async scanMalware() {
      this.malware.scanning = true;
      try {
        this.malware.result = await this.api("/api/v1/scan/malware", { method: "POST", body: "{}" });
        this.malware.engines = this.malware.result.engines;
        this.toastMsg(`查杀完成，命中 ${this.malware.result.stats.hits} 处`);
        await this.loadFindings(); await this.loadMalware();
      } catch (e) { this.toastMsg("查杀失败：" + e.message, true); }
      finally { this.malware.scanning = false; }
    },
    async quarantineF(f, silent) {
      const m = (f.evidence || "").match(/文件：(\S+)/);
      if (!m) { if (!silent) this.toastMsg("无法从证据中解析文件路径", true); return false; }
      f._disposing = true;
      try {
        const d = await this.api("/api/v1/quarantine", { method: "POST",
          body: JSON.stringify({ path: m[1], rule: (f.title.match(/规则 (\S+)/) || [])[1] || "manual" }) });
        f._dispose = d.ok ? "✓ 已隔离：" + m[1] : "✗ " + (d.detail || "失败");
        f._disposing = false;
        if (d.ok) f.status = "fixed";
        if (!silent) this.toastMsg(d.ok ? "已隔离查杀" : d.detail, !d.ok);
        if (d.ok) { await this.loadMalware(); await this.loadFindings(); }
        return !!d.ok;
      } catch (e) {
        f._dispose = "✗ " + e.message; f._disposing = false;
        if (!silent) this.toastMsg(e.message, true);
        return false;
      }
    },
    async disposeAll() {
      const hits = this.malwareHits;
      if (!hits.length) return this.toastMsg("当前没有待处置的木马命中", true);
      if (!confirm(`一键查杀：对 ${hits.length} 条命中逐条隔离？`)) return;
      this.malware.disposing = true; this.malware.disposeDone = 0;
      let ok = 0, fail = 0;
      for (const f of hits) {
        const r = await this.quarantineF(f, true);
        if (r) ok++; else fail++;
        this.malware.disposeDone++;
      }
      this.malware.disposing = false;
      this.toastMsg(fail ? `一键查杀完成：成功 ${ok}，失败 ${fail}` : `一键查杀完成：全部 ${ok} 条已隔离`, !!fail);
      await this.loadMalware(); await this.loadFindings(); await this.loadSummary();
    },
    async toggleRule(r, en) {
      try {
        await this.api(`/api/v1/rules/${r.id}/${en ? "enable" : "disable"}`, { method: "POST", body: "{}" });
        await this.loadMalware();
      } catch (e) { this.toastMsg(e.message, true); }
    },
    async runScan() {
      this.scanning = true;
      try {
        this.scanResult = await this.api("/api/v1/scan/system", { method: "POST", body: "{}" });
        this.toastMsg(`体检完成，安全评分 ${this.scanResult.score}`);
        await this.loadSummary(); await this.loadFindings();
      } catch (e) { this.toastMsg("扫描失败：" + e.message, true); }
      finally { this.scanning = false; }
    },
    async setF(f, act) {
      f._busy = true; f._fb = ""; f._fbOk = false;
      try {
        if (act === "fix") {
          // 一键修复：生成方案（无剧本时由 AI 生成）→ 自动执行 → 人工部分给指引
          await this.autoFix(f);
        } else {
          await this.api(`/api/v1/findings/${f.id}/${act}`, { method: "POST", body: "{}" });
          f._fbOk = true;
          f._fb = act === "ignore" ? "已忽略" : act === "false_positive" ? "已标记误报" :
                   act === "reopen" ? "已恢复为待处理" : "已更新";
          this.toastMsg("✓ " + f._fb);
          await this.loadFindings(); await this.loadSummary();
        }
      } catch (e) {
        f._fbOk = false; f._fb = e.message;
        this.toastMsg("✗ " + e.message, true);
      } finally { f._busy = false; }
    },
    async loadAi() {
      try {
        const d = await this.api("/api/v1/ai/config");
        d.api_key = "";   // 明文不回传，输入框留空表示不修改
        this.aiCfg = d;
      } catch (e) { this.toastMsg(e.message, true); }
    },
    async saveAi() {
      try {
        const body = Object.assign({}, this.aiCfg);
        if (!body.api_key) delete body.api_key;   // 留空不提交，避免覆盖已存密钥
        await this.api("/api/v1/ai/config", { method: "PUT", body: JSON.stringify(body) });
        await this.loadAi(); this.toastMsg("AI 配置已保存"); }
      catch (e) { this.toastMsg(e.message, true); }
    },
    async testAi() {
      this.aiTesting = true; this.aiTestResult = null;
      try { this.aiTestResult = await this.api("/api/v1/ai/test", { method: "POST", body: "{}" }); }
      catch (e) { this.aiTestResult = { ok: false, error: e.message }; }
      finally { this.aiTesting = false; }
    },
    async sendChat() {
      const text = this.chat.input.trim(); if (!text || this.chat.busy) return;
      this.chat.messages.push({ who: "me", text });
      this.chat.input = ""; this.chat.busy = true;
      this.scrollChat();
      try {
        const d = await this.api("/api/v1/agents/chat", { method: "POST",
          body: JSON.stringify({ role: this.chat.role, message: text, session_id: this.chat.sessionId }) });
        this.chat.sessionId = d.session_id || null;
        this.chat.messages.push({ who: "ai", text: d.reply, trace: d.trace,
          meta: { steps: d.steps, tokens: d.tokens, status: d.status, role: d.role } });
      } catch (e) { this.chat.messages.push({ who: "ai", text: "错误：" + e.message }); }
      finally { this.chat.busy = false; this.scrollChat(); }
    },
    sendQuick(q) { if (this.chat.busy) return; this.chat.input = q; this.sendChat(); },
    scrollChat() {
      this.$nextTick(() => {
        const el = this.$refs.chatBox;
        if (el) el.scrollTop = el.scrollHeight;
      });
    },
    clearChat() {
      if (!this.chat.messages.length) return;
      if (!confirm("清空当前对话内容？")) return;
      this.chat.messages = []; this.chat.sessionId = null;
      this.toastMsg("对话已清空");
    },
    exportChat() {
      if (!this.chat.messages.length) return this.toastMsg("暂无对话可导出", true);
      const lines = this.chat.messages.map(m =>
        `[${m.who === "me" ? "我" : "智能体"}] ${m.text}`).join("\n\n");
      const blob = new Blob([`SecPanel AI 智能体对话导出\n${new Date().toLocaleString("zh-CN")}\n\n${lines}`],
        { type: "text/plain;charset=utf-8" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `secpanel-chat-${Date.now()}.txt`;
      a.click(); URL.revokeObjectURL(a.href);
      this.toastMsg("对话已导出");
    },
    roleName(id) { const r = this.roles.find(x => x.id === id); return r ? r.name : id; },
    traceClass(a) {
      if (a === "BLOCKED") return "st-blocked";
      if (a === "APPROVAL_REQUIRED") return "st-approval";
      if (a === "FINISH") return "st-finish";
      return "";
    },
    newChat() { this.chat.messages = []; this.chat.sessionId = null; this.chat.traces = []; },
    async loadSessions() {
      try { this.chat.sessions = (await this.api("/api/v1/agents/sessions")).items; }
      catch (e) { this.toastMsg(e.message, true); }
    },
    async viewTrace(s) {
      try {
        this.chat.traces = (await this.api(
          "/api/v1/agents/traces?session_id=" + encodeURIComponent(s.session_id))).items;
      } catch (e) { this.toastMsg(e.message, true); }
    },
    // ---------- 修复中心 ----------
    // 一键修复：生成方案 → 按风险自动审批执行 → 自动部分完成 / 人工步骤回传指引
    async autoFix(f) {
      f._busy = true; f._fb = ""; f._fbOk = false; f._guide = null; f._plan = null;
      this.fix.busy = true;
      const actor = (this.auth.user && this.auth.user.username) || "admin";
      try {
        const d = await this.api(`/api/v1/fix/${f.id}/plan`, { method: "POST", body: "{}" });
        if (d.error) throw new Error(d.error);
        this.fix.plan = d; this.fix.selectedFinding = f.id; f._plan = d.plan;
        // 审批门禁：低危直接执行 / 中危确认执行 / 高危填审批原因 / 破坏性仅给指引
        const body = { actor, reason: "", confirm: false };
        if (d.risk === "medium") body.confirm = true;
        else if (d.risk === "high") {
          const r = prompt(`「${d.plan.title}」为高危修复，将真实变更系统配置。\n` +
            "请输入审批原因（直接回车使用默认值，将写入审计日志）", "AI 一键修复：已核对方案与证据");
          if (r === null) {
            f._fbOk = false; f._fb = "已取消：高危修复必须填写审批原因";
            this.toastMsg("已取消执行", true); return;
          }
          body.reason = r.trim() || "AI 一键修复";
        }
        const r = await this.api(`/api/v1/fix/${d.id}/approve`, { method: "POST",
          body: JSON.stringify(body) });
        if (r.error) throw new Error(r.error);
        const guide = r.instructions || [];
        if (r.status === "succeeded" && r.partial) {
          f._fbOk = true; f._fb = "自动修复已执行，剩余步骤需人工完成（见指引）";
          f._guide = guide;
          this._setGuide(f, false, d.plan.title, guide, r.output);
          this.toastMsg("✓ 自动部分完成，请按指引完成剩余步骤");
        } else if (r.status === "succeeded") {
          f._fbOk = true; f._fb = "修复成功，复检已通过";
          this._setGuide(f, true, d.plan.title, [], r.output);
          this.toastMsg("✓ 修复成功，复检已通过");
        } else if (r.status === "approved" && r.manual_only) {
          f._fbOk = true; f._fb = "已生成方案，以下步骤需人工执行";
          f._guide = guide;
          this._setGuide(f, false, d.plan.title, guide, "");
          this.toastMsg("已生成人工操作指引");
        } else if (r.status === "failed") {
          f._fbOk = false; f._fb = "执行失败已自动回滚：" + (r.reason || "");
          this._setGuide(f, false, d.plan.title, [], r.output || "");
          this.toastMsg("✗ " + f._fb, true);
        } else {
          f._fbOk = true; f._fb = "状态：" + r.status;
          f._guide = guide.length ? guide : null;
          this._setGuide(f, !guide.length, d.plan.title, guide, r.output || "");
          this.toastMsg("状态：" + r.status);
        }
        await this.loadFix(); await this.loadFindings(); await this.loadSummary();
        if (f._guide) setTimeout(() => { this.page = "fix"; }, 700);   // 有指引 → 跳转修复中心
      } catch (e) {
        f._fbOk = false; f._fb = "修复失败：" + e.message;
        this.toastMsg("✗ " + f._fb, true);
      } finally { f._busy = false; this.fix.busy = false; }
    },
    _setGuide(f, ok, title, steps, output) {
      this.fix.guide = { ok, title, steps: steps || [], output: output || "" };
    },
    async loadFix() {
      try {
        const [rec, f] = await Promise.all([
          this.api("/api/v1/fix/records"), this.api("/api/v1/findings?status=open")]);
        this.fix.records = rec.items; this.fix.openFindings = f.items;
      } catch (e) { this.toastMsg(e.message, true); }
    },
    async genPlan() {
      if (!this.fix.selectedFinding) return this.toastMsg("请先选择待修复项", true);
      this.fix.busy = true; this.fix.plan = null;
      try {
        const d = await this.api(`/api/v1/fix/${this.fix.selectedFinding}/plan`,
          { method: "POST", body: "{}" });
        if (d.error) return this.toastMsg(d.error, true);
        this.fix.plan = d;
        this.toastMsg(`方案已生成：${d.plan.title}（风险 ${d.risk}）`);
        await this.loadFix();
      } catch (e) { this.toastMsg(e.message, true); }
      finally { this.fix.busy = false; }
    },
    riskText(r) { return { low: "低危·自动", medium: "中危·需确认", high: "高危·需审批", destructive: "破坏性·仅人工" }[r] || r; },
    async approveFix(rec, confirm) {
      let reason = "";
      if (rec.risk === "high" || rec.risk === "destructive") {
        reason = prompt(`${this.riskText(rec.risk)}：请输入审批原因（将写入审计）`, "") || "";
        if (!reason) return this.toastMsg("已取消：高危修复必须填写审批原因", true);
      }
      this.fix.busy = true;
      try {
        const d = await this.api(`/api/v1/fix/${rec.id}/approve`, { method: "POST",
          body: JSON.stringify({ actor: "admin", reason, confirm: !!confirm }) });
        if (d.error) return this.toastMsg(d.error, true);
        const rtitle = (rec.plan && rec.plan.title) || rec.check_id;
        if (d.status === "succeeded" && d.partial) {
          this.toastMsg("自动部分完成，剩余步骤需人工执行");
          this.fix.guide = { ok: false, title: rtitle, steps: d.instructions || [],
                             output: d.output || "" };
        } else if (d.status === "succeeded") this.toastMsg("修复执行成功，验证已通过");
        else if (d.status === "approved" && d.manual_only) {
          this.toastMsg("已审批：该操作仅人工执行，见操作指引");
          this.fix.guide = { ok: false, title: rtitle, steps: d.instructions || [], output: "" };
        } else if (d.status === "failed") this.toastMsg(`执行失败已自动回滚：${d.reason}`, true);
        else this.toastMsg("状态：" + d.status);
        if (d.output) this.fix.detail = d.output;
        if (d.instructions) this.fix.detail = d.instructions.join("\n");
        await this.loadFix(); await this.loadFindings(); await this.loadSummary();
      } catch (e) { this.toastMsg(e.message, true); }
      finally { this.fix.busy = false; }
    },
    execPlan() {  // 从刚生成的方案直接执行
      if (this.fix.plan) this.approveFix(this.fix.plan, this.fix.plan.risk === "medium");
    },
    async rollbackFix(rec) {
      if (!confirm(`回滚修复 #${rec.id}？将恢复快照并把 finding 置回待处理`)) return;
      try {
        const d = await this.api(`/api/v1/fix/${rec.id}/rollback`, { method: "POST",
          body: JSON.stringify({ actor: "admin", reason: "manual rollback" }) });
        if (d.error) return this.toastMsg(d.error, true);
        this.toastMsg("已回滚：" + (d.outputs || []).join("；"));
        await this.loadFix(); await this.loadFindings();
      } catch (e) { this.toastMsg(e.message, true); }
    },
    // ---------- 定时巡检 ----------
    async loadTasks() {
      try { this.tasks.items = (await this.api("/api/v1/tasks")).items; }
      catch (e) { this.toastMsg(e.message, true); }
    },
    async addTask() {
      const t = this.tasks.form;
      if (!t.name.trim() || !t.schedule.trim()) return this.toastMsg("名称与调度必填", true);
      try {
        const d = await this.api("/api/v1/tasks", { method: "POST", body: JSON.stringify(t) });
        if (d.error) return this.toastMsg(d.error, true);
        this.tasks.items = d.items;
        this.tasks.form = { name: "", task_type: "health", schedule: "", target: "" };
        this.toastMsg("任务已创建");
      } catch (e) { this.toastMsg(e.message, true); }
    },
    async toggleTask(t) {
      try {
        const d = await this.api(`/api/v1/tasks/${t.id}/${t.enabled ? "disable" : "enable"}`,
          { method: "POST", body: "{}" });
        this.tasks.items = d.items;
      } catch (e) { this.toastMsg(e.message, true); }
    },
    async runTask(t) {
      try {
        const d = await this.api(`/api/v1/tasks/${t.id}/run`, { method: "POST", body: "{}" });
        if (d.error) return this.toastMsg(d.error, true);
        this.toastMsg(`执行完成：${d.status} — ${d.detail}`);
        await this.loadTasks(); await this.loadSummary(); await this.loadFindings();
      } catch (e) { this.toastMsg(e.message, true); }
    },
    async removeTask(t) {
      if (!confirm(`删除任务「${t.name}」？`)) return;
      try {
        const d = await this.api(`/api/v1/tasks/${t.id}/remove`, { method: "POST", body: "{}" });
        this.tasks.items = d.items; this.toastMsg("已删除");
      } catch (e) { this.toastMsg(e.message, true); }
    },
    fmtTs(ts) { return ts ? new Date(ts * 1000).toLocaleString("zh-CN", { hour12: false }) : "-"; },
    taskTypeName(t) { return { health: "体检", scan_cve: "CVE 扫描", scan_site: "站点扫描",
      scan_malware: "木马查杀", fix: "修复执行" }[t] || t; },
    // ---------- 审计 ----------
    async loadAudit() {
      try {
        const q = this.audit.action ? `?action=${encodeURIComponent(this.audit.action)}` : "";
        this.audit.items = (await this.api("/api/v1/audit" + q)).items;
      } catch (e) { this.toastMsg(e.message, true); }
    },
    // ---------- 防火墙 ----------
    async loadFw() {
      try { this.fw.status = await this.api("/api/v1/firewall/status"); }
      catch (e) { this.toastMsg(e.message, true); }
    },
    async fwToggle(on) {
      this.fw.busy = true;
      try {
        this.fw.status = await this.api("/api/v1/firewall/toggle",
          { method: "POST", body: JSON.stringify({ action: on ? "enable" : "disable" }) });
        this.toastMsg(on ? "主动防御已启用" : "主动防御已停用");
      } catch (e) { this.toastMsg(e.message, true); }
      this.fw.busy = false;
    },
    async fwBan() {
      const ip = (this.fw.banIp || "").trim();
      if (!ip) return this.toastMsg("请输入要封禁的 IP", true);
      this.fw.busy = true;
      try {
        this.fw.status = await this.api("/api/v1/firewall/ban",
          { method: "POST", body: JSON.stringify({ ip, reason: this.fw.banReason || "手动封禁" }) });
        this.fw.banIp = ""; this.fw.banReason = "";
        this.toastMsg("已封禁 " + ip);
      } catch (e) { this.toastMsg(e.message, true); }
      this.fw.busy = false;
    },
    async fwUnban(ip) {
      this.fw.busy = true;
      try {
        this.fw.status = await this.api("/api/v1/firewall/unban",
          { method: "POST", body: JSON.stringify({ ip }) });
        this.toastMsg("已解封 " + ip);
      } catch (e) { this.toastMsg(e.message, true); }
      this.fw.busy = false;
    },
    async fwAnalyze() {
      this.fw.analyzing = true;
      try {
        const d = await this.api("/api/v1/firewall/analyze",
          { method: "POST", body: JSON.stringify({ ai: "1" }) });
        this.fw.lastRun = d;
        await this.loadFw();
        this.toastMsg(d.alerts && d.alerts.length
          ? `发现 ${d.alerts.length} 条告警` : "AI 研判：未发现异常");
      } catch (e) { this.toastMsg(e.message, true); }
      this.fw.analyzing = false;
    },
    async fwSetting(key, val) {
      try {
        const body = {}; body[key] = val;
        this.fw.status = await this.api("/api/v1/firewall/settings",
          { method: "POST", body: JSON.stringify(body) });
      } catch (e) { this.toastMsg(e.message, true); }
    },
    fmtTime(ts) { return ts ? new Date(ts * 1000).toLocaleString("zh-CN", { hour12: false }) : "尚未分析"; },
  },
  watch: {
    page(p) {
      if (p === "dashboard") this.startMetrics();
      else this.stopMetrics();
      if (p === "intel") this.loadIntel();
      if (p === "site") this.loadSites();
      if (p === "malware") this.loadMalware();
      if (p === "report") this.loadSummary();
      if (p === "fix") this.loadFix();
      if (p === "fw") this.loadFw();
      if (p === "tasks") this.loadTasks();
      if (p === "audit") this.loadAudit();
      if (p === "agent") this.loadSessions();
      if (p === "settings") { this.loadAuthCfg(); this.loadPanelCfg(); this.loadChannelCfg(); this.loadProfile(); }
    },
  },
  mounted() {
    this.checkAuth();
    if (this.page === "dashboard" && this.auth.user) this.startMetrics();
  },
  beforeUnmount() { this.stopMetrics(); },
}).mount("#app");
