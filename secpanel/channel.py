"""消息通道：短信（国内云服务 / 运营商 API）+ 邮件（SMTP）+ 验证码签发与校验

短信通道参考国内主流云服务与运营商的 API 接入方式（零依赖，标准库实现签名调用）：
  - 阿里云 dysmsapi        POP 签名（HMAC-SHA1）
  - 腾讯云 SMS v20190711   TC3 签名（HMAC-SHA256）
  - 云片网络（运营商短信服务商） apikey + 单发接口
  - 自定义 HTTP API        兼容各运营商 / 三网网关（URL 占位符 {phone} {code} ...）
邮件通道使用标准库 smtplib（SSL 465 / STARTTLS 587 / 明文 25）。
"""
import base64
import hashlib
import hmac
import json
import random
import re
import smtplib
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from email.header import Header
from email.mime.text import MIMEText
from email.utils import formataddr

from . import db

PHONE_RE = re.compile(r"^1[3-9]\d{9}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[a-zA-Z]{2,}$")

SMS_KEYS = ("provider", "region", "access_key", "access_secret", "sign", "template",
            "sdk_appid", "endpoint", "method", "post_format", "notify_template")
EMAIL_KEYS = ("host", "port", "user", "password", "sender", "security", "timeout")

PROVIDERS = {
    "aliyun": "阿里云 · 短信服务 dysmsapi",
    "tencent": "腾讯云 · 短信 SMS",
    "yunpian": "云片网络 · 运营商短信",
    "custom": "自定义 HTTP API（运营商网关）",
}

# ---------------- 配置读取 ----------------
def sms_cfg():
    return {k: (db.get_setting("sms." + k, "") or "").strip() for k in SMS_KEYS}


def email_cfg():
    c = {k: (db.get_setting("email." + k, "") or "").strip() for k in EMAIL_KEYS}
    c["port"] = c.get("port") or "465"
    c["security"] = c.get("security") or "ssl"
    c["timeout"] = c.get("timeout") or "10"
    return c


def sms_ready(cfg=None):
    c = cfg if cfg is not None else sms_cfg()
    p = c.get("provider")
    if p == "aliyun":
        return bool(c.get("access_key") and c.get("access_secret") and c.get("sign") and c.get("template"))
    if p == "tencent":
        return bool(c.get("access_key") and c.get("access_secret") and c.get("sign")
                    and c.get("template") and c.get("sdk_appid"))
    if p == "yunpian":
        return bool(c.get("access_key") and c.get("sign") and c.get("template"))
    if p == "custom":
        return bool(c.get("endpoint"))
    return False


def email_ready(cfg=None):
    c = cfg if cfg is not None else email_cfg()
    return bool(c.get("host") and c.get("user"))


def channel_ready(channel):
    return sms_ready() if channel == "sms" else email_ready()


# ---------------- 发送限速（60s 重发 + 5 分钟窗口 8 次） ----------------
_fail = {}
_MAX_FAIL = 8
_WINDOW = 300
_RESEND_GAP = 60


def _throttled(key, now):
    win, cnt = _fail.get(key, (now, 0))
    if now - win > _WINDOW:
        _fail.pop(key, None)
        return False
    return cnt >= _MAX_FAIL


def _bump(key, now):
    win, cnt = _fail.get(key, (now, 0))
    if now - win > _WINDOW:
        win, cnt = now, 0
    _fail[key] = (win, cnt + 1)


def _clear(key):
    _fail.pop(key, None)


# ---------------- HTTP ----------------
def _http(url, data=None, headers=None, timeout=10, method=None):
    """返回 (status, text)；网络失败 status=0"""
    hdrs = dict(headers or {})
    body = None
    if data is not None:
        if isinstance(data, (dict, list)):
            body = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode()
            hdrs.setdefault("Content-Type", "application/json; charset=utf-8")
        elif isinstance(data, str):
            body = data.encode()
        else:
            body = data
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.read().decode("utf-8", "replace")
        except Exception:
            return e.code, str(e)
    except Exception as e:
        return 0, str(e)


def _pct(s):
    """阿里云 POP 签名要求的 percentEncode（RFC3986，保留 -_.~）"""
    return urllib.parse.quote(str(s), safe="-_.~")


# ---------------- 短信通道实现 ----------------
def _aliyun_send(cfg, phone, code):
    """阿里云 dysmsapi SendSms：POP/HMAC-SHA1 签名"""
    params = {
        "Action": "SendSms",
        "Version": "2017-05-25",
        "Format": "JSON",
        "AccessKeyId": cfg.get("access_key", ""),
        "SignatureMethod": "HMAC-SHA1",
        "SignatureVersion": "1.0",
        "SignatureNonce": random.SystemRandom().getrandbits(64).to_bytes(8, "big").hex(),
        "Timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "PhoneNumbers": phone,
        "SignName": cfg.get("sign", ""),
        "TemplateCode": cfg.get("template", ""),
        "TemplateParam": json.dumps({"code": str(code)}, ensure_ascii=False),
    }
    if cfg.get("region"):
        params["RegionId"] = cfg["region"]
    qs = "&".join(f"{_pct(k)}={_pct(v)}" for k, v in sorted(params.items()))
    to_sign = "GET&%2F&" + _pct(qs)
    sig = base64.b64encode(
        hmac.new((cfg.get("access_secret", "") + "&").encode(), to_sign.encode(), hashlib.sha1).digest()
    ).decode()
    host = cfg.get("endpoint") or "dysmsapi.aliyuncs.com"
    url = f"https://{host}/?{qs}&Signature={_pct(sig)}"
    st, txt = _http(url, timeout=int(cfg.get("_timeout") or 10))
    try:
        j = json.loads(txt)
    except Exception:
        return False, f"HTTP {st}: {txt[:160]}"
    if j.get("Code") == "OK":
        return True, "OK"
    return False, f"{j.get('Code', st)}: {j.get('Message', txt[:160])}"


def _tencent_send(cfg, phone, code):
    """腾讯云 SMS v20190711 SendSms：TC3-HMAC-SHA256 签名"""
    host = "sms.tencentcloudapi.com"
    service, version, action = "sms", "2019-07-11", "SendSms"
    algorithm = "HMAC-SHA256"
    timestamp = int(time.time())
    date = time.strftime("%Y-%m-%d", time.gmtime(timestamp))
    payload = json.dumps({
        "PhoneNumberSet": [phone],
        "SignName": cfg.get("sign", ""),
        "TemplateCode": cfg.get("template", ""),
        "TemplateParamSet": [str(code)],
        "SmsSdkAppId": cfg.get("sdk_appid", ""),
    }, ensure_ascii=False, separators=(",", ":"))
    ct = "application/json; charset=utf-8"
    canonical_headers = f"content-type:{ct}\nhost:{host}\nx-tc-action:{action}\n"
    signed_headers = "content-type;host;x-tc-action"
    canonical_request = ("POST /\n\n" + canonical_headers + "\n" + signed_headers + "\n"
                         + hashlib.sha256(payload.encode()).hexdigest())
    credential_scope = f"{date}/{service}/tc3_request"
    string_to_sign = (f"{algorithm}\n{timestamp}\n{credential_scope}\n"
                      + hashlib.sha256(canonical_request.encode()).hexdigest())
    secret_date = hmac.new(("SecretKey" + cfg.get("access_secret", "")).encode(),
                           date.encode(), hashlib.sha256).digest()
    secret_service = hmac.new(secret_date, service.encode(), hashlib.sha256).digest()
    secret_signing = hmac.new(secret_service, b"tc3_request", hashlib.sha256).digest()
    signature = hmac.new(secret_signing, string_to_sign.encode(), hashlib.sha256).hexdigest()
    authorization = (f"{algorithm} Credential={cfg.get('access_key', '')}/{credential_scope}, "
                     f"SignedHeaders={signed_headers}, Signature={signature}")
    st, txt = _http(f"https://{host}", payload, {
        "Authorization": authorization, "Content-Type": ct,
        "Host": host, "X-TC-Action": action,
        "X-TC-Timestamp": str(timestamp), "X-TC-Version": version,
        "X-TC-Region": cfg.get("region") or "ap-guangzhou",
    })
    try:
        j = json.loads(txt)
    except Exception:
        return False, f"HTTP {st}: {txt[:160]}"
    resp = j.get("Response", {})
    if "Error" in resp:
        e = resp["Error"]
        return False, f"{e.get('Code')}: {e.get('Message')}"
    if resp.get("SendStatusSet") and resp["SendStatusSet"][0].get("Code") == "Ok":
        return True, "OK"
    return False, txt[:160]


def _yunpian_send(cfg, phone, code):
    """云片网络单发接口（运营商通道，签名拼在正文前）"""
    text = (cfg.get("sign") or "") + (cfg.get("template") or "您的验证码是{code}").replace("{code}", str(code))
    data = urllib.parse.urlencode({
        "apikey": cfg.get("access_key", ""), "mobile": phone, "text": text,
    }).encode()
    st, txt = _http("https://sms.yunpian.com/v2/sms/single_send.json", data,
                    {"Content-Type": "application/x-www-form-urlencoded"}, timeout=10)
    try:
        j = json.loads(txt)
    except Exception:
        return False, f"HTTP {st}: {txt[:160]}"
    if j.get("code") == 0:
        return True, "OK"
    return False, f"{j.get('code', st)}: {j.get('msg', txt[:160])}"


def _custom_send(cfg, phone, code):
    """自定义 HTTP API：URL 占位符 {phone}/{code}/{sign}/{template}/{app_id}"""
    url = cfg.get("endpoint", "")
    if not url:
        return False, "未配置接口地址"
    values = {"{phone}": phone, "{code}": str(code), "{sign}": cfg.get("sign", ""),
              "{template}": cfg.get("template", ""), "{app_id}": cfg.get("sdk_appid", "")}
    for k, v in values.items():
        url = url.replace(k, urllib.parse.quote(str(v)))
    method = (cfg.get("method") or "GET").upper()
    if method == "POST":
        fields = {"phone": phone, "code": str(code), "sign": cfg.get("sign", ""),
                  "template": cfg.get("template", ""), "app_id": cfg.get("sdk_appid", "")}
        if (cfg.get("post_format") or "json") == "form":
            st, txt = _http(url, urllib.parse.urlencode(fields).encode(),
                            {"Content-Type": "application/x-www-form-urlencoded"})
        else:
            st, txt = _http(url, fields)
    else:
        st, txt = _http(url)
    if 200 <= st < 300:
        return True, (txt[:120] or "OK")
    return False, f"HTTP {st}: {txt[:160]}"


_SENDERS = {"aliyun": _aliyun_send, "tencent": _tencent_send,
            "yunpian": _yunpian_send, "custom": _custom_send}


def send_sms(phone, code, template=None, cfg=None):
    """发送短信；template 可覆盖模板（通知用独立模板）。返回 (ok, msg)"""
    c = cfg if cfg is not None else sms_cfg()
    if not sms_ready(c):
        return False, "短信通道未配置或配置不完整"
    fn = _SENDERS.get(c.get("provider"))
    if not fn:
        return False, f"未知短信通道: {c.get('provider')}"
    if template:
        c = dict(c)
        c["template"] = template
    try:
        return fn(c, phone, code)
    except Exception as e:
        return False, str(e)


# ---------------- 邮件通道（SMTP） ----------------
def send_mail(to_addr, subject, content, cfg=None):
    """SMTP 发送纯文本邮件。返回 (ok, msg)"""
    c = cfg if cfg is not None else email_cfg()
    if not email_ready(c):
        return False, "邮件通道未配置（需 SMTP 主机与账号）"
    sender = c.get("sender") or c.get("user")
    msg = MIMEText(content, "plain", "utf-8")
    msg["Subject"] = Header(subject, "utf-8")
    msg["From"] = sender if "<" in sender else formataddr(("SecPanel", sender))
    msg["To"] = to_addr
    try:
        port = int(c.get("port") or 465)
    except ValueError:
        port = 465
    try:
        timeout = int(c.get("timeout") or 10)
    except ValueError:
        timeout = 10
    sec = c.get("security") or "ssl"
    if sec == "ssl":
        s = smtplib.SMTP_SSL(c["host"], port, timeout=timeout)
    else:
        s = smtplib.SMTP(c["host"], port, timeout=timeout)
        if sec == "starttls":
            s.starttls()
    try:
        s.login(c.get("user", ""), c.get("password", ""))
        s.sendmail(sender, [to_addr], msg.as_string())
    finally:
        try:
            s.quit()
        except Exception:
            pass
    return True, "OK"


# ---------------- 验证码签发 / 校验 ----------------
SCENE_TITLES = {"login_code": "登录验证码", "test": "通道测试"}


def issue_code(channel, scene, target, username=""):
    """生成 6 位验证码并发送。返回 (ok, err)"""
    target = (target or "").strip()
    if channel == "sms":
        if not PHONE_RE.match(target):
            return False, "手机号格式无效（11 位国内手机号）"
        if not sms_ready():
            return False, "短信通道未配置，请先在「系统设置 → 短信通道」中配置"
    elif channel == "email":
        if not EMAIL_RE.match(target):
            return False, "邮箱格式无效"
        if not email_ready():
            return False, "邮件通道未配置，请先在「系统设置 → 邮件通道」中配置"
    else:
        return False, "通道类型无效"

    now = time.time()
    key = f"code.{channel}.{target}"
    if _throttled(key, now):
        return False, "发送过于频繁，请 5 分钟后再试"
    # 同一目标 60 秒内只允许重发一次（按最近一条签发记录判断，含已使用的）
    with db.conn() as c:
        r = c.execute(
            "SELECT created_at FROM verify_codes WHERE channel=? AND scene=? AND target=? "
            "ORDER BY id DESC LIMIT 1", (channel, scene, target)).fetchone()
    if r and now - r["created_at"] < _RESEND_GAP:
        return False, "验证码发送过于频繁，请 60 秒后再试"
    _bump(key, now)

    code = f"{random.SystemRandom().randint(0, 999999):06d}"
    if channel == "sms":
        ok, msg = send_sms(target, code)
    else:
        title = SCENE_TITLES.get(scene, "验证码")
        body = (f"【SecPanel】{title}\n\n您的验证码为：{code}\n"
                f"5 分钟内有效，请勿转发他人。\n\n"
                f"账号：{username or '-'}\n时间：{time.strftime('%Y-%m-%d %H:%M:%S')}")
        ok, msg = send_mail(target, f"SecPanel {title}", body)
    if not ok:
        return False, f"发送失败：{msg}"
    db.add_verify_code(channel, scene, target, code)
    db.append_audit(username or "?", f"channel.send_{channel}", target,
                    f"scene={scene} ip-target={'*' * 3}")
    return True, ""


def verify_code(channel, scene, target, code):
    return db.check_verify_code(channel, scene, str(target or "").strip(), str(code or "").strip())


# ---------------- 触发条件通知（异步，不阻塞主流程） ----------------
def _notify_body(scene, username, ip):
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    if scene == "register":
        return ("新账号注册提醒", f"账号 {username} 于 {now} 注册成功。\n"
                                 f"来源 IP：{ip or '-'}\n\n—— SecPanel 安全运维面板")
    return ("登录提醒", f"账号 {username} 于 {now} 登录成功。\n"
                       f"来源 IP：{ip or '-'}\n\n—— SecPanel 安全运维面板\n"
                       f"如非本人操作，请立即修改密码。")


def notify(channel, scene, username, target, ip=""):
    """注册 / 登录触发条件：后台异步发送通知（短信或邮件）"""
    def _run():
        try:
            if channel == "sms":
                cfg = sms_cfg()
                send_sms(target, "登录提醒" if scene == "login" else "注册成功",
                         template=cfg.get("notify_template") or None, cfg=cfg)
            else:
                subject, body = _notify_body(scene, username, ip)
                send_mail(target, subject, body)
        except Exception:
            pass
    threading.Thread(target=_run, daemon=True).start()


def trigger_enabled(scene, channel):
    """触发条件开关（注册 / 登录 / 登录验证码）"""
    if scene == "login_code":
        return db.get_setting(f"auth.{'sms_verify' if channel == 'sms' else 'email_verify'}", "0") == "1"
    key = f"auth.{channel}_on_{scene}"
    return db.get_setting(key, "0") == "1"
