#!/usr/bin/env python3
"""Looking glass with QoS, request logs, nodes, and an admin console."""

import csv
import hashlib
import hmac
import io
import ipaddress
import json
import os
import re
import secrets
import socket
import sqlite3
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse
from urllib.request import Request, urlopen

HERE = os.path.dirname(os.path.abspath(__file__))
WWW = os.path.join(HERE, "www")
CONFIG_PATH = os.environ.get("LG_CONFIG", "/etc/looking-glass/config.json")
DATA_DIR = os.environ.get("LG_DATA", "/etc/looking-glass")
DB_PATH = os.path.join(DATA_DIR, "logs.db")
PASS_PATH = os.path.join(DATA_DIR, "admin.pass")
HOST_RE = re.compile(r"^[A-Za-z0-9._:-]{1,253}$")
NODE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
COMMANDS = ("ping", "traceroute", "mtr", "nexttrace", "bgp")
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
MESSAGES = {
    "zh": {
        "bad_port": "登录端口超出范围",
        "bad_addr": "节点地址格式不正确",
        "bad_user": "登录账号格式不正确",
        "bad_key": "密钥路径需为绝对路径",
        "public_only": "只接受公网地址",
        "bad_target": "目标格式不正确",
        "family_mismatch": "地址族与所选协议不一致",
        "resolve_fail": "无法解析该主机名",
        "no_public": "主机名没有可用的公网地址",
        "cmd_off": "该功能已关闭",
        "busy": "当前查询较多，请稍后再试。",
        "rate": "请求过于频繁，请稍后再试。",
        "cooldown": "操作太快，请稍后再试。",
        "ip_busy": "同一地址已有查询在进行。",
        "login_incomplete": "节点登录信息不完整",
        "key_missing": "节点密钥不可用",
        "login_fail": "节点登录或查询失败",
        "router_drop": "路由器连接中断",
        "router_login": "路由器拒绝登录",
        "router_query": "路由器拒绝了这次查询",
        "no_route": "没有找到覆盖 %s 的路由。\n",
        "bad_command": "不支持的命令",
        "no_reply": "没有收到回应。\n",
        "ros_cmd": "该命令不能在 RouterOS 上运行",
        "unauthorized": "未登录",
        "csrf": "校验失败",
        "bad_request": "请求无效",
        "bad_params": "参数错误",
        "missing": "记录不存在",
        "login_lock": "尝试过多，请稍后再试",
        "bad_login": "账号或密码错误",
        "bad_retention": "保留天数或登录有效期超出范围",
        "bad_whitelist": "白名单格式不正确",
        "need_node": "至少保留一个节点",
        "bad_node": "节点参数错误",
        "dup_node": "节点 ID 不能重复",
        "need_enabled": "至少启用一个节点",
        "bad_current": "当前密码不正确",
        "bad_username": "账号需为 3-32 位字母、数字、._-",
        "bad_password": "新密码需为 8 到 72 个字符",
        "bad_request_dot": "请求无效。\n",
        "no_node": "没有可用节点",
        "timeout": "超时，已停止。",
        "unsupported": "该节点不支持这个命令",
        "query_fail": "查询失败。",
    },
    "en": {
        "bad_port": "Login port is out of range",
        "bad_addr": "Node address is invalid",
        "bad_user": "Login username is invalid",
        "bad_key": "Key path must be absolute",
        "public_only": "Only public addresses are accepted",
        "bad_target": "Target format is invalid",
        "family_mismatch": "Address family does not match the selected protocol",
        "resolve_fail": "Unable to resolve that hostname",
        "no_public": "Hostname has no usable public address",
        "cmd_off": "This command is disabled",
        "busy": "Too many queries are running. Try again later.",
        "rate": "Too many requests. Try again later.",
        "cooldown": "Please wait a moment before querying again.",
        "ip_busy": "A query from this address is already running.",
        "login_incomplete": "Node login details are incomplete",
        "key_missing": "Node key is unavailable",
        "login_fail": "Node login or query failed",
        "router_drop": "Router connection closed",
        "router_login": "Router rejected the login",
        "router_query": "Router rejected this query",
        "no_route": "No route covering %s was found.\n",
        "bad_command": "Unsupported command",
        "no_reply": "No reply received.\n",
        "ros_cmd": "This command cannot run on RouterOS",
        "unauthorized": "Not signed in",
        "csrf": "Request check failed",
        "bad_request": "Invalid request",
        "bad_params": "Invalid parameters",
        "missing": "Record not found",
        "login_lock": "Too many attempts. Try again later",
        "bad_login": "Incorrect username or password",
        "bad_retention": "Retention days or session hours are out of range",
        "bad_whitelist": "Whitelist format is invalid",
        "need_node": "Keep at least one node",
        "bad_node": "Node parameters are invalid",
        "dup_node": "Node IDs must be unique",
        "need_enabled": "Enable at least one node",
        "bad_current": "Current password is incorrect",
        "bad_username": "Username must be 3-32 letters, digits, ._-",
        "bad_password": "New password must be 8 to 72 characters",
        "bad_request_dot": "Invalid request.\n",
        "no_node": "No node is available",
        "timeout": "Timed out and stopped.",
        "unsupported": "This node does not support that command",
        "query_fail": "Query failed.",
    },
}
MIME = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
}
CF_NETS = [ipaddress.ip_network(item) for item in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
    "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
)]
DEFAULT_COMMANDS = {name: True for name in COMMANDS}
DEFAULT_QOS = {
    "enabled": True,
    "per_ip_per_min": 8,
    "per_ip_per_hour": 40,
    "per_ip_concurrency": 1,
    "global_concurrency": 2,
    "cooldown_sec": 3,
    "commands": dict(DEFAULT_COMMANDS),
    "whitelist": [],
}

cfg_lock = threading.Lock()
db_lock = threading.Lock()
run_lock = threading.Lock()
qos_lock = threading.Lock()
asn_lock = threading.Lock()
active = 0
active_ip = {}
client_hits = {}
client_last = {}
login_fails = {}
asn_mem = {}
STARTED = time.time()


def default_node():
    return {
        "id": "node1",
        "name": "Node 1",
        "ipv4": "",
        "ipv6": "",
        "enabled": True,
        "ssh_host": "",
        "ssh_port": 22,
        "ssh_user": "",
        "ssh_auth": "password",
        "ssh_password": "",
        "ssh_key": "",
        "ping": "linux",
        "traceroute": "linux",
        "mtr": True,
        "nexttrace": True,
        "bgp": False,
        "ros_host": "",
        "ros_method": "ssh",
        "ros_ssh_port": 22,
        "ros_api_port": 8728,
        "ros_user": "",
        "ros_password": "",
    }


def default_config():
    return {
        "listen": "0.0.0.0",
        "port": 80,
        "site_title": "Looking Glass",
        "site_footer": "Looking Glass",
        "site_host": "",
        "asn": "",
        "nexttrace_bin": "nexttrace",
        "nodes": [default_node()],
        "mounts": [],
        "admin_user": "admin",
        "admin_hash": "",
        "session_hours": 12,
        "retention_days": 14,
        "log_enabled": True,
        "qos": json.loads(json.dumps(DEFAULT_QOS)),
    }


def normalize_lang(value):
    text = str(value or "").strip().lower().replace("_", "-")
    if text.startswith("zh"):
        return "zh"
    if text.startswith("en"):
        return "en"
    return ""


def msg(lang, key, *args):
    table = MESSAGES.get(lang) or MESSAGES["zh"]
    text = table.get(key) or MESSAGES["zh"].get(key) or key
    return text % args if args else text


def translate_exc(lang, exc):
    key = str(exc)
    if key in MESSAGES["zh"]:
        return msg(lang, key)
    return key


def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120000)
    return salt + "$" + digest.hex()


def check_password(password, stored):
    if not stored or "$" not in stored:
        return False
    salt, _digest = stored.split("$", 1)
    return hmac.compare_digest(hash_password(password, salt), stored)


def save_config(cfg):
    os.makedirs(DATA_DIR, exist_ok=True)
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, CONFIG_PATH)


def clean_commands(raw, fallback=None):
    source = fallback or DEFAULT_COMMANDS
    incoming = raw or {}
    return {name: bool(incoming.get(name, source.get(name, True))) for name in COMMANDS}


def clean_whitelist(raw):
    items = []
    seen = set()
    for item in raw or []:
        text = str(item or "").strip()
        if not text or text in seen:
            continue
        try:
            if "/" in text:
                net = ipaddress.ip_network(text, strict=False)
                text = str(net)
            else:
                text = str(ipaddress.ip_address(text))
        except ValueError:
            continue
        seen.add(text)
        items.append(text)
        if len(items) >= 256:
            break
    return items


def place_choice(raw, name):
    value = str((raw or {}).get(name) or "").strip().lower()
    if value in ("off", "linux", "ros"):
        return value
    commands = (raw or {}).get("commands") or {}
    if commands.get(name) is False:
        return "off"
    if str((raw or {}).get("exec") or "") == "router":
        return "ros"
    return "linux"


def flag_choice(raw, name):
    if name in (raw or {}) and not isinstance((raw or {}).get(name), dict):
        value = (raw or {}).get(name)
        if isinstance(value, bool) or value in (0, 1, "0", "1"):
            return bool(value) and str(value) not in ("0",)
    commands = (raw or {}).get("commands") or {}
    if commands.get(name) is False:
        return False
    if str((raw or {}).get("exec") or "") == "router":
        return False
    return True


def clean_port(value, default):
    try:
        port = int(value or default)
    except (TypeError, ValueError):
        port = default
    if port < 1 or port > 65535:
        raise ValueError("bad_port")
    return port


def clean_node(raw, index=0):
    raw = raw or {}
    node_id = str(raw.get("id") or "").strip().lower()
    if not NODE_RE.match(node_id):
        node_id = "node%d" % (index + 1)
    name = str(raw.get("name") or node_id).strip()[:40] or node_id
    ipv4 = str(raw.get("ipv4") or "").strip()
    ipv6 = str(raw.get("ipv6") or "").strip()
    ssh_host = str(raw.get("ssh_host") or raw.get("login_host") or "").strip()
    ssh_user = str(raw.get("ssh_user") or raw.get("login_user") or "").strip()
    ssh_auth = str(raw.get("ssh_auth") or raw.get("login_method") or "password").strip().lower()
    if ssh_auth not in ("password", "key"):
        ssh_auth = "password"
    ssh_key = str(raw.get("ssh_key") or raw.get("login_key") or "").strip()
    ros_host = str(raw.get("ros_host") or raw.get("router") or "").strip()
    ros_method = str(raw.get("ros_method") or "").strip().lower()
    if ros_method not in ("ssh", "api"):
        ros_method = "ssh"
    ros_user = str(raw.get("ros_user") or raw.get("bgp_user") or "").strip()
    for value in (ipv4, ipv6, ssh_host, ros_host):
        if value and not HOST_RE.match(value):
            raise ValueError("bad_addr")
    for value in (ssh_user, ros_user):
        if value and not re.match(r"^[A-Za-z0-9._-]{1,32}$", value):
            raise ValueError("bad_user")
    if ssh_key and (not ssh_key.startswith("/") or not re.match(r"^/[A-Za-z0-9._/-]{1,180}$", ssh_key)):
        raise ValueError("bad_key")
    bgp_on = raw.get("bgp")
    if isinstance(bgp_on, bool):
        bgp = bgp_on
    else:
        bgp = bool((raw.get("commands") or {}).get("bgp", False))
    return {
        "id": node_id,
        "name": name,
        "ipv4": ipv4,
        "ipv6": ipv6,
        "enabled": bool(raw.get("enabled", True)),
        "ssh_host": ssh_host,
        "ssh_port": clean_port(raw.get("ssh_port") or raw.get("login_port"), 22),
        "ssh_user": ssh_user,
        "ssh_auth": ssh_auth,
        "ssh_password": str(raw.get("ssh_password") or raw.get("login_password") or ""),
        "ssh_key": ssh_key,
        "ping": place_choice(raw, "ping"),
        "traceroute": place_choice(raw, "traceroute"),
        "mtr": flag_choice(raw, "mtr"),
        "nexttrace": flag_choice(raw, "nexttrace"),
        "bgp": bgp,
        "ros_host": ros_host,
        "ros_method": ros_method,
        "ros_ssh_port": clean_port(raw.get("ros_ssh_port") or raw.get("bgp_port"), 22),
        "ros_api_port": clean_port(raw.get("ros_api_port"), 8728),
        "ros_user": ros_user,
        "ros_password": str(raw.get("ros_password") or raw.get("bgp_password") or ""),
    }


def normalize_config(cfg):
    qos = json.loads(json.dumps(DEFAULT_QOS))
    qos.update(cfg.get("qos") or {})
    qos["commands"] = clean_commands((cfg.get("qos") or {}).get("commands"), DEFAULT_QOS["commands"])
    qos["whitelist"] = clean_whitelist((cfg.get("qos") or {}).get("whitelist"))
    cfg["qos"] = qos
    nodes = []
    seen = set()
    source = cfg.get("nodes")
    if not source:
        legacy = default_node()
        legacy["id"] = "node1"
        legacy["name"] = str(cfg.get("node") or "Node 1")
        legacy["ipv4"] = str(cfg.get("ipv4") or "")
        legacy["ipv6"] = str(cfg.get("ipv6") or "")
        legacy["router"] = str(cfg.get("router") or "")
        source = [legacy]
    for index, item in enumerate(source):
        node = clean_node(item, index)
        base = node["id"]
        suffix = 2
        while node["id"] in seen:
            node["id"] = "%s-%d" % (base[:28], suffix)
            suffix += 1
        seen.add(node["id"])
        nodes.append(node)
    if not nodes:
        nodes = [default_node()]
    cfg["nodes"] = nodes
    first = next((item for item in nodes if item.get("enabled")), nodes[0])
    cfg["node"] = first["name"]
    cfg["ipv4"] = first["ipv4"]
    cfg["ipv6"] = first["ipv6"]
    cfg.pop("nms_db", None)
    cfg.pop("router", None)
    cfg["site_title"] = str(cfg.get("site_title") or "Looking Glass")[:80]
    cfg["site_footer"] = str(cfg.get("site_footer") or cfg["site_title"])[:80]
    cfg["site_host"] = str(cfg.get("site_host") or "")[:120]
    cfg["asn"] = str(cfg.get("asn") or "")[:16]
    binary = str(cfg.get("nexttrace_bin") or "nexttrace")
    if not re.match(r"^[A-Za-z0-9_./-]{1,120}$", binary):
        binary = "nexttrace"
    cfg["nexttrace_bin"] = binary
    return cfg


def load_config():
    cfg = default_config()
    changed = False
    if os.path.isfile(CONFIG_PATH):
        with open(CONFIG_PATH, encoding="utf-8") as fh:
            loaded = json.load(fh)
        cfg.update(loaded)
    else:
        changed = True
    before = json.dumps(cfg, sort_keys=True)
    cfg = normalize_config(cfg)
    if json.dumps(cfg, sort_keys=True) != before:
        changed = True
    if not cfg.get("admin_hash"):
        password = secrets.token_urlsafe(12)
        cfg["admin_user"] = cfg.get("admin_user") or "admin"
        cfg["admin_hash"] = hash_password(password)
        changed = True
        with open(PASS_PATH, "w", encoding="utf-8") as fh:
            fh.write(password + "\n")
        os.chmod(PASS_PATH, 0o600)
    if changed:
        save_config(cfg)
    return cfg


CFG = load_config()


def current_cfg():
    with cfg_lock:
        return json.loads(json.dumps(CFG))


def update_cfg(mutator):
    global CFG
    with cfg_lock:
        cfg = json.loads(json.dumps(CFG))
        mutator(cfg)
        cfg = normalize_config(cfg)
        save_config(cfg)
        CFG = cfg
        return json.loads(json.dumps(CFG))


def connect_db():
    os.makedirs(DATA_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS visits (
            id INTEGER PRIMARY KEY,
            ts INTEGER NOT NULL,
            ip TEXT, edge_ip TEXT, via_cf INTEGER,
            cf_ray TEXT, cf_country TEXT, cf_colo TEXT,
            method TEXT, scheme TEXT, host TEXT, path TEXT,
            command TEXT, target TEXT, resolved TEXT, family TEXT,
            status INTEGER, result TEXT, dur_ms INTEGER,
            ua TEXT, browser TEXT, os TEXT, device TEXT, bot INTEGER,
            referer TEXT, detail TEXT, asn TEXT, as_org TEXT, node TEXT
        );
        CREATE INDEX IF NOT EXISTS visits_ts ON visits(ts);
        CREATE INDEX IF NOT EXISTS visits_ip ON visits(ip);
        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            csrf TEXT NOT NULL,
            user TEXT NOT NULL,
            ip TEXT,
            expires INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS asn_cache (
            ip TEXT PRIMARY KEY,
            asn TEXT,
            as_org TEXT,
            prefix TEXT,
            ts INTEGER
        );
        """
    )
    cols = {row[1] for row in conn.execute("PRAGMA table_info(visits)")}
    for name in ("asn", "as_org", "node"):
        if name not in cols:
            conn.execute("ALTER TABLE visits ADD COLUMN %s TEXT" % name)
    conn.commit()
    return conn


DB = connect_db()


def db_exec(sql, args=()):
    with db_lock:
        cur = DB.execute(sql, args)
        DB.commit()
        return cur


def db_query(sql, args=()):
    with db_lock:
        return [dict(row) for row in DB.execute(sql, args).fetchall()]


def purge_logs():
    days = int(current_cfg().get("retention_days") or 14)
    cutoff = int((time.time() - days * 86400) * 1000)
    db_exec("DELETE FROM visits WHERE ts < ?", (cutoff,))
    db_exec("DELETE FROM sessions WHERE expires < ?", (int(time.time()),))
    db_exec("DELETE FROM asn_cache WHERE ts < ?", (int(time.time()) - 7 * 86400,))


def from_cloudflare(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in CF_NETS)


def parse_ua(ua):
    text = ua or ""
    low = text.lower()
    bot = 0
    browser = "unknown"
    os_name = "unknown"
    device = "desktop"
    if any(token in low for token in ("bot", "spider", "crawl", "curl/", "wget", "python-requests")):
        bot = 1
        device = "bot"
        browser = "bot"
    elif "edg/" in low:
        browser = "Edge"
    elif "chrome/" in low and "chromium" not in low:
        browser = "Chrome"
    elif "firefox/" in low:
        browser = "Firefox"
    elif "safari/" in low:
        browser = "Safari"
    if "android" in low:
        os_name = "Android"
        device = "mobile"
    elif "iphone" in low or "ipad" in low:
        os_name = "iOS"
        device = "mobile" if "iphone" in low else "tablet"
    elif "mac os" in low:
        os_name = "macOS"
    elif "windows" in low:
        os_name = "Windows"
    elif "linux" in low:
        os_name = "Linux"
    return browser, os_name, device, bot


def public_ip(value):
    ip = ipaddress.ip_address(value)
    if not ip.is_global:
        raise ValueError("public_only")
    return ip


def resolve_target(raw, family):
    text = (raw or "").strip()
    if not text or not HOST_RE.match(text):
        raise ValueError("bad_target")
    want = {"ipv4": 4, "ipv6": 6}.get(family)
    try:
        ip = public_ip(text)
        if want and ip.version != want:
            raise ValueError("family_mismatch")
        return str(ip), ip.version
    except ValueError as exc:
        if str(exc) in ("public_only", "family_mismatch"):
            raise
    flags = socket.AF_INET if want == 4 else socket.AF_INET6 if want == 6 else 0
    try:
        infos = socket.getaddrinfo(text, None, flags, socket.SOCK_STREAM)
    except socket.gaierror:
        raise ValueError("resolve_fail")
    chosen = []
    for info in infos:
        addr = info[4][0]
        try:
            ip = public_ip(addr)
        except ValueError:
            continue
        if want and ip.version != want:
            continue
        chosen.append(ip)
    if not chosen:
        raise ValueError("no_public")
    if not want:
        v4 = [ip for ip in chosen if ip.version == 4]
        ip = v4[0] if v4 else chosen[0]
    else:
        ip = chosen[0]
    return str(ip), ip.version


def ip_allowed(ip, items):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for item in items or []:
        try:
            if "/" in item:
                if addr in ipaddress.ip_network(item, strict=False):
                    return True
            elif addr == ipaddress.ip_address(item):
                return True
        except ValueError:
            continue
    return False


def enabled_nodes(cfg=None):
    cfg = cfg or current_cfg()
    return [node for node in cfg.get("nodes") or [] if node.get("enabled")]


def find_node(node_id, cfg=None):
    cfg = cfg or current_cfg()
    nodes = enabled_nodes(cfg)
    if not nodes:
        return None
    if node_id:
        for node in nodes:
            if node["id"] == node_id:
                return node
    return nodes[0]


def node_commands(node, cfg=None):
    cfg = cfg or current_cfg()
    global_cmds = (cfg.get("qos") or {}).get("commands") or {}
    local_cmds = (node or {}).get("commands") or {}
    names = []
    for name in COMMANDS:
        if not global_cmds.get(name, True) or not local_cmds.get(name, True):
            continue
        if name in ("ping", "traceroute"):
            place = (node or {}).get(name) or "off"
            if place == "linux" and not linux_ready(node):
                continue
            if place == "ros" and not ros_ready(node):
                continue
            if place not in ("linux", "ros"):
                continue
        elif name in ("mtr", "nexttrace"):
            if not (node or {}).get(name) or not linux_ready(node):
                continue
        elif name == "bgp":
            if not (node or {}).get("bgp") or not ros_ready(node):
                continue
        names.append(name)
    return names


def public_nodes(cfg=None):
    cfg = cfg or current_cfg()
    rows = []
    for node in enabled_nodes(cfg):
        rows.append({
            "id": node["id"],
            "name": node["name"],
            "ipv4": node.get("ipv4") or "",
            "ipv6": node.get("ipv6") or "",
            "commands": node_commands(node, cfg),
        })
    return rows


def qos_check(ip, command, node, lang="zh"):
    cfg = current_cfg()
    qos = cfg.get("qos") or DEFAULT_QOS
    if command not in node_commands(node, cfg):
        return msg(lang, "cmd_off")
    now = time.time()
    global_conc = max(1, int(qos.get("global_concurrency") or 2))
    trusted = ip_allowed(ip, qos.get("whitelist") or [])
    if not qos.get("enabled", True) or trusted:
        with run_lock:
            if active >= global_conc:
                return msg(lang, "busy")
        return ""
    per_min = max(1, int(qos.get("per_ip_per_min") or 8))
    per_hour = max(per_min, int(qos.get("per_ip_per_hour") or 40))
    cooldown = max(0, int(qos.get("cooldown_sec") or 0))
    per_ip_conc = max(1, int(qos.get("per_ip_concurrency") or 1))
    with qos_lock:
        hits = [stamp for stamp in client_hits.get(ip, []) if now - stamp < 3600]
        recent = [stamp for stamp in hits if now - stamp < 60]
        if len(recent) >= per_min or len(hits) >= per_hour:
            client_hits[ip] = hits
            return msg(lang, "rate")
        last = client_last.get(ip) or 0
        if cooldown and now - last < cooldown:
            return msg(lang, "cooldown")
        if active_ip.get(ip, 0) >= per_ip_conc:
            return msg(lang, "ip_busy")
        with run_lock:
            if active >= global_conc:
                return msg(lang, "busy")
        hits.append(now)
        client_hits[ip] = hits
        client_last[ip] = now
    return ""


def begin_job(ip):
    global active
    with run_lock:
        active += 1
    with qos_lock:
        active_ip[ip] = active_ip.get(ip, 0) + 1


def end_job(ip):
    global active
    with run_lock:
        active = max(0, active - 1)
    with qos_lock:
        left = active_ip.get(ip, 1) - 1
        if left <= 0:
            active_ip.pop(ip, None)
        else:
            active_ip[ip] = left


def local_addresses():
    found = {"127.0.0.1", "::1"}
    try:
        proc = subprocess.run(["ip", "-o", "addr"], capture_output=True, text=True, timeout=3)
        for token in re.findall(r"\binet6?\s+(\S+)", proc.stdout or ""):
            found.add(token.split("/")[0])
    except Exception:
        pass
    return found


def is_local_host(host):
    text = (host or "").strip().lower()
    if text in ("", "localhost"):
        return True
    try:
        return str(ipaddress.ip_address(text)) in local_addresses()
    except ValueError:
        return False


def linux_ready(node):
    host = (node or {}).get("ssh_host") or ""
    if is_local_host(host) and not (node or {}).get("ssh_user"):
        return True
    return bool(host and (node or {}).get("ssh_user") and (
        (node or {}).get("ssh_auth") == "key" and (node or {}).get("ssh_key")
        or (node or {}).get("ssh_auth") != "key" and (node or {}).get("ssh_password")
    ))


def ros_ready(node):
    return bool((node or {}).get("ros_host") and (node or {}).get("ros_user") and (node or {}).get("ros_password"))


def linux_login(node):
    return {
        "host": (node or {}).get("ssh_host") or "127.0.0.1",
        "port": int((node or {}).get("ssh_port") or 22),
        "user": (node or {}).get("ssh_user") or "",
        "method": (node or {}).get("ssh_auth") or "password",
        "password": (node or {}).get("ssh_password") or "",
        "key": (node or {}).get("ssh_key") or "",
    }


def ros_login(node):
    method = (node or {}).get("ros_method") or "ssh"
    port = (node or {}).get("ros_api_port") if method == "api" else (node or {}).get("ros_ssh_port")
    return {
        "host": (node or {}).get("ros_host") or "",
        "port": int(port or (8728 if method == "api" else 22)),
        "user": (node or {}).get("ros_user") or "",
        "method": "password",
        "password": (node or {}).get("ros_password") or "",
        "key": "",
        "api": method == "api",
    }


def ssh_exec(login, command, timeout):
    if not login.get("host") or not login.get("user"):
        raise RuntimeError("login_incomplete")
    script = "/tmp/lg-askpass"
    if not os.path.isfile(script):
        with open(script, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\nprintf '%s\\n' \"$LG_SSH_PASS\"\n")
        os.chmod(script, 0o700)
    env = os.environ.copy()
    env["LG_SSH_PASS"] = login.get("password") or ""
    env["SSH_ASKPASS"] = script
    env["SSH_ASKPASS_REQUIRE"] = "force"
    env["DISPLAY"] = "none"
    cmd = [
        "ssh",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "UserKnownHostsFile=/tmp/lg-known",
        "-o", "ConnectTimeout=6",
        "-p", str(login.get("port") or 22),
    ]
    if login.get("method") == "key":
        if not login.get("key") or not os.path.isfile(login.get("key")):
            raise RuntimeError("key_missing")
        cmd.extend([
            "-o", "PreferredAuthentications=publickey",
            "-o", "PasswordAuthentication=no",
            "-i", login.get("key"),
        ])
    else:
        cmd.extend([
            "-o", "PreferredAuthentications=password",
            "-o", "PubkeyAuthentication=no",
            "-o", "NumberOfPasswordPrompts=1",
        ])
    cmd.extend(["%s@%s" % (login.get("user"), login.get("host")), command])
    proc = subprocess.run(
        cmd, env=env, stdin=subprocess.DEVNULL,
        capture_output=True, text=True, timeout=timeout,
    )
    if proc.returncode != 0 and not proc.stdout:
        raise RuntimeError("login_fail")
    return proc.stdout or ""


def api_words(sock, words):
    def encode_len(n):
        if n < 0x80:
            return bytes([n])
        if n < 0x4000:
            return bytes([((n >> 8) & 0xFF) | 0x80, n & 0xFF])
        if n < 0x200000:
            return bytes([((n >> 16) & 0xFF) | 0xC0, (n >> 8) & 0xFF, n & 0xFF])
        if n < 0x10000000:
            return bytes([((n >> 24) & 0xFF) | 0xE0, (n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF])
        return b"\xF0" + n.to_bytes(4, "big")

    def read_exact(n):
        buf = b""
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise RuntimeError("router_drop")
            buf += chunk
        return buf

    def read_len():
        first = read_exact(1)[0]
        if first < 0x80:
            return first
        if first < 0xC0:
            return ((first & 0x3F) << 8) + read_exact(1)[0]
        if first < 0xE0:
            rest = read_exact(2)
            return ((first & 0x1F) << 16) + (rest[0] << 8) + rest[1]
        if first < 0xF0:
            rest = read_exact(3)
            return ((first & 0x0F) << 24) + (rest[0] << 16) + (rest[1] << 8) + rest[2]
        rest = read_exact(4)
        return int.from_bytes(rest, "big")

    if words is not None:
        payload = b"".join(encode_len(len(word.encode())) + word.encode() for word in words) + b"\x00"
        sock.sendall(payload)
    sentence = []
    while True:
        size = read_len()
        if size == 0:
            return sentence
        sentence.append(read_exact(size).decode("utf-8", "replace"))


def ros_api(login, sentences, timeout):
    sock = socket.create_connection((login["host"], login["port"]), 6)
    sock.settimeout(timeout)
    try:
        reply = api_words(sock, ["/login", "=name=" + login["user"], "=password=" + login["password"]])
        if not reply or reply[0] == "!trap":
            raise RuntimeError("router_login")
        rows = []
        for sentence in sentences:
            reply = api_words(sock, sentence)
            while True:
                if not reply:
                    break
                if reply[0] == "!done":
                    break
                if reply[0] == "!trap":
                    raise RuntimeError("router_query")
                if reply[0] == "!re":
                    rows.append(reply)
                reply = api_words(sock, None)
                if not reply:
                    break
        return rows
    finally:
        sock.close()


def api_attr(words, key):
    prefix = "=" + key + "="
    for word in words:
        if word.startswith(prefix):
            return word[len(prefix):]
    return ""


def format_routes(ip, routes, lang="zh"):
    if not routes:
        return msg(lang, "no_route", ip)
    best = max(item["plen"] for item in routes)
    picked = [item for item in routes if item["plen"] == best]
    bgp_rows = [item for item in picked if item["as_path"]]
    show = bgp_rows or picked
    show.sort(key=lambda item: (not item["active"], item["as_path"]))
    lines = ["BGP lookup for %s" % ip, "Best prefix: %s" % show[0]["prefix"], ""]
    for item in show:
        mark = "best" if item["active"] else "alt"
        path = item["as_path"].replace(",", " ") if item["as_path"] else "-"
        lines.append("%-4s  %s" % (mark, item["prefix"]))
        lines.append("      as-path     %s" % path)
        lines.append("      origin      %s" % (item["origin"] or "-"))
        lines.append("      local-pref  %s" % (item["local_pref"] or "-"))
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def terse_field(line, key):
    match = re.search(r"(?:^|\s)%s=(\S+)" % re.escape(key), line)
    return match.group(1) if match else ""


def route_from_terse(ip, line):
    dst = terse_field(line, "dst-address")
    if not dst:
        return None
    try:
        net = ipaddress.ip_network(dst, strict=False)
    except ValueError:
        return None
    if ipaddress.ip_address(ip) not in net:
        return None
    return {
        "prefix": str(net),
        "plen": net.prefixlen,
        "as_path": terse_field(line, "bgp.as-path"),
        "local_pref": terse_field(line, "bgp.local-pref"),
        "origin": terse_field(line, "bgp.origin"),
        "active": "contribution=active" in line or line.strip().startswith("A"),
    }


def route_from_api(ip, words):
    dst = api_attr(words, "dst-address")
    if not dst:
        return None
    try:
        net = ipaddress.ip_network(dst, strict=False)
    except ValueError:
        return None
    if ipaddress.ip_address(ip) not in net:
        return None
    active = api_attr(words, "contribution") == "active" or api_attr(words, "active") in ("true", "yes")
    return {
        "prefix": str(net),
        "plen": net.prefixlen,
        "as_path": api_attr(words, "bgp.as-path"),
        "local_pref": api_attr(words, "bgp.local-pref"),
        "origin": api_attr(words, "bgp.origin"),
        "active": active,
    }


def api_prefix_routes(login, ip, plen):
    addr = ipaddress.ip_address(ip)
    network = ipaddress.ip_network("%s/%d" % (addr, plen), strict=False)
    rows = ros_api(login, [[
        "/routing/route/print",
        "=.proplist=dst-address,bgp.as-path,bgp.local-pref,bgp.origin,contribution,active",
        "?dst-address=%s" % network,
    ]], 20)
    found = []
    for row in rows:
        item = route_from_api(ip, row)
        if item:
            found.append(item)
    return found


def bgp_lookup_api(ip, node, lang="zh"):
    login = ros_login(node)
    start = ipaddress.ip_address(ip).max_prefixlen
    batch = 4
    plen = start
    while plen >= 0:
        group = list(range(plen, max(-1, plen - batch), -1))
        hits = {}
        with ThreadPoolExecutor(max_workers=len(group)) as pool:
            futs = {pool.submit(api_prefix_routes, login, ip, item): item for item in group}
            for fut in as_completed(futs):
                routes = fut.result()
                if routes:
                    hits[futs[fut]] = routes
        if hits:
            return format_routes(ip, hits[max(hits)], lang)
        plen -= batch
    return format_routes(ip, [], lang)


def bgp_lookup_ssh(ip, node, lang="zh"):
    login = ros_login(node)
    login["api"] = False
    login["port"] = int(node.get("ros_ssh_port") or 22)
    command = (
        ':put "===START==="; '
        ':do { /routing route print terse where %s in dst-address } on-error={ :put "ERR bgp" }; '
        ':put "===DONE===";'
    ) % ip
    text = ssh_exec(login, command, 18)
    if "ERR bgp" in text:
        raise RuntimeError("router_query")
    routes = []
    for line in text.splitlines():
        item = route_from_terse(ip, line)
        if item:
            routes.append(item)
    return format_routes(ip, routes, lang)


def bgp_lookup(ip, node, lang="zh"):
    public_ip(ip)
    # API equality cannot ask which prefixes cover an address, so the CLI
    # longest-match query is used first. API remains the fallback.
    try:
        return bgp_lookup_ssh(ip, node, lang)
    except Exception:
        if (node or {}).get("ros_method") == "api":
            return bgp_lookup_api(ip, node, lang)
        raise


def tool_command(command, ip, version):
    if command == "ping":
        args = ["ping", "-c", "4", "-W", "2"]
        if version == 6:
            args.insert(1, "-6")
        args.append(ip)
        return args, 16
    if command == "traceroute":
        args = ["traceroute", "-n", "-w", "2", "-q", "1", "-m", "20"]
        if version == 6:
            args.insert(1, "-6")
        args.append(ip)
        return args, 45
    if command == "mtr":
        args = ["mtr", "-rw", "-c", "5", "-n"]
        if version == 6:
            args.append("-6")
        args.append(ip)
        return args, 30
    if command == "nexttrace":
        binary = current_cfg().get("nexttrace_bin") or "nexttrace"
        args = [binary, "-e", "-M", "-k", "-q", "1"]
        if version == 6:
            args.append("-6")
        else:
            args.append("-4")
        args.append(ip)
        return args, 75
    raise ValueError("bad_command")


def ros_hop_label(section):
    text = str(section or "").strip()
    if text.isdigit():
        return str(int(text) + 1)
    return text or "?"


def ros_rtt(value):
    text = str(value or "").strip()
    if not text or text == "timeout":
        return text or "-"
    if text.endswith("ms") or "ms" in text:
        return text
    return text + " ms"


def format_ros_trace_api(rows, lang="zh"):
    hops = {}
    order = []
    for row in rows:
        section = api_attr(row, ".section")
        if section == "":
            continue
        if section not in hops:
            order.append(section)
        prev = hops.get(section)
        addr = api_attr(row, "address")
        if prev is None or addr or not api_attr(prev, "address"):
            hops[section] = row
    lines = []
    for section in order:
        row = hops[section]
        addr = api_attr(row, "address")
        last = api_attr(row, "last") or api_attr(row, "avg")
        if not addr:
            addr = "*"
            if last in ("", "0", "0.0", "0ms"):
                last = "timeout"
        lines.append("%2s  %s  %s" % (ros_hop_label(section), addr, ros_rtt(last)))
    return "\n".join(lines) + ("\n" if lines else msg(lang, "no_reply"))


def format_ros_trace_ssh(text, lang="zh"):
    block = (text or "").rsplit("Columns:", 1)[-1]
    lines = []
    for line in block.splitlines():
        parts = line.split()
        if not parts or not parts[0].isdigit():
            continue
        addr = "*"
        rtt = "-"
        for token in parts[1:]:
            if token.endswith("%") or token.isdigit():
                continue
            if token == "timeout":
                rtt = "timeout"
                continue
            if addr == "*" and ("." in token or ":" in token):
                addr = token
                continue
            if rtt == "-" and (token.endswith("ms") or token.replace(".", "", 1).isdigit()):
                rtt = ros_rtt(token)
        lines.append("%2s  %s  %s" % (ros_hop_label(parts[0]), addr, rtt))
    return "\n".join(lines) + ("\n" if lines else (text or msg(lang, "no_reply")))


def ros_tool(command, ip):
    public_ip(ip)
    if command == "ping":
        return "/ping address=%s count=4" % ip, 16
    if command == "traceroute":
        return "/tool traceroute address=%s count=1 max-hops=20" % ip, 45
    raise RuntimeError("ros_cmd")


def ros_api_tool(node, command, ip, lang="zh"):
    login = ros_login(node)
    login["api"] = True
    login["port"] = int(node.get("ros_api_port") or 8728)
    if command == "ping":
        rows = ros_api(login, [["/ping", "=address=" + ip, "=count=4"]], 16)
        lines = []
        for row in rows:
            host = api_attr(row, "host") or api_attr(row, "address") or ip
            lines.append("%s  %s  %s" % (api_attr(row, "seq") or "-", host, api_attr(row, "time") or "-"))
        return "\n".join(lines) + ("\n" if lines else msg(lang, "no_reply"))
    if command == "traceroute":
        rows = ros_api(login, [["/tool/traceroute", "=address=" + ip, "=count=1", "=max-hops=20"]], 45)
        return format_ros_trace_api(rows, lang)
    raise RuntimeError("ros_cmd")


def remote_tool(command, ip, version):
    args, timeout = tool_command(command, ip, version)
    return " ".join(args), timeout


def run_linux(node, command, ip, version):
    args, timeout = tool_command(command, ip, version)
    login = linux_login(node)
    if is_local_host(login["host"]) and not login["user"]:
        return None, args, timeout
    text = ssh_exec(login, " ".join(args), timeout)
    return text, None, timeout


def cymru_name(ip):
    addr = ipaddress.ip_address(ip)
    if addr.version == 4:
        return ".".join(reversed(str(addr).split("."))) + ".origin.asn.cymru.com"
    nibbles = addr.exploded.replace(":", "")
    return ".".join(reversed(nibbles)) + ".origin6.asn.cymru.com"


def txt_lookup(name):
    try:
        proc = subprocess.run(
            ["nslookup", "-type=TXT", name],
            capture_output=True, text=True, timeout=3,
        )
    except Exception:
        return ""
    match = re.search(r'text = "([^"]+)"', proc.stdout or "")
    return match.group(1) if match else ""


def ripe_asn(ip):
    try:
        with urlopen("https://stat.ripe.net/data/network-info/data.json?resource=%s" % ip, timeout=4) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        asns = ((data.get("data") or {}).get("asns") or [])
        prefix = (data.get("data") or {}).get("prefix") or ""
        if asns:
            return str(asns[0]), prefix
    except Exception:
        return "", ""
    return "", ""


def backfill_asn():
    rows = db_query("SELECT DISTINCT ip FROM visits WHERE (asn IS NULL OR asn = '') AND ip != '' LIMIT 80")
    for row in rows:
        asn, org = lookup_asn(row["ip"])
        if asn:
            db_exec("UPDATE visits SET asn = ?, as_org = ? WHERE ip = ? AND (asn IS NULL OR asn = '')", (asn, org, row["ip"]))


def lookup_asn(ip):
    if not ip:
        return "", ""
    now = int(time.time())
    with asn_lock:
        cached = asn_mem.get(ip)
        if cached and now - cached[2] < 86400:
            return cached[0], cached[1]
    rows = db_query("SELECT asn, as_org, ts FROM asn_cache WHERE ip = ?", (ip,))
    if rows and now - int(rows[0].get("ts") or 0) < 7 * 86400:
        asn = rows[0].get("asn") or ""
        org = rows[0].get("as_org") or ""
        with asn_lock:
            asn_mem[ip] = (asn, org, now)
        return asn, org
    asn = ""
    org = ""
    prefix = ""
    text = txt_lookup(cymru_name(ip))
    if text:
        parts = [item.strip() for item in text.split("|")]
        if parts and parts[0]:
            asn = parts[0].split()[0]
        if len(parts) > 1:
            prefix = parts[1]
    if not asn:
        asn, prefix = ripe_asn(ip)
    if asn:
        name = txt_lookup("AS%s.asn.cymru.com" % asn)
        if name:
            bits = [item.strip() for item in name.split("|")]
            org = bits[-1] if bits else ""
    db_exec(
        "INSERT OR REPLACE INTO asn_cache(ip, asn, as_org, prefix, ts) VALUES (?,?,?,?,?)",
        (ip, asn, org, prefix, now),
    )
    with asn_lock:
        asn_mem[ip] = (asn, org, now)
    return asn, org


def read_mem():
    info = {}
    try:
        with open("/proc/meminfo", encoding="utf-8") as fh:
            for line in fh:
                key, value = line.split(":", 1)
                info[key] = int(value.strip().split()[0])
    except Exception:
        return {"total_kb": 0, "avail_kb": 0}
    return {"total_kb": info.get("MemTotal", 0), "avail_kb": info.get("MemAvailable", 0)}


def read_disk():
    try:
        st = os.statvfs("/overlay" if os.path.isdir("/overlay") else "/")
        return {
            "total_mb": int(st.f_blocks * st.f_frsize / 1048576),
            "free_mb": int(st.f_bavail * st.f_frsize / 1048576),
        }
    except Exception:
        return {"total_mb": 0, "free_mb": 0}


def ping_host(host):
    if not host:
        return {"ok": False, "ms": 0, "host": ""}
    started = time.time()
    try:
        proc = subprocess.run(
            ["ping", "-c", "1", "-W", "1", host],
            capture_output=True, text=True, timeout=3,
        )
        ok = proc.returncode == 0
    except Exception:
        ok = False
    return {"ok": ok, "ms": int((time.time() - started) * 1000), "host": host}


def ping_router():
    for node in enabled_nodes():
        if node.get("ros_host"):
            return ping_host(node["ros_host"])
    for node in enabled_nodes():
        if node.get("ssh_host"):
            return ping_host(node["ssh_host"])
    return {"ok": False, "ms": 0, "host": ""}


def health_snapshot():
    load = os.getloadavg() if hasattr(os, "getloadavg") else (0, 0, 0)
    db_size = os.path.getsize(DB_PATH) if os.path.isfile(DB_PATH) else 0
    with run_lock:
        running = active
    cfg = current_cfg()
    nodes = []
    for node in cfg.get("nodes") or []:
        item = {
            "id": node["id"],
            "name": node["name"],
            "enabled": bool(node.get("enabled")),
            "commands": node_commands(node, cfg) if node.get("enabled") else [],
        }
        if node.get("ros_host"):
            item["router"] = ping_host(node["ros_host"])
        elif node.get("ssh_host"):
            item["router"] = ping_host(node["ssh_host"])
        nodes.append(item)
    return {
        "uptime_sec": int(time.time() - STARTED),
        "load": [round(item, 2) for item in load],
        "mem": read_mem(),
        "disk": read_disk(),
        "db_bytes": db_size,
        "active": running,
        "router": ping_router(),
        "nodes": nodes,
        "qos": current_cfg().get("qos"),
    }


def range_start(name):
    now = int(time.time() * 1000)
    mapping = {"1h": 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}
    return now - mapping.get(name, 86400) * 1000


def parse_filter(query):
    now = int(time.time() * 1000)
    start = range_start(query.get("range", ["24h"])[0])
    if query.get("from"):
        try:
            start = int(query["from"][0])
        except ValueError:
            pass
    end = now
    if query.get("to"):
        try:
            end = int(query["to"][0])
        except ValueError:
            pass
    page = max(1, int(query.get("page", ["1"])[0] or 1))
    size = min(100, max(10, int(query.get("size", ["40"])[0] or 40)))
    return {
        "start": start,
        "end": end,
        "ip": (query.get("ip", [""])[0] or "").strip(),
        "command": (query.get("command", [""])[0] or "").strip(),
        "status": (query.get("status", [""])[0] or "").strip(),
        "country": (query.get("country", [""])[0] or "").strip().upper(),
        "asn": (query.get("asn", [""])[0] or "").strip().upper().replace("AS", ""),
        "node": (query.get("node", [""])[0] or "").strip(),
        "q": (query.get("q", [""])[0] or "").strip(),
        "bot": (query.get("bot", [""])[0] or "").strip(),
        "page": page,
        "size": size,
        "sort": query.get("sort", ["latest"])[0],
        "gap": int(query.get("gap", ["10"])[0] or 10),
        "flat": query.get("flat", ["0"])[0] == "1",
    }


def visit_where(filt):
    sql = ["ts >= ?", "ts <= ?"]
    args = [filt["start"], filt["end"]]
    if filt["ip"]:
        sql.append("ip LIKE ?")
        args.append("%" + filt["ip"] + "%")
    if filt["command"]:
        sql.append("command = ?")
        args.append(filt["command"])
    if filt["status"]:
        sql.append("status = ?")
        args.append(int(filt["status"]))
    if filt["country"]:
        sql.append("cf_country = ?")
        args.append(filt["country"])
    if filt["asn"]:
        sql.append("asn LIKE ?")
        args.append("%" + filt["asn"] + "%")
    if filt["node"]:
        sql.append("node = ?")
        args.append(filt["node"])
    if filt["bot"] in ("0", "1"):
        sql.append("bot = ?")
        args.append(int(filt["bot"]))
    if filt["q"]:
        sql.append("(ip LIKE ? OR target LIKE ? OR resolved LIKE ? OR path LIKE ? OR ua LIKE ? OR detail LIKE ? OR cf_country LIKE ? OR asn LIKE ? OR as_org LIKE ? OR node LIKE ?)")
        like = "%" + filt["q"] + "%"
        args.extend([like, like, like, like, like, like, like, like, like, like])
    return " AND ".join(sql), args


def query_visits(filt, limit=None, offset=None):
    where, args = visit_where(filt)
    order = "ts DESC" if filt["sort"] != "first" else "ts ASC"
    sql = "SELECT * FROM visits WHERE %s ORDER BY %s" % (where, order)
    if limit is not None:
        sql += " LIMIT ? OFFSET ?"
        args = list(args) + [limit, offset or 0]
    return db_query(sql, args)


def group_visits(rows, gap_min, sort):
    gap = max(1, gap_min) * 60 * 1000
    groups = []
    by_ip = {}
    chronological = sorted(rows, key=lambda row: row["ts"])
    for row in chronological:
        bucket = by_ip.get(row["ip"])
        if bucket and row["ts"] - bucket["ts1"] <= gap:
            bucket["n"] += 1
            bucket["ts1"] = row["ts"]
            bucket["items"].append(row)
            if row.get("command"):
                bucket["commands"].add(row["command"])
        else:
            bucket = {
                "ip": row["ip"],
                "n": 1,
                "ts0": row["ts"],
                "ts1": row["ts"],
                "items": [row],
                "commands": set([row["command"]] if row.get("command") else []),
                "sample": row,
            }
            groups.append(bucket)
            by_ip[row["ip"]] = bucket
    if sort == "first":
        groups.sort(key=lambda item: item["ts0"], reverse=True)
    else:
        groups.sort(key=lambda item: item["ts1"], reverse=True)
    return groups


def stats_payload(filt):
    where, args = visit_where(filt)
    total = db_query("SELECT COUNT(*) AS n FROM visits WHERE " + where, args)[0]["n"]
    unique_ip = db_query("SELECT COUNT(DISTINCT ip) AS n FROM visits WHERE " + where, args)[0]["n"]
    queries = db_query("SELECT COUNT(*) AS n FROM visits WHERE " + where + " AND command != ''", args)[0]["n"]
    limited = db_query("SELECT COUNT(*) AS n FROM visits WHERE " + where + " AND status = 429", args)[0]["n"]
    failed = db_query("SELECT COUNT(*) AS n FROM visits WHERE " + where + " AND result = 'fail'", args)[0]["n"]
    avg = db_query("SELECT AVG(dur_ms) AS n FROM visits WHERE " + where + " AND command != ''", args)[0]["n"] or 0
    commands = db_query(
        "SELECT command AS name, COUNT(*) AS n FROM visits WHERE " + where + " AND command != '' GROUP BY command ORDER BY n DESC",
        args,
    )
    countries = db_query(
        "SELECT COALESCE(NULLIF(cf_country,''),'—') AS name, COUNT(*) AS n FROM visits WHERE " + where + " GROUP BY name ORDER BY n DESC LIMIT 8",
        args,
    )
    asns = db_query(
        "SELECT COALESCE(NULLIF(asn,''),'—') AS name, COUNT(*) AS n FROM visits WHERE " + where + " GROUP BY name ORDER BY n DESC LIMIT 8",
        args,
    )
    targets = db_query(
        "SELECT COALESCE(NULLIF(resolved,''), target) AS name, COUNT(*) AS n FROM visits WHERE " + where + " AND command != '' GROUP BY name ORDER BY n DESC LIMIT 8",
        args,
    )
    ips = db_query(
        "SELECT ip AS name, COUNT(*) AS n FROM visits WHERE " + where + " GROUP BY ip ORDER BY n DESC LIMIT 8",
        args,
    )
    hours = db_query(
        "SELECT CAST(ts / 3600000 AS INT) AS bucket, COUNT(*) AS n FROM visits WHERE " + where + " GROUP BY bucket ORDER BY bucket",
        args,
    )
    ok = db_query("SELECT COUNT(*) AS n FROM visits WHERE " + where + " AND command != '' AND result = 'ok'", args)[0]["n"]
    via_cf = db_query("SELECT COUNT(*) AS n FROM visits WHERE " + where + " AND via_cf = 1", args)[0]["n"]
    recent = db_query(
        "SELECT id, ts, ip, cf_country, asn, as_org, node, command, target, resolved, status, result, dur_ms, path FROM visits WHERE " + where + " ORDER BY ts DESC LIMIT 16",
        args,
    )
    last = db_query(
        "SELECT ts, command, resolved, result FROM visits WHERE command != '' ORDER BY ts DESC LIMIT 1"
    )
    cfg = current_cfg()
    return {
        "total": total,
        "unique_ip": unique_ip,
        "queries": queries,
        "ok": ok,
        "limited": limited,
        "failed": failed,
        "via_cf": via_cf,
        "avg_ms": int(avg),
        "commands": commands,
        "countries": countries,
        "asns": asns,
        "targets": targets,
        "ips": ips,
        "hours": hours,
        "recent": recent,
        "last_query": last[0] if last else None,
        "health": health_snapshot(),
        "site_host": cfg.get("site_host") or "",
        "now": int(time.time() * 1000),
    }


def admin_settings_view(cfg):
    return {
        "retention_days": cfg.get("retention_days", 14),
        "session_hours": cfg.get("session_hours", 12),
        "log_enabled": bool(cfg.get("log_enabled", True)),
        "qos": cfg.get("qos"),
        "admin_user": cfg.get("admin_user"),
        "site_title": cfg.get("site_title"),
        "site_footer": cfg.get("site_footer"),
        "site_host": cfg.get("site_host"),
        "asn": cfg.get("asn"),
        "nodes": [admin_node_view(node) for node in cfg.get("nodes") or []],
    }


def admin_node_view(node):
    item = json.loads(json.dumps(node))
    item["ssh_password_set"] = bool(item.get("ssh_password"))
    item["ros_password_set"] = bool(item.get("ros_password"))
    item["ssh_password"] = ""
    item["ros_password"] = ""
    return item


class Handler(BaseHTTPRequestHandler):
    server_version = "lg"
    sys_version = ""

    def log_message(self, fmt, *args):
        return

    def edge_ip(self):
        return self.client_address[0]

    def client_ip(self):
        peer = self.edge_ip()
        if from_cloudflare(peer):
            forwarded = (self.headers.get("CF-Connecting-IP") or "").strip()
            if forwarded:
                return forwarded
        return peer

    def request_scheme(self):
        proto = (self.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip()
        if proto:
            return proto
        visitor = self.headers.get("CF-Visitor") or ""
        if "https" in visitor:
            return "https"
        return "http"

    def pick_lang(self, payload=None):
        query = parse_qs(urlparse(self.path).query)
        body_lang = ""
        if isinstance(payload, dict):
            body_lang = payload.get("lang") or ""
        return (
            normalize_lang(body_lang)
            or normalize_lang((query.get("lang") or [""])[0])
            or normalize_lang(self.cookie("lg_lang"))
            or normalize_lang((self.headers.get("Accept-Language") or "").split(",")[0])
            or "zh"
        )

    def tr(self, key, *args):
        return msg(self.pick_lang(), key, *args)

    def cookie(self, name):
        raw = self.headers.get("Cookie") or ""
        for part in raw.split(";"):
            if "=" not in part:
                continue
            key, value = part.split("=", 1)
            if key.strip() == name:
                return value.strip()
        return ""

    def current_session(self):
        token = self.cookie("lg_admin")
        if not token:
            return None
        rows = db_query("SELECT * FROM sessions WHERE token = ? AND expires >= ?", (token, int(time.time())))
        return rows[0] if rows else None

    def send_bytes(self, code, body, content_type, headers=None):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def send_json(self, code, payload, headers=None):
        self.send_bytes(code, json.dumps(payload, ensure_ascii=False), "application/json; charset=utf-8", headers)

    def record(self, **fields):
        cfg = current_cfg()
        if not cfg.get("log_enabled", True):
            return
        ua = self.headers.get("User-Agent") or ""
        browser, os_name, device, bot = parse_ua(ua)
        peer = self.edge_ip()
        via_cf = 1 if from_cloudflare(peer) else 0
        client = self.client_ip()
        asn, org = lookup_asn(client)
        row = {
            "ts": int(time.time() * 1000),
            "ip": client,
            "edge_ip": peer,
            "via_cf": via_cf,
            "cf_ray": self.headers.get("CF-RAY") or "",
            "cf_country": self.headers.get("CF-IPCountry") or "",
            "cf_colo": (self.headers.get("CF-RAY") or "").split("-")[-1],
            "method": self.command,
            "scheme": self.request_scheme(),
            "host": self.headers.get("Host") or "",
            "path": urlparse(self.path).path,
            "command": "",
            "target": "",
            "resolved": "",
            "family": "",
            "status": 200,
            "result": "",
            "dur_ms": 0,
            "ua": ua[:300],
            "browser": browser,
            "os": os_name,
            "device": device,
            "bot": bot,
            "referer": (self.headers.get("Referer") or "")[:200],
            "detail": "",
            "asn": asn,
            "as_org": org,
            "node": "",
        }
        row.update(fields)
        db_exec(
            """INSERT INTO visits (
                ts, ip, edge_ip, via_cf, cf_ray, cf_country, cf_colo, method, scheme, host, path,
                command, target, resolved, family, status, result, dur_ms, ua, browser, os, device, bot, referer, detail, asn, as_org, node
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                row["ts"], row["ip"], row["edge_ip"], row["via_cf"], row["cf_ray"], row["cf_country"], row["cf_colo"],
                row["method"], row["scheme"], row["host"], row["path"], row["command"], row["target"], row["resolved"],
                row["family"], row["status"], row["result"], row["dur_ms"], row["ua"], row["browser"], row["os"],
                row["device"], row["bot"], row["referer"], row["detail"], row["asn"], row["as_org"], row["node"],
            ),
        )

    def require_admin(self, write=False):
        sess = self.current_session()
        if not sess:
            self.send_json(401, {"error": self.tr("unauthorized")})
            return None
        if write:
            token = self.headers.get("X-CSRF") or ""
            if not hmac.compare_digest(token, sess["csrf"]):
                self.send_json(403, {"error": self.tr("csrf")})
                return None
        return sess

    def read_json(self, limit=4096):
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > limit:
            raise ValueError("bad_request")
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def proxy(self, mount):
        target = mount["target"].rstrip("/") + self.path[len(mount["path"].rstrip("/")):]
        headers = {key: value for key, value in self.headers.items() if key.lower() not in ("host", "content-length")}
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else None
        req = Request(target, data=body, headers=headers, method=self.command)
        try:
            with urlopen(req, timeout=20) as resp:
                data = resp.read()
                self.send_response(resp.status)
                for key, value in resp.headers.items():
                    if key.lower() not in ("transfer-encoding", "connection", "content-length"):
                        self.send_header(key, value)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
        except Exception:
            self.send_bytes(502, "upstream unavailable\n", "text/plain; charset=utf-8")

    def match_mount(self):
        path = urlparse(self.path).path
        for mount in current_cfg().get("mounts") or []:
            prefix = mount.get("path") or ""
            if prefix and (path == prefix or path.startswith(prefix.rstrip("/") + "/")):
                return mount
        return None

    def maybe_luci_redirect(self):
        path = urlparse(self.path).path
        if path.startswith("/cgi-bin/luci") or path.startswith("/luci-static"):
            host = (self.headers.get("Host") or "").split(":")[0]
            if not host:
                return False
            self.send_response(302)
            self.send_header("Location", "http://%s:8080%s" % (host, self.path))
            self.send_header("Content-Length", "0")
            self.end_headers()
            return True
        return False

    def serve_file(self, name):
        full = os.path.normpath(os.path.join(WWW, name))
        if not full.startswith(WWW) or not os.path.isfile(full):
            self.send_bytes(404, "not found\n", "text/plain; charset=utf-8")
            return
        ext = os.path.splitext(full)[1]
        with open(full, "rb") as fh:
            self.send_bytes(200, fh.read(), MIME.get(ext, "application/octet-stream"))

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        mount = self.match_mount()
        if mount:
            self.proxy(mount)
            return
        if self.maybe_luci_redirect():
            return
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        if path == "/healthz":
            self.send_bytes(200, "ok\n", "text/plain; charset=utf-8")
            return
        if path == "/api/info":
            cfg = current_cfg()
            node = find_node((query.get("node") or [""])[0], cfg)
            nodes = public_nodes(cfg)
            self.send_json(200, {
                "title": cfg.get("site_title") or "Looking Glass",
                "footer": cfg.get("site_footer") or "",
                "asn": cfg.get("asn") or "",
                "node": node["name"] if node else "",
                "node_id": node["id"] if node else "",
                "ipv4": node.get("ipv4") if node else "",
                "ipv6": node.get("ipv6") if node else "",
                "commands": node_commands(node, cfg) if node else [],
                "nodes": nodes,
            })
            self.record(path=path, status=200, result="ok", node=node["id"] if node else "")
            return
        if path in ("/admin", "/admin/", "/admin/logs", "/admin/settings", "/admin/nodes"):
            self.serve_file("admin.html")
            return
        if path == "/admin/api/me":
            sess = self.current_session()
            if not sess:
                self.send_json(401, {"error": self.tr("unauthorized")})
                return
            cfg = current_cfg()
            self.send_json(200, {
                "user": sess["user"],
                "csrf": sess["csrf"],
                "settings": admin_settings_view(cfg),
            })
            return
        if path == "/admin/api/stats":
            if not self.require_admin():
                return
            self.send_json(200, stats_payload(parse_filter(query)))
            return
        if path == "/admin/api/logs":
            if not self.require_admin():
                return
            filt = parse_filter(query)
            rows = query_visits(filt)
            if filt["flat"]:
                total = len(rows)
                start = (filt["page"] - 1) * filt["size"]
                self.send_json(200, {
                    "total": total, "hits": total, "page": filt["page"], "size": filt["size"],
                    "grouped": False, "rows": rows[start:start + filt["size"]],
                })
                return
            groups = group_visits(rows, filt["gap"], filt["sort"])
            start = (filt["page"] - 1) * filt["size"]
            page_rows = []
            for group in groups[start:start + filt["size"]]:
                sample = dict(group["sample"])
                sample["n"] = group["n"]
                sample["ts0"] = group["ts0"]
                sample["ts1"] = group["ts1"]
                sample["commands"] = sorted(item for item in group["commands"] if item)
                sample["items"] = group["items"]
                page_rows.append(sample)
            self.send_json(200, {
                "total": len(groups), "hits": len(rows), "page": filt["page"], "size": filt["size"],
                "grouped": True, "rows": page_rows,
            })
            return
        if path == "/admin/api/log":
            if not self.require_admin():
                return
            try:
                log_id = int((query.get("id") or ["0"])[0])
            except ValueError:
                self.send_json(400, {"error": self.tr("bad_params")})
                return
            rows = db_query("SELECT * FROM visits WHERE id = ?", (log_id,))
            if not rows:
                self.send_json(404, {"error": self.tr("missing")})
                return
            self.send_json(200, rows[0])
            return
        if path == "/admin/export.csv":
            if not self.require_admin():
                return
            filt = parse_filter(query)
            rows = query_visits(filt, limit=5000, offset=0)
            buf = io.StringIO()
            writer = csv.writer(buf)
            cols = ["id", "ts", "ip", "asn", "as_org", "cf_country", "node", "command", "target", "resolved", "status", "result", "dur_ms", "browser", "os", "device", "ua", "detail"]
            writer.writerow(cols)
            for row in rows:
                writer.writerow([row.get(col, "") for col in cols])
            data = buf.getvalue().encode("utf-8")
            self.send_bytes(200, data, "text/csv; charset=utf-8", {"Content-Disposition": 'attachment; filename="lg-logs.csv"'})
            return
        if path in ("/", "/index.html", "/lg", "/lg/"):
            self.serve_file("index.html")
            self.record(path="/", status=200, result="page")
            return
        rel = unquote(path).lstrip("/")
        self.serve_file(rel)

    def do_POST(self):
        mount = self.match_mount()
        if mount:
            self.proxy(mount)
            return
        path = urlparse(self.path).path
        if path == "/admin/login":
            self.admin_login()
            return
        if path == "/admin/logout":
            sess = self.require_admin(write=True)
            if not sess:
                return
            db_exec("DELETE FROM sessions WHERE token = ?", (sess["token"],))
            self.send_json(200, {"ok": True}, {"Set-Cookie": "lg_admin=; Path=/admin; Max-Age=0; HttpOnly; SameSite=Lax"})
            return
        if path == "/admin/api/settings":
            self.admin_settings()
            return
        if path == "/admin/api/nodes":
            self.admin_nodes()
            return
        if path == "/admin/api/password":
            self.admin_password()
            return
        if path != "/api/run":
            self.send_bytes(404, "not found\n", "text/plain; charset=utf-8")
            return
        self.run_query()

    def admin_login(self):
        ip = self.client_ip()
        now = time.time()
        fails = [stamp for stamp in login_fails.get(ip, []) if now - stamp < 600]
        if len(fails) >= 8:
            self.record(path="/admin/login", status=429, result="login_lock")
            self.send_json(429, {"error": self.tr("login_lock")})
            return
        try:
            body = self.read_json()
            user = str(body.get("username") or "").strip()
            password = str(body.get("password") or "")
        except Exception:
            self.send_json(400, {"error": self.tr("bad_request")})
            return
        cfg = current_cfg()
        ok = user == cfg.get("admin_user") and check_password(password, cfg.get("admin_hash") or "")
        if not ok:
            fails.append(now)
            login_fails[ip] = fails
            self.record(path="/admin/login", status=401, result="login_fail")
            self.send_json(401, {"error": self.tr("bad_login")})
            return
        login_fails.pop(ip, None)
        token = secrets.token_urlsafe(24)
        csrf = secrets.token_urlsafe(18)
        hours = int(cfg.get("session_hours") or 12)
        db_exec(
            "INSERT INTO sessions(token, csrf, user, ip, expires) VALUES (?,?,?,?,?)",
            (token, csrf, user, ip, int(time.time()) + hours * 3600),
        )
        cookie = "lg_admin=%s; Path=/admin; Max-Age=%d; HttpOnly; SameSite=Lax" % (token, hours * 3600)
        if self.request_scheme() == "https":
            cookie += "; Secure"
        self.record(path="/admin/login", status=200, result="login")
        self.send_json(200, {"ok": True, "csrf": csrf}, {"Set-Cookie": cookie})

    def admin_settings(self):
        sess = self.require_admin(write=True)
        if not sess:
            return
        try:
            body = self.read_json(16384)
        except Exception:
            self.send_json(400, {"error": self.tr("bad_params")})
            return
        retention = int(body.get("retention_days") or 14)
        hours = int(body.get("session_hours") or 12)
        if retention < 1 or retention > 90 or hours < 1 or hours > 168:
            self.send_json(400, {"error": self.tr("bad_retention")})
            return
        qos_in = body.get("qos") or {}
        whitelist_in = qos_in.get("whitelist")
        if isinstance(whitelist_in, str):
            whitelist_in = [line.strip() for line in whitelist_in.replace(",", "\n").splitlines()]
        try:
            whitelist = clean_whitelist(whitelist_in)
        except Exception:
            self.send_json(400, {"error": self.tr("bad_whitelist")})
            return

        def mutate(cfg):
            cfg["retention_days"] = retention
            cfg["session_hours"] = hours
            cfg["log_enabled"] = bool(body.get("log_enabled", True))
            if "site_title" in body:
                cfg["site_title"] = str(body.get("site_title") or "Looking Glass")[:80]
            if "site_footer" in body:
                cfg["site_footer"] = str(body.get("site_footer") or "")[:80]
            if "site_host" in body:
                cfg["site_host"] = str(body.get("site_host") or "")[:120]
            if "asn" in body:
                cfg["asn"] = str(body.get("asn") or "")[:16]
            qos = cfg.get("qos") or json.loads(json.dumps(DEFAULT_QOS))
            qos["enabled"] = bool(qos_in.get("enabled", True))
            qos["per_ip_per_min"] = min(60, max(1, int(qos_in.get("per_ip_per_min") or 8)))
            qos["per_ip_per_hour"] = min(300, max(1, int(qos_in.get("per_ip_per_hour") or 40)))
            qos["per_ip_concurrency"] = min(4, max(1, int(qos_in.get("per_ip_concurrency") or 1)))
            qos["global_concurrency"] = min(4, max(1, int(qos_in.get("global_concurrency") or 2)))
            qos["cooldown_sec"] = min(60, max(0, int(qos_in.get("cooldown_sec") or 0)))
            qos["commands"] = clean_commands(qos_in.get("commands"))
            qos["whitelist"] = whitelist
            cfg["qos"] = qos

        cfg = update_cfg(mutate)
        purge_logs()
        self.record(path="/admin/api/settings", status=200, result="settings", detail=sess["user"])
        self.send_json(200, {"ok": True, "qos": cfg.get("qos"), "settings": admin_settings_view(cfg)})

    def admin_nodes(self):
        sess = self.require_admin(write=True)
        if not sess:
            return
        try:
            body = self.read_json(32768)
            incoming = body.get("nodes")
            if not isinstance(incoming, list) or not incoming:
                raise ValueError("need_node")
            previous = {item.get("id"): item for item in current_cfg().get("nodes") or []}
            nodes = []
            for index, item in enumerate(incoming):
                node = clean_node(item, index)
                old = previous.get(node["id"]) or {}
                if not node.get("ssh_password"):
                    node["ssh_password"] = old.get("ssh_password") or ""
                if not node.get("ros_password"):
                    node["ros_password"] = old.get("ros_password") or ""
                nodes.append(node)
        except ValueError as exc:
            self.send_json(400, {"error": translate_exc(self.pick_lang(), exc)})
            return
        except Exception:
            self.send_json(400, {"error": self.tr("bad_node")})
            return
        ids = [item["id"] for item in nodes]
        if len(ids) != len(set(ids)):
            self.send_json(400, {"error": self.tr("dup_node")})
            return
        if not any(item.get("enabled") for item in nodes):
            self.send_json(400, {"error": self.tr("need_enabled")})
            return

        def mutate(cfg):
            cfg["nodes"] = nodes

        cfg = update_cfg(mutate)
        self.record(path="/admin/api/nodes", status=200, result="nodes", detail=sess["user"])
        self.send_json(200, {"ok": True, "nodes": [admin_node_view(node) for node in cfg.get("nodes") or []]})

    def admin_password(self):
        sess = self.require_admin(write=True)
        if not sess:
            return
        try:
            body = self.read_json()
        except Exception:
            self.send_json(400, {"error": self.tr("bad_params")})
            return
        cfg = current_cfg()
        if not check_password(str(body.get("current") or ""), cfg.get("admin_hash") or ""):
            self.send_json(401, {"error": self.tr("bad_current")})
            return
        user = str(body.get("username") or cfg.get("admin_user") or "admin").strip()
        password = str(body.get("password") or "")
        if not re.match(r"^[A-Za-z0-9._-]{3,32}$", user):
            self.send_json(400, {"error": self.tr("bad_username")})
            return
        if password and (len(password) < 8 or len(password) > 72):
            self.send_json(400, {"error": self.tr("bad_password")})
            return

        def mutate(item):
            item["admin_user"] = user
            if password:
                item["admin_hash"] = hash_password(password)

        update_cfg(mutate)
        db_exec("DELETE FROM sessions")
        if os.path.isfile(PASS_PATH):
            os.remove(PASS_PATH)
        self.send_json(200, {"ok": True, "relogin": True}, {"Set-Cookie": "lg_admin=; Path=/admin; Max-Age=0; HttpOnly; SameSite=Lax"})

    def run_query(self):
        started = time.time()
        ip = self.client_ip()
        length = int(self.headers.get("Content-Length") or 0)
        command = ""
        target = ""
        family = "auto"
        node_id = ""
        if length <= 0 or length > 2048:
            self.send_bytes(400, self.tr("bad_request_dot"), "text/plain; charset=utf-8")
            self.record(path="/api/run", status=400, result="bad")
            return
        lang = self.pick_lang()
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            lang = self.pick_lang(payload)
            command = str(payload.get("command") or "")
            family = str(payload.get("family") or "auto")
            target = str(payload.get("target") or "")
            node_id = str(payload.get("node") or "")
            if command not in COMMANDS or family not in ("auto", "ipv4", "ipv6"):
                raise ValueError("bad_command")
            node = find_node(node_id)
            if not node:
                raise ValueError("no_node")
            resolved, version = resolve_target(target, family)
        except ValueError as exc:
            text = translate_exc(lang, exc)
            self.send_bytes(400, text + "\n", "text/plain; charset=utf-8")
            self.record(path="/api/run", status=400, result="bad", command=command, target=target, node=node_id, detail=text)
            return
        except Exception:
            self.send_bytes(400, msg(lang, "bad_request_dot"), "text/plain; charset=utf-8")
            self.record(path="/api/run", status=400, result="bad")
            return

        reason = qos_check(ip, command, node, lang)
        if reason:
            self.send_bytes(429, reason + "\n", "text/plain; charset=utf-8")
            self.record(path="/api/run", status=429, result="limited", command=command, target=target, resolved=resolved, family=family, node=node["id"], detail=reason)
            return

        begin_job(ip)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()

        def emit(text):
            chunk = "data: %s\n\n" % json.dumps(text, ensure_ascii=False)
            self.wfile.write(chunk.encode("utf-8"))
            self.wfile.flush()

        proc = None
        result = "ok"
        detail = ""
        try:
            emit("%s %s @ %s" % (command, resolved, node["name"]))
            place = node.get(command) if command in ("ping", "traceroute") else ""
            if command == "bgp" or place == "ros":
                if command == "bgp":
                    text = bgp_lookup(resolved, node, lang)
                elif ros_login(node)["api"]:
                    text = ros_api_tool(node, command, resolved, lang)
                else:
                    remote, timeout = ros_tool(command, resolved)
                    text = ssh_exec(ros_login(node), remote, timeout)
                    if command == "traceroute":
                        text = format_ros_trace_ssh(text, lang)
                for line in text.splitlines():
                    emit(line)
            elif command in ("mtr", "nexttrace") or place == "linux":
                text, args, timeout = run_linux(node, command, resolved, version)
                if text is not None:
                    for line in text.splitlines():
                        emit(line.rstrip("\n"))
                else:
                    env = os.environ.copy()
                    env.pop("NO_COLOR", None)
                    env["CLICOLOR_FORCE"] = "1"
                    proc = subprocess.Popen(
                        args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                        text=True, bufsize=1, env=env,
                    )
                    deadline = time.time() + timeout
                    while True:
                        if time.time() > deadline:
                            proc.kill()
                            emit(msg(lang, "timeout"))
                            result = "timeout"
                            break
                        line = proc.stdout.readline()
                        if not line:
                            break
                        emit(line.rstrip("\n"))
                    proc.wait(timeout=2)
            else:
                raise RuntimeError("unsupported")
        except Exception as exc:
            result = "fail"
            detail = translate_exc(lang, exc)[:160]
            try:
                emit(msg(lang, "query_fail"))
            except Exception:
                pass
        finally:
            if proc and proc.poll() is None:
                proc.kill()
            end_job(ip)
            self.record(
                path="/api/run", status=200, result=result, command=command, target=target,
                resolved=resolved, family=family, node=node["id"],
                dur_ms=int((time.time() - started) * 1000), detail=detail,
            )


def main():
    purge_logs()
    threading.Thread(target=backfill_asn, daemon=True).start()
    cfg = current_cfg()
    httpd = ThreadingHTTPServer((cfg["listen"], int(cfg["port"])), Handler)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
