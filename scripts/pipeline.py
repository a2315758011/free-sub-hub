#!/usr/bin/env python3
"""free-sub-hub 采集/合并/测速/发布流水线"""
import base64
import json
import os
import subprocess
import sys
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone, timedelta

import requests
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PUBLISH_DIR = os.path.join(ROOT, "publish")
TMP_DIR = os.path.join(ROOT, ".tmp")
MIHOMO = os.environ.get("MIHOMO_BIN", "/root/workspace/.local/bin/mihomo")
DELAY_URL = "http://www.gstatic.com/generate_204"
CONTROLLER = "127.0.0.1:9090"

SOURCES = [
    ("mahdibland/V2RayAggregator", "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt", "base64"),
    ("mahdibland/Eternity", "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/Eternity.txt", "base64"),
    ("ermaozi/v2ray", "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt", "base64"),
    ("ermaozi/clash", "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/clash.yml", "clash"),
    ("ripaojiedian/freenode", "https://raw.githubusercontent.com/ripaojiedian/freenode/main/sub", "base64"),
    ("peasoft/NoMoreWalls", "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list.txt", "base64"),
]

SUPPORTED_TYPES = {"ss", "vmess", "vless", "trojan", "hysteria2"}

# 订阅分流规则：国内域名/IP 直连，其余走代理（老内核兼容，不用 GEOSITE）
DNS_CFG = {
    "enable": True,
    "ipv6": False,
    "nameserver": ["223.5.5.5", "119.29.29.29"],
    "fallback": ["8.8.8.8", "1.1.1.1"],
}
CN_DIRECT_DOMAINS = [
    "cn", "5yu.fun",
    "baidu.com", "bdstatic.com", "bdimg.com", "bcebos.com",
    "qq.com", "gtimg.cn", "qpic.cn",
    "taobao.com", "tmall.com", "tbcdn.cn", "alipay.com", "alicdn.com",
    "aliyun.com", "aliyuncs.com", "amap.com",
    "jd.com", "360buyimg.com", "jdl.com",
    "360.cn", "so.com", "qihoo.com", "sohu.com", "itc.cn",
    "bilibili.com", "biliapi.net", "bilivideo.com", "hdslb.com",
    "zhihu.com", "zhimg.com",
    "douyin.com", "douyinpic.com", "douyinvod.com", "toutiao.com",
    "pstatp.com", "byteimg.com", "bytedance.com",
    "meituan.com", "meituan.net", "dianping.com",
    "mi.com", "xiaomi.com", "miui.com",
    "weibo.com", "weibo.cn", "sina.com.cn", "sinaimg.cn",
    "163.com", "126.net", "netease.com", "kugou.com", "kuwo.cn",
    "qunar.com", "ctrip.com", "12306.cn",
    "pinduoduo.com", "yangkeduo.com", "vip.com", "suning.com",
    "xueqiu.com", "eastmoney.com", "10jqka.com.cn",
    "10086.cn", "10010.com", "189.cn", "gov.cn",
    "feishu.cn", "feishucdn.com", "larksuite-cdn.net",
    "alipayobjects.com", "dingtalk.com",
]


def log(msg):
    print(msg, flush=True)


def b64decode_pad(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s).decode("utf-8", "replace")


# ---------- 分享链接解析 ----------

def parse_vmess(b64):
    d = json.loads(b64decode_pad(b64))
    server, port = str(d["add"]), int(d["port"])
    p = {
        "name": str(d.get("ps") or "").strip(),
        "type": "vmess", "server": server, "port": port,
        "uuid": d["id"], "alterId": int(d.get("aid") or 0),
        "cipher": d.get("scy") or "auto", "udp": True,
    }
    net = (d.get("net") or "").lower()
    if net == "ws":
        p["network"] = "ws"
        opts = {"path": d.get("path") or "/"}
        if d.get("host"):
            opts["headers"] = {"Host": d["host"]}
        p["ws-opts"] = opts
    if d.get("tls") == "tls":
        p["tls"] = True
        if d.get("sni") or d.get("host"):
            p["servername"] = d.get("sni") or d.get("host")
    return p


def parse_vless(rest):
    body, _, frag = rest.partition("#")
    userinfo, _, hostport = body.partition("@")
    hostport = hostport.split("/")[0]
    host, port = hostport.rsplit(":", 1)
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(body).query))
    p = {
        "name": urllib.parse.unquote(frag).strip(),
        "type": "vless", "server": host.strip("[]"), "port": int(port),
        "uuid": urllib.parse.unquote(userinfo), "udp": True,
    }
    if q.get("flow"):
        p["flow"] = q["flow"]
    security = q.get("security", "none")
    if security in ("tls", "reality"):
        p["tls"] = True
        p["servername"] = q.get("sni") or host
    if security == "reality":
        p["reality-opts"] = {"public-key": q.get("pbk", ""), "short-id": q.get("sid", "")}
        p["client-fingerprint"] = q.get("fp") or "chrome"
    net = q.get("type", "tcp")
    if net == "ws":
        p["network"] = "ws"
        opts = {"path": urllib.parse.unquote(q.get("path", "/"))}
        if q.get("host"):
            opts["headers"] = {"Host": q["host"]}
        p["ws-opts"] = opts
    elif net == "grpc":
        p["network"] = "grpc"
        p["grpc-opts"] = {"grpc-service-name": q.get("serviceName", "")}
    return p


def parse_trojan(rest):
    body, _, frag = rest.partition("#")
    userinfo, _, hostport = body.partition("@")
    hostport = hostport.split("/")[0]
    host, port = hostport.rsplit(":", 1)
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(body).query))
    p = {
        "name": urllib.parse.unquote(frag).strip(),
        "type": "trojan", "server": host.strip("[]"), "port": int(port),
        "password": urllib.parse.unquote(userinfo), "udp": True,
    }
    if q.get("sni"):
        p["sni"] = q["sni"]
    if q.get("allowInsecure") in ("1", "true"):
        p["skip-cert-verify"] = True
    if q.get("type") == "ws":
        p["network"] = "ws"
        opts = {"path": urllib.parse.unquote(q.get("path", "/"))}
        if q.get("host"):
            opts["headers"] = {"Host": q["host"]}
        p["ws-opts"] = opts
    return p


def parse_ss(rest):
    body, _, frag = rest.partition("#")
    name = urllib.parse.unquote(frag).strip()
    if "@" in body:
        userinfo, _, hostport = body.rpartition("@")
        hostport = hostport.split("/")[0].split("?")[0]
        host, port = hostport.rsplit(":", 1)
        try:
            userinfo = b64decode_pad(userinfo)
        except Exception:
            userinfo = urllib.parse.unquote(userinfo)
    else:
        decoded = b64decode_pad(body)
        userinfo, _, hostport = decoded.rpartition("@")
        hostport = hostport.split("/")[0].split("?")[0]
        host, port = hostport.rsplit(":", 1)
    method, _, password = userinfo.partition(":")
    return {
        "name": name, "type": "ss", "server": host.strip("[]"), "port": int(port),
        "cipher": method, "password": password, "udp": True,
    }


def parse_hysteria2(rest):
    body, _, frag = rest.partition("#")
    userinfo, _, hostport = body.partition("@")
    hostport = hostport.split("/")[0]
    host, port = hostport.rsplit(":", 1)
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(body).query))
    p = {
        "name": urllib.parse.unquote(frag).strip(),
        "type": "hysteria2", "server": host.strip("[]"), "port": int(port),
        "password": urllib.parse.unquote(userinfo),
    }
    if q.get("sni"):
        p["sni"] = q["sni"]
    if q.get("insecure") in ("1", "true"):
        p["skip-cert-verify"] = True
    return p


def parse_link(line):
    line = line.strip()
    if line.startswith("vmess://"):
        return parse_vmess(line[8:])
    if line.startswith("vless://"):
        return parse_vless(line[8:])
    if line.startswith("trojan://"):
        return parse_trojan(line[9:])
    if line.startswith("ss://"):
        return parse_ss(line[5:])
    if line.startswith(("hysteria2://", "hy2://")):
        return parse_hysteria2(line.split("://", 1)[1])
    return None


def validate_proxy(p):
    if not isinstance(p, dict):
        return "not-dict"
    for k in ("name", "type", "server", "port"):
        if not p.get(k):
            return f"missing-{k}"
    if p["type"] not in SUPPORTED_TYPES:
        return f"unsupported-type:{p['type']}"
    try:
        port = int(p["port"])
        if not (0 < port < 65536):
            return "bad-port"
        p["port"] = port
    except (TypeError, ValueError):
        return "bad-port"
    if p["type"] in ("vmess", "vless") and not p.get("uuid"):
        return "missing-uuid"
    if p["type"] in ("trojan", "hysteria2") and not p.get("password"):
        return "missing-password"
    if p["type"] == "ss" and not (p.get("cipher") and p.get("password")):
        return "missing-ss-cred"
    name = str(p["name"]).strip()
    p["name"] = name or f"{p['type']}-{p['server']}-{p['port']}"
    return None


def dedup(proxies):
    seen, out, dup = set(), [], 0
    for p in proxies:
        if p["type"] in ("vmess", "vless"):
            cred = p["uuid"]
        elif p["type"] == "ss":
            cred = f"{p['cipher']}:{p['password']}"
        else:
            cred = p["password"]
        key = (p["type"], p["server"], p["port"], cred)
        if key in seen:
            dup += 1
            continue
        seen.add(key)
        out.append(p)
    # 重名节点加序号
    names = {}
    for p in out:
        n = p["name"]
        if n in names:
            names[n] += 1
            p["name"] = f"{n} #{names[n]}"
        else:
            names[n] = 1
    return out, dup


# ---------- 采集 ----------

def fetch_source(name, url, kind):
    try:
        r = requests.get(url, timeout=30)
        r.raise_for_status()
        text = r.text
        proxies, unsupported, failed = [], 0, 0
        if kind == "clash":
            data = yaml.safe_load(text)
            raw = (data or {}).get("proxies") or []
            for item in raw:
                err = validate_proxy(item)
                if err:
                    if str(err).startswith("unsupported-type"):
                        unsupported += 1
                    else:
                        failed += 1
                else:
                    proxies.append(item)
        else:
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                if "://" not in line:
                    # 可能是整段 base64
                    try:
                        decoded = b64decode_pad(line)
                        if "://" in decoded:
                            line_group = decoded
                        else:
                            continue
                    except Exception:
                        continue
                else:
                    line_group = line
                for sub in line_group.splitlines():
                    sub = sub.strip()
                    if not sub:
                        continue
                    try:
                        p = parse_link(sub)
                    except Exception:
                        failed += 1
                        continue
                    if p is None:
                        unsupported += 1
                        continue
                    err = validate_proxy(p)
                    if err:
                        if str(err).startswith("unsupported-type"):
                            unsupported += 1
                        else:
                            failed += 1
                    else:
                        proxies.append(p)
        return {"name": name, "ok": True, "nodes": len(proxies),
                "unsupported": unsupported, "failed": failed, "proxies": proxies}
    except Exception as e:
        return {"name": name, "ok": False, "error": str(e)[:200],
                "nodes": 0, "unsupported": 0, "failed": 0, "proxies": []}


# ---------- 测速 ----------

def build_test_config(proxies, path):
    cfg = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "warning",
        "external-controller": CONTROLLER,
        "proxies": proxies,
        "proxy-groups": [{
            "name": "PROXY", "type": "select",
            "proxies": [p["name"] for p in proxies],
        }],
        "rules": ["MATCH,DIRECT"],
    }
    with open(path, "w", encoding="utf-8") as f:
        yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)


def wait_api(timeout=25):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if requests.get(f"http://{CONTROLLER}/version", timeout=2).status_code == 200:
                return True
        except Exception:
            pass
        time.sleep(0.5)
    return False


def test_delays(proxies):
    os.makedirs(TMP_DIR, exist_ok=True)
    cfg_path = os.path.join(TMP_DIR, "test-config.yaml")
    build_test_config(proxies, cfg_path)
    proc = subprocess.Popen(
        [MIHOMO, "-d", TMP_DIR, "-f", cfg_path],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not wait_api():
            raise RuntimeError("mihomo API 未就绪")
        names = [p["name"] for p in proxies]

        def check(name):
            try:
                r = requests.get(
                    f"http://{CONTROLLER}/proxies/{urllib.parse.quote(name, safe='')}/delay",
                    params={"timeout": 5000, "url": DELAY_URL}, timeout=10)
                if r.status_code == 200:
                    return name, r.json().get("delay")
            except Exception:
                pass
            return name, None

        results = {}
        with ThreadPoolExecutor(max_workers=32) as pool:
            for name, delay in pool.map(check, names):
                results[name] = delay
        return results
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


# ---------- 产物生成 ----------

def to_share_link(p):
    t = p["type"]
    if t == "vmess":
        d = {"v": "2", "ps": p["name"], "add": p["server"], "port": str(p["port"]),
             "id": p["uuid"], "aid": str(p.get("alterId", 0)), "scy": p.get("cipher", "auto"),
             "net": p.get("network", "tcp"), "type": "none", "host": "", "path": "",
             "tls": "tls" if p.get("tls") else "", "sni": p.get("servername", "")}
        if p.get("network") == "ws":
            d["path"] = (p.get("ws-opts") or {}).get("path", "/")
            d["host"] = (p.get("ws-opts") or {}).get("headers", {}).get("Host", "")
        return "vmess://" + base64.b64encode(json.dumps(d, ensure_ascii=False).encode()).decode()
    if t == "vless":
        q = {}
        if p.get("flow"):
            q["flow"] = p["flow"]
        if p.get("tls"):
            q["security"] = "reality" if p.get("reality-opts") else "tls"
            q["sni"] = p.get("servername") or p["server"]
            if p.get("reality-opts"):
                q["pbk"] = p["reality-opts"].get("public-key", "")
                q["sid"] = p["reality-opts"].get("short-id", "")
                q["fp"] = p.get("client-fingerprint", "chrome")
        if p.get("network") == "ws":
            q["type"] = "ws"
            wo = p.get("ws-opts") or {}
            q["path"] = wo.get("path", "/")
            h = (wo.get("headers") or {}).get("Host")
            if h:
                q["host"] = h
        qs = urllib.parse.urlencode(q)
        return f"vless://{p['uuid']}@{p['server']}:{p['port']}?{qs}#{urllib.parse.quote(p['name'])}"
    if t == "trojan":
        q = {}
        if p.get("sni"):
            q["sni"] = p["sni"]
        qs = ("?" + urllib.parse.urlencode(q)) if q else ""
        return f"trojan://{urllib.parse.quote(p['password'])}@{p['server']}:{p['port']}{qs}#{urllib.parse.quote(p['name'])}"
    if t == "ss":
        userinfo = base64.b64encode(f"{p['cipher']}:{p['password']}".encode()).decode()
        return f"ss://{userinfo}@{p['server']}:{p['port']}#{urllib.parse.quote(p['name'])}"
    if t == "hysteria2":
        q = {}
        if p.get("sni"):
            q["sni"] = p["sni"]
        qs = ("?" + urllib.parse.urlencode(q)) if q else ""
        return f"hysteria2://{urllib.parse.quote(p['password'])}@{p['server']}:{p['port']}{qs}#{urllib.parse.quote(p['name'])}"
    return None


def to_singbox_outbound(p):
    t = p["type"]
    base = {"tag": p["name"], "server": p["server"], "server_port": p["port"]}
    if t == "ss":
        return {**base, "type": "ss", "method": p["cipher"], "password": p["password"]}
    if t == "vmess":
        ob = {**base, "type": "vmess", "uuid": p["uuid"],
              "security": p.get("cipher", "auto"), "alter_id": p.get("alterId", 0)}
    elif t == "vless":
        ob = {**base, "type": "vless", "uuid": p["uuid"]}
        if p.get("flow"):
            ob["flow"] = p["flow"]
    elif t == "trojan":
        ob = {**base, "type": "trojan", "password": p["password"]}
    elif t == "hysteria2":
        ob = {**base, "type": "hysteria2", "password": p["password"]}
    else:
        return None
    tls = None
    if t in ("trojan", "hysteria2"):
        tls = {"enabled": True, "server_name": p.get("sni") or p["server"]}
        if p.get("skip-cert-verify"):
            tls["insecure"] = True
    elif t in ("vmess", "vless") and p.get("tls"):
        tls = {"enabled": True, "server_name": p.get("servername") or p["server"]}
        if p.get("skip-cert-verify"):
            tls["insecure"] = True
        if p.get("reality-opts"):
            tls["utls"] = {"enabled": True, "fingerprint": p.get("client-fingerprint", "chrome")}
            tls["reality"] = {"enabled": True,
                              "public_key": p["reality-opts"].get("public-key", ""),
                              "short_id": p["reality-opts"].get("short-id", "")}
    if tls:
        ob["tls"] = tls
    if p.get("network") == "ws":
        wo = p.get("ws-opts") or {}
        tr = {"type": "ws", "path": wo.get("path", "/")}
        h = (wo.get("headers") or {}).get("Host")
        if h:
            tr["headers"] = {"Host": h}
        ob["transport"] = tr
    return ob


def build_publish_clash(alive):
    names = [p["name"] for p in alive]
    cfg = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "info",
        "proxies": alive,
        "proxy-groups": [
            {"name": "✅ 测试通过", "type": "url-test", "url": DELAY_URL,
             "interval": 300, "tolerance": 50, "proxies": names},
            {"name": "🔀 手动选择", "type": "select", "proxies": ["✅ 测试通过"] + names},
        ],
        "rules": ["IP-CIDR,192.168.0.0/16,DIRECT,no-resolve", "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
                  "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve", "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
                  "IP-CIDR,::1/128,DIRECT,no-resolve"]
                 + [f"DOMAIN-SUFFIX,{d},DIRECT" for d in CN_DIRECT_DOMAINS]
                 + ["GEOIP,CN,DIRECT", "MATCH,🔀 手动选择"],
        "dns": DNS_CFG,
    }
    return yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False)


def build_index_html(status, top):
    tz = timezone(timedelta(hours=8))
    updated = datetime.now(tz).strftime("%Y-%m-%d %H:%M:%S")
    src_rows = "".join(
        f"<tr><td>{s['name']}</td><td>{'✅' if s['ok'] else '❌ ' + s.get('error', '')[:60]}</td>"
        f"<td>{s['nodes']}</td><td>{s['unsupported']}</td><td>{s['failed']}</td></tr>"
        for s in status["sources"])
    top_rows = "".join(
        f"<tr><td>{i + 1}</td><td>{n}</td><td>{d} ms</td></tr>"
        for i, (n, d) in enumerate(top))
    return f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>free-sub-hub 状态页</title>
<style>
body{{font-family:system-ui,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem;color:#222}}
h1{{font-size:1.4rem}} .cards{{display:flex;gap:1rem;flex-wrap:wrap;margin:1rem 0}}
.card{{background:#f5f7fa;border-radius:8px;padding:1rem 1.4rem;text-align:center}}
.card b{{font-size:1.6rem;display:block}}
table{{border-collapse:collapse;width:100%;margin:.5rem 0 1.5rem}}
td,th{{border:1px solid #ddd;padding:.4rem .6rem;text-align:left;font-size:.9rem}}
code{{background:#eee;padding:.1rem .3rem;border-radius:4px;font-size:.85rem}}
</style></head><body>
<h1>free-sub-hub 免费节点订阅</h1>
<p>更新时间（UTC+8）：<b>{updated}</b></p>
<div class="cards">
<div class="card"><b>{status['total_parsed']}</b>采集节点</div>
<div class="card"><b>{status['merged']}</b>去重后</div>
<div class="card"><b>{status['alive']}</b>测速存活</div>
</div>
<h2>订阅链接</h2>
<ul>
<li>Clash / Mihomo：<code>clash.yaml</code></li>
<li>V2Ray base64：<code>v2ray.txt</code></li>
<li>sing-box：<code>sing-box.json</code></li>
</ul>
<h2>各源采集情况</h2>
<table><tr><th>来源</th><th>状态</th><th>节点数</th><th>不支持协议</th><th>解析失败</th></tr>{src_rows}</table>
<h2>最快前 20 节点</h2>
<table><tr><th>#</th><th>节点</th><th>延迟</th></tr>{top_rows}</table>
</body></html>"""


def load_pool_state():
    """读两池状态文件（工作流发布前从 gh-pages 拉到仓库根目录）。"""
    path = os.path.join(ROOT, "pool_state.json")
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            log(f"!! pool_state.json 读取失败，按空池处理: {e}")
    return {"in_use": [], "trial": [], "promotion_streak_required": 24}


def node_key(p):
    return (p.get("type"), p.get("server"), p.get("port"),
            p.get("cipher") or p.get("uuid") or "")


def update_pools(state, alive):
    """按本轮测速结果更新两池：观察池连续存活达阈值转正；死亡节点剔除。"""
    alive_keys = {node_key(p): p for p in alive}
    streak_need = state.get("promotion_streak_required", 24)

    new_in_use, promoted = [], []
    for p in state.get("in_use", []):
        if node_key(p) in alive_keys:
            new_in_use.append(p)

    new_trial = []
    for p in state.get("trial", []):
        k = node_key(p)
        if k in alive_keys:
            p["alive_streak"] = p.get("alive_streak", 0) + 1
            if p["alive_streak"] >= streak_need:
                p.pop("alive_streak", None)
                p.pop("first_seen", None)
                promoted.append(p)
            else:
                new_trial.append(p)
        # 死亡：直接剔除（不进任何池）

    # 新面孔存活节点进观察池
    known = {node_key(p) for p in new_in_use} | {node_key(p) for p in new_trial} | {node_key(p) for p in promoted}
    today = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d")
    for k, p in alive_keys.items():
        if k not in known:
            q = dict(p)
            q.pop("_delay", None)
            q["first_seen"] = today
            q["alive_streak"] = 1
            new_trial.append(q)

    if promoted:
        log(f"== 转正 {len(promoted)} 个观察池节点（连续存活 {streak_need} 轮）==")
    log(f"== 两池更新: 正在使用 {len(new_in_use)}, 观察池 {len(new_trial)} ==")
    state["in_use"], state["trial"] = new_in_use, new_trial
    return new_in_use, new_trial


def build_pool_clash(nodes, group_prefix):
    names = [p["name"] for p in nodes]
    cfg = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "info",
        "proxies": nodes,
        "proxy-groups": [
            {"name": "♻️ 自动选择", "type": "url-test", "url": DELAY_URL,
             "interval": 300, "tolerance": 50, "proxies": names},
            {"name": "🚇 节点选择", "type": "select", "proxies": ["♻️ 自动选择"] + names},
        ],
        "rules": ["IP-CIDR,192.168.0.0/16,DIRECT,no-resolve", "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
                  "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve", "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
                  "IP-CIDR,::1/128,DIRECT,no-resolve"]
                 + [f"DOMAIN-SUFFIX,{d},DIRECT" for d in CN_DIRECT_DOMAINS]
                 + ["GEOIP,CN,DIRECT", "MATCH,🚇 节点选择"],
        "dns": DNS_CFG,
    }
    return yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False)


def main():
    os.makedirs(PUBLISH_DIR, exist_ok=True)
    os.makedirs(TMP_DIR, exist_ok=True)

    # 0. 读两池状态
    state = load_pool_state()
    pool_nodes = [dict(p) for p in state.get("in_use", [])] + [dict(p) for p in state.get("trial", [])]
    if pool_nodes:
        log(f"== 两池现有节点: {len(pool_nodes)}（纳入本轮测速）==")

    # 1. 采集
    log("== 采集源 ==")
    results = [fetch_source(n, u, k) for n, u, k in SOURCES]
    for r in results:
        if r["ok"]:
            log(f"  {r['name']}: {r['nodes']} 节点 (不支持 {r['unsupported']}, 解析失败 {r['failed']})")
        else:
            log(f"  {r['name']}: 失败 {r['error']}")

    # 2. 合并去重（来源节点 + 两池现有节点）
    all_proxies = [p for r in results for p in r["proxies"]] + pool_nodes
    total_parsed = len(all_proxies)
    merged, dup = dedup(all_proxies)
    log(f"== 合并: 采集 {total_parsed}, 去重后 {len(merged)} (重复 {dup}) ==")

    # 3. 测速
    log("== 启动 mihomo 测速 ==")
    delays = test_delays(merged)
    alive = [p for p in merged if delays.get(p["name"]) is not None]
    for p in alive:
        p["_delay"] = delays[p["name"]]
    alive.sort(key=lambda p: p["_delay"])
    log(f"== 存活 {len(alive)}/{len(merged)} ==")
    if alive:
        log(f"== 最快: {alive[0]['name']} {alive[0]['_delay']}ms ==")

    # 3.5 两池更新（转正/剔除）
    in_use, trial = update_pools(state, alive)

    # 4. 生成产物
    status = {
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sources": [{k: r[k] for k in ("name", "ok", "nodes", "unsupported", "failed", "error") if k in r}
                    for r in results],
        "total_parsed": total_parsed,
        "duplicates_removed": dup,
        "merged": len(merged),
        "alive": len(alive),
        "top": [{"name": p["name"], "delay_ms": p["_delay"]} for p in alive[:20]],
    }
    if alive:
        with open(os.path.join(PUBLISH_DIR, "clash.yaml"), "w", encoding="utf-8") as f:
            f.write(build_publish_clash(alive))
        links = [l for l in (to_share_link(p) for p in alive) if l]
        with open(os.path.join(PUBLISH_DIR, "v2ray.txt"), "w", encoding="utf-8") as f:
            f.write(base64.b64encode("\n".join(links).encode()).decode())
        outbounds = [o for o in (to_singbox_outbound(p) for p in alive) if o]
        with open(os.path.join(PUBLISH_DIR, "sing-box.json"), "w", encoding="utf-8") as f:
            json.dump({"outbounds": outbounds}, f, ensure_ascii=False, indent=1)
        top = [(p["name"], p["_delay"]) for p in alive[:20]]
        with open(os.path.join(PUBLISH_DIR, "index.html"), "w", encoding="utf-8") as f:
            f.write(build_index_html(status, top))
    with open(os.path.join(PUBLISH_DIR, "status.json"), "w", encoding="utf-8") as f:
        json.dump(status, f, ensure_ascii=False, indent=1)

    # 4.5 两池订阅发布（正在使用 / 观察池 / 全量）
    if in_use:
        with open(os.path.join(PUBLISH_DIR, "clash-cn.yaml"), "w", encoding="utf-8") as f:
            f.write(build_pool_clash(in_use, "in_use"))
    if trial:
        with open(os.path.join(PUBLISH_DIR, "clash-cn-trial.yaml"), "w", encoding="utf-8") as f:
            f.write(build_pool_clash(trial, "trial"))
    both = in_use + trial
    if both:
        with open(os.path.join(PUBLISH_DIR, "clash-cn-full.yaml"), "w", encoding="utf-8") as f:
            f.write(build_pool_clash(both, "full"))
        links = [l for l in (to_share_link(p) for p in both) if l]
        with open(os.path.join(PUBLISH_DIR, "v2ray-cn-full.txt"), "w", encoding="utf-8") as f:
            f.write(base64.b64encode("\n".join(links).encode()).decode())
    status_full = {
        "updated_at": status["updated_at"],
        "pools": {"in_use": len(in_use), "trial": len(trial),
                  "promotion_rule": "观察池节点连续3天(约24轮)复测存活自动转正进正在使用版；中途死亡直接剔除"},
        "trial_nodes": [{"name": p["name"], "first_seen": p.get("first_seen"),
                         "alive_streak": p.get("alive_streak")} for p in trial],
        "top": status["top"],
    }
    with open(os.path.join(PUBLISH_DIR, "status-full.json"), "w", encoding="utf-8") as f:
        json.dump(status_full, f, ensure_ascii=False, indent=1)
    with open(os.path.join(PUBLISH_DIR, "pool_state.json"), "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=1)

    # 5. 结果
    with open(os.path.join(TMP_DIR, "evidence.json"), "w", encoding="utf-8") as f:
        json.dump(status, f, ensure_ascii=False, indent=1)
    if not alive:
        log("!! 存活节点为 0，不发布订阅，任务失败以保留上次有效订阅")
        sys.exit(1)
    if not in_use:
        log("!! 正在使用池为空，检查两池状态是否异常")
    log("== 完成 ==")


if __name__ == "__main__":
    main()
