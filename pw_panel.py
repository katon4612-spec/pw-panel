#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PassWall 节点状态面板（单文件，只用 Python 自带库，无需安装任何东西）

运行：  python3 pw_panel.py
打开：  http://服务器IP:8899   （第一次运行会在终端打印登录密码，也写在 pw_panel_config.json 里）

原理：通过 frp 映射出来的每台软路由的 LuCI 后台端口，登录后台 →
      读 PassWall 配置（当前节点、节点列表）→ 调 PassWall 自带的检测接口测谷歌/百度 →
      需要时切换节点或用分享链接添加节点。路由器上不用装任何东西。
"""
import base64, hashlib, hmac, http.client, ipaddress, json, os, re, secrets, socket, ssl, sys, threading, time, traceback
import urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

BASE = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE, "pw_panel_config.json")
LOCK = threading.RLock()
STATUS = {}            # router_id -> 最近一次检测结果
LAST_FULL = {"time": None, "running": False}
NETERR = (OSError, http.client.HTTPException)
# 网址里同时带 baidu 和 aliyun：老版 PassWall 认 baidu、新版认 aliyun 为“直连测试”
DOMESTIC_URL = "https://www.baidu.com/?from=aliyun"


def neterr_text(e):
    t = str(e) or type(e).__name__
    if "timed out" in t or isinstance(e, socket.timeout):
        return "超时"
    if "refused" in t:
        return "端口拒绝连接"
    if "reset" in t or "Remote end closed" in t or "RemoteDisconnected" in type(e).__name__:
        return "连接被断开"
    return t[:60]

DEFAULT_CONFIG = {
    "listen_host": "0.0.0.0",
    "listen_port": 8899,
    "panel_user": "admin",
    "panel_password": "",
    "frps": {"url": "http://202.61.72.145:6443", "user": "", "password": ""},
    "router_host": "202.61.72.145",
    "default_luci_user": "root",
    "default_luci_password": "",
    "check_interval_min": 5,
    "test_url": "https://www.google.com/generate_204",
    "notify_webhook": "",
    "telegram": {"bot_token": "", "chat_id": ""},
    "allow_ips": "",          # 只允许这些 IP 访问面板（逗号分隔，支持 1.2.3.0/24），留空 = 不限制
    "auto_import": True,      # frps 出现新的软路由后台端口时自动加入
    "ignored_frp": [],        # 删除过的盒子（frp 代理名或端口），自动导入时跳过
    "update_repo": "katon4612-spec/pw-panel",
    "nightly_hour": 5,        # 每天早间巡检的时间（北京时间几点），-1 = 关闭
    "reboot_hour": 7,         # 一键标准化时给盒子加的「每天自动重启」时间（北京时间）
    "routers": [],
}


class Err(Exception):
    pass


# ---------------------------------------------------------------- 配置
def save_cfg(c):
    with LOCK:
        tmp = CONFIG_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(c, f, ensure_ascii=False, indent=2)
        os.replace(tmp, CONFIG_PATH)


def load_cfg():
    c = {}
    if os.path.exists(CONFIG_PATH):
        with open(CONFIG_PATH, encoding="utf-8") as f:
            c = json.load(f)
    changed = False
    for k, v in DEFAULT_CONFIG.items():
        if k not in c:
            c[k] = json.loads(json.dumps(v))
            changed = True
    if not c.get("panel_password"):
        c["panel_password"] = secrets.token_urlsafe(9)
        changed = True
    if changed:
        save_cfg(c)
    return c


CFG = load_cfg()

# ---------------------------------------------------------------- 历史记录
HIST_PATH = os.path.join(BASE, "pw_panel_history.jsonl")
HIST_LOCK = threading.Lock()
HIST_MAX = 8000
_hist_n = [0]


def _hist_trim():
    try:
        with open(HIST_PATH, encoding="utf-8") as f:
            lines = f.readlines()
        if len(lines) > HIST_MAX:
            with open(HIST_PATH + ".tmp", "w", encoding="utf-8") as f:
                f.writelines(lines[-int(HIST_MAX * 0.8):])
            os.replace(HIST_PATH + ".tmp", HIST_PATH)
    except FileNotFoundError:
        pass


def hist(r, kind, text, ok=None):
    """kind: status / auto / switch / add / del / wifi / set / restart / reboot / fix"""
    rec = {"t": round(time.time()), "rid": r["id"] if r else "", "name": r["name"] if r else "",
           "kind": kind, "text": text, "ok": ok}
    with HIST_LOCK:
        with open(HIST_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        _hist_n[0] += 1
        if _hist_n[0] % 500 == 0:
            _hist_trim()


def hist_read(rid=None, limit=300):
    try:
        with open(HIST_PATH, encoding="utf-8") as f:
            lines = f.readlines()
    except FileNotFoundError:
        return []
    out = []
    for line in reversed(lines):
        try:
            x = json.loads(line)
        except ValueError:
            continue
        if rid and x.get("rid") != rid:
            continue
        out.append(x)
        if len(out) >= limit:
            break
    return out


# ---------------------------------------------------------------- 到期日识别
DATE_FULL = re.compile(r"(20\d{2})[.\-/年](\d{1,2})[.\-/月](\d{1,2})")
DATE_MD_EXP = re.compile(r"(?<![\d.])(\d{1,2})[.\-/月](\d{1,2})日?(?:号)?到期")


def _mkdate(y, m, d):
    import datetime
    try:
        return datetime.date(int(y), int(m), int(d))
    except ValueError:
        return None


def detect_expire(text):
    """从节点名 / 备注里找到期日，返回 'YYYY-MM-DD' 或 None"""
    import datetime
    if not text:
        return None
    m = DATE_FULL.search(text)
    if m:
        d = _mkdate(*m.groups())
        if d:
            return d.isoformat()
    m = DATE_MD_EXP.search(text)
    if m:
        today = datetime.date.today()
        d = _mkdate(today.year, m.group(1), m.group(2))
        if d:
            if d < today - datetime.timedelta(days=60):
                d = _mkdate(today.year + 1, m.group(1), m.group(2)) or d
            return d.isoformat()
    return None


def get_router(rid):
    for r in CFG["routers"]:
        if r["id"] == rid:
            return r
    raise Err("找不到这个盒子")


def r_host(r):
    return (r.get("host") or CFG.get("router_host") or "").strip()


def r_url(r, app=None):
    scheme = "https" if r.get("https") else "http"
    return f"{scheme}://{r_host(r)}:{r['port']}/cgi-bin/luci/admin/services/{app or 'passwall'}"


# ---------------------------------------------------------------- HTTP 工具
def raw_req(https, host, port, method, path, body=None, headers=None, timeout=10):
    if https:
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ssl._create_unverified_context())
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        if isinstance(body, str):
            body = body.encode("utf-8")
        conn.request(method, path, body=body, headers=headers or {})
        r = conn.getresponse()
        return r.status, r.getheaders(), r.read()
    finally:
        conn.close()


# ---------------------------------------------------------------- 路由器客户端
class Router:
    def __init__(self, r):
        self.r = r
        self.host = r_host(r)
        self.port = int(r["port"])
        self.https = bool(r.get("https"))
        self.user = r.get("user") or CFG.get("default_luci_user") or "root"
        self.pw = r.get("password") or CFG.get("default_luci_password") or ""
        self.sid = None
        self.cookie = "sysauth"
        self.stok = ""
        self.app = None
        self.cfg = None

    def req(self, method, path, body=None, headers=None, timeout=12):
        # 盒子后台忙（常见于后台页面开着、底部 IP 小部件占满进程）时会返回 502/503，等几秒重试
        for i in range(4):
            st, h, d = raw_req(self.https, self.host, self.port, method, path, body, headers, timeout)
            if st not in (502, 503) or i == 3:
                return st, h, d
            time.sleep(3)

    def login(self):
        body = urllib.parse.urlencode({"luci_username": self.user, "luci_password": self.pw})
        for attempt in range(3):
            try:
                st, hdrs, data = self.req("POST", "/cgi-bin/luci/", body,
                                          {"Content-Type": "application/x-www-form-urlencoded"}, timeout=20)
                break
            except NETERR:
                if attempt == 2:
                    raise
                time.sleep(2)
        for k, v in hdrs:
            kl = k.lower()
            if kl == "set-cookie" and not self.sid:
                m = re.match(r"\s*(sysauth[^=]*)=([^;]*)", v)
                if m and m.group(2) and m.group(2) != "deleted":
                    self.cookie, self.sid = m.group(1), m.group(2)
            elif kl == "location":
                m = re.search(r";stok=([0-9a-zA-Z]+)", v)
                if m:
                    self.stok = "/;stok=" + m.group(1)
        if not self.sid:
            if st == 403 or b"luci_password" in data:
                raise Err("后台登录失败：用户名或密码不对")
            raise Err(f"后台登录失败（HTTP {st}），这个端口可能不是软路由后台")
        return self

    # LuCI 里 PassWall 的接口
    def luci(self, sub, params=None, timeout=20, method="GET", data=None):
        path = f"/cgi-bin/luci{self.stok}/admin/services/{self.app or 'passwall'}/{sub}"
        if params:
            path += "?" + urllib.parse.urlencode(params)
        h = {"Cookie": f"{self.cookie}={self.sid}"}
        if data is not None:
            h["Content-Type"] = "application/x-www-form-urlencoded"
            data = urllib.parse.urlencode(data)
        st, _, d = self.req(method, path, data, h, timeout=timeout)
        return st, d

    def luci_json(self, sub, params=None, timeout=20, method="GET", data=None):
        st, d = self.luci(sub, params, timeout, method, data)
        if st != 200:
            return None
        try:
            return json.loads(d.decode("utf-8", "replace"))
        except ValueError:
            return None

    def ubus(self, obj, method, args=None, timeout=15):
        payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "call",
                              "params": [self.sid, obj, method, args or {}]})
        st, _, d = self.req("POST", "/ubus", payload, {"Content-Type": "application/json"}, timeout=timeout)
        if st != 200:
            raise Err(f"ubus 接口不可用（HTTP {st}）")
        j = json.loads(d.decode("utf-8", "replace"))
        if "error" in j:
            raise Err("ubus 错误：" + str(j["error"].get("message")))
        res = j.get("result") or []
        if not res or res[0] != 0:
            raise Err(f"ubus {obj}.{method} 失败（代码 {res[0] if res else '?'}）")
        return res[1] if len(res) > 1 else {}

    def load_config(self):
        vals, last = None, None
        for app in ([self.app] if self.app else ["passwall", "passwall2"]):
            try:
                v = self.ubus("uci", "get", {"config": app}).get("values") or {}
            except Err as e:
                last = e
                continue
            if v:
                self.app, vals = app, v
                break
        if not vals:
            raise Err("读不到 PassWall 配置（没装 PassWall，或系统不允许读取）" + (f"：{last}" if last else ""))
        self._vals = vals
        glob = next((x for x in vals.values() if x.get(".type") == "global"), {})
        nodes = []
        for sid, x in vals.items():
            if x.get(".type") == "nodes":
                nodes.append({
                    "id": sid, "remarks": x.get("remarks") or sid, "type": x.get("type", ""),
                    "protocol": x.get("protocol", ""), "address": x.get("address", ""),
                    "port": x.get("port", ""), "_i": x.get(".index", 0),
                })
        nodes.sort(key=lambda n: n.pop("_i"))
        # 老版 PassWall 1：tcp_node + udp_node；新版 PassWall 1 和 PassWall 2：只有一个 node
        has_udp = self.app == "passwall" and ("tcp_node" in glob or "udp_node" in glob)
        opt = "tcp_node" if has_udp else "node"
        if self.app == "passwall" and not has_udp and "node" not in glob:
            opt = "tcp_node"  # 什么都没设过的老版本
        tpm = glob.get("tcp_proxy_mode", "")
        old_scheme = tpm in ("global", "gfwlist", "chnroute", "returnhome")
        self.cfg = {"app": self.app, "enabled": glob.get("enabled") == "1", "current": glob.get(opt),
                    "global_section": glob.get(".name"), "opt": opt, "nodes": nodes,
                    "has_udp": has_udp, "udp": glob.get("udp_node", "") if has_udp else None,
                    "mode": self._mode_name(glob, old_scheme), "old_scheme": old_scheme}
        return self.cfg

    MODES = {  # 和 PassWall 页面「切换」按钮完全一致
        "gfw": {"use_gfw_list": "1", "chn_list": "0", "tcp_proxy_mode": "disable", "udp_proxy_mode": "disable"},
        "chnroute": {"use_gfw_list": "1", "chn_list": "direct", "tcp_proxy_mode": "proxy", "udp_proxy_mode": "proxy"},
        "returnhome": {"use_gfw_list": "0", "chn_list": "proxy", "tcp_proxy_mode": "disable", "udp_proxy_mode": "disable"},
        # 全局代理：按你的习惯，同时关直连列表、开代理列表和屏蔽列表
        "global": {"use_direct_list": "0", "use_proxy_list": "1", "use_block_list": "1", "use_gfw_list": "0",
                   "chn_list": "0", "tcp_proxy_mode": "proxy", "udp_proxy_mode": "proxy"},
    }
    OLD_MODES = {"gfw": "gfwlist", "chnroute": "chnroute", "returnhome": "returnhome", "global": "global"}

    @classmethod
    def _mode_name(cls, g, old_scheme):
        if old_scheme:
            return {v: k for k, v in cls.OLD_MODES.items()}.get(g.get("tcp_proxy_mode"), "")
        for name in ("global", "gfw", "chnroute", "returnhome"):
            vals = cls.MODES[name]
            if all(g.get(k, "") == v for k, v in vals.items() if k != "udp_proxy_mode"):
                return name
        return "custom"

    def set_global(self, enabled=None, tcp=None, udp=None, mode=None):
        """改 PassWall 全局设置（总开关 / 节点 / 模式），保存后重启 PassWall"""
        cfg = self.load_config()
        vals = {}
        if enabled is not None:
            vals["enabled"] = "1" if enabled else "0"
        ids = {n["id"] for n in cfg["nodes"]}
        if tcp is not None:
            if tcp not in ids:
                raise Err("选择的节点不存在")
            vals[cfg["opt"]] = tcp
        if udp is not None:
            if not cfg["has_udp"]:
                raise Err("这个 PassWall 版本没有单独的 UDP 节点")
            if udp not in ids and udp not in ("tcp", "nil", ""):
                raise Err("选择的 UDP 节点不存在")
            vals["udp_node"] = udp
        if mode is not None:
            if mode not in self.MODES:
                raise Err("未知模式")
            if cfg["old_scheme"]:
                vals["tcp_proxy_mode"] = vals["udp_proxy_mode"] = self.OLD_MODES[mode]
                if mode == "global":
                    vals.update(use_direct_list="0", use_proxy_list="1", use_block_list="1")
            else:
                vals.update(self.MODES[mode])
        if not vals:
            return
        self.ubus("uci", "set", {"config": cfg["app"], "section": cfg["global_section"], "values": vals})
        self.uci_save(cfg["app"])   # PassWall 会自己重启，由调用方 pw_wait 等待

    def wifi(self):
        """读无线配置，返回 [{ssid, band, disabled}]；没有无线或读不到返回 []"""
        try:
            vals = self.ubus("uci", "get", {"config": "wireless"}).get("values") or {}
        except (Err, ValueError):
            return []
        devs = {}
        for k, v in vals.items():
            if v.get(".type") == "wifi-device":
                band = (v.get("band") or "").lower()
                hw = (v.get("hwmode") or "").lower()
                ch = str(v.get("channel") or "")
                if band in ("5g", "6g", "2g"):
                    b = {"2g": "2.4G", "5g": "5G", "6g": "6G"}[band]
                elif hw.endswith("a") or (ch.isdigit() and int(ch) > 14):
                    b = "5G"
                elif hw:
                    b = "2.4G"
                else:
                    b = ""
                devs[k] = {"band": b, "disabled": v.get("disabled") == "1"}
        out = []
        items = sorted(((v.get(".index", 0), v) for v in vals.values() if v.get(".type") == "wifi-iface"),
                       key=lambda x: x[0])
        for _, v in items:
            ssid = v.get("ssid")
            if not ssid or (v.get("mode") or "ap") != "ap":
                continue
            d = devs.get(v.get("device"), {})
            out.append({"ssid": ssid, "band": d.get("band", ""),
                        "disabled": v.get("disabled") == "1" or d.get("disabled", False)})
        return out

    def uci_save(self, config):
        """提交 uci 改动。返回 True 表示走了 apply（服务会自动重载），False 表示走了 commit（需要自己重载）"""
        try:
            self.ubus("uci", "apply", {"rollback": True, "timeout": 60}, timeout=40)
        except Err as e:
            if "Access denied" in str(e) or "代码 6" in str(e):
                # 老系统没有 apply 权限时才试 commit
                try:
                    for cf in (config if isinstance(config, (list, tuple)) else [config]):
                        self.ubus("uci", "commit", {"config": cf})
                    return False
                except Err:
                    raise Err("这台盒子的后台账号没有保存配置的权限（apply/commit 都被拒绝）")
            raise
        except NETERR:
            pass  # apply 会重载服务，连接被断开是正常的，下面接着确认
        last = None
        for _ in range(8):
            time.sleep(2)
            try:
                self.ubus("uci", "confirm", {}, timeout=15)
                return True
            except Err as e:
                last = e
                if "代码 5" in str(e) or "代码 9" in str(e):
                    return True  # 没有待确认的回滚 = 已经生效
            except NETERR as e:
                last = e
        raise Err(f"改动已下发但没确认成功（{last}），盒子会在 60 秒内自动恢复原设置，请稍后重试")

    # ------------------------------------------------------------ 多 WiFi 分 IP
    # 结构（照 51499 盒子）：每个 WiFi = 网络接口 TK_n(10.0.n.1/24) + DHCP + 加入 lan 防火墙区
    #   + wifi-iface TK_n_if + PassWall 分流规则 TK_n(来源 10.0.n.0/24) + 分流节点里 TK_n=节点
    def _uci(self, config):
        try:
            return self.ubus("uci", "get", {"config": config}).get("values") or {}
        except Err:
            return {}

    @staticmethod
    def _band(dev):
        band = (dev.get("band") or "").lower(); hw = (dev.get("hwmode") or "").lower(); ch = str(dev.get("channel") or "")
        return ({"2g": "2.4G", "5g": "5G", "6g": "6G"}.get(band) or
                ("5G" if hw.endswith("a") or (ch.isdigit() and int(ch) > 14) else ("2.4G" if hw else "")))

    @staticmethod
    def _ip4(v):
        """network 接口的 IPv4：兼容 ipaddr='10.0.1.1' + netmask，以及 ipaddr=['10.0.1.1/24']"""
        ip = v.get("ipaddr")
        if isinstance(ip, list):
            ip = ip[0] if ip else ""
        ip = str(ip or "")
        if "/" in ip:
            ip, bits = ip.split("/", 1)
        else:
            bits = {"255.255.255.0": "24", "255.255.0.0": "16", "255.255.255.128": "25"}.get(v.get("netmask", ""), "24")
        return ip, bits

    def mw_info(self):
        """多 WiFi 识别（不看名字，看结构）：一个 WiFi 绑定的接口 + 来源是这个接口网段的分流规则。
        面板建的 TK_n、"跨境多WiFi部署程序"建的 TKAX_n 等都能认。"""
        cfg = self.load_config()
        pw = self._vals
        net = self._uci("network")
        wl = self._uci("wireless")
        radios = {k: self._band(v) for k, v in wl.items() if v.get(".type") == "wifi-device"}
        rpath = {k: str(v.get("path") or "") for k, v in wl.items() if v.get(".type") == "wifi-device"}
        cur = pw.get(cfg["current"] or "", {})
        shunt_id = cfg["current"] if cur.get("protocol") == "_shunt" else None
        shunt = pw.get(shunt_id, {}) if shunt_id else {}
        names = {n["id"]: n["remarks"] for n in cfg["nodes"]}
        rule_by_src = {}
        for k, v in pw.items():
            if v.get(".type") == "shunt_rules":
                for src in str(v.get("source") or "").replace(",", " ").split():
                    rule_by_src.setdefault(src.strip(), k)
        groups = []
        for k, v in net.items():
            if v.get(".type") != "interface" or k in ("lan", "wan", "wan6", "loopback") or v.get("proto") != "static":
                continue
            ip, bits = self._ip4(v)
            if not ip or ip.count(".") != 3:
                continue
            netaddr = ".".join(ip.split(".")[:3]) + ".0/" + bits
            rule = rule_by_src.get(netaddr) or (k if pw.get(k, {}).get(".type") == "shunt_rules" else None)
            ifs = [x for x in wl.values() if x.get(".type") == "wifi-iface" and x.get("network") == k]
            if not rule and not (ifs and re.match(r"^[A-Za-z][A-Za-z0-9]*_\d+$", k)):
                continue   # 既没有分流规则、也不像多 WiFi 命名：当成普通网络（比如访客网络），不管
            m = re.search(r"(\d+)$", k)
            n = int(m.group(1)) if m else int(ip.split(".")[2])
            nid = shunt.get(rule) if (shunt and rule) else None
            groups.append({
                "n": n, "name": k, "rule": rule, "subnet": f"{ip}/{bits}", "src": ip,
                "ssids": [{"ssid": x.get("ssid", ""), "band": radios.get(x.get("device"), ""),
                           "disabled": x.get("disabled") == "1"} for x in ifs],
                "has_rule": bool(rule), "node": nid if nid and nid in names else None,
                "node_name": names.get(nid) if nid else None,
                "special": nid if nid in ("_direct", "_default", "_blackhole") else None,
            })
        groups.sort(key=lambda g: g["n"])
        gnames = {g["name"] for g in groups}
        prefix = ""
        for g in groups:
            if g["ssids"]:
                prefix = re.sub(r"\d+$", "", g["ssids"][0]["ssid"])
                break
        ipfx = "TK_"
        if groups:
            cnt = {}
            for g in groups:
                p_ = re.sub(r"\d+$", "", g["name"])
                cnt[p_] = cnt.get(p_, 0) + 1
            ipfx = max(cnt, key=cnt.get) or "TK_"
        has_pw = any(x.get("key") for x in wl.values() if x.get(".type") == "wifi-iface" and x.get("network") in gnames)
        rcount = {}
        for x in wl.values():
            if x.get(".type") == "wifi-iface":
                rcount[x.get("device")] = rcount.get(x.get("device"), 0) + 1
        return {"groups": groups, "shunt_id": shunt_id, "shunt_name": shunt.get("remarks"),
                "current": cfg["current"], "current_name": names.get(cfg["current"]),
                "default_node": shunt.get("default_node") if shunt else None,
                "nodes": [n for n in cfg["nodes"] if n.get("protocol") != "_shunt"],
                "radios": [{"id": k, "band": b, "count": rcount.get(k, 0), **radio_limit(rpath.get(k, ""))}
                           for k, b in sorted(radios.items())],
                "prefix": prefix or "WiFi_", "ipfx": ipfx, "has_password": has_pw, "app": cfg["app"]}

    def _ensure_shunt(self):
        """确保当前节点是分流节点；不是的话新建一个，默认出口沿用原来的节点（不影响其他设备）"""
        cfg = self.load_config()
        cur = self._vals.get(cfg["current"] or "", {})
        if cur.get("protocol") == "_shunt":
            return cfg["current"], False
        old = cfg["current"] or "_direct"
        vals = {"remarks": "分流总节点", "type": "Xray", "protocol": "_shunt", "domainStrategy": "IPOnDemand",
                "preproxy_enabled": "0", "default_node": old}
        sid = "mwshunt"
        if sid in self._vals:
            sid = "mwshunt_" + secrets.token_hex(2)
        self.ubus("uci", "add", {"config": cfg["app"], "type": "nodes", "name": sid, "values": vals})
        self.ubus("uci", "set", {"config": cfg["app"], "section": cfg["global_section"], "values": {cfg["opt"]: sid}})
        return sid, True

    def mw_add(self, items, prefix, password, band, start=None):
        """items: [{"node": 已有节点id} / {"link": 分享链接} / {"band": "5G"}（只建 WiFi，不分配节点）]"""
        if not items:
            raise Err("至少要建一个 WiFi")
        if len(items) > 32:
            raise Err("一次最多建 32 个 WiFi")
        prefix = (prefix or "").strip()
        if not prefix or len(prefix.encode()) > 26:
            raise Err("WiFi 名前缀不能为空，且不能太长")
        info = self.mw_info()
        net = self._uci("network")
        wl = self._uci("wireless")
        fw = self._uci("firewall")
        # 密码：留空则沿用现有多 WiFi 的密码
        if not password:
            gn = {g["name"] for g in info["groups"]}
            password = next((x.get("key") for x in wl.values() if x.get(".type") == "wifi-iface"
                             and x.get("network") in gn and x.get("key")), "")
            if not password:
                raise Err("这台还没有多 WiFi，请填一个 WiFi 密码")
        if not (8 <= len(password) <= 63) or not password.isascii():
            raise Err("WiFi 密码要 8~63 位，只能用英文、数字和符号")
        # 选网段编号：跳过已用的 TK_n 和与现有接口冲突的 10.0.n.x
        used = {g["n"] for g in info["groups"]}
        used_nets = set()
        for v in net.values():
            ip = v.get("ipaddr")
            if isinstance(ip, str) and ip.startswith("10.0."):
                try:
                    used_nets.add(int(ip.split(".")[2]))
                except (ValueError, IndexError):
                    pass
        nums, n = [], max(1, int(start or 1))
        while len(nums) < len(items):
            if n > 254:
                raise Err("网段编号用完了（10.0.1~254）")
            nm = f"{info['ipfx']}{n}"
            if n not in used and n not in used_nets and nm not in net and nm not in self._vals:
                nums.append(n)
            n += 1
        # 频段分配
        radios = info["radios"]
        if not radios:
            raise Err("这台盒子没有无线网卡")
        by_band = {r["band"]: r for r in radios}
        cnt = {r["id"]: r["count"] for r in radios}
        def pick_radio(i):
            b = items[i].get("band") or band
            if b in by_band:
                return by_band[b]["id"]
            # 自动：5G 优先，单个射频最多 16 个 SSID
            for b in ("5G", "2.4G", "6G", ""):
                r = by_band.get(b)
                if r and cnt[r["id"]] < 16:
                    return r["id"]
            return radios[0]["id"]
        # 节点：链接先导入
        link_items = [i for i, it in enumerate(items) if it.get("link")]
        node_ids = [it.get("node") for it in items]
        if link_items:
            before = {x["id"] for x in self.load_config()["nodes"]}
            new = self.add_link("\n".join(items[i]["link"] for i in link_items), save=False)
            new_sorted = [x for x in new if x["id"] not in before]
            if len(new_sorted) < len(link_items):
                raise Err(f"导入节点只成功了 {len(new_sorted)}/{len(link_items)} 条，没有创建 WiFi")
            for i, x in zip(link_items, new_sorted):
                node_ids[i] = x["id"]
        ids = {x["id"] for x in self.load_config()["nodes"]}
        for nid in node_ids:
            if nid and nid not in ids:
                raise Err("有节点不存在，请刷新后重试")
        # 每个射频最多 16 个 SSID
        need = {}
        for i in range(len(items)):
            b = items[i].get("band") or band
            if b in by_band:
                need[by_band[b]["id"]] = need.get(by_band[b]["id"], 0) + 1
        for rid, k in need.items():
            if cnt.get(rid, 0) + k > 16:
                rb = next((r["band"] for r in radios if r["id"] == rid), rid)
                raise Err(f"{rb} 已有 {cnt.get(rid, 0)} 个 WiFi，再加 {k} 个会超过 16 个（一般无线芯片单频段最多 16 个）")
        shunt_id, created = self._ensure_shunt()
        app = self.app
        # 找 lan 防火墙区
        zone_id, zone_nets = None, []
        for k, v in fw.items():
            if v.get(".type") == "zone" and v.get("name") == "lan":
                zone_id = k
                zn = v.get("network", [])
                zone_nets = zn.split() if isinstance(zn, str) else list(zn)
                break
        if not zone_id:
            raise Err("找不到 lan 防火墙区域")
        made = []
        for i, (n, nid) in enumerate(zip(nums, node_ids)):
            name = f"{info['ipfx']}{n}"
            ssid = f"{prefix}{n}"
            radio = pick_radio(i)
            cnt[radio] = cnt.get(radio, 0) + 1
            self.ubus("uci", "add", {"config": "network", "type": "interface", "name": name,
                                     "values": {"proto": "static", "ipaddr": f"10.0.{n}.1",
                                                "netmask": "255.255.255.0", "auto": "1"}})
            self.ubus("uci", "add", {"config": "dhcp", "type": "dhcp", "name": name,
                                     "values": {"interface": name, "ignore": "0", "start": "100",
                                                "limit": "150", "leasetime": "12h"}})
            zone_nets.append(name)
            self.ubus("uci", "add", {"config": "wireless", "type": "wifi-iface", "name": f"{name}_if",
                                     "values": {"device": radio, "network": name, "mode": "ap", "ssid": ssid,
                                                "encryption": "psk2", "key": password, "disabled": "0"}})
            self.ubus("uci", "add", {"config": app, "type": "shunt_rules", "name": name,
                                     "values": {"remarks": name, "network": "tcp,udp", "source": f"10.0.{n}.0/24",
                                                "domain_list": "regexp:.*", "ip_list": "0.0.0.0/0"}})
            if nid:
                self.ubus("uci", "set", {"config": app, "section": shunt_id, "values": {name: nid}})
            made.append({"n": n, "ssid": ssid, "band": next((r["band"] for r in radios if r["id"] == radio), ""),
                         "node": nid})
        self.ubus("uci", "set", {"config": "firewall", "section": zone_id, "values": {"network": zone_nets}})
        self._mw_commit(["network", "dhcp", "firewall", "wireless", app])
        return {"made": made, "shunt_created": created}

    def _mw_commit(self, configs):
        if not self.uci_save(configs):  # 走了 commit：自己重载网络和无线
            for obj, method, args in (("network", "reload", {}),):
                try:
                    self.ubus(obj, method, args, timeout=40)
                except (Err, *NETERR):
                    pass
            for cmd in (["/etc/init.d/firewall", "reload"], ["/etc/init.d/dnsmasq", "reload"], ["/sbin/wifi", "reload"]):
                try:
                    self.ubus("file", "exec", {"command": cmd[0], "params": cmd[1:]}, timeout=40)
                except (Err, *NETERR):
                    pass

    def mw_set_nodes(self, mapping):
        """mapping: {接口名: 节点id}"""
        info = self.mw_info()
        if not info["shunt_id"]:
            raise Err("当前节点不是分流节点，没有多 WiFi 分配可改")
        by_name = {g["name"]: g for g in info["groups"]}
        ids = {n["id"] for n in info["nodes"]} | {"_direct", "_default", ""}
        vals = {}
        for k, v in mapping.items():
            if k not in by_name or v not in ids:
                raise Err(f"参数不对：{k}")
            g = by_name[k]
            if not g["rule"]:   # 没有分流规则的组顺手补上
                ip, bits = g["subnet"].split("/")
                self.ubus("uci", "add", {"config": self.app, "type": "shunt_rules", "name": k,
                                         "values": {"remarks": k, "network": "tcp,udp",
                                                    "source": ".".join(ip.split(".")[:3]) + ".0/" + bits,
                                                    "domain_list": "regexp:.*", "ip_list": "0.0.0.0/0"}})
                g["rule"] = k
            vals[g["rule"]] = v
        if not vals:
            return 0
        sets = {k: v for k, v in vals.items() if v}
        for k in [k for k, v in vals.items() if not v]:
            self.ubus("uci", "delete", {"config": self.app, "section": info["shunt_id"], "option": k})
        if sets:
            self.ubus("uci", "set", {"config": self.app, "section": info["shunt_id"], "values": sets})
        self.uci_save(self.app)
        return len(vals)

    def mw_delete(self, names):
        info = self.mw_info()
        valid = {g["name"] for g in info["groups"]}
        names = [n for n in names if n in valid]
        if not names:
            raise Err("没有可删除的 WiFi")
        wl = self._uci("wireless")
        fw = self._uci("firewall")
        dh = self._uci("dhcp")
        for name in names:
            for k, v in wl.items():
                if v.get(".type") == "wifi-iface" and v.get("network") == name:
                    self.ubus("uci", "delete", {"config": "wireless", "section": k})
            for k, v in dh.items():
                if v.get(".type") == "dhcp" and v.get("interface") == name:
                    self.ubus("uci", "delete", {"config": "dhcp", "section": k})
            self.ubus("uci", "delete", {"config": "network", "section": name})
            rule = next((g["rule"] for g in info["groups"] if g["name"] == name), None)
            if rule and self._vals.get(rule, {}).get(".type") == "shunt_rules":
                self.ubus("uci", "delete", {"config": self.app, "section": rule})
                if info["shunt_id"]:
                    self.ubus("uci", "delete", {"config": self.app, "section": info["shunt_id"], "option": rule})
        for k, v in fw.items():
            if v.get(".type") == "zone" and v.get("name") == "lan":
                zn = v.get("network", [])
                zn = zn.split() if isinstance(zn, str) else list(zn)
                self.ubus("uci", "set", {"config": "firewall", "section": k,
                                         "values": {"network": [x for x in zn if x not in names]}})
        self._mw_commit(["network", "dhcp", "firewall", "wireless", self.app])
        return len(names)

    # ------------------------------------------------------------ 多 WiFi 体检 / 修复
    XRAY_LUA = "/usr/lib/lua/luci/passwall/util_xray.lua"

    def sh(self, cmd, timeout=40):
        try:
            r = self.ubus("file", "exec", {"command": "/bin/sh", "params": ["-c", cmd]}, timeout=timeout)
        except Err as e:
            if "Access denied" in str(e) or "代码 6" in str(e):
                raise Err("这台盒子不允许面板执行检测命令（后台账号没有 file exec 权限）")
            raise
        return r.get("code", 0), (r.get("stdout") or "") + (r.get("stderr") or "")

    LIVE_SH = r"""echo "#UP $(cut -d. -f1 /proc/uptime)"
for i in $(ls /sys/class/net); do
  s=$(iwinfo "$i" info 2>/dev/null | sed -n '1s/.*ESSID: "\(.*\)"$/\1/p')
  [ -n "$s" ] && [ "$s" != "unknown" ] && echo "#IF $i $(iw dev "$i" station dump 2>/dev/null | grep -c '^Station') $s"
done
echo "#FW"; nft list chain inet fw4 input 2>/dev/null | grep 'jump input_lan'
echo "#RC $(grep -c 'fw4 reload' /etc/rc.local 2>/dev/null)"
echo "#MEM $(awk '/MemTotal/{t=$2} /MemAvailable/{a=$2} END{print t, a}' /proc/meminfo)"
echo "#SB $( { command -v sing-box >/dev/null 2>&1 || [ -e /tmp/etc/passwall/bin/sing-box ] || [ -e /usr/bin/sing-box ]; } && echo 1 || echo 0)"
echo "#PROC"; ls /tmp/etc/passwall/ 2>/dev/null | grep -E '^TCP.*\.json$'"""

    def live(self):
        """一次读完：开机时长、每个 WiFi 在线设备数、防火墙有没有漏掉 WiFi、各 WiFi 独立节点进程。
        盒子不允许执行命令时返回 None。"""
        try:
            _, out = self.sh(self.LIVE_SH, timeout=25)
        except (Err, *NETERR):
            return None
        d = {"uptime": None, "clients": {}, "ifaces": {}, "fw_missing": [], "fw_known": False,
             "rc_fix": False, "procs": []}
        sect = None
        fw = ""
        for line in out.splitlines():
            if line.startswith("#UP "):
                v = line[4:].strip()
                d["uptime"] = int(v) if v.isdigit() else None
            elif line.startswith("#IF "):
                parts = line[4:].split(" ", 2)
                if len(parts) == 3 and parts[1].isdigit():
                    d["ifaces"][parts[0]] = parts[2]
                    d["clients"][parts[2]] = d["clients"].get(parts[2], 0) + int(parts[1])
            elif line == "#FW":
                sect = "fw"
            elif line.startswith("#RC "):
                sect = None
                d["rc_fix"] = line[4:].strip() not in ("", "0")
            elif line.startswith("#MEM "):
                sect = None
                v = line[5:].split()
                if len(v) == 2 and all(x.isdigit() for x in v):
                    d["mem_total"], d["mem_avail"] = int(v[0]) // 1024, int(v[1]) // 1024
            elif line.startswith("#SB "):
                sect = None
                d["sb"] = line[4:].strip() == "1"
            elif line == "#PROC":
                sect = "proc"
            elif sect == "fw":
                fw += line
            elif sect == "proc" and line.strip():
                d["procs"].append(line.strip())
        if fw:
            d["fw_known"] = True
            try:
                devs = self._lan_wifi_devs()
            except (Err, *NETERR):
                devs = {}
            d["fw_missing"] = sorted({net for dev, net in devs.items() if f'"{dev}"' not in fw})
        return d

    def _lan_wifi_devs(self):
        """lan 区域里、由 WiFi 直接承载的接口：{设备名: 接口名}（比如 phy0-ap1: TK_1）"""
        fwc = self._uci("firewall")
        zone = next((v for v in fwc.values() if v.get(".type") == "zone" and v.get("name") == "lan"), None)
        if not zone:
            return {}
        nets = zone.get("network") or []
        nets = nets.split() if isinstance(nets, str) else nets
        wl = self._uci("wireless")
        wnets = {x.get("network") for x in wl.values() if x.get(".type") == "wifi-iface" and x.get("disabled") != "1"}
        dump = self.ubus("network.interface", "dump", {}).get("interface") or []
        out = {}
        for it in dump:
            name = it.get("interface")
            dev = it.get("l3_device") or it.get("device")
            if name in nets and name in wnets and it.get("up") and dev and not dev.startswith("br-"):
                out[dev] = name
        return out

    def fw_fix(self):
        """重新加载防火墙（不断网），并在开机脚本里加「开机 60 秒后再加载一次」，以后重启自动好"""
        _, out = self.sh("fw4 reload >/dev/null 2>&1 && echo FW_OK; "
                         "if ! grep -q 'fw4 reload' /etc/rc.local 2>/dev/null; then "
                         "[ -f /etc/rc.local.bak_pw ] || cp -p /etc/rc.local /etc/rc.local.bak_pw 2>/dev/null; "
                         "grep -q '^exit 0' /etc/rc.local && sed -i 's#^exit 0#(sleep 60; fw4 reload >/dev/null 2>\\&1) \\&\\nexit 0#' /etc/rc.local "
                         "|| echo '(sleep 60; fw4 reload >/dev/null 2>&1) &' >> /etc/rc.local; "
                         "sh -n /etc/rc.local && echo RC_OK || { cp -p /etc/rc.local.bak_pw /etc/rc.local; echo RC_FAIL; }; fi", timeout=40)
        if "FW_OK" not in out:
            raise Err("重新加载防火墙失败：" + out[-200:])
        return "RC_OK" in out

    def proc_restart(self, rules):
        """单独重启某几个 WiFi 的独立节点进程（不重启 PassWall、不影响其他 WiFi）。
        返回 (已重启的规则名, 没有独立进程的规则名)。"""
        rules = [x for x in rules if re.match(r"^[A-Za-z0-9_]+$", x or "")]
        if not rules:
            return [], []
        cmd = ""
        for rule in rules:
            cmd += (f'R={rule}; f=$(ls /tmp/etc/passwall/TCP*_${{R}}_*.json 2>/dev/null | head -1); '
                    'if [ -n "$f" ]; then p=$(pgrep -f "$f" | head -1); '
                    'c=$( [ -n "$p" ] && tr "\\0" " " < /proc/$p/cmdline ); '
                    '[ -z "$c" ] && c="/tmp/etc/passwall/bin/sing-box run -c $f"; '
                    'for q in $(pgrep -f "$f"); do kill $q; done; sleep 1; '
                    'set -- $c; B=$1; shift; rm -f /tmp/pwp_$R.pid; '
                    'start-stop-daemon -S -b -m -p /tmp/pwp_$R.pid -x "$B" -- "$@"; sleep 2; '
                    'pgrep -f "$f" >/dev/null && echo "#OK $R" || echo "#DEAD $R"; else echo "#NONE $R"; fi; ')
        _, out = self.sh(cmd, timeout=30 + 5 * len(rules))
        ok = re.findall(r"^#OK (\S+)", out, re.M)
        dead = re.findall(r"^#DEAD (\S+)", out, re.M)
        if dead:
            raise Err("节点进程重启后没起来：" + "、".join(dead) + "。请到后台重启 PassWall")
        return ok, re.findall(r"^#NONE (\S+)", out, re.M)

    def wifi_probe(self, srcs):
        """分流盒子用：同时从几个 WiFi 的网段去访问谷歌（走各自的节点），盒子自己访问百度。
        不允许执行命令时返回 None（退回老的检测方法）"""
        srcs = [x for x in srcs if re.match(r"^\d+\.\d+\.\d+\.\d+$", x or "")]
        if not srcs:
            return None
        url = CFG.get("test_url") or DEFAULT_CONFIG["test_url"]
        if "'" in url:
            url = DEFAULT_CONFIG["test_url"]
        w = "-w '%{http_code} %{time_total}'"
        cmd = "".join(f"(echo \"G {x} $(curl -s -o /dev/null -m 8 {w} --interface {x} '{url}')\") & " for x in srcs)
        cmd += (f"(r=$(curl -s -o /dev/null -m 8 {w} '{DOMESTIC_URL}'); case \"$r\" in 000*) sleep 1; "
                f"r=$(curl -s -o /dev/null -m 8 {w} '{DOMESTIC_URL}');; esac; echo \"B $r\") & wait")
        try:
            _, out = self.sh(cmd, timeout=40)
        except (Err, *NETERR):
            return None
        gs, b = [], None
        for line in out.splitlines():
            m = re.match(r"^([GB])(?: (\S+))? (\d{3}) ([\d.]+)", line.strip())
            if not m:
                continue
            ok = m.group(3) != "000" and int(m.group(3)) < 500
            ms = max(1, round(float(m.group(4)) * 1000)) if ok else None
            if m.group(1) == "G":
                gs.append((ok, ms))
            else:
                b = {"ok": ok, "ms": ms}
        if not gs or b is None:
            return None
        okms = [ms for ok, ms in gs if ok]
        return {"google": {"ok": bool(okms), "ms": min(okms) if okms else None, "tested": len(gs), "passed": len(okms)},
                "baidu": b}

    def exit_ip(self, want_dns=True):
        """盒子当前出口 IP（经 PassWall 后实际对外的 IP）+ 国家/运营商。"""
        try:
            _, out = self.sh("curl -s -m 8 'http://ip-api.com/json?fields=status,country,countryCode,regionName,city,isp,org,query&lang=zh-CN'; "
                             + ("" if want_dns else "exit 0; ") + "echo; echo '#DNS'; IP=$(curl -s -L -m 10 http://edns.ip-api.com/json | grep -o '\"ip\": *\"[^\"]*\"' | head -1 | cut -d'\"' -f4); "
                             "[ -n \"$IP\" ] && curl -s -m 8 \"http://ip-api.com/json/$IP?fields=status,country,countryCode,isp,query&lang=zh-CN\"",
                             timeout=35)
        except (Err, *NETERR):
            return None
        a, _, b = out.partition("#DNS")

        def js(t):
            m = re.search(r"\{.*\}", t, re.S)
            try:
                return json.loads(m.group(0)) if m else {}
            except ValueError:
                return {}
        j, dj = js(a), js(b)
        if j.get("status") != "success" or not j.get("query"):
            return None
        e = {"ip": j["query"], "cc": j.get("countryCode", ""), "country": j.get("country", ""),
             "region": j.get("regionName", ""), "city": j.get("city", ""), "isp": j.get("isp") or j.get("org") or ""}
        if dj.get("status") == "success":
            e["dns"] = {"ip": dj.get("query", ""), "cc": dj.get("countryCode", ""), "country": dj.get("country", ""),
                        "isp": dj.get("isp", "")}
        return e

    def box_diag(self):
        d = {"board": "", "firmware": "", "versions": {}}
        try:
            b = self.ubus("system", "board", {})
            d["board"] = b.get("model", "")
            d["firmware"] = (b.get("release") or {}).get("description", "")
        except (Err, *NETERR):
            pass
        _, out = self.sh("apk list -I 2>/dev/null | grep -E 'luci-app-passwall|xray-core|sing-box'; "
                         "opkg list-installed 2>/dev/null | grep -E '^(luci-app-passwall2?|xray-core|sing-box) '")
        for line in out.splitlines():
            m = re.match(r"^(luci-app-passwall2?|xray-core|sing-box)[\s-]+(?:-\s*)?v?([0-9][\w.\-]*)", line.strip())
            if m:
                d["versions"][m.group(1)] = m.group(2)
        _, out = self.sh(f"grep -c 'or inner_fakedns then' {self.XRAY_LUA} 2>/dev/null; "
                         f"grep -c 'inner_fakedns == \"1\" then' {self.XRAY_LUA} 2>/dev/null; "
                         f"[ -f {self.XRAY_LUA}.bak_fakedns ] && echo BAK")
        nums = [int(x) for x in re.findall(r"^\d+$", out, re.M)]
        d["fakedns_bug"] = bool(nums and nums[0] > 0)
        d["fakedns_patched"] = len(nums) > 1 and nums[1] > 0 and not d["fakedns_bug"]
        d["has_backup"] = "BAK" in out
        try:
            raw = self.ubus("file", "read", {"path": "/tmp/etc/passwall/acl/default/TCP_UDP_SOCKS_DNS.json"}).get("data", "")
            j = json.loads(raw)
            d["fakedns_active"] = bool(j.get("fakedns"))
        except (Err, ValueError, *NETERR):
            d["fakedns_active"] = None
        gx = next((v for v in (self._vals or {}).values() if v.get(".type") == "global_xray"), {})
        d["override"] = gx.get("sniffing_override_dest") == "1"
        xv = d["versions"].get("xray-core", "")
        d["xray_major"] = int(xv.split(".")[0]) if xv[:2].isdigit() else None
        return d

    def _mw_probe_all(self, groups):
        """在盒子上后台跑完所有 WiFi 的实测（每次 4 个并行），面板只用很短的请求去取结果。
        以前是面板同时发好几个长请求，WiFi 多的盒子扛不住会断开连接，被误报成「WiFi 不通」。"""
        def parse(name, out):
            res = {"name": name, "ip": None, "country": None, "cc": None, "dns": None, "dns_ip": None,
                   "tiktok": None, "tiktok_ms": None}
            part = {k: v.strip() for k, v in re.findall(r"#(IP|DNS|TK)\n(.*?)(?=\n#(?:IP|DNS|TK)\n|\Z)", out, re.S)}
            ipl = part.get("IP", "").splitlines()
            if ipl and ipl[0] == "success" and len(ipl) >= 4:
                res.update(country=ipl[1], cc=ipl[2], ip=ipl[3])
            try:
                dj = json.loads(part.get("DNS", "") or "{}").get("dns") or {}
                res.update(dns=dj.get("geo"), dns_ip=dj.get("ip"))
            except ValueError:
                pass
            tk = part.get("TK", "").split()
            if tk and tk[0].isdigit():
                code = int(tk[0])
                res["tiktok"] = 200 <= code < 500 and code != 0
                try:
                    res["tiktok_ms"] = round(float(tk[1]) * 1000)
                except (IndexError, ValueError):
                    pass
            return res

        todo = [(i, g) for i, g in enumerate(groups) if re.match(r"^\d+\.\d+\.\d+\.\d+$", g.get("src") or "")]
        if not todo:
            return [dict(parse(g["name"], ""), error="这个 WiFi 没有固定网段，无法实测") for g in groups]
        tok = secrets.token_hex(4)
        d = f"/tmp/pw_mwchk_{tok}"
        lines = [f"for x in /tmp/pw_mwchk_*; do case $x in {d}*) ;; *) rm -rf $x;; esac; done; mkdir -p {d}",
                 # 出口 IP 用固定地址直连 ip-api（--resolve），不依赖盒子自己的 DNS：DNS 坏了也能测出真实出口
                 "run(){ { echo '#IP'; curl -s -m 10 --interface $2 --resolve ip-api.com:80:208.95.112.1 'http://ip-api.com/line/?fields=status,country,countryCode,query'; "
                 "echo; echo '#DNS'; curl -s -L -m 10 --interface $2 http://edns.ip-api.com/json; "
                 "echo; echo '#TK'; curl -s -o /dev/null -m 10 -w '%{http_code} %{time_total}' --interface $2 https://www.tiktok.com/; "
                 f"}} > {d}/$1.tmp 2>&1; mv {d}/$1.tmp {d}/$1.out; }}"]
        # 顺便测一下盒子自己的 DNS（手机连 WiFi 用的也是它）
        lines.append(f"{{ ok=0; for h in www.google.com www.baidu.com; do nslookup $h 127.0.0.1 2>/dev/null | grep -A1 '^Name' | grep -q 'Address' && ok=$((ok+1)); done; echo $ok; }} > {d}/boxdns.txt &")
        for k, (i, g) in enumerate(todo):
            lines.append(f"run {i} {g['src']} &" + (" wait" if k % 4 == 3 else ""))
        lines.append(f"wait; touch {d}/END")
        script = "\n".join(lines)
        # 用 start-stop-daemon -b 真正放到后台；setsid/& 在 OpenWrt 的 rpcd 下会等脚本跑完才返回，导致超时
        _, o = self.sh(f"cat > {d}.sh <<'PWEOF'\n{script}\nPWEOF\n"
                       f"rm -f {d}.pid; start-stop-daemon -S -b -m -p {d}.pid -x /bin/sh -- {d}.sh && echo STARTED", timeout=20)
        if "STARTED" not in o:
            raise Err("盒子上启动体检失败：" + o[-200:])
        got, done, fails = {}, False, 0
        self._boxdns = None
        deadline = time.time() + min(300, 40 + 30 * ((len(todo) + 3) // 4))
        while time.time() < deadline and not done:
            time.sleep(3)
            try:
                _, out = self.sh(f"for f in {d}/*.out; do [ -f \"$f\" ] || continue; b=${{f##*/}}; "
                                 "echo \"##F ${b%.out}\"; cat \"$f\"; echo; done; "
                                 f"[ -f {d}/boxdns.txt ] && echo \"##BOXDNS $(cat {d}/boxdns.txt)\"; "
                                 f"[ -f {d}/END ] && echo '##END'", timeout=20)
                fails = 0
            except (Err, *NETERR):
                fails += 1
                if fails >= 5:
                    break
                continue
            m_dns = re.search(r"^##BOXDNS (\d+)", out, re.M)
            if m_dns:
                self._boxdns = int(m_dns.group(1))
                out = re.sub(r"^##BOXDNS \d+\n?", "", out, flags=re.M)
            for k, body in re.findall(r"^##F (\d+)\n(.*?)(?=^##F \d+\n|^##END|\Z)", out, re.S | re.M):
                got[int(k)] = body
            done = "##END" in out
        try:
            self.sh(f"rm -rf {d} {d}.sh {d}.pid", timeout=10)
        except (Err, *NETERR):
            pass
        res = []
        for i, g in enumerate(groups):
            if i in got:
                res.append(parse(g["name"], got[i]))
            else:
                res.append(dict(parse(g["name"], ""), error="检测没完成（盒子太忙或连接断开），不代表这个 WiFi 不通，请稍后重新体检"))
        return res

    def mw_check(self, names=None):
        info = self.mw_info()
        diag = self.box_diag()
        live = self.live() or {}
        groups = [g for g in info["groups"] if not names or g["name"] in names]

        results = self._mw_probe_all(groups)
        procs = live.get("procs") or []
        byname = {g["name"]: g for g in info["groups"]}
        for r_ in results:
            g = byname.get(r_["name"]) or {}
            r_["clients"] = sum((live.get("clients") or {}).get(x["ssid"], 0) for x in g.get("ssids", [])) if live else None
            r_["proc"] = bool(g.get("rule")) and any(f"_{g['rule']}_" in f for f in procs)
        issues = []
        bd = getattr(self, "_boxdns", None)
        if bd is not None and bd < 2:
            issues.append({"id": "boxdns", "level": "bad",
                           "title": "盒子 DNS 解析失败" if bd == 0 else "盒子 DNS 时好时坏",
                           "desc": "盒子自己查域名（谷歌/百度）" + ("全部失败" if bd == 0 else "有一个失败") +
                                   "。手机连 WiFi 也用这个 DNS，会出现网页打不开、时好时坏。常见原因：盒子外网不稳、节点慢或 PassWall 的 DNS 没起来。"
                                   "可以先重启 PassWall；如果还不行，查一下盒子外网和节点线路。"})
        if live.get("fw_missing"):
            issues.append({"id": "fw", "level": "bad", "title": f"{len(live['fw_missing'])} 个 WiFi 没被防火墙放行（手机连上一直转圈）",
                           "desc": "、".join(live["fw_missing"]) + "：盒子开机时防火墙比 WiFi 先启动，漏掉了这些 WiFi，手机拿不到 IP。"
                                   "修复：重新加载防火墙（不断网），并加上开机自动修复。", "fix": True})
        uses_shunt = bool(info["shunt_id"])
        if diag["fakedns_bug"] and uses_shunt:
            issues.append({"id": "patch", "level": "bad", "title": "PassWall 有强制打开 FakeDNS 的 bug",
                           "desc": f"PassWall {diag['versions'].get('luci-app-passwall', '')} 用了分流节点就会强制打开 FakeDNS，"
                                   "走直连的设备（主网络、没分配节点的 WiFi、盒子自己）会上不了网。修复：照官方新版改程序里两行（会先备份）。",
                           "fix": True})
        if diag["fakedns_active"] and not diag["override"]:
            issues.append({"id": "override", "level": "bad", "title": "FakeDNS 已开启，但「嗅探覆盖目标地址」是关的",
                           "desc": "这种组合下所有 WiFi 都打不开网页。修复：打开「嗅探覆盖目标地址」。", "fix": True})
        elif not diag["override"] and (diag["xray_major"] or 0) >= 26 and uses_shunt:
            issues.append({"id": "override", "level": "warn", "title": "新版 Xray 建议打开「嗅探覆盖目标地址」",
                           "desc": f"Xray {diag['versions'].get('xray-core', '')} 不按每个 WiFi 的规则查 DNS，国外网站会拿到被污染的地址"
                                   "（表现为 TikTok/谷歌打不开）。修复：打开「嗅探覆盖目标地址」，让节点在国外解析。", "fix": True})
        leak = [r for r in results if r.get("dns") and ("China" in r["dns"] or "中国" in r["dns"])]
        if leak and info["default_node"] == "_direct":
            issues.append({"id": "default_exit", "level": "warn", "title": f"{len(leak)} 个 WiFi 的 DNS 显示是中国（DNS 泄露）",
                           "desc": "分流总节点的「默认出口」是直连时，DNS 会用国内运营商的。修复：默认出口改成一个海外节点。"
                                   "代价：主网络、没分配节点的 WiFi、盒子自己也会改走这个节点，不再是国内直连。",
                           "fix": True, "need_node": True})
        un = [g["name"] for g in info["groups"] if not g["node"] and g["special"] != "_direct"]
        if un:
            issues.append({"id": "unassigned", "level": "warn", "title": f"{len(un)} 个 WiFi 没分配节点",
                           "desc": "、".join(un) + "：走的是「其他设备默认」出口。到下面第 3 步分配节点。", "fix": False})
        sid = info.get("shunt_id")
        stype = str((self._vals.get(sid) or {}).get("type") or "") if sid else ""
        nproc = len([f for f in (live.get("procs") or []) if "SOCKS_DNS" not in f])
        if sid and stype.lower() == "xray" and nproc >= 3 and live.get("sb"):
            low = live.get("mem_avail") is not None and live["mem_avail"] < 120
            issues.append({"id": "singbox", "level": "bad" if low else "warn",
                           "title": f"每个 WiFi 都单独开了一个节点程序（共 {nproc} 个），很占内存"
                                    + (f"，现在只剩 {live['mem_avail']} MB" if live.get("mem_avail") is not None else ""),
                           "desc": "分流总节点是 Xray，但节点是 hy2 等 Xray 不支持的协议，PassWall 只能给每个 WiFi 单独开一个 sing-box。"
                                   "跑几天内存会被占满，WiFi 就会连上没网、后台打不开（51499 就是这样）。"
                                   "修复：把分流总节点改成 Sing-Box 类型，所有 WiFi 合成 1 个程序（51499 改完内存从 67MB 变成 310MB）。"
                                   "会先备份配置，PassWall 会重启一次（节点多的盒子要几分钟），期间断网，改完请再体检一次。",
                           "fix": True})
        over = [x for x in info["radios"] if x["count"] > x["limit"]]
        if over:
            issues.append({"id": "radio_limit", "level": "warn",
                           "title": "WiFi 开得太多：" + "、".join(f"{x['band'] or x['id']} 有 {x['count']} 个" for x in over),
                           "desc": f"这台盒子是{over[0]['chip']}芯片，单个频段建议最多 {over[0]['limit']} 个 WiFi，超出的可能搜不到、"
                                   "或者连上没网。客户反馈某个 WiFi 搜不到时优先考虑这个，建议删掉几个或挪到另一个频段/另一台盒子。",
                           "fix": False})
        assigned = {g["name"] for g in info["groups"] if g["node"]}
        unk = [r["name"] for r in results if r.get("error")]
        bad = [r for r in results if not r.get("error") and (not r.get("ip") or r.get("tiktok") is False) and r["name"] in assigned]
        any_ok = any(r["name"] in assigned and r not in bad and not r.get("error") for r in results)
        pr = [r["name"] for r in bad if r.get("proc")] if any_ok else []
        if pr:
            issues.append({"id": "proc", "level": "bad", "title": f"{len(pr)} 个 WiFi 不通，可以单独重启它们的节点程序",
                           "desc": "、".join(pr) + "：其他 WiFi 正常、就它们不通，多半是这个 WiFi 专用的节点程序卡死了。"
                                   "修复：只重启这几个节点程序，几秒就好，不影响其他 WiFi。重启后还不通就是节点本身的问题，请换节点。",
                           "fix": True, "names": [byname[n]["rule"] for n in pr]})
        if unk:
            issues.append({"id": "unknown", "level": "warn", "title": f"{len(unk)} 个 WiFi 这次没测完",
                           "desc": "、".join(unk) + "：盒子太忙或连接中途断开，不代表它们不通。稍后点「重新体检」。", "fix": False})
        rest = [r["name"] for r in bad if r["name"] not in pr]
        if rest:
            issues.append({"id": "fail", "level": "bad", "title": f"{len(rest)} 个 WiFi 实测不通",
                           "desc": "、".join(rest) + "：看下面表格里哪一项不通；先处理上面的问题，再给这些 WiFi 换节点。",
                           "fix": False})
        return {"diag": diag, "results": results, "issues": issues, "live": live,
                "default_node": info["default_node"], "nodes": info["nodes"], "groups": info["groups"],
                "summary": mw_summary(info, results, live, partial=bool(names))}

    RISK_SH = r"""echo "#CRON $(grep -c 'pw-daily-reboot' /etc/crontabs/root 2>/dev/null)"
echo "#RC $(grep -c 'fw4 reload' /etc/rc.local 2>/dev/null)"
echo "#TZ $(date +%z)"
echo "#FW4 $(command -v fw4 >/dev/null 2>&1 && echo 1 || echo 0)"
echo "#SSD $(command -v start-stop-daemon >/dev/null 2>&1 && echo 1 || echo 0)"
"""

    def risk_scan(self):
        """检查这台盒子有没有已知的配置隐患（这几天 51499、43599 出过的问题）"""
        cfg = self.load_config()
        info = self.mw_info()
        live = self.live() or {}
        try:
            _, out = self.sh(self.RISK_SH, timeout=20)
        except (Err, *NETERR):
            out = ""
        kv = dict(re.findall(r"^#(\w+) ?(.*)$", out, re.M))
        wl = self._uci("wireless")
        radios = []
        for k, v in wl.items():
            if v.get(".type") != "wifi-device":
                continue
            radios.append({"id": k, "band": self._band(v), "channel": str(v.get("channel") or ""),
                           "htmode": str(v.get("htmode") or ""), "disabled": v.get("disabled") == "1",
                           "count": sum(1 for x in wl.values() if x.get(".type") == "wifi-iface" and x.get("device") == k
                                        and x.get("disabled") != "1")})
        multi = len(info["groups"]) >= 2
        risks = []
        sid = info.get("shunt_id")
        stype = str((self._vals.get(sid) or {}).get("type") or "") if sid else ""
        nproc = len([f for f in (live.get("procs") or []) if "SOCKS_DNS" not in f])
        if sid and stype.lower() == "xray" and nproc >= 3 and live.get("sb"):
            risks.append({"id": "singbox", "level": "bad", "heavy": True,
                          "title": f"每个 WiFi 一个节点程序（{nproc} 个）",
                          "desc": "内存会被慢慢吃满，WiFi 连上没网、后台打不开。改成 Sing-Box 分流后合成 1 个程序。"
                                  "要重启 PassWall（所有 WiFi 断几分钟），请挑没人用的时间修。"})
        r160 = [x for x in radios if "160" in x["htmode"] and not x["disabled"]]
        if r160:
            risks.append({"id": "he160", "level": "bad",
                          "title": "5G 频宽 160MHz",
                          "desc": "跟周围 WiFi 重叠多，苹果手机会提示「频段正被附近的多个其他网络使用」连不上。"
                                  "改成 80MHz，5G 的 WiFi 断开约 10 秒，2.4G 不受影响。", "radios": [x["id"] for x in r160]})
        over = [x for x in radios if x["count"] > radio_limit("")["limit"] or
                (x["count"] > 7 and any(y["id"] == x["id"] and y.get("chip") == "高通" for y in info["radios"]))]
        if over:
            risks.append({"id": "toomany", "level": "warn", "fix": False,
                          "title": "WiFi 太多：" + "、".join(f"{x['band']} {x['count']} 个" for x in over),
                          "desc": "超过芯片建议上限，后面的 WiFi 可能搜不到或连不上，建议减少或挪到别的盒子。"})
        if multi and kv.get("CRON", "0").strip() in ("", "0"):
            risks.append({"id": "reboot", "level": "warn",
                          "title": "没有每天自动重启",
                          "desc": "多 WiFi 盒子长时间运行后内存会被慢慢占满。加上每天定时自动重启（时间在「设置」里改），"
                                  "重启时 WiFi 断几分钟。"})
        if multi and kv.get("FW4", "0").strip() == "1" and kv.get("RC", "0").strip() in ("", "0"):
            risks.append({"id": "fw", "level": "warn",
                          "title": "没有开机防火墙自动修复",
                          "desc": "盒子重启后可能出现 WiFi 没被防火墙放行（连上一直转圈）。加上开机自动修复，不断网。"})
        return {"time": time.time(), "risks": risks, "radios": radios, "multi": multi,
                "mem": {"total": live.get("mem_total"), "avail": live.get("mem_avail")} if live.get("mem_total") else None,
                "tz": kv.get("TZ", "").strip()}

    def risk_fix(self, fixes, reboot_hour=7):
        """返回 (做了什么, 是否改了 PassWall 配置需要重启)"""
        done, changed = [], False
        if "he160" in fixes:
            wl = self._uci("wireless")
            rs = [k for k, v in wl.items() if v.get(".type") == "wifi-device" and "160" in str(v.get("htmode") or "")]
            if rs:
                cmd = "[ -f /etc/config/wireless.bak_he160 ] || cp -p /etc/config/wireless /etc/config/wireless.bak_he160; "
                for k in rs:
                    if not re.match(r"^[A-Za-z0-9_]+$", k):
                        continue
                    cmd += f"m=$(uci -q get wireless.{k}.htmode); uci set wireless.{k}.htmode=\"${{m%160}}80\"; "
                cmd += ("uci commit wireless; printf 'wifi up %s\\nsleep 25\\nfw4 reload >/dev/null 2>&1\\n' \"" + " ".join(rs)
                        + "\" > /tmp/pw_wifiup.sh; rm -f /tmp/pw_wifiup.pid; "
                        "start-stop-daemon -S -b -m -p /tmp/pw_wifiup.pid -x /bin/sh -- /tmp/pw_wifiup.sh && echo WIFI_OK")
                _, o = self.sh(cmd, timeout=25)
                if "WIFI_OK" not in o:
                    raise Err("改 5G 频宽失败：" + o[-200:])
                done.append("5G 频宽改为 80MHz（5G WiFi 断开约 10 秒，原配置备份为 wireless.bak_he160）")
        if "reboot" in fixes:
            h = int(reboot_hour) % 24
            _, tz = self.sh("date +%z", timeout=10)
            m = re.search(r"([+-])(\d\d)(\d\d)", tz)
            off = (1 if m.group(1) == "+" else -1) * int(m.group(2)) if m else 8
            hb = (h - 8 + off) % 24      # 北京时间 → 盒子本地时间
            _, o = self.sh("grep -v 'pw-daily-reboot' /etc/crontabs/root > /tmp/pw_cron 2>/dev/null; "
                           f"echo '0 {hb} * * * sleep 70 && touch /etc/banner && reboot # pw-daily-reboot' >> /tmp/pw_cron; "
                           "cp /tmp/pw_cron /etc/crontabs/root && /etc/init.d/cron restart >/dev/null 2>&1; "
                           "grep -q pw-daily-reboot /etc/crontabs/root && echo CRON_OK", timeout=20)
            if "CRON_OK" not in o:
                raise Err("加定时重启失败：" + o[-200:])
            done.append(f"每天北京时间 {h} 点自动重启")
        if "fw" in fixes:
            self.fw_fix()
            done.append("开机防火墙自动修复")
        if "singbox" in fixes:
            d2, ch = self.mw_fix(["singbox"])
            done += d2
            changed = changed or ch
        return done, changed

    def mw_fix(self, fixes, default_node=None, proc_rules=None):
        """返回是否改了 uci（改了的话 apply 会自己重启 PassWall）"""
        done, changed = [], False
        if "fw" in fixes:
            rc = self.fw_fix()
            done.append("重新加载防火墙" + ("，并加上开机自动修复" if rc else ""))
        if "proc" in fixes:
            ok, none = self.proc_restart(proc_rules or [])
            if ok:
                done.append("单独重启节点程序：" + "、".join(ok))
            if none:
                done.append("（" + "、".join(none) + " 没有独立的节点程序，要重启整个 PassWall）")
        if "patch" in fixes:
            f = self.XRAY_LUA
            code, out = self.sh(f"F={f}; [ -f $F.bak_fakedns ] || cp -p $F $F.bak_fakedns; "
                                "sed -i 's/if remote_dns_fake or inner_fakedns then/if remote_dns_fake or inner_fakedns == \"1\" then/' $F; "
                                "lua -e 'assert(loadfile(\"'$F'\"))' && echo PATCH_OK || { cp -p $F.bak_fakedns $F; echo PATCH_FAIL; }")
            if "PATCH_OK" not in out:
                raise Err("修补 PassWall 程序失败，已还原原文件：" + out[-200:])
            done.append("修补 FakeDNS bug（原文件备份为 util_xray.lua.bak_fakedns）")
        cfg = self.load_config()
        if "override" in fixes:
            gx = next((k for k, v in self._vals.items() if v.get(".type") == "global_xray"), None)
            if gx:
                self.ubus("uci", "set", {"config": cfg["app"], "section": gx, "values": {"sniffing_override_dest": "1"}})
            else:
                self.ubus("uci", "add", {"config": cfg["app"], "type": "global_xray", "values": {"sniffing_override_dest": "1"}})
            changed = True
            done.append("打开「嗅探覆盖目标地址」")
        if "singbox" in fixes:
            info = self.mw_info()
            if not info["shunt_id"]:
                raise Err("当前节点不是分流节点")
            _, o = self.sh(f"cp -p /etc/config/{cfg['app']} /etc/config/{cfg['app']}.bak_singbox && echo BK_OK", timeout=15)
            if "BK_OK" not in o:
                raise Err("备份配置失败，没有改动：" + o[-150:])
            self.ubus("uci", "set", {"config": cfg["app"], "section": info["shunt_id"], "values": {"type": "sing-box"}})
            g = next((k for k, v in self._vals.items() if v.get(".type") == "global"), None)
            if g and str(self._vals[g].get("dns_mode") or "").lower() == "xray":
                self.ubus("uci", "set", {"config": cfg["app"], "section": g, "values": {"dns_mode": "sing-box"}})
            changed = True
            done.append(f"分流总节点改为 Sing-Box（原配置备份为 /etc/config/{cfg['app']}.bak_singbox）")
        if "default_exit" in fixes:
            info = self.mw_info()
            if not info["shunt_id"]:
                raise Err("当前节点不是分流节点")
            if default_node not in {n["id"] for n in info["nodes"]}:
                raise Err("请选择默认出口节点")
            self.ubus("uci", "set", {"config": cfg["app"], "section": info["shunt_id"], "values": {"default_node": default_node}})
            changed = True
            done.append(f"默认出口改为「{next(n['remarks'] for n in info['nodes'] if n['id'] == default_node)}」")
        if changed:
            self.uci_save(cfg["app"])
        return done, changed

    def wifi_detail(self):
        """读每个 WiFi 的完整信息（含密码），给编辑用"""
        try:
            vals = self.ubus("uci", "get", {"config": "wireless"}).get("values") or {}
        except Err as e:
            raise Err(f"读不到无线配置（这台可能没有 WiFi）：{e}")
        devs = {}
        for k, v in vals.items():
            if v.get(".type") == "wifi-device":
                band = (v.get("band") or "").lower(); hw = (v.get("hwmode") or "").lower(); ch = str(v.get("channel") or "")
                devs[k] = ({"2g": "2.4G", "5g": "5G", "6g": "6G"}.get(band) or
                           ("5G" if hw.endswith("a") or (ch.isdigit() and int(ch) > 14) else ("2.4G" if hw else "")))
        out = []
        for _, k, v in sorted((v.get(".index", 0), k, v) for k, v in vals.items() if v.get(".type") == "wifi-iface"):
            if (v.get("mode") or "ap") != "ap":
                continue
            out.append({"id": k, "ssid": v.get("ssid", ""), "key": v.get("key", ""),
                        "encryption": v.get("encryption", "none"), "band": devs.get(v.get("device"), ""),
                        "disabled": v.get("disabled") == "1", "device": v.get("device", "")})
        if not out:
            raise Err("这台盒子没有 WiFi（可能是外接 AP 的软路由）")
        return out

    def wifi_save(self, changes):
        cur = {x["id"]: x for x in self.wifi_detail()}
        todo = []
        for ch in changes:
            old = cur.get(ch.get("id"))
            if not old:
                raise Err("WiFi 配置已变化，请关掉窗口重新打开")
            ssid = str(ch.get("ssid", old["ssid"])).strip()
            key = str(ch.get("key", old["key"]))
            dis = bool(ch.get("disabled", old["disabled"]))
            if not ssid or len(ssid.encode("utf-8")) > 32:
                raise Err(f"WiFi 名「{ssid}」不能为空，且不能超过 32 字节（一个汉字 3 字节，约 10 个汉字）")
            vals = {}
            if ssid != old["ssid"]:
                vals["ssid"] = ssid
            if key != old["key"]:
                if key == "":
                    vals["encryption"] = "none"; vals["key"] = ""
                else:
                    if not (8 <= len(key) <= 63) or not key.isascii():
                        raise Err("WiFi 密码要 8~63 位，只能用英文、数字和符号")
                    vals["key"] = key
                    if old["encryption"] in ("none", "", "owe"):
                        vals["encryption"] = "psk2"
            if dis != old["disabled"]:
                vals["disabled"] = "1" if dis else "0"
            if vals:
                todo.append((old["id"], vals))
        if not todo:
            return 0
        for sid, vals in todo:
            self.ubus("uci", "set", {"config": "wireless", "section": sid, "values": vals})
        if not self.uci_save("wireless"):
            try:
                self.ubus("network", "reload", {}, timeout=30)
            except Err:
                try:
                    self.ubus("file", "exec", {"command": "/sbin/wifi", "params": ["reload"]}, timeout=40)
                except Err:
                    raise Err("已保存，但无线没能自动重载，重启一下盒子才会生效")
        # 回读确认真的改上了
        time.sleep(3)
        try:
            now = {x["id"]: x for x in self.wifi_detail()}
        except NETERR:
            return len(todo)
        for sid, vals in todo:
            if "ssid" in vals and now.get(sid, {}).get("ssid") != vals["ssid"]:
                raise Err("保存后回读发现没改上（可能被盒子自动回滚了），请重试")
        return len(todo)

    def node_refs(self, nid):
        """找出 PassWall 配置里所有引用了这个节点的地方"""
        self.load_config()
        names = {k: (v.get("remarks") or k) for k, v in self._vals.items() if v.get(".type") == "nodes"}
        typ_cn = {"global": "主设置", "nodes": "节点", "socks": "Socks 配置", "haproxy_config": "负载均衡",
                  "acl_rule": "访问控制", "shunt_rules": "分流规则"}
        refs = []
        for sid, v in self._vals.items():
            if sid == nid:
                continue
            for k, val in v.items():
                if k.startswith("."):
                    continue
                vs = val if isinstance(val, list) else [val]
                if any(str(x) == nid or str(x).startswith(nid + ":") for x in vs):
                    t = v.get(".type", "")
                    where = typ_cn.get(t, t)
                    if t == "nodes":
                        where += f"「{names.get(sid, sid)}」"
                    if t == "global":
                        where += {"tcp_node": "的 TCP 节点", "udp_node": "的 UDP 节点", "node": "的当前节点"}.get(k, f"（{k}）")
                    refs.append(where)
        return list(dict.fromkeys(refs))

    def delete_node(self, nid, save=True):
        n = self.node(nid)
        refs = self.node_refs(nid)
        if refs:
            raise Err(f"「{n['remarks']}」正在被使用，不能删：" + "、".join(refs) + "。先换成别的节点再删。")
        self.ubus("uci", "delete", {"config": self.app, "section": nid})
        if save:
            self.uci_save(self.app)
            if any(x["id"] == nid for x in self.load_config()["nodes"]):
                raise Err("删除没生效，请到后台手动删除")
        return n["remarks"]

    def node(self, nid):
        for n in (self.cfg or self.load_config())["nodes"]:
            if n["id"] == nid:
                return n
        raise Err("节点不存在（可能已被删掉）")

    def connect_test(self, url, typ):
        # 有的 PassWall 版本自己在前面拼 https://，所以要传不带协议头的网址（和它页面上一样）；
        # 不通再用完整网址补测一次，兼容其他版本
        bare = re.sub(r"^https?://", "", url)
        res = None
        for u in dict.fromkeys([bare, url]):
            r = self._connect_once(u, typ)
            if r["ok"]:
                return r
            if res is None or (res["ok"] is None and r["ok"] is not None):
                res = r
        return res

    def _connect_once(self, url, typ):
        try:
            d = self.luci_json("connect_status", {"type": typ, "url": url}, timeout=30)
        except NETERR:
            time.sleep(2)
            d = self.luci_json("connect_status", {"type": typ, "url": url}, timeout=30)
        if not isinstance(d, dict):
            return {"ok": None, "ms": None}
        # 新版 PassWall 只在通的时候返回 use_time（没有 status 字段）；老版本返回 status=true
        ms = d.get("use_time")
        try:
            ms = float(ms) if ms not in (None, "") else None
        except (TypeError, ValueError):
            ms = None
        ok = bool(d.get("status")) or (ms is not None and ms > 0)
        return {"ok": ok, "ms": max(1, round(ms)) if ok and ms else None}

    def test_node(self, n):
        # 新版 PassWall：真实代理测速
        d = self.luci_json("urltest_node", {"id": n["id"]}, timeout=25)
        if isinstance(d, dict):
            try:
                ms = float(d.get("use_time")) if d.get("use_time") not in (None, "") else None
            except ValueError:
                ms = None
            return {"ok": ms is not None and ms > 0, "ms": round(ms) if ms else None, "kind": "真实"}
        # 老版本：只能测到节点服务器的 TCP 延迟
        if n.get("address") and n.get("port"):
            d = self.luci_json("ping_node", {"index": 0, "address": n["address"], "port": n["port"],
                                             "type": "tcping"}, timeout=15)
            if isinstance(d, dict):
                p = d.get("ping")
                try:
                    p = float(p) if p not in (None, "") else None
                except ValueError:
                    p = None
                return {"ok": bool(p), "ms": round(p) if p else None, "kind": "TCP"}
        return {"ok": None, "ms": None, "kind": "无法测"}

    def ping_ip(self):
        """不靠域名、直接 ping 公共 DNS 的 IP，判断是不是只有 DNS 坏了"""
        for ip in ("223.5.5.5", "114.114.114.114"):
            try:
                d = self.luci_json("ping_node", {"index": 0, "address": ip, "port": 80, "type": "icmp"}, timeout=15)
            except NETERR:
                continue
            if isinstance(d, dict) and str(d.get("ping") or "").strip():
                return True
            if not isinstance(d, dict):
                return None
        return False

    def reboot(self):
        try:
            self.ubus("system", "reboot", {}, timeout=15)
        except Err:
            self.ubus("file", "exec", {"command": "/sbin/reboot", "params": []}, timeout=15)

    PW_STOP_MARKS = ("删除 nftables", "清空并关闭", "关闭相关程序")

    def _pw_log(self):
        try:
            return self.ubus("file", "read", {"path": "/tmp/log/passwall.log"}, timeout=15).get("data", "")
        except (Err, ValueError, *NETERR):
            return None

    def pw_mark(self):
        """改配置之前先记下 PassWall 日志，之后用 pw_wait 判断它有没有重启、重启完没有"""
        return {"log": self._pw_log(), "t": time.time()}

    def pw_wait(self, mark, kick_after=25, timeout=480, expect="start", phase=None):
        """等 PassWall 重启完成。保存配置（apply）时 PassWall 一般会自己重启；
        kick_after 秒内没看到它开始重启，才手动重启一次，避免两次重启撞车。
        kick_after=None 表示不手动重启。expect="stop" 用于关闭 PassWall。返回 True = 完成。"""
        old = mark.get("log")
        t0 = time.time()
        kicked = kick_after is None
        if old is None:  # 读不到日志：必要时手动重启，然后按连通测试判断
            if not kicked:
                time.sleep(kick_after)
                try:
                    self.restart()
                except (Err, *NETERR):
                    pass
            while time.time() - t0 < timeout:
                time.sleep(10)
                try:
                    if expect == "stop" or self.connect_test(CFG.get("test_url") or DEFAULT_CONFIG["test_url"], "google")["ok"]:
                        return True
                except (Err, *NETERR):
                    pass
            return False
        started = False
        while time.time() - t0 < timeout:
            time.sleep(4)
            cur = self._pw_log()
            if cur is None:
                continue
            if len(cur) < len(old) or not cur.startswith(old[:300]):
                new, started = cur, True          # 日志被清空重写 = 已经开始重启
            else:
                new = cur[len(old):]
            if not started and any(m in new for m in self.PW_STOP_MARKS):
                started = True
            if started:
                if phase:
                    phase("starting" if "清空并关闭" in new else "stopping")
                if expect == "stop" and ("清空并关闭" in new or "关闭相关程序" in new):
                    return True
                if expect == "start" and "运行完成" in new:
                    return True
            elif kick_after is None and time.time() - t0 > 30:
                return True                       # 这次改动没有触发重启
            elif not kicked and time.time() - t0 > kick_after:
                kicked = True
                try:
                    self.restart()
                except (Err, *NETERR):
                    pass
        return False

    def restart(self):
        app = self.app or (self.cfg or self.load_config())["app"]
        try:
            self.ubus("rc", "init", {"name": app, "action": "restart"}, timeout=90)
        except Err:
            self.ubus("file", "exec", {"command": f"/etc/init.d/{app}", "params": ["restart"]}, timeout=90)

    def switch(self, nid):
        cfg = self.cfg or self.load_config()
        self.node(nid)
        done = False
        # 新版参数：type/config/section；老版 PassWall 1：protocol/section。一起带上，两种都认
        try:
            self.luci("set_node", {"type": "@global[0]", "config": cfg["opt"], "protocol": "tcp",
                                   "section": nid}, timeout=60)
            done = self.load_config()["current"] == nid
        except NETERR:
            done = False
        if not done:
            self.ubus("uci", "set", {"config": self.app, "section": cfg["global_section"],
                                     "values": {cfg["opt"]: nid}})
            self.uci_save(self.app)   # apply 会让 PassWall 自己重启，不再手动重启
            if self.load_config()["current"] != nid:
                raise Err("切换没生效，请到后台手动切换")

    @staticmethod
    def parse_socks(line):
        """识别 SOCKS5 写法，返回 dict 或 None：
           host:port:user:pass / host:port / user:pass@host:port / socks5://user:pass@host:port#备注"""
        t = line.strip()
        remark = ""
        if "#" in t:
            t, remark = t.split("#", 1)
            remark = urllib.parse.unquote(remark).strip()
        m = re.match(r"^socks5?h?://(.+)$", t, re.I)
        if m:
            t = urllib.parse.unquote(m.group(1)).rstrip("/")
        user = pw = ""
        if "@" in t:
            cred, hp = t.rsplit("@", 1)
            if ":" in cred:
                user, pw = cred.split(":", 1)
            else:  # socks://base64(user:pass)@host:port
                try:
                    dec = base64.b64decode(cred + "=" * (-len(cred) % 4)).decode()
                    user, pw = dec.split(":", 1)
                except Exception:
                    return None
            parts = hp.split(":")
            if len(parts) != 2:
                return None
            host, port = parts
        else:
            parts = t.split(":")
            if len(parts) == 2:
                host, port = parts
            elif len(parts) >= 4:
                host, port, user, pw = parts[0], parts[1], parts[2], ":".join(parts[3:])
            else:
                return None
        host = host.strip().strip("[]")
        if not port.strip().isdigit() or not (0 < int(port) < 65536):
            return None
        if not re.match(r"^[A-Za-z0-9.\-]+$", host):
            return None
        return {"address": host, "port": port.strip(), "username": user, "password": pw,
                "remarks": remark or f"socks-{host}:{port.strip()}"}

    def add_link(self, text, save=True):
        lines = [l.strip() for l in str(text).replace("\r", "\n").split("\n") if l.strip()]
        if not lines:
            raise Err("先粘贴节点")
        before = {n["id"] for n in (self.cfg or self.load_config())["nodes"]}
        socks, links = [], []
        for l in lines:
            if re.match(r"^(ss|ssr|vmess|vless|trojan|hysteria2?|hy2|tuic|https?)://\S+$", l, re.I):
                if "'" in l:
                    raise Err("链接里不能有单引号")
                links.append(l)
            else:
                info = self.parse_socks(l)
                if not info:
                    raise Err(f"认不出这一行：{l[:60]}\n支持分享链接（ss:// vmess:// vless:// trojan:// hy2://…）"
                              "或 SOCKS5：地址:端口:用户名:密码")
                socks.append(info)
        # SOCKS5 节点：直接写进 PassWall 配置（Xray + socks）
        uci_changes = []
        for info in socks:
            vals = {"remarks": info["remarks"], "type": "Xray", "protocol": "socks",
                    "address": info["address"], "port": info["port"]}
            if info["username"] or info["password"]:
                vals.update(username=info["username"], password=info["password"])
            self.ubus("uci", "add", {"config": self.app, "type": "nodes", "values": vals})
            uci_changes.append(vals)
        if uci_changes and save:
            self.uci_save(self.app)
        # 分享链接：交给 PassWall 自己的导入功能
        if links:
            body = "\n".join(links)
            self.luci("link_add_node", None, timeout=60, method="POST",
                      data={"link": body, "chunk": body, "chunk_index": 0, "total_chunks": 1})
        want = len(socks) + len(links)
        new = []
        for _ in range(8):
            time.sleep(1)
            new = [n for n in self.load_config()["nodes"] if n["id"] not in before]
            if len(new) >= want:
                break
        if not new:
            raise Err("没加上：这个 PassWall 版本可能不认这条链接，请到后台手动添加")
        return new


# ---------------------------------------------------------------- frps
def frps_fetch():
    f = CFG.get("frps") or {}
    url = (f.get("url") or "").strip()
    if not url:
        raise Err("请先在「设置」里填 frps 面板地址")
    u = urllib.parse.urlparse(url if "://" in url else "http://" + url)
    https = u.scheme == "https"
    port = u.port or (443 if https else 80)
    h = {}
    if f.get("user") or f.get("password"):
        h["Authorization"] = "Basic " + base64.b64encode(f"{f.get('user','')}:{f.get('password','')}".encode()).decode()
    out = []
    for typ in ("tcp", "http"):
        try:
            st, _, d = raw_req(https, u.hostname, port, "GET", f"/api/proxy/{typ}", headers=h, timeout=8)
        except NETERR as e:
            raise Err(f"连不上 frps 面板：{e}")
        if st == 401:
            raise Err("frps 面板账号或密码不对")
        if st != 200:
            continue
        for p in (json.loads(d.decode("utf-8", "replace")).get("proxies") or []):
            conf = p.get("conf") or {}
            out.append({"name": p.get("name"), "type": typ,
                        "port": conf.get("remotePort") or conf.get("remote_port"),
                        "online": p.get("status") == "online"})
    return out


def frps_map():
    try:
        lst = frps_fetch()
    except Exception:
        return None
    return {"name": {p["name"]: p["online"] for p in lst},
            "port": {str(p["port"]): p["online"] for p in lst if p["port"]}}


# ---------------------------------------------------------------- 检测
def radio_limit(path):
    """按无线芯片给出单频段建议的 WiFi 上限（实际碰到过：高通 Redmi AX6 第 8 个 WiFi 搜不到）"""
    p = (path or "").lower()
    if re.search(r"(^|/)(c000000|a000000|a800000)\.wifi", p) or "ath1" in p or "qca" in p:
        return {"chip": "高通", "limit": 7}
    if re.search(r"18000000\.wifi|mt7|mediatek", p):
        return {"chip": "联发科", "limit": 16}
    return {"chip": "", "limit": 16}


def mw_summary(info, results, live, partial=False):
    """多 WiFi 体检结果的简要统计，显示在列表里"""
    assigned = {g["name"] for g in info["groups"] if g["node"]}
    bad = [r["name"] for r in results if r["name"] in assigned and not r.get("error") and (not r.get("ip") or r.get("tiktok") is False)]
    ok = [r["name"] for r in results if r["name"] in assigned and r["name"] not in bad and not r.get("error")]
    return {"time": time.time(), "total": len(info["groups"]), "tested": len(results), "partial": partial,
            "ok": len(ok), "bad": bad,
            "unassigned": [g["name"] for g in info["groups"] if not g["node"] and g["special"] != "_direct"],
            "fw_missing": (live or {}).get("fw_missing") or []}


MWSUM = {}      # router_id -> 最近一次多 WiFi 体检统计
RISK = {}       # router_id -> 最近一次隐患扫描结果
NIGHTLY = {"running": False, "last": None, "summary": None}
LAST_EXIT = {}  # router_id -> 上一次读到的出口 IP（用来发现出口变化）
POSTBOOT = set()  # 正在做开机后自动体检的盒子


def check_router(r):
    s = {"time": time.time(), "level": "error", "msg": "", "app": None, "enabled": None,
         "node_id": None, "node_name": None, "node_count": 0, "google": None, "baidu": None, "wifi": None}
    try:
        c = Router(r).login()
    except Err as e:
        s["msg"] = str(e)
        return s
    except NETERR as e:
        s.update(level="offline", msg=f"连不上盒子后台（{neterr_text(e)}）：盒子断电/断网，或 frp 掉线")
        return s
    try:
        s["wifi"] = c.wifi()
    except NETERR:
        pass
    try:
        cfg = c.load_config()
        s.update(app=cfg["app"], enabled=cfg["enabled"], node_id=cfg["current"], node_count=len(cfg["nodes"]))
        cur = next((n for n in cfg["nodes"] if n["id"] == cfg["current"]), None)
        s["node_name"] = cur["remarks"] if cur else (cfg["current"] or "未选择")
        for src in ([cur["remarks"]] if cur else []) + [r.get("note", "")] + [n["remarks"] for n in cfg["nodes"]]:
            d = detect_expire(src)
            if d:
                s["expire_auto"] = {"date": d, "src": src}
                break
        info = None
        if cur and cur.get("protocol") == "_shunt":
            try:
                info = c.mw_info()
            except (Err, *NETERR):
                info = None
        probe = None
        if info and info["groups"] and any(g_["node"] for g_ in info["groups"]):
            # 多 WiFi 分流盒子：盒子自己走「其他设备默认」（常是直连），测它没意义；改成从几个 WiFi 实测
            s["shunt"] = True
            probe = c.wifi_probe([g_["src"] for g_ in info["groups"] if g_["node"]][:3])
        if probe:
            s["google"], s["baidu"] = probe["google"], probe["baidu"]
        else:
            s["google"] = c.connect_test(CFG.get("test_url") or DEFAULT_CONFIG["test_url"], "google")
            s["baidu"] = c.connect_test(DOMESTIC_URL, "baidu")
        g, b = s["google"]["ok"], s["baidu"]["ok"]
        if g or b:
            dc = DNS_CACHE.get(r["id"])
            e = c.exit_ip(want_dns=not dc or time.time() - dc.get("t", 0) > 1800)
            if e:
                if e.get("dns"):
                    DNS_CACHE[r["id"]] = {"t": time.time(), "ip": e["ip"], "dns": e["dns"]}
                elif dc and dc.get("ip") == e["ip"]:
                    e["dns"] = dc["dns"]
                elif dc:
                    dc["t"] = 0   # 出口变了：下次重新查 DNS
            s["exit"] = e
        lv = c.live()
        if lv:
            s["uptime"] = lv["uptime"]
            s["boot"] = time.time() - lv["uptime"] if lv["uptime"] is not None else None
            s["clients"] = lv["clients"]
            s["fw_missing"] = lv["fw_missing"]
            s["procs"] = len(lv["procs"])
            if lv.get("mem_total"):
                s["mem"] = {"total": lv["mem_total"], "avail": lv["mem_avail"]}
            if lv["fw_missing"]:   # 防火墙漏了 WiFi：重新加载防火墙不断网，直接修
                try:
                    rc = c.fw_fix()
                    s["fw_fixed"] = lv["fw_missing"]
                    s["fw_missing"] = []
                    hist(r, "fix", f"自动修复：{len(lv['fw_missing'])} 个 WiFi 没被防火墙放行（"
                         + "、".join(lv["fw_missing"]) + "），已重新加载防火墙" + ("并加上开机自动修复" if rc else ""), ok=True)
                except (Err, *NETERR) as e:
                    s["msg"] = (s.get("msg") or "") + f" 有 WiFi 没被防火墙放行，自动修复失败：{e}"
        try:
            info = info or c.mw_info()
            if info["groups"]:
                s["mw"] = {"total": len(info["groups"]),
                           "unassigned": [g["name"] for g in info["groups"] if not g["node"] and g["special"] != "_direct"]}
        except (Err, *NETERR):
            pass
        if g:
            s.update(level="ok", msg="")
            pg = s["google"]
            if probe and pg.get("passed", 0) < pg.get("tested", 0):
                s["msg"] = f"抽测 {pg['tested']} 个 WiFi，有 {pg['tested'] - pg['passed']} 个打不开外网，点「📶 WiFi」体检看是哪个"
        elif b is False:
            if c.ping_ip():
                s.update(level="dns_bad", msg="能 ping 通 IP 但域名解析失败：DNS 坏了，客户会打不开网页。先试「重启PassWall」，不行再查上级路由的 DNS")
            else:
                s.update(level="no_wan", msg="国内网站和 IP 都不通：盒子本身没网，查宽带或上级路由")
        elif not cfg["enabled"]:
            s.update(level="disabled", msg="PassWall 总开关没开")
        elif g is None:
            s.update(level="error", msg="这个 PassWall 版本不支持远程连通测试，请到后台查看")
        elif probe:
            s.update(level="node_bad", msg=f"抽测的 {probe['google']['tested']} 个 WiFi 都打不开外网：节点可能有问题，"
                                           "点名字下面的「📶 WiFi」体检，逐个看哪个不通")
        else:
            s.update(level="node_bad", msg="国内正常、外网不通：当前节点有问题，建议切换")
    except Err as e:
        s["msg"] = str(e)
    except NETERR as e:
        s.update(level="error", msg=f"登录成功但检测中途失败（{neterr_text(e)}），盒子可能太卡，稍后点「检测」重试")
    return s


def notify(text):
    def run():
        wh = (CFG.get("notify_webhook") or "").strip()
        if wh:  # 企业微信群机器人 / 钉钉机器人都兼容这个格式
            try:
                req = urllib.request.Request(wh, json.dumps({"msgtype": "text", "text": {"content": text}}).encode(),
                                             {"Content-Type": "application/json"})
                urllib.request.urlopen(req, timeout=10).read()
            except Exception as e:
                print("webhook 通知失败:", e)
        tg = CFG.get("telegram") or {}
        if tg.get("bot_token") and tg.get("chat_id"):
            try:
                data = urllib.parse.urlencode({"chat_id": tg["chat_id"], "text": text}).encode()
                urllib.request.urlopen(f"https://api.telegram.org/bot{tg['bot_token']}/sendMessage", data, timeout=10).read()
            except Exception as e:
                print("Telegram 通知失败:", e)
    threading.Thread(target=run, daemon=True).start()


LEVEL_TEXT = {"ok": "正常", None: "未检测", "node_bad": "节点异常", "dns_bad": "DNS坏了", "no_wan": "盒子没网", "disabled": "PassWall 未开",
              "offline": "离线", "error": "出错"}


RESTARTING = {}   # router_id -> {"since", "label", "phase", "nodes"}


def pw_eta(nodes):
    return 30 + 7 * max(0, nodes)   # 经验值：30 个节点约 4 分钟


def pw_watch(r, c, mark, label, kind, kick_after=25, expect="start", after=None):
    """改完配置后，在后台等 PassWall 重启完成，再检测并记录。期间这台盒子显示"重启中"。"""
    rid = r["id"]
    try:
        n = len((c.cfg or c.load_config())["nodes"])
    except Exception:
        n = 0
    RESTARTING[rid] = {"since": time.time(), "label": label, "phase": "waiting", "nodes": n}

    def run():
        ok = False
        try:
            ok = c.pw_wait(mark, kick_after=kick_after, expect=expect,
                           phase=lambda ph: RESTARTING.get(rid, {}).update(phase=ph))
        except Exception:
            traceback.print_exc()
        finally:
            RESTARTING.pop(rid, None)
        try:
            check_many([rid])
        except Exception:
            traceback.print_exc()
        st = STATUS.get(rid) or {}
        lv = LEVEL_TEXT.get(st.get("level"), "")
        hist(r, kind, f"{label} → " + (lv if ok else f"等待 PassWall 重启超时（当前：{lv}）"),
             ok=ok and st.get("level") in ("ok", "disabled" if expect == "stop" else "ok"))
        if after:
            try:
                after(st, ok)
            except Exception:
                traceback.print_exc()
    threading.Thread(target=run, daemon=True).start()
    return {"restarting": True, "eta": pw_eta(n)}


def check_many(ids=None):
    routers = [r for r in CFG["routers"] if (ids is None or r["id"] in ids) and r["id"] not in RESTARTING]
    if not routers:
        return
    fm = frps_map()
    alerts = []
    # 并发检测，哪台先测完就先显示哪台（以前要等全部测完才一起显示）
    with ThreadPoolExecutor(max_workers=24) as ex:
        futs = {ex.submit(check_router, r): r for r in routers}
        for fu in as_completed(futs):
            r = futs[fu]
            try:
                s = fu.result()
            except Exception as e:  # noqa
                traceback.print_exc()
                s = {"time": time.time(), "level": "error", "msg": f"检测出错：{e}"}
            with CHECK_LOCK:
                finish_check(r, s, fm, alerts)
    if ids is None:
        LAST_FULL["time"] = time.time()
    save_status()
    if alerts:
        notify("PassWall 面板提醒\n" + "\n".join(alerts))


def finish_check(r, s, fm, alerts):
    if True:
        if fm is not None:
            on = fm["name"].get(r.get("frp_name")) if r.get("frp_name") in fm["name"] else fm["port"].get(str(r["port"]))
            s["frp"] = on
            if s["level"] == "offline" and on is False:
                s["msg"] = "frp 显示离线：盒子断电/断网，或盒子上的 frpc 没运行"
        old = STATUS.get(r["id"]) or {}
        if s.get("wifi") is None and old.get("wifi"):
            s["wifi"] = old["wifi"]  # 离线时保留上次读到的 WiFi 名，方便认盒子
        if not s.get("expire_auto") and old.get("expire_auto"):
            s["expire_auto"] = old["expire_auto"]
        ne, oe = s.get("exit"), LAST_EXIT.get(r["id"])
        if ne:
            if oe and oe["ip"] != ne["ip"]:
                txt = f"出口 IP 变了：{oe['ip']}（{oe.get('country', '')}）→ {ne['ip']}（{ne.get('country', '')}）"
                hist(r, "status", txt, ok=ne["cc"] == oe["cc"])
                s["exit_changed"] = {"time": time.time(), "from": f"{oe['ip']} {oe.get('cc', '')}", "text": txt}
                if ne["cc"] != oe["cc"]:
                    alerts.append(f"{'❌' if ne['cc'] == 'CN' else '⚠️'} {r['name']}：{txt}"
                                  + ("。出口变成中国 IP，客户的外网应用会用不了" if ne["cc"] == "CN" and oe["cc"] != "CN" else ""))
            elif old.get("exit_changed") and time.time() - old["exit_changed"]["time"] < 86400:
                s["exit_changed"] = old["exit_changed"]
            LAST_EXIT[r["id"]] = ne
        ma, oa = (s.get("mem") or {}).get("avail"), (old.get("mem") or {}).get("avail")
        if ma is not None and ma < 60 and (oa is None or oa >= 60):
            txt = f"内存只剩 {ma} MB（共 {s['mem']['total']} MB），快满了：WiFi 可能会连上没网、后台打不开"
            hist(r, "status", txt, ok=False)
            alerts.append(f"⚠️ {r['name']}：{txt}。多 WiFi 盒子请在「📶 WiFi」体检里一键改用 Sing-Box")
        prev = old.get("level")
        if s.get("boot") is None and old.get("boot"):
            s["boot"] = old["boot"]
        rebooted = (s.get("uptime") is not None and
                    ((old.get("boot") and s.get("boot") and abs(s["boot"] - old["boot"]) > 300)
                     or (not old.get("boot") and s["uptime"] < 900)))
        if rebooted and old.get("boot"):
            hist(r, "status", f"盒子重启过（{int(s['uptime'] // 60)} 分钟前开机）")
        STATUS[r["id"]] = s
        if rebooted and s.get("mw") and s["level"] not in ("offline",):
            post_boot(r)
        maybe_auto_switch(r, s)
        if prev and prev != s["level"]:
            hist(r, "status", f"{LEVEL_TEXT.get(prev, prev)} → {LEVEL_TEXT.get(s['level'], s['level'])}"
                 + (f"：{s['msg']}" if s.get("msg") else (f"（节点 {s.get('node_name')}）" if s["level"] == "ok" else "")),
                 ok=s["level"] == "ok")
            if s["level"] != "ok" and prev == "ok":
                alerts.append(f"❌ {r['name']}：{LEVEL_TEXT.get(s['level'])}。{s['msg']}")
            elif s["level"] == "ok":
                alerts.append(f"✅ {r['name']}：已恢复正常（节点 {s['node_name']}）")


STATUS_PATH = os.path.join(BASE, "pw_panel_status.json")
CHECK_LOCK = threading.Lock()
DNS_CACHE = {}   # router_id -> {"t", "ip", "dns"}：DNS 归属 30 分钟查一次，省时间


def bj_now():
    import datetime
    return datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=8)))


def risk_scan_many(routers, workers=8):
    def one(r):
        try:
            return r, Router(r).login().risk_scan()
        except (Err, *NETERR) as e:
            return r, {"time": time.time(), "error": str(e), "risks": []}
        except Exception as e:  # noqa
            traceback.print_exc()
            return r, {"time": time.time(), "error": f"扫描出错：{e}", "risks": []}
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for r, res in ex.map(one, routers):
            RISK[r["id"]] = res
    save_status()


def nightly_job():
    """每天早间（默认北京时间 5 点）巡检：隐患扫描 + 多 WiFi 盒子逐个体检，能自动修的（防火墙、卡死的节点程序）直接修，最后推送汇总"""
    h = int(CFG.get("nightly_hour", 5))
    now = bj_now()
    today = now.date().isoformat()
    if h < 0 or now.hour != h or CFG.get("last_nightly") == today or NIGHTLY["running"]:
        return
    with LOCK:
        CFG["last_nightly"] = today
        save_cfg(CFG)
    threading.Thread(target=run_nightly, daemon=True).start()


def run_nightly():
    if NIGHTLY["running"]:
        return
    NIGHTLY["running"] = True
    try:
        rs = [r for r in CFG["routers"] if (STATUS.get(r["id"]) or {}).get("level") != "offline"]
        risk_scan_many(rs)
        mw = [r for r in rs if (STATUS.get(r["id"]) or {}).get("mw") or MWSUM.get(r["id"])]
        bad_lines, fixed = [], []

        def one(r):
            try:
                c = Router(r).login()
                res = c.mw_check()
                MWSUM[r["id"]] = res["summary"]
                fx = [i for i in res["issues"] if i["id"] in ("fw", "proc")]
                if fx:
                    d, _ = c.mw_fix([i["id"] for i in fx], proc_rules=next((i["names"] for i in fx if i["id"] == "proc"), []))
                    fixed.append(f"{r['name']}：" + "；".join(d))
                    hist(r, "fix", "早间巡检自动修复：" + "；".join(d), ok=True)
                    time.sleep(5)
                    res = c.mw_check()
                    MWSUM[r["id"]] = res["summary"]
                if MWSUM[r["id"]]["bad"]:
                    bad_lines.append(f"· {r['name']}：{'、'.join(MWSUM[r['id']]['bad'])} 不通")
            except (Err, *NETERR) as e:
                bad_lines.append(f"· {r['name']}：体检没完成（{e}）")
            except Exception:  # noqa
                traceback.print_exc()
        with ThreadPoolExecutor(max_workers=3) as ex:
            list(ex.map(one, mw))
        save_status()
        rk = [(r, RISK.get(r["id"]) or {}) for r in rs]
        rk = [(r, x) for r, x in rk if x.get("risks")]
        msg = [f"PassWall 面板 · 早间巡检（{bj_now().strftime('%m-%d %H:%M')}）",
               f"在线盒子 {len(rs)} 台，多 WiFi 盒子体检 {len(mw)} 台"]
        if bad_lines:
            msg += ["❌ 有 WiFi 不通："] + bad_lines
        if fixed:
            msg += ["🔧 已自动修复："] + ["· " + x for x in fixed]
        if rk:
            msg += [f"⚠️ {len(rk)} 台有配置隐患（面板「风险扫描」里一键修）："] + \
                   [f"· {r['name']}：" + "、".join(i["title"] for i in x["risks"]) for r, x in rk[:15]]
        if not bad_lines and not rk:
            msg.append("✅ 全部正常")
        NIGHTLY["summary"] = {"time": time.time(), "text": "\n".join(msg)}
        notify("\n".join(msg))
    finally:
        NIGHTLY["running"] = False
        NIGHTLY["last"] = time.time()


def save_status():
    """把检测结果存到文件：面板更新/重启后马上能看到上次的结果，不用等全部重新检测"""
    try:
        with CHECK_LOCK:
            data = json.dumps({"status": STATUS, "mwsum": MWSUM, "last_exit": LAST_EXIT, "dns": DNS_CACHE, "risk": RISK,
                               "nightly": NIGHTLY.get("summary"),
                               "last_full": LAST_FULL.get("time")}, ensure_ascii=False)
        with open(STATUS_PATH + ".tmp", "w", encoding="utf-8") as f:
            f.write(data)
        os.replace(STATUS_PATH + ".tmp", STATUS_PATH)
    except (OSError, TypeError, ValueError):
        traceback.print_exc()


def load_status():
    try:
        with open(STATUS_PATH, encoding="utf-8") as f:
            d = json.load(f)
    except (OSError, ValueError):
        return
    ids = {r["id"] for r in CFG["routers"]}
    STATUS.update({k: v for k, v in (d.get("status") or {}).items() if k in ids})
    MWSUM.update({k: v for k, v in (d.get("mwsum") or {}).items() if k in ids})
    LAST_EXIT.update({k: v for k, v in (d.get("last_exit") or {}).items() if k in ids})
    DNS_CACHE.update({k: v for k, v in (d.get("dns") or {}).items() if k in ids})
    RISK.update({k: v for k, v in (d.get("risk") or {}).items() if k in ids})
    if d.get("nightly"):
        NIGHTLY["summary"] = d["nightly"]
    if d.get("last_full"):
        LAST_FULL["time"] = d["last_full"]


def post_boot(r):
    """盒子刚重启：等开机满 2 分钟后自动做一遍多 WiFi 体检，能自动修的（防火墙、卡死的节点程序）直接修"""
    rid = r["id"]
    if rid in POSTBOOT:
        return
    POSTBOOT.add(rid)

    def run():
        try:
            st = STATUS.get(rid) or {}
            wait = max(0, 120 - (st.get("uptime") or 0))
            time.sleep(wait)
            c = Router(r).login()
            res = c.mw_check()
            MWSUM[rid] = res["summary"]
            fixes = [i for i in res["issues"] if i["id"] in ("fw", "proc")]
            if fixes:
                done, _ = c.mw_fix([i["id"] for i in fixes],
                                   proc_rules=next((i["names"] for i in fixes if i["id"] == "proc"), []))
                hist(r, "fix", "开机后自动体检并修复：" + "；".join(done), ok=True)
                time.sleep(5)
                res = c.mw_check()
                MWSUM[rid] = res["summary"]
            sm = MWSUM[rid]
            if sm["bad"]:
                hist(r, "status", f"开机后体检：{len(sm['bad'])} 个 WiFi 不通（{'、'.join(sm['bad'])}）", ok=False)
                notify(f"PassWall 面板提醒\n⚠️ {r['name']} 重启后有 {len(sm['bad'])} 个 WiFi 不通：{'、'.join(sm['bad'])}")
            else:
                hist(r, "status", f"开机后体检：{sm['ok']} 个 WiFi 都正常", ok=True)
        except Exception:
            traceback.print_exc()
        finally:
            POSTBOOT.discard(rid)
    threading.Thread(target=run, daemon=True).start()


AUTO_RUNNING = set()
AUTO_LAST = {}      # router_id -> 上次自动切换开始时间
AUTO_LOG = {}       # router_id -> {"time","fixed","text"}
AUTO_COOLDOWN = 600


def maybe_auto_switch(r, s):
    rid = r["id"]
    if not r.get("auto_switch") or s.get("level") != "node_bad" or s.get("shunt"):
        return   # 多 WiFi 分流盒子不自动换主节点（会打乱所有 WiFi 的分配）
    if rid in AUTO_RUNNING or time.time() - AUTO_LAST.get(rid, 0) < AUTO_COOLDOWN:
        return
    AUTO_RUNNING.add(rid)
    AUTO_LAST[rid] = time.time()
    s["msg"] = "节点异常，正在自动切换…"

    def run():
        try:
            old = s.get("node_name") or ""
            res = autofix_core(r, wait_first=20)
            last = res["log"][-1] if res["log"] else ""
            if res.get("to"):
                text = f"已自动从「{old}」切换到「{res['to']}」。{last}"
            elif res["fixed"]:
                text = "复查时当前节点已恢复，没有切换"
            else:
                text = "自动切换失败：" + last
            AUTO_LOG[rid] = {"time": time.time(), "fixed": res["fixed"], "text": text}
            if "分流节点" in last:
                AUTO_LAST[rid] = time.time() + 86400 - AUTO_COOLDOWN   # 多 WiFi 盒子：一天只提醒一次
            hist(r, "auto", text, ok=res["fixed"])
            if res.get("to") or not res["fixed"]:
                notify(f"PassWall 面板 · 自动切换\n{'✅' if res['fixed'] else '❌'} {r['name']}：{text}")
        except Exception as e:
            AUTO_LOG[rid] = {"time": time.time(), "fixed": False, "text": f"自动切换出错：{e}"}
            hist(r, "auto", f"自动切换出错：{e}", ok=False)
        finally:
            AUTO_RUNNING.discard(rid)
    threading.Thread(target=run, daemon=True).start()


def expire_days(r):
    import datetime
    d = r.get("expire") or ((STATUS.get(r["id"]) or {}).get("expire_auto") or {}).get("date")
    if not d:
        return None, None
    try:
        return d, (datetime.date.fromisoformat(d) - datetime.date.today()).days
    except ValueError:
        return None, None


def expiry_notify_daily():
    import datetime
    today = datetime.date.today().isoformat()
    if CFG.get("last_expiry_notify") == today or datetime.datetime.now().hour < 9:
        return
    lines = []
    for r in CFG["routers"]:
        d, left = expire_days(r)
        if left is not None and left <= 7:
            lines.append(f"· {r['name']}：{d}（" + (f"已过期 {-left} 天" if left < 0 else ("今天到期" if left == 0 else f"还剩 {left} 天")) + "）")
    with LOCK:
        CFG["last_expiry_notify"] = today
        save_cfg(CFG)
    if lines:
        notify("PassWall 面板 · 到期提醒\n" + "\n".join(lines))


def restore_auto_log():
    for x in reversed(hist_read(None, 3000)):
        if x.get("kind") == "auto":
            AUTO_LOG[x["rid"]] = {"time": x["t"], "fixed": bool(x.get("ok")), "text": x["text"]}


def bg_loop():
    time.sleep(3)
    restore_auto_log()
    while True:
        for job in (expiry_notify_daily, auto_import_new, nightly_job):
            try:
                job()
            except Exception:
                traceback.print_exc()
        iv = int(CFG.get("check_interval_min") or 0)
        if iv > 0 and not LAST_FULL["running"]:
            LAST_FULL["running"] = True
            LAST_FULL["started"] = time.time()
            try:
                check_many(None)
            except Exception:
                traceback.print_exc()
            finally:
                LAST_FULL["running"] = False
        for _ in range(max(iv, 1) * 6):   # 每 10 秒看一次早间巡检的时间到没到
            time.sleep(10)
            try:
                nightly_job()
            except Exception:
                traceback.print_exc()


# ---------------------------------------------------------------- API
def pub_router(r):
    x = {k: v for k, v in r.items() if k != "password"}
    x["has_password"] = bool(r.get("password"))
    st = STATUS.get(r["id"])
    x["status"] = st
    x["luci_url"] = r_url(r, st and st.get("app"))
    x["auto_switch"] = bool(r.get("auto_switch"))
    x["auto_running"] = r["id"] in AUTO_RUNNING
    x["auto_log"] = AUTO_LOG.get(r["id"])
    rs = RESTARTING.get(r["id"])
    x["restarting"] = {"elapsed": int(time.time() - rs["since"]), "eta": pw_eta(rs["nodes"]),
                       "label": rs["label"], "phase": rs["phase"]} if rs else None
    x["host_eff"] = r_host(r)
    x["mwsum"] = MWSUM.get(r["id"])
    x["risk"] = RISK.get(r["id"])
    x["postboot"] = r["id"] in POSTBOOT
    return x


def api_state(_=None):
    return {"routers": [pub_router(r) for r in CFG["routers"]], "last_full": LAST_FULL["time"],
            "checking": LAST_FULL["running"], "check_started": LAST_FULL.get("started"),
            "interval": CFG.get("check_interval_min"),
            "nightly": {"running": NIGHTLY["running"], "summary": NIGHTLY.get("summary"), "hour": CFG.get("nightly_hour", 5)}}


def api_check(b):
    if b.get("id"):
        check_many([b["id"]])
    else:
        if LAST_FULL["running"]:
            raise Err("已经在全部检测中，请稍等")
        LAST_FULL["running"] = True
        LAST_FULL["started"] = time.time()
        try:
            check_many(None)
        finally:
            LAST_FULL["running"] = False
    return api_state()


def client_for(b):
    try:
        return Router(get_router(b["id"])).login()
    except NETERR:
        raise Err("连不上盒子后台（盒子离线或 frp 掉线）")


def api_nodes(b):
    c = client_for(b)
    cfg = c.load_config()
    return {k: cfg[k] for k in ("app", "enabled", "current", "nodes", "has_udp", "udp", "mode")}


def api_del_node(b):
    c = client_for(b)
    ids = b.get("nodes") or ([b["node"]] if b.get("node") else [])
    done, fail = [], []
    mark = c.pw_mark()
    for nid in ids:
        try:
            done.append(c.delete_node(nid, save=False))
        except Err as e:
            fail.append(str(e))
    res = {"deleted": done, "failed": fail}
    if done:
        c.uci_save(c.app)
        res.update(pw_watch(get_router(b["id"]), c, mark, "删除节点：" + "、".join(done), "del", kick_after=None))
    return res


def api_mw(b):
    return client_for(b).mw_info()


def api_mw_add(b):
    r = get_router(b["id"])
    c = client_for(b)
    items = []
    for line in str(b.get("links") or "").replace("\r", "\n").split("\n"):
        if line.strip():
            items.append({"link": line.strip()})
    for nid in b.get("nodes") or []:
        items.append({"node": nid})
    mark = c.pw_mark()
    try:
        res = c.mw_add(items, b.get("prefix"), b.get("password") or "", b.get("band") or "auto", b.get("start"))
    except NETERR:
        raise Err("创建过程中连接断了，可能已部分生效，请稍后打开「多WiFi」查看")
    names = {n["id"]: n["remarks"] for n in c.load_config()["nodes"]}
    res.update(pw_watch(r, c, mark, f"多WiFi 一键创建 {len(res['made'])} 个：" + "、".join(
        f"{m['ssid']}→{names.get(m['node'], m['node'])}" for m in res["made"]), "wifi"))
    return res


def api_mw_create(b):
    r = get_router(b["id"])
    c = client_for(b)
    items = []
    for band, n in (b.get("bands") or {}).items():
        n = int(n or 0)
        if n < 0 or n > 16:
            raise Err("每个频段一次 0~16 个")
        items += [{"band": band}] * n
    if not items:
        raise Err("至少要建一个 WiFi")
    mark = c.pw_mark()
    try:
        res = c.mw_add(items, b.get("prefix"), b.get("password") or "", "auto", b.get("start"))
    except NETERR:
        raise Err("创建过程中连接断了，可能已部分生效，请稍后重新打开查看")
    res.update(pw_watch(r, c, mark, f"多WiFi 创建 {len(res['made'])} 个 WiFi（未分配节点）：" + "、".join(
        f"{m['ssid']}({m['band']})" for m in res["made"]), "wifi"))
    return res


def api_mw_set(b):
    r = get_router(b["id"])
    c = client_for(b)
    mark = c.pw_mark()
    try:
        n = c.mw_set_nodes(b.get("mapping") or {})
    except NETERR:
        n = -1
    return {"changed": n, **pw_watch(r, c, mark, f"多WiFi 修改了 {len(b.get('mapping') or {})} 个 WiFi 的出口节点", "wifi")}


def api_mw_del(b):
    r = get_router(b["id"])
    c = client_for(b)
    mark = c.pw_mark()
    try:
        n = c.mw_delete(b.get("names") or [])
    except NETERR:
        n = -1
    return {"deleted": n, **pw_watch(r, c, mark, "多WiFi 删除：" + "、".join(b.get("names") or []), "wifi")}


def api_mw_check(b):
    c = client_for(b)
    res = c.mw_check(b.get("names"))
    if not b.get("names"):
        MWSUM[b["id"]] = res["summary"]
    return res


def api_risk_scan(b):
    ids = b.get("ids")
    rs = [r for r in CFG["routers"] if (not ids or r["id"] in ids)]
    if not ids:
        rs = [r for r in rs if (STATUS.get(r["id"]) or {}).get("level") != "offline"]
    risk_scan_many(rs)
    return {"risk": {r["id"]: RISK.get(r["id"]) for r in rs}}


def api_risk_fix(b):
    r = get_router(b["id"])
    c = client_for(b)
    fixes = [x for x in (b.get("fixes") or []) if x in ("singbox", "he160", "reboot", "fw")]
    if not fixes:
        raise Err("没有选择要修复的项目")
    c.load_config()
    mark = c.pw_mark()
    done, changed = c.risk_fix(fixes, int(CFG.get("reboot_hour", 7)))
    if not changed:
        hist(r, "fix", "一键标准化：" + "；".join(done), ok=True)
        try:
            RISK[r["id"]] = c.risk_scan()
        except (Err, *NETERR):
            pass
        return {"done": done, "restarting": False, "risk": RISK.get(r["id"])}
    RISK.pop(r["id"], None)
    return {"done": done, **pw_watch(r, c, mark, "一键标准化：" + "、".join(done), "fix", kick_after=25)}


def api_nightly_run(b):
    if NIGHTLY["running"]:
        raise Err("早间巡检正在进行中")
    threading.Thread(target=run_nightly, daemon=True).start()
    return {"started": True}


def api_mw_fix(b):
    r = get_router(b["id"])
    c = client_for(b)
    fixes = [x for x in (b.get("fixes") or []) if x in ("patch", "override", "default_exit", "fw", "proc", "singbox")]
    if not fixes:
        raise Err("没有选择要修复的项目")
    c.load_config()
    mark = c.pw_mark()
    done, changed = c.mw_fix(fixes, b.get("default_node"), b.get("proc_rules"))
    if not changed and "patch" not in fixes:   # 只修了防火墙/节点程序：不需要重启 PassWall
        hist(r, "fix", "多WiFi 修复：" + "；".join(done), ok=True)
        return {"done": done, "restarting": False}
    # 只修补了程序文件（没改配置）时，要手动重启一次才生效
    return {"done": done, **pw_watch(r, c, mark, "多WiFi 修复：" + "、".join(done), "fix",
                                      kick_after=25 if changed else 0)}


def api_pw_set(b):
    r = get_router(b["id"])
    c = client_for(b)
    cfg = c.load_config()
    names = {n["id"]: n["remarks"] for n in cfg["nodes"]}
    parts = []
    if b.get("enabled") is not None:
        parts.append("打开 PassWall" if b["enabled"] else "关闭 PassWall")
    if b.get("tcp"):
        parts.append(f"节点改为「{names.get(b['tcp'], b['tcp'])}」")
    if b.get("udp"):
        parts.append(f"UDP 节点改为「{ {'nil': '关闭', 'tcp': '与TCP相同'}.get(b['udp']) or names.get(b['udp'], b['udp'])}」")
    if b.get("mode"):
        parts.append("模式改为「" + {"gfw": "GFW 列表", "chnroute": "中国列表以外", "returnhome": "中国列表",
                                    "global": "全局代理"}.get(b["mode"], b["mode"]) + "」")
    mark = c.pw_mark()
    try:
        c.set_global(enabled=b.get("enabled"), tcp=b.get("tcp"), udp=b.get("udp"), mode=b.get("mode"))
    except NETERR:
        pass
    return pw_watch(r, c, mark, "、".join(parts) or "修改 PassWall 设置", "set",
                    expect="stop" if b.get("enabled") is False else "start")


def api_test_node(b):
    c = client_for(b)
    c.load_config()
    try:
        return {"t": c.test_node(c.node(b["node"]))}
    except NETERR:
        return {"t": {"ok": False, "ms": None, "kind": "超时"}}


def api_switch(b):
    r = get_router(b["id"])
    c = client_for(b)
    name = c.node(b["node"])["remarks"]
    mark = c.pw_mark()
    try:
        c.switch(b["node"])
    except NETERR:
        pass   # 切换时 PassWall 在重启，连接可能被断开
    return pw_watch(r, c, mark, f"手动切换到「{name}」", "switch")


def api_add_link(b):
    r = get_router(b["id"])
    c = client_for(b)
    mark = c.pw_mark()
    sw = bool(b.get("switch"))
    new = c.add_link(b.get("link", ""), save=not sw)
    res = {"added": new}
    text = "添加节点：" + "、".join(n["remarks"] for n in new)
    if sw:
        cfg = c.load_config()
        c.ubus("uci", "set", {"config": c.app, "section": cfg["global_section"], "values": {cfg["opt"]: new[0]["id"]}})
        c.uci_save(c.app)      # 添加 + 切换合并成一次保存，只重启一次
        text += f"，并切换到「{new[0]['remarks']}」"
        res.update(pw_watch(r, c, mark, text, "add"))
    else:
        res.update(pw_watch(r, c, mark, text, "add", kick_after=None))
    return res


def api_autofix(b):
    r = get_router(b["id"])
    res = autofix_core(r)
    hist(r, "fix", "一键修复：" + (res["log"][-1] if res["log"] else ""), ok=res["fixed"])
    return res


def autofix_core(r, wait_first=0):
    try:
        c = Router(r).login()
    except NETERR:
        raise Err("连不上盒子后台（盒子离线或 frp 掉线）")
    cfg = c.load_config()
    log = []
    if wait_first:
        time.sleep(wait_first)
    url = CFG.get("test_url") or DEFAULT_CONFIG["test_url"]
    g = c.connect_test(url, "google")
    if g["ok"]:
        log.append(f"当前节点正常（{g['ms']}ms），不用换。")
        check_many([r["id"]])
        return {"fixed": True, "log": log}
    log.append("当前节点外网不通。")
    if c.connect_test(DOMESTIC_URL, "baidu")["ok"] is False:
        if c.ping_ip():
            log.append("国内网站也打不开，但能 ping 通 IP → DNS 坏了，换节点没用。请点「重启PassWall」，不行再查上级路由 DNS。")
        else:
            log.append("国内网站和 IP 都不通 → 盒子本身没网，换节点没用，请查宽带或上级路由。")
        return {"fixed": False, "log": log}
    if not cfg["enabled"]:
        log.append("PassWall 总开关没开，请到后台打开。")
        return {"fixed": False, "log": log}
    cur = next((n for n in cfg["nodes"] if n["id"] == cfg["current"]), {})
    if cur.get("protocol") == "_shunt":
        log.append("这台用的是分流节点（多 WiFi 各走各的节点），换主节点会让所有 WiFi 的分配失效，所以不自动切换。"
                   "请打开「WiFi → 多 WiFi 分 IP → 体检」逐个 WiFi 检查，给不通的 WiFi 换节点。")
        return {"fixed": False, "log": log}
    cands = [n for n in cfg["nodes"] if n["id"] != cfg["current"] and n.get("protocol") != "_shunt"]
    if not cands:
        log.append("没有备用节点 → 请点「节点」，粘贴新节点链接添加并切换。")
        return {"fixed": False, "log": log}
    tested = []
    for n in cands[:15]:
        try:
            t = c.test_node(n)
        except NETERR:
            t = {"ok": False, "ms": None, "kind": "超时"}
        log.append(f"测速 {n['remarks']}：" + (f"{t['ms']}ms" if t["ok"] else "不通"))
        if t["ok"]:
            tested.append((t["ms"] or 99999, n))
    tested.sort(key=lambda x: x[0])
    if not tested:
        log.append("所有备用节点都不通 → 请粘贴一个新节点链接添加。")
        return {"fixed": False, "log": log}
    for _, n in tested[:3]:
        log.append(f"切换到 {n['remarks']}，等待 PassWall 重启（约 {pw_eta(len(cfg['nodes'])) // 60 + 1} 分钟）…")
        mark = c.pw_mark()
        try:
            c.switch(n["id"])
        except (Err, *NETERR) as e:
            log.append(f"切换失败：{e}")
            continue
        RESTARTING[r["id"]] = {"since": time.time(), "label": f"切换到「{n['remarks']}」", "phase": "waiting",
                               "nodes": len(cfg["nodes"])}
        try:
            c.pw_wait(mark, kick_after=25, timeout=480)
        finally:
            RESTARTING.pop(r["id"], None)
        g = {"ok": False}
        for _ in range(3):
            try:
                g = c.connect_test(url, "google")
            except NETERR:
                g = {"ok": False}
            if g["ok"]:
                break
            time.sleep(4)
        if g["ok"]:
            log.append(f"✅ 已恢复，外网 {g['ms']}ms")
            check_many([r["id"]])
            return {"fixed": True, "log": log, "to": n["remarks"]}
        log.append("切过去还是不通，试下一个。")
    check_many([r["id"]])
    log.append("自动修复没成功，请到后台手动看看。")
    return {"fixed": False, "log": log}


def api_restart(b):
    r = get_router(b["id"])
    c = client_for(b)
    c.load_config()
    mark = c.pw_mark()
    return pw_watch(r, c, mark, "重启 PassWall", "restart", kick_after=0)


def api_reboot(b):
    r = get_router(b["id"])
    c = client_for(b)
    try:
        c.reboot()
    except NETERR:
        pass
    hist(r, "reboot", "重启盒子（约 1~3 分钟后恢复）", ok=None)
    st = STATUS.setdefault(r["id"], {"level": "offline", "time": time.time()})
    st["msg"] = "盒子正在重启，1~3 分钟后点「检测」"
    return {}


def api_history(b):
    return {"items": hist_read(b.get("id"), int(b.get("limit") or 300))}


def api_wifi(b):
    c = client_for(b)
    return {"items": c.wifi_detail()}


def api_wifi_save(b):
    r = get_router(b["id"])
    c = client_for(b)
    try:
        n = c.wifi_save(b.get("changes") or [])
    except NETERR:
        n = -1  # 重载无线时连接被断开，通常已经生效
    descs = []
    for ch in b.get("changes") or []:
        descs.append(f"{ch.get('ssid', '')}" + ("（关闭）" if ch.get("disabled") else ""))
    hist(r, "wifi", "修改 WiFi：" + "、".join(descs) + "（名称/密码/开关）", ok=True)
    try:
        if r["id"] in STATUS:
            STATUS[r["id"]]["wifi"] = Router(r).login().wifi()
    except Exception:
        pass
    return {"changed": n}


BATCH_ACTIONS = {
    "check": None, "add_link": "api_add_link", "mode": "api_pw_set", "enable": "api_pw_set",
    "restart": "api_restart", "reboot": "api_reboot", "auto": None,
}


def api_batch(b):
    ids = [i for i in (b.get("ids") or []) if any(r["id"] == i for r in CFG["routers"])]
    act = b.get("action")
    if not ids:
        raise Err("没有选中盒子")
    if act not in BATCH_ACTIONS:
        raise Err("未知操作")
    if act == "check":
        check_many(ids)
        return {"results": [{"id": i, "name": get_router(i)["name"], "ok": (STATUS.get(i) or {}).get("level") == "ok",
                             "text": LEVEL_TEXT.get((STATUS.get(i) or {}).get("level"), "")} for i in ids]}
    if act == "auto":
        with LOCK:
            for i in ids:
                get_router(i)["auto_switch"] = bool(b.get("on"))
            save_cfg(CFG)
        return {"results": [{"id": i, "name": get_router(i)["name"], "ok": True,
                             "text": "已开启自动切换" if b.get("on") else "已关闭自动切换"} for i in ids]}
    fn = globals()[BATCH_ACTIONS[act]]

    def one(i):
        r = get_router(i)
        body = {"id": i}
        if act == "add_link":
            body.update(link=b.get("link", ""), switch=bool(b.get("switch")))
        elif act == "mode":
            body["mode"] = b.get("mode")
        elif act == "enable":
            body["enabled"] = bool(b.get("on"))
        try:
            res = fn(body) or {}
            st = res.get("status") or {}
            if act == "add_link":
                text = "已添加：" + "、".join(n["remarks"] for n in res.get("added", []))
                if res.get("restarting") and act == "add_link" and b.get("switch"):
                    text += "，已切换，PassWall 重启中"
            elif act == "reboot":
                text = "已发送重启命令"
            elif res.get("restarting"):
                text = f"已保存，PassWall 重启中（约 {max(1, res.get('eta', 60) // 60)} 分钟），完成后自动检测"
            else:
                text = "完成 → " + LEVEL_TEXT.get(st.get("level"), "")
            ok = (st.get("level") == "ok") if st else True
            return {"id": i, "name": r["name"], "ok": ok, "text": text}
        except (Err, *NETERR) as e:
            return {"id": i, "name": r["name"], "ok": False, "text": str(e)}
    with ThreadPoolExecutor(max_workers=6) as ex:
        return {"results": list(ex.map(one, ids))}


def api_router_save(b):
    port = str(b.get("port", "")).strip()
    if not port.isdigit():
        raise Err("端口必须是数字")
    fields = {"name": (b.get("name") or "").strip() or f"盒子-{port}", "port": int(port),
              "host": (b.get("host") or "").strip(), "user": (b.get("user") or "").strip(),
              "note": (b.get("note") or "").strip(), "frp_name": (b.get("frp_name") or "").strip(),
              "https": bool(b.get("https")), "expire": (b.get("expire") or "").strip()}
    with LOCK:
        if b.get("id"):
            r = get_router(b["id"])
            r.update(fields)
            r.pop("new", None)
            if b.get("password"):
                r["password"] = b["password"]
            if b.get("clear_password"):
                r["password"] = ""
        else:
            r = {"id": secrets.token_hex(4), "password": b.get("password") or "", **fields}
            CFG["routers"].append(r)
        save_cfg(CFG)
    return {"id": r["id"]}


def api_auto(b):
    with LOCK:
        targets = CFG["routers"] if b.get("all") else [get_router(b["id"])]
        for r in targets:
            r["auto_switch"] = bool(b.get("on"))
        save_cfg(CFG)
    return {"count": len(targets)}


def api_router_delete(b):
    with LOCK:
        r = next((x for x in CFG["routers"] if x["id"] == b["id"]), None)
        if r:
            ign = CFG.setdefault("ignored_frp", [])
            for k in (r.get("frp_name"), str(r.get("port"))):
                if k and k not in ign:
                    ign.append(k)
        CFG["routers"] = [r for r in CFG["routers"] if r["id"] != b["id"]]
        STATUS.pop(b["id"], None)
        save_cfg(CFG)
    return {}


def probe_luci(port):
    try:
        st, _, d = raw_req(False, CFG.get("router_host"), int(port), "GET", "/cgi-bin/luci/", timeout=4)
        return st in (200, 403) and b"luci" in d.lower()
    except Exception:
        return False


def api_frps_scan(_):
    lst = frps_fetch()
    have_ports = {str(r["port"]) for r in CFG["routers"]}
    have_names = {r.get("frp_name") for r in CFG["routers"]}
    tcp = [p for p in lst if p["type"] == "tcp" and p["port"]]
    with ThreadPoolExecutor(max_workers=16) as ex:
        probes = list(ex.map(lambda p: probe_luci(p["port"]) if p["online"] else None, tcp))
    for p, pr in zip(tcp, probes):
        p["luci"] = pr
        p["exists"] = str(p["port"]) in have_ports or p["name"] in have_names
    tcp.sort(key=lambda p: (p["exists"], not p["luci"], str(p["name"])))
    return {"items": tcp}


def api_bulk_add(b):
    n = 0
    with LOCK:
        ign = CFG.setdefault("ignored_frp", [])
        for it in b.get("items") or []:
            for k in (it.get("name"), str(it.get("port"))):
                if k in ign:
                    ign.remove(k)
        for it in b.get("items") or []:
            if not str(it.get("port", "")).isdigit():
                continue
            CFG["routers"].append({"id": secrets.token_hex(4), "name": it.get("name") or f"盒子-{it['port']}",
                                   "port": int(it["port"]), "host": "", "user": "", "password": "",
                                   "note": "", "frp_name": it.get("name") or "", "https": False})
            n += 1
        save_cfg(CFG)
    return {"added": n}


SECRET_KEYS = ("panel_password", "default_luci_password")


def api_settings_get(_=None):
    return {**_settings_get(), "version": cur_version()[:7]}


def _settings_get():
    s = {k: v for k, v in CFG.items() if k != "routers"}
    s = json.loads(json.dumps(s))
    for k in SECRET_KEYS:
        s[k + "_set"] = bool(s.get(k)); s[k] = ""
    s["frps_password_set"] = bool(s["frps"].get("password")); s["frps"]["password"] = ""
    return s


def api_settings_save(b):
    with LOCK:
        for k in ("router_host", "default_luci_user", "test_url", "notify_webhook", "panel_user"):
            if k in b:
                CFG[k] = str(b[k]).strip()
        if "check_interval_min" in b:
            CFG["check_interval_min"] = max(0, int(b["check_interval_min"] or 0))
        for k in ("nightly_hour", "reboot_hour"):
            if str(b.get(k, "")).strip() not in ("",):
                v = int(b[k])
                if not -1 <= v <= 23:
                    raise Err("时间请填 0~23（北京时间几点），-1 = 关闭")
                CFG[k] = v
        for k in SECRET_KEYS:
            if b.get(k):
                CFG[k] = b[k]
        f = b.get("frps") or {}
        CFG["frps"]["url"] = str(f.get("url", CFG["frps"]["url"])).strip()
        CFG["frps"]["user"] = str(f.get("user", CFG["frps"]["user"])).strip()
        if f.get("password"):
            CFG["frps"]["password"] = f["password"]
        tg = b.get("telegram") or {}
        CFG["telegram"] = {"bot_token": str(tg.get("bot_token", "")).strip(), "chat_id": str(tg.get("chat_id", "")).strip()}
        if "auto_import" in b:
            CFG["auto_import"] = bool(b["auto_import"])
        if "allow_ips" in b:
            rules = [x.strip() for x in str(b["allow_ips"]).replace("，", ",").replace("\n", ",").split(",") if x.strip()]
            for x in rules:
                try:
                    ipaddress.ip_network(x, strict=False)
                except ValueError:
                    raise Err(f"白名单里「{x}」不是有效的 IP 或网段")
            old = CFG.get("allow_ips", "")
            CFG["allow_ips"] = ", ".join(rules)
            me = b.get("_ip", "")
            if rules and not ip_allowed(me):
                CFG["allow_ips"] = old
                raise Err(f"白名单里没有你现在的 IP（{me}），保存后你自己就进不来了。请把它加进去")
        save_cfg(CFG)
    return {}


# ---------------------------------------------------------------- 备份恢复
def api_restore(b):
    c = b.get("config")
    if not isinstance(c, dict) or not isinstance(c.get("routers"), list):
        raise Err("这不是面板的备份文件")
    for r in c["routers"]:
        if not isinstance(r, dict) or "id" not in r or "port" not in r:
            raise Err("备份文件里的盒子数据不完整")
    with LOCK:
        keep = {k: CFG[k] for k in ("listen_host", "listen_port")}
        CFG.clear()
        CFG.update(json.loads(json.dumps(DEFAULT_CONFIG)))
        CFG.update(c)
        CFG.update(keep)
        if not CFG.get("panel_password"):
            CFG["panel_password"] = secrets.token_urlsafe(9)
        save_cfg(CFG)
        STATUS.clear()
    hist(None, "security", f"从备份恢复配置（{len(CFG['routers'])} 台盒子）", ok=True)
    return {"count": len(CFG["routers"])}


# ---------------------------------------------------------------- 在线更新
VERSION_PATH = os.path.join(BASE, "VERSION")


def cur_version():
    try:
        with open(VERSION_PATH) as f:
            return f.read().strip()
    except OSError:
        return ""


def gh_get(url, timeout=15):
    req = urllib.request.Request(url, headers={"User-Agent": "pw-panel", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def api_update_check(_):
    repo = CFG.get("update_repo") or DEFAULT_CONFIG["update_repo"]
    try:
        j = json.loads(gh_get(f"https://api.github.com/repos/{repo}/commits/main"))
    except Exception as e:
        raise Err(f"连不上 GitHub：{e}")
    sha = j.get("sha", "")
    cur = cur_version()
    return {"current": cur[:7] or "未知", "latest": sha[:7], "latest_full": sha,
            "message": (j.get("commit", {}).get("message") or "").split("\n")[0],
            "date": (j.get("commit", {}).get("committer", {}).get("date") or "")[:10],
            "has_update": bool(sha) and sha != cur}


def api_update_do(b):
    info = api_update_check(b)
    sha = info["latest_full"]
    if not sha:
        raise Err("没拿到最新版本号")
    repo = CFG.get("update_repo") or DEFAULT_CONFIG["update_repo"]
    try:
        code = gh_get(f"https://raw.githubusercontent.com/{repo}/{sha}/pw_panel.py", timeout=30)
    except Exception as e:
        raise Err(f"下载新版本失败：{e}")
    try:
        compile(code, "pw_panel.py", "exec")
    except SyntaxError as e:
        raise Err(f"新版本文件有问题，没有更新：{e}")
    me = os.path.abspath(__file__)
    with open(me + ".new", "wb") as f:
        f.write(code)
    os.replace(me, me + ".bak")
    os.replace(me + ".new", me)
    with open(VERSION_PATH, "w") as f:
        f.write(sha)
    hist(None, "security", f"面板更新：{info['current']} → {sha[:7]}（{info['message']}）", ok=True)

    def restart():
        time.sleep(1.5)
        os.execv(sys.executable, [sys.executable, me] + sys.argv[1:])
    threading.Thread(target=restart, daemon=True).start()
    return {"version": sha[:7]}


# ---------------------------------------------------------------- frps 新盒子自动加入
def auto_import_new():
    if not CFG.get("auto_import", True) or not (CFG.get("frps") or {}).get("url"):
        return
    try:
        lst = frps_fetch()
    except Exception:
        return
    have_ports = {str(r["port"]) for r in CFG["routers"]}
    have_names = {r.get("frp_name") for r in CFG["routers"] if r.get("frp_name")}
    ignored = set(str(x) for x in CFG.get("ignored_frp") or [])
    cands = [p for p in lst if p["type"] == "tcp" and p["port"] and p["online"]
             and str(p["port"]) not in have_ports and p["name"] not in have_names
             and str(p["port"]) not in ignored and p["name"] not in ignored]
    if not cands:
        return
    with ThreadPoolExecutor(max_workers=8) as ex:
        probes = list(ex.map(lambda p: probe_luci(p["port"]), cands))
    added = []
    with LOCK:
        for p, ok in zip(cands, probes):
            if not ok:
                continue
            r = {"id": secrets.token_hex(4), "name": p["name"] or f"盒子-{p['port']}", "port": int(p["port"]),
                 "host": "", "user": "", "password": "", "note": "", "frp_name": p["name"] or "",
                 "https": False, "new": True}
            CFG["routers"].append(r)
            added.append(r)
        if added:
            save_cfg(CFG)
    for r in added:
        hist(r, "status", f"frps 出现新盒子（端口 {r['port']}），已自动加入面板", ok=True)
    if added:
        notify("PassWall 面板 · 发现新盒子\n" + "\n".join(f"· {r['name']}（端口 {r['port']}）" for r in added)
               + "\n已自动加入，记得到面板里改个名字")
        check_many([r["id"] for r in added])


def api_test_notify(_):
    notify("PassWall 面板：这是一条测试通知 ✅")
    return {}


POST_ROUTES = {
    "/api/check": api_check, "/api/nodes": api_nodes, "/api/test_node": api_test_node,
    "/api/switch": api_switch, "/api/add_link": api_add_link, "/api/autofix": api_autofix, "/api/restart": api_restart, "/api/pw_set": api_pw_set, "/api/mw": api_mw, "/api/mw/add": api_mw_add,
    "/api/risk/scan": api_risk_scan, "/api/risk/fix": api_risk_fix, "/api/nightly/run": api_nightly_run,
    "/api/mw/set": api_mw_set, "/api/mw/check": api_mw_check, "/api/mw/fix": api_mw_fix, "/api/mw/create": api_mw_create, "/api/mw/del": api_mw_del, "/api/del_node": api_del_node, "/api/wifi": api_wifi, "/api/wifi/save": api_wifi_save,
    "/api/router/save": api_router_save, "/api/router/delete": api_router_delete, "/api/batch": api_batch, "/api/reboot": api_reboot,
    "/api/history": api_history, "/api/restore": api_restore,
    "/api/update/check": api_update_check, "/api/update/do": api_update_do, "/api/router/auto": api_auto,
    "/api/frps/scan": api_frps_scan, "/api/router/bulk_add": api_bulk_add,
    "/api/settings/save": api_settings_save, "/api/settings/test_notify": api_test_notify,
}


LOGIN_FAILS = {}   # ip -> {"n": 次数, "first": 时间, "until": 锁定到}
FAIL_MAX, FAIL_WINDOW, LOCK_SECS = 5, 600, 1800


SESSION_COOKIE = "pwp_session"
SESSION_DAYS = 30


def _session_key():
    fn = os.path.join(BASE, "pw_panel_session.key")
    try:
        with open(fn, "rb") as f:
            k = f.read()
        if len(k) >= 32:
            return k
    except OSError:
        pass
    k = secrets.token_bytes(32)
    with open(fn, "wb") as f:
        f.write(k)
    try:
        os.chmod(fn, 0o600)
    except OSError:
        pass
    return k


SESSION_KEY = _session_key()


def _session_sig(exp):
    # 签名里带上当前账号密码：改密码后旧登录自动失效
    msg = f"{CFG.get('panel_user','')}|{CFG.get('panel_password','')}|{exp}".encode("utf-8")
    return hmac.new(SESSION_KEY, msg, hashlib.sha256).hexdigest()


def session_make():
    exp = int(time.time()) + SESSION_DAYS * 86400
    return f"{exp}.{_session_sig(exp)}"


def session_ok(tok):
    try:
        exp_s, sig = tok.split(".", 1)
        exp = int(exp_s)
    except (ValueError, AttributeError):
        return False
    return exp > time.time() and hmac.compare_digest(sig, _session_sig(exp))


def ip_allowed(ip):
    rules = [x.strip() for x in str(CFG.get("allow_ips") or "").replace("，", ",").split(",") if x.strip()]
    if not rules or ip in ("127.0.0.1", "::1"):
        return True
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for rule in rules:
        try:
            if addr in ipaddress.ip_network(rule, strict=False):
                return True
        except ValueError:
            continue
    return False


class Handler(BaseHTTPRequestHandler):
    server_version = "PWPanel"
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _deny(self, code, text):
        body = f"<!doctype html><meta charset=utf-8><body style='font:16px sans-serif;padding:40px;background:#F5F4EE;color:#1F1E1D'><h2>{text}</h2>".encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _cookie(self, name):
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == name:
                return v
        return ""

    def _locked(self, ip):
        f = LOGIN_FAILS.get(ip)
        now = time.time()
        if f and f.get("until", 0) > now:
            return int((f["until"] - now) / 60) + 1
        return 0

    def _fail(self, ip):
        """记一次密码错误；返回 True 表示已被锁定"""
        now = time.time()
        f = LOGIN_FAILS.get(ip)
        if not f or now - f.get("first", 0) > FAIL_WINDOW:
            f = {"n": 0, "first": now}
        f["n"] += 1
        if f["n"] >= FAIL_MAX:
            f["until"] = now + LOCK_SECS
            print(f"[安全] {ip} 密码连续错误 {FAIL_MAX} 次，已锁定 {LOCK_SECS // 60} 分钟")
            hist(None, "security", f"{ip} 面板密码连续错误 {FAIL_MAX} 次，已锁定 {LOCK_SECS // 60} 分钟", ok=False)
        LOGIN_FAILS[ip] = f
        return bool(f.get("until"))

    def _auth(self, path="/"):
        ip = self.client_address[0]
        if not ip_allowed(ip):
            self._deny(403, f"这个 IP（{ip}）不在面板的访问白名单里")
            return False
        mins = self._locked(ip)
        if mins:
            self._deny(403, f"密码错误次数太多，这个 IP 已被锁定，{mins} 分钟后再试")
            return False
        if session_ok(self._cookie(SESSION_COOKIE)):
            return True
        # 兼容旧的浏览器弹窗登录（Basic），已保存的书签/脚本照常能用
        exp = "Basic " + base64.b64encode(f"{CFG['panel_user']}:{CFG['panel_password']}".encode()).decode()
        got = self.headers.get("Authorization", "")
        if got and secrets.compare_digest(got.encode("utf-8", "replace"), exp.encode()):
            LOGIN_FAILS.pop(ip, None)
            return True
        if got and self._fail(ip):
            self._deny(403, "密码错误次数太多，这个 IP 已被锁定 30 分钟")
            return False
        if path.startswith("/api/"):
            self._send(401, {"ok": False, "error": "登录已过期，请刷新页面重新登录", "login": True})
        else:
            self._redirect("/login")
        return False

    def _redirect(self, to, cookie=None):
        self.send_response(303)
        self.send_header("Location", to)
        if cookie is not None:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def _login_page(self, msg=""):
        m = f"<div class=err>{msg}</div>" if msg else ""
        self._send(200, html=LOGIN_PAGE.replace("{{MSG}}", m))

    def _do_login(self):
        ip = self.client_address[0]
        if not ip_allowed(ip):
            return self._deny(403, f"这个 IP（{ip}）不在面板的访问白名单里")
        mins = self._locked(ip)
        if mins:
            return self._login_page(f"密码错误次数太多，这个 IP 已被锁定，{mins} 分钟后再试")
        n = min(int(self.headers.get("Content-Length") or 0), 4096)
        form = urllib.parse.parse_qs((self.rfile.read(n) if n else b"").decode("utf-8", "replace"))
        u = (form.get("user") or [""])[0]
        pw = (form.get("password") or [""])[0]
        ok_u = secrets.compare_digest(u.encode(), str(CFG.get("panel_user", "")).encode())
        ok_p = secrets.compare_digest(pw.encode(), str(CFG.get("panel_password", "")).encode())
        if ok_u and ok_p:
            LOGIN_FAILS.pop(ip, None)
            ck = f"{SESSION_COOKIE}={session_make()}; Path=/; Max-Age={SESSION_DAYS * 86400}; HttpOnly; SameSite=Lax"
            return self._redirect("/", ck)
        if self._fail(ip):
            return self._login_page("密码错误次数太多，这个 IP 已被锁定 30 分钟")
        return self._login_page("账号或密码不对")

    def _send(self, code, obj=None, html=None):
        if html is not None:
            body, ct = html.encode("utf-8"), "text/html; charset=utf-8"
        else:
            body, ct = json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8"
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urllib.parse.urlparse(self.path).path
        if p == "/login":
            if not ip_allowed(self.client_address[0]):
                return self._deny(403, f"这个 IP（{self.client_address[0]}）不在面板的访问白名单里")
            return self._login_page()
        if p == "/logout":
            return self._redirect("/login", f"{SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax")
        if not self._auth(p):
            return
        if p == "/":
            return self._send(200, html=PAGE)
        if p == "/api/state":
            return self._send(200, api_state())
        if p == "/api/settings":
            return self._send(200, {**api_settings_get(), "client_ip": self.client_address[0]})
        if p == "/api/backup":
            body = json.dumps(CFG, ensure_ascii=False, indent=2).encode("utf-8")
            fn = time.strftime("pw_panel_backup_%Y%m%d_%H%M.json")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Disposition", f'attachment; filename="{fn}"')
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return
        self._send(404, {"error": "not found"})

    def do_POST(self):
        p = urllib.parse.urlparse(self.path).path
        if p == "/login":
            return self._do_login()
        if not self._auth(p):
            return
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b"{}"
        if "application/json" not in (self.headers.get("Content-Type") or ""):
            return self._send(415, {"ok": False, "error": "bad content-type"})
        fn = POST_ROUTES.get(p)
        if not fn:
            return self._send(404, {"ok": False, "error": "not found"})
        try:
            b = json.loads(raw or b"{}")
            if isinstance(b, dict):
                b["_ip"] = self.client_address[0]
            res = fn(b) or {}
            self._send(200, {"ok": True, **res})
        except Err as e:
            self._send(200, {"ok": False, "error": str(e)})
        except NETERR as e:
            self._send(200, {"ok": False, "error": f"网络超时/连接失败：{e}"})
        except Exception as e:
            traceback.print_exc()
            self._send(200, {"ok": False, "error": f"{type(e).__name__}: {e}"})


# ---------------------------------------------------------------- 页面
LOGIN_PAGE = r"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>登录 · PassWall 节点面板</title>
<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#F5F4EE;color:#1F1E1D;font:15px -apple-system,"PingFang SC","Microsoft YaHei",sans-serif}
form{background:#fff;padding:32px 28px;border-radius:14px;box-shadow:0 2px 16px rgba(0,0,0,.07);width:300px;max-width:88vw}
h1{font-size:20px;margin:0 0 20px}label{display:block;font-size:13px;color:#6b6a66;margin:12px 0 6px}
input{width:100%;box-sizing:border-box;padding:10px 12px;border:1px solid #ddd9cf;border-radius:8px;font-size:15px}
button{width:100%;margin-top:20px;padding:11px;border:0;border-radius:8px;background:#D97757;color:#fff;font-size:15px;cursor:pointer}
.err{background:#fdecea;color:#b3261e;padding:8px 10px;border-radius:8px;font-size:13px;margin-bottom:8px}</style></head>
<body><form method="post" action="/login"><h1>PassWall 节点面板</h1>{{MSG}}
<label>账号</label><input name="user" autocomplete="username" autofocus required>
<label>密码</label><input name="password" type="password" autocomplete="current-password" required>
<button type="submit">登录</button></form></body></html>"""


PAGE = r"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>PassWall 节点面板</title>
<style>
:root{
 --bg:#F5F4EE;--card:#FFFFFF;--soft:#FAF9F5;--line:#E8E6DC;--line2:#DEDBCF;
 --text:#1F1E1D;--muted:#7A786F;--faint:#A8A69C;
 --pri:#D97757;--pri-d:#C2603F;--pri-t:#FBEEE8;--pri-t2:#F6DED3;
 --ok:#3B8A5A;--ok-t:#E8F3EC;--warn:#B7791F;--warn-t:#FBF1DE;--bad:#B9433A;--bad-t:#F9E7E4;--off:#9A988E;--off-t:#EFEEE8;
 --serif:"Iowan Old Style","Palatino Linotype",Georgia,"Songti SC","STSong",serif;
 --r:12px;--sh:0 1px 2px rgba(31,30,29,.04),0 2px 8px rgba(31,30,29,.04)}
*{box-sizing:border-box}
body{margin:0;font:14px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;background:var(--bg);color:var(--text);-webkit-font-smoothing:antialiased}
::selection{background:var(--pri-t2)}
/* 顶栏 */
header{position:sticky;top:0;z-index:5;background:rgba(245,244,238,.92);backdrop-filter:saturate(1.4) blur(10px);border-bottom:1px solid var(--line);padding:14px 28px;display:flex;flex-wrap:wrap;gap:14px;align-items:center}
.brand{display:flex;align-items:center;gap:10px;margin-right:10px}
.logo{width:30px;height:30px;border-radius:9px;background:var(--pri);color:#fff;display:grid;place-items:center;font-size:17px;box-shadow:0 2px 6px rgba(217,119,87,.35)}
h1{font-family:var(--serif);font-size:21px;font-weight:600;letter-spacing:.2px;margin:0}
h1 small{font-family:inherit;font-size:13px;color:var(--muted);font-weight:400;margin-left:6px}
.sum{display:flex;gap:6px;flex-wrap:wrap}
.chip{display:inline-flex;align-items:center;gap:6px;padding:4px 11px;border-radius:99px;background:var(--card);border:1px solid var(--line);font-size:13px;cursor:pointer;color:var(--text);transition:.15s;user-select:none}
.chip:hover{border-color:var(--line2);background:var(--soft)}
.chip.on{background:var(--pri-t);border-color:var(--pri);color:var(--pri-d);font-weight:600}
.chip b{font-weight:600}
.actions{margin-left:auto;display:flex;gap:8px;flex-wrap:wrap;align-items:center}
/* 表单控件 */
input,select,textarea{font:inherit;padding:7px 11px;border:1px solid var(--line2);border-radius:9px;background:#fff;color:var(--text);outline:none;transition:border-color .15s,box-shadow .15s}
input:focus,select:focus,textarea:focus{border-color:var(--pri);box-shadow:0 0 0 3px var(--pri-t)}
input[type=checkbox]{accent-color:var(--pri);width:15px;height:15px;padding:0}
#q{width:220px;background:#fff url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='14' height='14' fill='none' stroke='%239A988E' stroke-width='2'%3E%3Ccircle cx='6' cy='6' r='4.5'/%3E%3Cpath d='M9.5 9.5L13 13'/%3E%3C/svg%3E") no-repeat 11px center;padding-left:32px}
button{font:inherit;padding:7px 14px;border:1px solid var(--line2);border-radius:9px;background:#fff;color:var(--text);cursor:pointer;white-space:nowrap;transition:.15s}
button:hover{background:var(--soft);border-color:#CFCBBE}
button:active{transform:translateY(.5px)}
button.pri{background:var(--pri);border-color:var(--pri);color:#fff;box-shadow:0 1px 2px rgba(194,96,63,.25)}
button.pri:hover{background:var(--pri-d);border-color:var(--pri-d)}
button.danger{color:var(--bad);border-color:#EBC9C4}button.danger:hover{background:var(--bad-t)}
button:disabled{opacity:.55;cursor:wait}
button.sm{padding:4px 10px;font-size:13px;border-radius:8px}
a{color:var(--pri-d)}
/* 主体 */
main{padding:20px 28px 40px;max-width:1680px;margin:0 auto}
#meta{display:flex;align-items:center;gap:6px}
#meta:before{content:"";width:6px;height:6px;border-radius:50%;background:var(--ok)}
table{width:100%;border-collapse:separate;border-spacing:0;background:var(--card);border:1px solid var(--line);border-radius:var(--r);overflow:hidden;box-shadow:var(--sh)}
th,td{padding:11px 12px;border-bottom:1px solid var(--line);text-align:left;vertical-align:middle}
th{font-weight:600;font-size:12px;color:var(--muted);background:var(--soft);letter-spacing:.3px}
tbody tr{transition:background .12s}tbody tr:hover{background:#FCFBF8}
tr:last-child td{border-bottom:0}th,td:first-child,.nw{white-space:nowrap}
.muted{color:var(--muted)}.small{font-size:12px}
.ok{color:var(--ok)}.bad{color:var(--bad)}.warn{color:var(--warn)}.off{color:var(--off)}
.dot{display:inline-block;width:7px;height:7px;border-radius:50%}
.bg-ok{background:var(--ok)}.bg-bad{background:var(--bad)}.bg-warn{background:var(--warn)}.bg-off{background:var(--faint)}
.pill{display:inline-flex;align-items:center;gap:6px;white-space:nowrap;padding:3px 10px 3px 8px;border-radius:99px;font-size:12.5px;font-weight:600}
.pill i{width:6px;height:6px;border-radius:50%;background:currentColor}
.p-ok{background:var(--ok-t);color:var(--ok)}.p-bad{background:var(--bad-t);color:var(--bad)}.p-warn{background:var(--warn-t);color:var(--warn)}.p-off{background:var(--off-t);color:var(--off)}
.ops{display:flex;gap:5px;flex-wrap:wrap}
.tag{font-size:11.5px;padding:1px 7px;border-radius:6px;background:var(--pri-t);color:var(--pri-d);font-weight:600;vertical-align:1px}
td b{font-weight:600}
/* 弹窗 */
.modal{position:fixed;inset:0;background:rgba(31,30,29,.38);backdrop-filter:blur(2px);display:flex;align-items:flex-start;justify-content:center;padding:44px 14px;z-index:10;overflow:auto;animation:fade .15s}
.modal[hidden]{display:none}
.box{background:var(--card);border-radius:16px;width:min(900px,100%);box-shadow:0 20px 60px rgba(31,30,29,.22);animation:pop .18s ease-out}
@keyframes fade{from{opacity:0}}@keyframes pop{from{opacity:0;transform:translateY(8px) scale(.99)}}
.mh{display:flex;align-items:center;padding:16px 22px;border-bottom:1px solid var(--line)}
.mh b{font-family:var(--serif);font-size:18px;font-weight:600}
.mh button{margin-left:auto;border:0;font-size:22px;padding:0 8px;color:var(--muted);background:none;line-height:1}
.mh button:hover{color:var(--text)}
.mb{padding:18px 22px 22px}
.mb table{box-shadow:none}
.form{display:grid;grid-template-columns:170px 1fr;gap:10px 14px;align-items:center}.form .full{grid-column:1/-1}
.sec{font-family:var(--serif);font-weight:600;font-size:15px;margin-top:10px;grid-column:1/-1;border-top:1px solid var(--line);padding-top:14px;color:var(--pri-d)}
.log{background:#262624;color:#E8E6DC;border-radius:10px;padding:14px;font:13px/1.7 ui-monospace,Menlo,Consolas,monospace;white-space:pre-wrap;max-height:420px;overflow:auto}
#toast{position:fixed;bottom:24px;left:50%;transform:translate(-50%,8px);background:#262624;color:#FAF9F5;padding:11px 18px;border-radius:11px;opacity:0;transition:.22s;pointer-events:none;z-index:20;max-width:90vw;box-shadow:0 8px 24px rgba(0,0,0,.18)}
#toast.show{opacity:1;transform:translate(-50%,0)}
.cur{background:#FBF5F1 !important}
.mwbar{display:flex;align-items:center;gap:10px;background:var(--pri-t);border:1px solid var(--pri-t2);border-radius:10px;padding:9px 12px;margin-bottom:12px;color:var(--pri-d)}.mwbar button{margin-left:auto}
.step{border:1px solid var(--line);border-radius:12px;padding:12px 16px 14px;margin-top:12px;background:var(--soft)}
.sth{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:10px}.sth b{font-family:var(--serif);font-size:16px}
.stn{width:24px;height:24px;border-radius:50%;background:var(--pri);color:#fff;display:grid;place-items:center;font-weight:700;font-size:13px}
.bandin{display:flex;gap:16px;flex-wrap:wrap;align-items:center}.bnd{display:flex;gap:8px;align-items:center}
details.auto{border:1px dashed var(--line2);border-radius:10px;padding:8px 12px;background:#fff}details.auto summary{cursor:pointer;color:var(--pri-d);font-weight:600}
.chk{background:#fff;border-color:var(--pri-t2)}
.iss{display:flex;gap:10px;align-items:flex-start;padding:10px 12px;border-radius:10px;margin:6px 0;cursor:pointer}
.iss.bad{background:var(--bad-t)}.iss.warn{background:var(--warn-t)}.iss input{margin-top:3px}
.okbox{background:var(--ok-t);color:var(--ok);border-radius:10px;padding:10px 12px;margin:6px 0}
.mwwarn{background:var(--bad-t);color:var(--bad);border-radius:10px;padding:9px 12px;margin:6px 0 4px}
.mwbad{background:#FCF1EF !important}.mwtbl{max-height:46vh;overflow:auto;border-radius:12px}
.mwnodes{max-height:160px;overflow:auto;border:1px solid var(--line2);border-radius:9px;padding:6px 10px;background:#fff}
.mwn{display:flex;gap:6px;align-items:center;padding:3px 0;font-size:13px}.cur td:first-child{box-shadow:inset 3px 0 0 var(--pri)}
.empty{padding:56px;text-align:center;color:var(--muted);background:var(--card);border:1px dashed var(--line2);border-radius:var(--r);font-size:15px}
.cl{font-size:11px;padding:0 4px;border-radius:4px;background:#E8F3EC;color:#3B8A5A}.cl0{background:#F2F2F2;color:var(--muted)}
.mwl{cursor:pointer;margin-top:2px}
.rkbox{border:1px solid var(--line);border-radius:12px;padding:10px 12px;margin-bottom:10px;background:var(--card)}.rkh{margin-bottom:6px}
.rkbox .iss{display:flex;gap:8px;align-items:flex-start;margin:6px 0;cursor:pointer}.m-only{display:none}#toTop{display:none}
.wmore{display:inline-block;margin-top:3px;font-size:12px;color:var(--pri);cursor:pointer;white-space:nowrap}.wmore:hover{text-decoration:underline}
.wgrid{display:grid;grid-template-columns:repeat(2,minmax(0,max-content));gap:0 14px}.mwl:hover{text-decoration:underline}
.cc{display:inline-block;min-width:22px;padding:0 4px;border-radius:4px;background:#E8F3EC;color:#3B8A5A;font-size:11px;font-weight:700;text-align:center;line-height:17px}.cc-bad{background:#FBE9E7;color:var(--bad)}.cc-off{background:#EEE;color:var(--muted)}.cc-warn{background:#FFF3E0;color:var(--warn)}
.mono{font-family:ui-monospace,Consolas,monospace;font-size:13px}.xisp{max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.wf{max-width:210px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;line-height:1.5}.wf.off{text-decoration:line-through}
.pwset{border:1px solid var(--line);border-radius:12px;padding:4px 14px;background:var(--soft)}
.pwrow{display:flex;gap:8px;align-items:center;flex-wrap:wrap;padding:10px 0;border-bottom:1px solid var(--line)}.pwrow:last-child{border-bottom:0}
.pwrow>b{min-width:74px;font-weight:600}.pwrow select{max-width:270px}
.pill.xs{font-size:11px;padding:1px 8px;font-weight:600;vertical-align:1px}
th.ck,td.ck{width:34px;padding-right:0}
tr.sel{background:#FBF5F1 !important}
#batch{position:fixed;left:50%;bottom:18px;transform:translateX(-50%);z-index:8;width:min(1100px,calc(100% - 24px));animation:pop .18s}
#batch[hidden]{display:none}
#batch .bin{display:flex;gap:6px;flex-wrap:wrap;align-items:center;background:#262624;color:#FAF9F5;border-radius:14px;padding:10px 12px;box-shadow:0 10px 30px rgba(0,0,0,.25)}
#batch .bin b{margin-right:6px;color:#F3C3B0}
#batch button{background:#3A3936;border-color:#4A4945;color:#FAF9F5}#batch button:hover{background:#4A4945}
#batch button.danger{color:#F2A49B;border-color:#6B3F3A}
main{padding-bottom:110px}
.tl{display:flex;flex-direction:column;gap:2px;max-height:65vh;overflow:auto}
.tli{display:flex;gap:12px;padding:10px 4px;border-bottom:1px solid var(--line)}.tli:last-child{border-bottom:0}
.tld{flex:none;width:9px;height:9px;border-radius:50%;margin-top:6px}
@media(max-width:760px){
 .hide-m{display:none}
 header{padding:10px 12px;gap:8px}.brand{width:100%}.actions{margin-left:0;width:100%;gap:6px}.actions button{flex:1;padding:9px 6px}#q{width:100%!important;flex:1 1 100%;order:-1}
 .actions #btnAll{flex:2}.m-hide{display:none}.m-only{display:block;flex:0 0 46px!important;font-size:18px;line-height:1}body.more .m-hide{display:block;flex:1 1 40%}
 #toTop{position:fixed;right:14px;bottom:22px;width:44px;height:44px;border-radius:50%;background:var(--card);border:1px solid var(--line);box-shadow:var(--sh);font-size:18px;z-index:6;padding:0}
 body.scrolled #toTop{display:block}body.hasbatch #toTop{bottom:96px}
 .wfl .wf{font-size:13.5px}.wgrid{grid-template-columns:repeat(2,minmax(0,1fr));gap:0 10px}.wgrid .wf{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
 table.main td[data-l="WiFi"]{align-items:flex-start}table.main td[data-l="WiFi"]>.wfl+.wmore{margin-left:0}
 table.main td[data-l="WiFi"]{flex-wrap:wrap}table.main td[data-l="WiFi"] .wmore{flex-basis:100%;padding-left:54px;margin-top:2px}
 h1{font-size:19px}.sum{width:100%;overflow-x:auto;flex-wrap:nowrap;padding-bottom:2px}.chip{flex:none}
 main{padding:12px 10px 120px}.form{grid-template-columns:1fr}
 table.main,table.main tbody{display:block;border:0;background:none;box-shadow:none}
 table.main thead{display:none}
 table.main tr{display:grid;grid-template-columns:auto 1fr;gap:4px 10px;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:12px 14px;margin-bottom:10px;box-shadow:var(--sh)}
 table.main td{display:block;border:0;padding:0}
 table.main td.ck{grid-row:1;grid-column:1;align-self:start;padding-top:3px}
 table.main td.c-st{grid-row:1;grid-column:2;justify-self:end}
 table.main td.c-name{grid-column:1/-1;font-size:15px}
 table.main td[data-l]{grid-column:1/-1;display:flex;gap:10px;font-size:13.5px}
 table.main td[data-l]:before{content:attr(data-l);color:var(--muted);min-width:44px;flex:none}
 table.main td.hide-m{display:none}
 table.main td.c-ops{grid-column:1/-1;margin-top:8px;padding-top:10px;border-top:1px solid var(--line)}
 .ops{display:grid;grid-template-columns:repeat(4,1fr);gap:6px}.ops a{display:block}.ops button.sm{width:100%;padding:8px 4px;font-size:13.5px}
 .wf{max-width:none}.wfl{min-width:0}
 .box{border-radius:16px}.modal{padding:10px 6px}.mb{padding:14px}
 .pwrow select{max-width:100%;flex:1 1 100%}
 #batch{bottom:8px}#batch .bin{gap:5px}#batch button.sm{flex:1 1 auto;padding:7px 8px}
}
</style></head><body>
<header><div class="brand"><div class="logo">✳</div><h1>PassWall 节点面板</h1></div><div class="sum" id="sum"></div>
<div class="actions"><input id="q" placeholder="搜索名称 / WiFi / 备注 / 端口" oninput="render()" style="width:180px">
<button class="pri" id="btnAll" onclick="checkAll()">全部检测</button><button class="m-hide" onclick="openImport()">从 frps 导入</button>
<button class="m-hide" onclick="editRouter()">添加盒子</button><button onclick="openRisk()">风险扫描</button><button onclick="openHist()">记录</button><button onclick="openSettings()">设置</button><button class="m-hide" onclick="location.href='/logout'">退出</button><button class="m-only" onclick="document.body.classList.toggle('more')" title="更多">⋯</button></div></header>
<button id="toTop" onclick="scrollTo({top:0,behavior:'smooth'})" title="回到顶部">↑</button>
<main><div class="muted small" id="meta" style="margin-bottom:8px"></div><div id="list"></div></main>
<div id="modal" class="modal" hidden onclick="if(event.target===this)closeM()"><div class="box"><div class="mh"><b id="mt"></b><button onclick="closeM()">×</button></div><div class="mb" id="mb"></div></div></div>
<div id="ask" class="modal" hidden style="z-index:15;align-items:center"><div class="box" style="width:min(460px,100%)"><div class="mb">
<div id="askT" style="white-space:pre-wrap;line-height:1.7"></div><div style="display:flex;gap:8px;justify-content:flex-end;margin-top:16px">
<button id="askN">取消</button><button class="pri" id="askY">确定</button></div></div></div></div><div id="batch" hidden><div class="bin"><b id="bcount"></b>
<button class="sm" onclick="batchRun('check')">检测</button>
<button class="sm" onclick="batchAdd()">添加节点</button>
<button class="sm" onclick="batchMode()">代理模式</button>
<button class="sm" onclick="batchRun('enable',{on:true},'打开 PassWall？')">打开PassWall</button>
<button class="sm" onclick="batchRun('enable',{on:false},'关闭 PassWall？关闭后客户将无法访问外网。')">关闭PassWall</button>
<button class="sm" onclick="batchRun('auto',{on:true},'开启自动切换节点？')">开自动切换</button>
<button class="sm" onclick="batchRun('auto',{on:false},'关闭自动切换节点？')">关自动切换</button>
<button class="sm" onclick="batchRun('restart',null,'重启 PassWall？客户会断网一会儿（节点多的盒子约几分钟）。')">重启PassWall</button>
<button class="sm danger" onclick="batchRun('reboot',null,'重启整台盒子？客户会断网 1~3 分钟。')">重启盒子</button>
<button class="sm" style="margin-left:auto" onclick="SEL.clear();render()">取消选择</button></div></div>
<div id="toast"></div>
<script>
const $=id=>document.getElementById(id);
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const LV={ok:["正常","ok"],node_bad:["节点异常","bad"],error:["出错","bad"],dns_bad:["DNS坏了","bad"],no_wan:["盒子没网","warn"],disabled:["PassWall未开","warn"],offline:["离线","off"],none:["未检测","off"]};
const ORD={node_bad:0,dns_bad:0.5,error:1,no_wan:2,disabled:3,offline:4,none:5,ok:6};
let S={routers:[]},FILTER=null,NODES=null;
async function api(p,b){const o=b===undefined?{}:{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(b)};
 const r=await fetch(p,o);if(r.status===401){location.href="/login";throw new Error("登录已过期")}const j=await r.json();if(b!==undefined&&!j.ok)throw new Error(j.error||"失败");return j}
function ask(t){return new Promise(res=>{$("askT").textContent=t;$("ask").hidden=false;const done=v=>{$("ask").hidden=true;res(v)};
 $("askY").onclick=()=>done(true);$("askN").onclick=()=>done(false);$("askY").focus()})}
function eta(sec){return sec>=90?`约 ${Math.round(sec/60)} 分钟`:`约 ${Math.max(20,sec)} 秒`}
function rsToast(r,pre){toast(`${pre}。PassWall 正在重启（${eta(r.eta||60)}），完成后会自动检测，列表里能看到进度`,7000)}
function toast(t,ms=3000){const e=$("toast");e.textContent=t;e.classList.add("show");clearTimeout(e._t);e._t=setTimeout(()=>e.classList.remove("show"),ms)}
function openM(t,h){$("mt").textContent=t;$("mb").innerHTML=h;$("modal").hidden=false}
function closeM(){$("modal").hidden=true;NODES=null;WIFI=null;MW=null}
function ago(ts){if(!ts)return"—";const s=Math.round(Date.now()/1000-ts);return s<60?s+"秒前":s<3600?Math.round(s/60)+"分钟前":Math.round(s/3600)+"小时前"}
function net(t){if(!t)return'<span class="off">—</span>';if(t.ok===null)return'<span class="off">未知</span>';return t.ok?`<span class="ok">${t.ms??"通"}${t.ms!=null?"ms":""}</span>`:'<span class="bad">不通</span>'}
const WEXP=new Set();
function wifiCell(w,cl,rid){if(w==null)return'<span class="off">—</span>';if(!w.length)return'<span class="off small">无 WiFi</span>';
 const g={};w.forEach(x=>{const k=x.ssid+"\u0000"+(x.disabled?1:0);(g[k]=g[k]||{ssid:x.ssid,dis:x.disabled,b:[]}).b.push(x.band)});
 let list=Object.values(g).sort((a,b)=>a.dis-b.dis);const total=list.length,many=total>4,open=WEXP.has(rid);
 const on=cl?list.reduce((a,x)=>a+(cl[x.ssid]||0),0):null;
 const tog=many&&rid?`<a class="wmore" onclick="event.stopPropagation();WEXP.${open?"delete":"add"}('${rid}');render()">${open?"收起 ▴":`展开全部 ${total} 个${on!=null?` · 共在线 ${on} 台`:""} ▾`}</a>`:"";
 if(many&&!open)list=list.slice(0,3);
 return `<div class="wfl ${many&&open?"wgrid":""}">`+list.map(x=>{const b=[...new Set(x.b.filter(Boolean))].join("/");
  const n=cl?cl[x.ssid]:undefined;
  return `<div class="wf ${x.dis?"off":""}" title="${esc(x.ssid)}${n!=null?` · 在线 ${n} 台`:""}">${esc(x.ssid)}${b?` <span class="muted small">${b}</span>`:""}${x.dis?' <span class="small">已关</span>':n!=null?` <span class="cl ${n?"":"cl0"}">${n}台</span>`:""}</div>`}).join("")+"</div>"+tog}
function riskBadge(r){const k=r.risk;if(!k||!k.risks||!k.risks.length)return"";const bad=k.risks.some(x=>x.level==="bad");
 return ` <span class="pill ${bad?"p-bad":"p-warn"} xs" style="cursor:pointer" onclick="event.stopPropagation();openRisk('${r.id}')" title="${esc(k.risks.map(x=>x.title).join("\n"))}">⚠ 隐患 ${k.risks.length}</span>`}
let RISKF=null;
async function openRisk(only){RISKF=only||null;renderRisk()}
function riskRows(){return S.routers.filter(r=>(!RISKF||r.id===RISKF)&&r.risk&&(r.risk.error||(r.risk.risks||[]).length))}
function renderRisk(msg){const rows=riskRows();const n=S.routers.filter(r=>r.risk).length;
 const last=Math.max(0,...S.routers.map(r=>r.risk?r.risk.time:0));
 let h=`<p class="muted small">检查这几天出过事的配置隐患：每个 WiFi 一个节点程序（吃内存卡死）、5G 160MHz（苹果手机连不上）、没有每天自动重启、没有开机防火墙修复、WiFi 太多。
 每天北京时间 ${S.nightly&&S.nightly.hour>=0?S.nightly.hour+" 点":"（已关闭）"}早间巡检会自动扫一遍。</p>
 <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:8px 0 12px"><button class="pri" id="rkScan" onclick="riskScan()">${RISKF?"重新扫描这台":"扫描全部盒子"}</button>
 ${RISKF?`<button onclick="openRisk()">看全部盒子</button>`:""}<span class="muted small">${last?`上次扫描 ${ago(last)} · 已扫 ${n} 台`:"还没扫描过"}</span>${msg?`<span class="small">${msg}</span>`:""}</div>`;
 if(!rows.length){h+=last?`<div class="okbox">✅ ${RISKF?"这台":"扫描过的盒子"}没有发现隐患</div>`:"";}
 else{h+=(RISKF?"":`<div style="text-align:right;margin-bottom:8px"><button onclick="riskFixAll(this)">修复全部勾选（不重启 PassWall 的项）</button></div>`)+rows.map(r=>{const k=r.risk;
  return `<div class="rkbox"><div class="rkh"><b>${esc(r.name)}</b> <span class="muted small">${r.port} · ${ago(k.time)}扫描${k.mem&&k.mem.avail!=null?` · 内存剩 ${k.mem.avail}MB`:""}</span>
   ${(k.radios||[]).length?`<span class="muted small"> · ${k.radios.filter(x=>!x.disabled).map(x=>`${esc(x.band)} 信道${esc(x.channel)} ${esc(x.htmode)} ${x.count}个`).join("，")}</span>`:""}</div>
   ${k.error?`<div class="bad small">扫描失败：${esc(k.error)}</div>`:k.risks.map(i=>`<label class="iss ${i.level==="bad"?"bad":"warn"}">${i.fix===false?'<span style="width:18px"></span>':`<input type="checkbox" class="rkc" data-id="${r.id}" value="${i.id}" ${i.heavy?"":"checked"}>`}
    <div><b>${esc(i.title)}</b>${i.heavy?' <span class="pill p-warn xs">要重启 PassWall</span>':""}<div class="small">${esc(i.desc)}</div></div></label>`).join("")}
   ${k.risks&&k.risks.some(i=>i.fix!==false)?`<div style="text-align:right;margin-top:6px"><button class="sm pri" onclick="riskFix('${r.id}',this)">修复这台勾选的</button></div>`:""}</div>`}).join("")}
 openM(RISKF?R(RISKF).name+" · 风险扫描":"风险扫描 · 一键标准化",h)}
async function riskScan(){const b=$("rkScan");b.disabled=true;b.textContent="扫描中…（全部盒子约 1 分钟）";
 try{await api("/api/risk/scan",RISKF?{ids:[RISKF]}:{});await load();renderRisk()}catch(e){toast(e.message,6000);b.disabled=false;b.textContent="重新扫描"}}
const RKT={singbox:"分流总节点改成 Sing-Box（要重启 PassWall，所有 WiFi 断几分钟）",he160:"5G 频宽改成 80MHz（5G WiFi 断约 10 秒）",reboot:"加每天自动重启",fw:"加开机防火墙自动修复（不断网）"};
async function riskFix(id,btn){const fixes=[...document.querySelectorAll(`.rkc[data-id="${id}"]:checked`)].map(c=>c.value);if(!fixes.length)return toast("先勾选要修复的项目");
 if(!await ask(`在「${R(id).name}」上修复：\n· `+fixes.map(f=>RKT[f]).join("\n· ")))return;
 btn.disabled=true;btn.textContent="修复中…";
 try{const r=await api("/api/risk/fix",{id,fixes});
  if(r.restarting){rsToast(r,"已修复："+r.done.join("、"));closeM();load()}else{toast("已修复："+r.done.join("、"),6000);await load();renderRisk()}}
 catch(e){toast(e.message,8000);btn.disabled=false;btn.textContent="修复这台勾选的"}}
async function riskFixAll(btn){const m={};document.querySelectorAll(".rkc:checked").forEach(c=>{if(c.value!=="singbox")(m[c.dataset.id]=m[c.dataset.id]||[]).push(c.value)});
 const ids=Object.keys(m);if(!ids.length)return toast("没有可以批量修的项目（改 Sing-Box 要重启 PassWall，请逐台修）");
 if(!await ask(`批量修复 ${ids.length} 台盒子（不包括「改 Sing-Box」，那个要逐台挑时间修）：\n`+ids.map(id=>`· ${R(id).name}：${m[id].map(f=>RKT[f].replace(/（.*）/,"")).join("、")}`).join("\n")))return;
 btn.disabled=true;let ok=0,fail=[];
 for(const id of ids){btn.textContent=`修复中 ${ok+fail.length+1}/${ids.length}…`;try{await api("/api/risk/fix",{id,fixes:m[id]});ok++}catch(e){fail.push(R(id).name+"："+e.message)}}
 await load();renderRisk(`<span class="ok">已修 ${ok} 台</span>${fail.length?` <span class="bad">失败 ${fail.length} 台</span>`:""}`);if(fail.length)toast(fail.join("\n"),10000)}
function memBadge(s){const m=s.mem;if(!m||m.avail==null||m.avail>=120)return"";return ` <span class="pill ${m.avail<60?"p-bad":"p-warn"} xs" title="可用内存 ${m.avail} MB / 共 ${m.total} MB。内存满了 WiFi 会连上没网、后台打不开">🧠 内存剩 ${m.avail}MB</span>`}
function upBadge(s){const u=s.uptime;if(u==null||u>=1800)return"";return ` <span class="pill p-warn xs" title="盒子开机 ${Math.round(u/60)} 分钟">🔄 ${u<60?"刚重启":Math.round(u/60)+" 分钟前重启"}</span>`}
function mwLine(r){const s=r.status||{},m=r.mwsum,l=s.mw;if(!m&&!l)return"";
 if(r.postboot)return `<div class="small warn mwl" onclick="openMW('${r.id}')">⟳ 刚重启，正在自动体检多 WiFi…</div>`;
 const fx=s.fw_fixed&&s.fw_fixed.length?` <span class="ok">· 已自动修复防火墙（${s.fw_fixed.length} 个 WiFi）</span>`:"";
 if(m&&!m.partial){const un=m.unassigned.length,bd=m.bad.length;
  return `<div class="small mwl" onclick="openMW('${r.id}')" title="点开查看多 WiFi 详情${bd?"\n不通："+esc(m.bad.join("、")):""}${un?"\n未分配："+esc(m.unassigned.join("、")):""}">📶 ${m.total} 个 WiFi：<span class="ok">${m.ok} 正常</span>${bd?` · <b class="bad">${bd} 不通</b>`:""}${un?` · <span class="warn">${un} 未分配</span>`:""} <span class="muted">（体检 ${ago(m.time)}）</span>${fx}</div>`}
 const un=l.unassigned.length;
 return `<div class="small mwl" onclick="openMW('${r.id}')" title="点开体检">📶 ${l.total} 个 WiFi${un?` · <span class="warn">${un} 未分配节点</span>`:""} <span class="muted">· 未体检</span>${fx}</div>`}
function dnsLine(e,shunt){const d=e.dns;if(!d)return"";
 const leak=d.cc==="CN"&&e.cc!=="CN",diff=d.cc!==e.cc;
 const t=`DNS 服务器 ${d.ip}（${d.country}${d.isp?" · "+d.isp:""}）`+(leak?(shunt?"\n分流盒子本身的 DNS 是国内的，各 WiFi 的 DNS 请在「WiFi」里体检":"\nDNS 泄露：出口是国外，DNS 却是国内的，检测网站能看出来"):diff?"\nDNS 和出口 IP 不在同一个国家，检测网站（如 whoer）会扣分":"");
 return `<div class="small nw" title="${esc(t)}"><span class="muted">DNS</span> <span class="cc ${leak?(shunt?"cc-off":"cc-bad"):diff?"cc-warn":""}">${esc(d.cc||"?")}</span> <span class="${leak&&!shunt?"bad":diff?"warn":"muted"}">${esc(d.country)}${leak&&!shunt?" · 泄露":diff?" · 不一致":""}</span></div>`}
function exitCell(s){const e=s.exit;if(!e)return'<span class="off">—</span>';
 const cn=e.cc==="CN",shunt=/分流/.test(s.node_name||"");
 const tip=[e.country,e.region,e.city].filter(Boolean).join(" ")+(e.isp?" · "+e.isp:"")+(cn?(shunt?"\n分流盒子：盒子本身走直连，各 WiFi 的出口请在「WiFi」里体检":"\n出口是中国 IP：没走代理，客户用不了外网应用"):"");
 return `<div class="xip" title="${esc(tip)}"><div class="nw"><span class="cc ${cn?(shunt?"cc-off":"cc-bad"):""}">${esc(e.cc||"?")}</span> <b class="mono">${esc(e.ip)}</b></div><div class="muted small xisp">${esc(e.country)}${e.isp?" · "+esc(e.isp):""}</div>${dnsLine(e,shunt)}${s.exit_changed?`<div class="small warn" title="${esc(s.exit_changed.text)}">⚠ ${ago(s.exit_changed.time)}变过：原 ${esc(s.exit_changed.from)}</div>`:""}</div>`}
function lvl(r){const l=r.status&&r.status.level;return LV[l]?l:"none"}
async function load(){try{S=await api("/api/state");render()}catch(e){}}
function expInfo(r){const s=r.status||{};const d=r.expire||(s.expire_auto&&s.expire_auto.date);if(!d)return null;
 const left=Math.round((new Date(d+"T00:00:00")-new Date(new Date().toDateString()))/86400000);
 return {d,left,auto:!r.expire,src:s.expire_auto&&s.expire_auto.src}}
function expBadge(r){const e=expInfo(r);if(!e)return"";const c=e.left<0?"p-bad":e.left<=7?"p-warn":"p-off";
 const t=e.left<0?`已过期 ${-e.left} 天`:e.left===0?"今天到期":`剩 ${e.left} 天`;
 return ` <span class="pill ${c} xs" title="到期日 ${e.d}${e.auto?"（从「"+esc(e.src||"")+"」自动识别）":""}">${e.left<=7?"⏰ ":""}${e.d.slice(2).replace(/-/g,".")} · ${t}</span>`}
const SEL=new Set();
addEventListener("scroll",()=>document.body.classList.toggle("scrolled",scrollY>600),{passive:true});
function render(){
 const q=$("q").value.trim().toLowerCase();const cnt={};S.routers.forEach(r=>{const l=lvl(r);cnt[l]=(cnt[l]||0)+1});
 const nexp=S.routers.filter(r=>{const e=expInfo(r);return e&&e.left<=7}).length;
 $("sum").innerHTML=`<span class="chip ${FILTER===null?"on":""}" onclick="FILTER=null;render()">全部 <b>${S.routers.length}</b></span>`+
  Object.keys(ORD).filter(k=>cnt[k]).map(k=>`<span class="chip ${FILTER===k?"on":""}" onclick="FILTER='${k}';render()"><span class="dot bg-${LV[k][1]}"></span>${LV[k][0]} <b>${cnt[k]}</b></span>`).join("")+
  (nexp?`<span class="chip ${FILTER==="exp"?"on":""}" onclick="FILTER='exp';render()">⏰ 即将到期 <b>${nexp}</b></span>`:"");
 const fresh=S.checking&&S.check_started?S.routers.filter(r=>r.status&&r.status.time>=S.check_started).length:0;
 $("meta").textContent=(S.checking?`正在全部检测…（已完成 ${fresh}/${S.routers.length}）`:"")+"上次全部检测："+ago(S.last_full)+(S.interval>0?`，每 ${S.interval} 分钟自动检测`:"，自动检测已关闭");
 $("btnAll").disabled=!!S.checking;$("btnAll").textContent=S.checking?"检测中…":"全部检测";
 let rs=S.routers.filter(r=>(!q||[r.name,r.note,r.port,r.frp_name,...((r.status&&r.status.wifi)||[]).map(w=>w.ssid)].join(" ").toLowerCase().includes(q))
   &&(FILTER===null||(FILTER==="exp"?((expInfo(r)||{left:99}).left<=7):lvl(r)===FILTER)));
 if(FILTER==="exp")rs.sort((a,b)=>expInfo(a).left-expInfo(b).left);
 else rs.sort((a,b)=>(ORD[lvl(a)]-ORD[lvl(b)])||String(a.name).localeCompare(String(b.name),"zh"));
 VISIBLE=rs.map(r=>r.id);
 [...SEL].forEach(id=>{if(!S.routers.some(r=>r.id===id))SEL.delete(id)});
 if(!S.routers.length){$("list").innerHTML='<div class="empty">还没有盒子。先点「设置」填 frps 面板账号和后台默认密码，再点「从 frps 导入」。</div>';renderBatch();return}
 const allOn=rs.length&&rs.every(r=>SEL.has(r.id));
 $("list").innerHTML=`<table class="main"><thead><tr><th class="ck"><input type="checkbox" ${allOn?"checked":""} onclick="selAll(this.checked)" title="全选当前列表"></th><th>状态</th><th>盒子</th><th>WiFi</th><th>出口 IP</th><th class="hide-m">端口</th><th class="hide-m">frp</th><th>当前节点</th><th>外网</th><th class="hide-m">国内</th><th class="hide-m">检测</th><th>操作</th></tr></thead><tbody>`+
 rs.map(r=>{const s=r.status||{},l=lvl(r),[lt,lc]=LV[l];
  return `<tr class="${SEL.has(r.id)?"sel":""}"><td class="ck"><input type="checkbox" ${SEL.has(r.id)?"checked":""} onclick="selOne('${r.id}',this.checked)"></td>
  <td class="c-st">${r.restarting?'<span class="pill p-warn"><i></i>重启中</span>':`<span class="pill p-${lc}"><i></i>${lt}</span>`}</td>
  <td class="c-name"><b>${esc(r.name)}</b>${r.new?' <span class="tag" style="background:#E8F3EC;color:#3B8A5A" title="frps 自动加入的新盒子，点「编辑」改个名字后标记消失">新</span>':""}${r.auto_switch?' <span class="tag" title="已开启自动切换节点">自动</span>':""}${expBadge(r)}${upBadge(s)}${memBadge(s)}${riskBadge(r)}${r.note?` <span class="muted small">${esc(r.note)}</span>`:""}
  ${r.restarting?`<div class="small warn">⟳ ${esc(r.restarting.label)}：PassWall 重启中（${Math.floor(r.restarting.elapsed/60)}分${r.restarting.elapsed%60}秒 / ${eta(r.restarting.eta)}）</div>`:r.auto_running?'<div class="small warn">⟳ 正在自动切换节点…</div>':(s.msg?`<div class="small ${lc}">${esc(s.msg)}</div>`:"")}
  ${mwLine(r)}
  ${r.auto_log&&Date.now()/1000-r.auto_log.time<86400?`<div class="small ${r.auto_log.fixed?"ok":"bad"}">⟳ ${ago(r.auto_log.time)}：${esc(r.auto_log.text)}</div>`:""}</td>
  <td data-l="WiFi">${wifiCell(s.wifi,s.clients,r.id)}</td><td data-l="出口IP">${exitCell(s)}</td><td class="hide-m" data-l="端口">${esc(r.port)}</td><td class="hide-m nw" data-l="frp">${s.frp===true?'<span class="ok">在线</span>':s.frp===false?'<span class="bad">离线</span>':'<span class="off">—</span>'}</td>
  <td data-l="节点">${esc(s.node_name||"—")}${s.node_count?` <span class="muted small nw">共${s.node_count}个</span>`:""}</td>
  <td data-l="外网" ${s.shunt&&s.google&&s.google.tested?`title="多 WiFi 分流盒子：从 ${s.google.tested} 个 WiFi 实测，${s.google.passed} 个能打开外网"`:""}>${net(s.google)}${s.shunt&&s.google&&s.google.tested?`<div class="muted small nw">${s.google.passed}/${s.google.tested} WiFi</div>`:""}</td><td class="hide-m" data-l="国内">${net(s.baidu)}</td><td class="hide-m muted small nw" data-l="检测">${ago(s.time)}</td>
  <td class="c-ops"><div class="ops"><button class="sm" onclick="checkOne('${r.id}',this)">检测</button><button class="sm" onclick="openNodes('${r.id}')">节点</button><button class="sm" onclick="openWifi('${r.id}')">WiFi</button>
  ${l==="node_bad"?(s.shunt?`<button class="sm pri" onclick="openMW('${r.id}')">WiFi 体检</button>`:`<button class="sm pri" onclick="autofix('${r.id}')">一键修复</button>`):""}
  ${l==="disabled"?`<button class="sm pri" onclick="quickEnable('${r.id}',this)">打开PassWall</button>`:""}
  ${l==="dns_bad"?`<button class="sm pri" onclick="restartPW('${r.id}',this)">重启PassWall</button>`:""}
  <a href="${esc(r.luci_url)}" target="_blank"><button class="sm">后台</button></a><button class="sm" onclick="openHist('${r.id}')">记录</button><button class="sm" onclick="editRouter('${r.id}')">编辑</button></div></td></tr>`}).join("")+"</tbody></table>";
 renderBatch()}
let VISIBLE=[];
function selOne(id,on){on?SEL.add(id):SEL.delete(id);render()}
function selAll(on){VISIBLE.forEach(id=>on?SEL.add(id):SEL.delete(id));render()}
function renderBatch(){const b=$("batch");document.body.classList.toggle("hasbatch",SEL.size>0);if(!SEL.size){b.hidden=true;return}b.hidden=false;
 $("bcount").textContent=`已选 ${SEL.size} 台`}
async function batchRun(action,extra,q){const ids=[...SEL];if(q&&!await ask(`对选中的 ${ids.length} 台盒子：${q}`))return;
 openM(`批量操作 · ${ids.length} 台`,'<p class="muted">正在执行，每次同时处理 6 台，请稍候…</p>');
 try{const r=await api("/api/batch",{ids,action,...(extra||{})});const ok=r.results.filter(x=>x.ok).length;
  $("mb").innerHTML=`<p><b class="ok">成功 ${ok}</b> · <b class="${r.results.length-ok?"bad":"muted"}">未成功 ${r.results.length-ok}</b></p>
  <table><thead><tr><th>盒子</th><th>结果</th></tr></thead><tbody>${r.results.sort((a,b)=>a.ok-b.ok).map(x=>`<tr><td class="nw"><b>${esc(x.name)}</b></td><td class="${x.ok?"ok":"bad"}">${x.ok?"✓":"✗"} ${esc(x.text)}</td></tr>`).join("")}</tbody></table>`;
  load()}catch(e){$("mb").innerHTML=`<p class="bad">${esc(e.message)}</p>`}}
function batchAdd(){openM(`批量添加节点 · ${SEL.size} 台`,`<p class="muted small">粘贴节点（可多行，一行一个）：分享链接或 SOCKS5（地址:端口:用户名:密码 / socks://…），会加到每一台选中的盒子里。</p>
 <textarea id="blink" rows="5" style="width:100%"></textarea><div style="display:flex;gap:10px;align-items:center;margin-top:10px">
 <label><input type="checkbox" id="bsw"> 添加后立即切换过去（第一条）</label><button class="pri" style="margin-left:auto" onclick="const l=$('blink').value.trim();if(!l)return toast('先粘贴节点');batchRun('add_link',{link:l,switch:$('bsw').checked})">添加到 ${SEL.size} 台</button></div>`)}
function batchMode(){openM(`批量切换代理模式 · ${SEL.size} 台`,`<p class="muted small">选中的盒子会切到同一个模式，PassWall 会重启，客户断网一会儿（节点多的盒子约几分钟）。</p>
 <div style="display:flex;gap:8px;flex-wrap:wrap">${MODES.map(([k,t])=>`<button class="${k==="global"?"pri":""}" ${k==="global"?`title="${GTIP}"`:""} onclick="batchRun('mode',{mode:'${k}'},'切换到「${t}」模式？')">${t}</button>`).join("")}</div>`)}
async function openHist(id){const title=id?R(id).name+" · 记录":"全部记录";openM(title,'<p class="muted">读取中…</p>');
 try{const r=await api("/api/history",{id:id||"",limit:300});
  if(!r.items.length){$("mb").innerHTML='<p class="muted">还没有记录。状态变化、自动切换和你在面板上的操作都会记在这里。</p>';return}
  const K={status:"状态",auto:"自动切换",switch:"切换节点",add:"添加节点",del:"删除节点",wifi:"WiFi",set:"PassWall 设置",restart:"重启PassWall",reboot:"重启盒子",fix:"一键修复",security:"系统/安全"};
  $("mb").innerHTML=`<div class="tl">${r.items.map(x=>`<div class="tli"><span class="tld ${x.ok===true?"bg-ok":x.ok===false?"bg-bad":"bg-off"}"></span>
   <div><div class="small muted">${new Date(x.t*1000).toLocaleString("zh-CN",{hour12:false})} · ${K[x.kind]||x.kind}${id?"":" · <b>"+esc(x.name)+"</b>"}</div><div>${esc(x.text)}</div></div></div>`).join("")}</div>`}
 catch(e){$("mb").innerHTML=`<p class="bad">${esc(e.message)}</p>`}}
async function rebootBox(id,btn){if(!await ask(`重启「${R(id).name}」整台盒子？\n客户会断网 1~3 分钟，等它自己恢复。`))return;btn.disabled=true;btn.textContent="重启中…";
 try{await api("/api/reboot",{id});toast("已发送重启命令，1~3 分钟后点「检测」",6000);await load()}catch(e){toast(e.message,6000)}finally{btn.disabled=false;btn.textContent="重启盒子"}}
let CHK=false;
async function checkAll(){$("btnAll").disabled=true;$("btnAll").textContent="检测中…";CHK=true;const t=setInterval(load,2500);
 try{S=await api("/api/check",{});render();toast("全部检测完成")}catch(e){toast(e.message);load()}finally{CHK=false;clearInterval(t)}}
async function checkOne(id,btn){btn.disabled=true;btn.textContent="…";try{S=await api("/api/check",{id});render()}catch(e){toast(e.message)}finally{btn.disabled=false;btn.textContent="检测"}}
const R=id=>S.routers.find(r=>r.id===id);
async function openNodes(id){openM(R(id).name+" · 节点",'<p class="muted">正在登录后台读取节点…</p>');
 try{const d=await api("/api/nodes",{id});NODES={id,...d,lat:{}};renderNodes()}catch(e){$("mb").innerHTML=`<p class="bad">${esc(e.message)}</p>`}}
const GTIP="直连列表关、代理列表开、屏蔽列表开、GFW 列表关、中国列表关闭、TCP/UDP 默认代理";
const MODES=[["gfw","GFW 列表"],["chnroute","中国列表以外"],["returnhome","中国列表"],["global","全局代理"]];
function nodeOpts(d,sel,extra){return (extra||[]).map(([v,t])=>`<option value="${v}" ${v===sel?"selected":""}>${t}</option>`).join("")+
 d.nodes.map(n=>`<option value="${esc(n.id)}" ${n.id===sel?"selected":""}>${esc(n.remarks)}${n.protocol?" ["+esc(n.protocol)+"]":""}</option>`).join("")}
function renderNodes(){if(!NODES)return;const d=NODES;
 const curMode=(MODES.find(m=>m[0]===d.mode)||[0,d.mode==="custom"?"自定义":"未知"])[1];
 $("mb").innerHTML=`<div class="pwset">
 <div class="pwrow"><b>总开关</b><span>${d.enabled?'<span class="ok">● 已开启</span>':'<span class="bad">● 已关闭</span>'}</span>
  <button class="sm ${d.enabled?"danger":"pri"}" onclick="pwSet({enabled:${!d.enabled}},'${d.enabled?"关闭":"打开"} PassWall？'+(${d.enabled}?'关闭后客户将无法访问外网。':''),this)">${d.enabled?"关闭 PassWall":"打开 PassWall"}</button>
  <span style="margin-left:auto"></span><button class="sm" onclick="restartPW(NODES.id,this)">重启PassWall</button><button class="sm danger" onclick="rebootBox(NODES.id,this)">重启盒子</button></div>
 <div class="pwrow"><b>${d.has_udp?"TCP 节点":"节点"}</b><select id="selTcp">${nodeOpts(d,d.current,d.current?[]:[["","（未选择）"]])}</select>
  ${d.has_udp?`<b style="margin-left:8px">UDP 节点</b><select id="selUdp">${nodeOpts(d,d.udp||"nil",[["nil","关闭"],["tcp","与 TCP 节点相同"]])}</select>`:""}
  <button class="sm pri" onclick="saveNodesSel(this)">保存</button></div>
 <div class="pwrow"><b>自动切换</b><label style="display:flex;gap:6px;align-items:center"><input type="checkbox" id="autoSw" ${(R(d.id)||{}).auto_switch?"checked":""} onchange="setAuto(this)">
  当前节点出问题时，自动切到列表里能用的最快节点</label></div>
 <div class="pwrow"><b>代理模式</b><span class="muted small">当前：${esc(curMode)}</span>
  ${MODES.map(([k,t])=>`<button class="sm ${d.mode===k?"pri":""}" ${k==="global"?`title="${GTIP}"`:""} onclick="pwSet({mode:'${k}'},'切换到「${t}」模式？'+('${k}'==='global'?'\\n（${GTIP}）':''),this)">${t}</button>`).join("")}</div>
 </div>
 <div style="display:flex;gap:8px;align-items:center;margin:14px 0 8px"><b>节点列表</b><span class="muted small">${d.nodes.length} 个</span>
 <button class="sm" style="margin-left:auto" onclick="testAll(this)">全部测速</button></div>
 <table><thead><tr><th>节点</th><th class="hide-m">类型</th><th class="hide-m">地址</th><th>延迟</th><th></th></tr></thead><tbody>`+
 d.nodes.map(n=>{const c=n.id===d.current,t=d.lat[n.id];
  return `<tr class="${c?"cur":""}"><td>${c?'<span class="tag">当前</span> ':""}${esc(n.remarks)}</td><td class="hide-m muted small">${esc(n.type)} ${esc(n.protocol)}</td>
  <td class="hide-m muted small">${esc(n.address)}${n.port?":"+esc(n.port):""}</td>
  <td id="lat-${n.id}">${t===undefined?'<span class="off">—</span>':t==="…"?"测速中…":t.ok?`<span class="ok">${t.ms}ms</span> <span class="muted small">${esc(t.kind)}</span>`:t.ok===null?`<span class="off">${esc(t.kind)}</span>`:'<span class="bad">不通</span>'}</td>
  <td><div class="ops"><button class="sm" onclick="testNode('${n.id}')">测速</button>${c?"":`<button class="sm pri" onclick="switchNode('${n.id}',this)">切换</button>`}
  ${c||n.id===d.udp?"":`<button class="sm danger" onclick="delNode('${n.id}',this)">删除</button>`}</div></td></tr>`}).join("")+
 `</tbody></table><div style="margin-top:16px"><b>添加新节点</b><div class="muted small">粘贴节点（可多行，一行一个）：分享链接 ss:// vmess:// vless:// trojan:// hy2:// …，或 SOCKS5 写法 <b>地址:端口:用户名:密码</b>（会建成 Xray 的 socks 节点）</div>
 <textarea id="link" rows="3" style="width:100%;margin-top:6px"></textarea>
 <div style="display:flex;gap:10px;align-items:center;margin-top:6px"><label><input type="checkbox" id="sw" checked> 添加后立即切换过去</label>
 <button class="pri" style="margin-left:auto" onclick="addLink(this)">添加节点</button></div></div>`}
async function delNode(nid,btn){const n=NODES.nodes.find(x=>x.id===nid);if(!await ask(`删除节点「${n.remarks}」？\n删除后无法恢复，要用的话得重新添加。`))return;
 btn.disabled=true;btn.textContent="删除中…";const id=NODES.id;
 try{const r=await api("/api/del_node",{id,node:nid});if(r.failed.length)toast(r.failed.join("；"),8000);else toast("已删除："+r.deleted.join("、"));await load();openNodes(id)}
 catch(e){toast(e.message,6000);btn.disabled=false;btn.textContent="删除"}}
async function testNode(nid){if(!NODES)return;const id=NODES.id;NODES.lat[nid]="…";renderNodes();
 try{const t=(await api("/api/test_node",{id,node:nid})).t;if(NODES&&NODES.id===id){NODES.lat[nid]=t;renderNodes()}}catch(e){if(NODES){NODES.lat[nid]={ok:false};renderNodes()}toast(e.message)}}
async function testAll(btn){btn.disabled=true;for(const n of [...NODES.nodes]){if(!NODES)break;await testNode(n.id)}if(btn)btn.disabled=false}
function shuntWarn(d,toId){const cur=d.nodes.find(x=>x.id===d.current);const to=d.nodes.find(x=>x.id===toId);
 return cur&&cur.protocol==="_shunt"&&!(to&&to.protocol==="_shunt")?`⚠️ 当前用的是「${cur.remarks}」（分流节点）。切成普通节点后，所有多 WiFi 都会改走这一个节点，各个 WiFi 原来的节点分配会失效！

`:""}
async function switchNode(nid,btn){const n=NODES.nodes.find(x=>x.id===nid);if(!await ask(shuntWarn(NODES,nid)+`切换到「${n.remarks}」？PassWall 会重启，客户会断网一会儿（节点多的盒子约几分钟）。`))return;
 btn.disabled=true;btn.textContent="切换中…";const id=NODES.id;
 try{const r=await api("/api/switch",{id,node:nid});rsToast(r,`已切换到「${n.remarks}」`);closeM();load()}
 catch(e){toast(e.message,5000);btn.disabled=false;btn.textContent="切换"}}
async function addLink(btn){const link=$("link").value.trim();if(!link)return toast("先粘贴节点链接");btn.disabled=true;btn.textContent="添加中…";const id=NODES.id;
 try{const sw=$("sw").checked;const r=await api("/api/add_link",{id,link,switch:sw});const names=r.added.map(x=>x.remarks).join("、");
  if(sw){rsToast(r,"已添加："+names+"，并切换过去");closeM();load()}else{toast("已添加："+names,6000);await load();openNodes(id)}}
 catch(e){toast(e.message,6000);btn.disabled=false;btn.textContent="添加节点"}}
async function setAuto(cb){const id=NODES.id,on=cb.checked;
 try{await api("/api/router/auto",{id,on});toast(on?"已开启自动切换：检测到节点异常会自动换到最快的可用节点":"已关闭自动切换",4000);await load()}
 catch(e){cb.checked=!on;toast(e.message)}}
async function autoAll(on){if(!await ask(on?"给全部盒子开启「自动切换节点」？":"关闭全部盒子的「自动切换节点」？"))return;
 try{const r=await api("/api/router/auto",{all:true,on});toast(`已${on?"开启":"关闭"} ${r.count} 台`);await load()}catch(e){toast(e.message)}}
async function pwSet(body,q,btn){if(q&&!await ask(q+"\n\nPassWall 会重启，客户会断网一会儿（节点多的盒子约几分钟）。"))return;const id=NODES.id;
 const t=btn?btn.textContent:"";if(btn){btn.disabled=true;btn.textContent="处理中…"}
 try{const r=await api("/api/pw_set",{id,...body});rsToast(r,"已保存");closeM();load()}
 catch(e){toast(e.message,6000);if(btn){btn.disabled=false;btn.textContent=t}}}
async function saveNodesSel(btn){const d=NODES,b={};const t=$("selTcp").value;if(t&&t!==d.current)b.tcp=t;
 if(d.has_udp){const u=$("selUdp").value;if(u!==(d.udp||"nil"))b.udp=u}
 if(!Object.keys(b).length)return toast("节点没有变化");
 const name=id=>({nil:"关闭",tcp:"与 TCP 节点相同"})[id]||(d.nodes.find(n=>n.id===id)||{}).remarks||id;
 await pwSet(b,(b.tcp?shuntWarn(d,b.tcp):"")+(b.tcp?`${d.has_udp?"TCP ":""}节点改为「${name(b.tcp)}」`:"")+(b.udp?(b.tcp?"\n":"")+`UDP 节点改为「${name(b.udp)}」`:""),btn)}
let WIFI=null;
async function openWifi(id){openM(R(id).name+" · WiFi",'<p class="muted">正在读取 WiFi 设置…</p>');
 try{const d=await api("/api/wifi",{id});WIFI={id,items:d.items};renderWifi()}catch(e){$("mb").innerHTML=`<div class="mwbar"><span>想让不同 WiFi 走不同 IP？</span><button class="sm pri" onclick="openMW('${id}')">多 WiFi 分 IP →</button></div><p class="bad">${esc(e.message)}</p>`}}
let MW=null;
async function openMW(id){WIFI=null;MW=null;openM(R(id).name+" · 多 WiFi 分 IP",'<p class="muted">正在读取网络、无线和 PassWall 分流配置…</p>');
 try{const d=await api("/api/mw",{id});MW={id,...d,chg:{},lat:{},sel:new Set()};renderMW()}catch(e){$("mb").innerHTML=`<p class="bad">${esc(e.message)}</p>`}}
function mwOpts(sel){const d=MW;return `<option value="" ${sel?"":"selected"}>（未分配）</option>`+
 d.nodes.map(n=>`<option value="${esc(n.id)}" ${n.id===sel?"selected":""}>${esc(n.remarks)}</option>`).join("")+`<option value="_direct" ${sel==="_direct"?"selected":""}>直连（不走代理）</option>`}
function mwCur(g){const d=MW;return d.chg[g.name]!==undefined?d.chg[g.name]:(g.node||g.special||"")}
function renderMW(){const d=MW;if(!d)return;const nextN=(d.groups.length?Math.max(...d.groups.map(g=>g.n)):0)+1;
 const unassigned=d.groups.filter(g=>!mwCur(g)).length;const nchg=Object.keys(d.chg).length;
 const used=new Set(d.groups.map(g=>mwCur(g)).filter(Boolean));
 const head=d.shunt_id?`按 WiFi 分流中（「${esc(d.shunt_name||d.shunt_id)}」），其他设备默认走：<b>${esc(d.default_node==="_direct"?"直连":((d.nodes.find(n=>n.id===d.default_node)||{}).remarks||d.default_node||"—"))}</b>`
  :`当前节点「<b>${esc(d.current_name||"未选择")}</b>」不是分流节点。第一步创建 WiFi 时会自动新建「分流总节点」，<b>其他设备照旧走「${esc(d.current_name||"直连")}」</b>。`;
 let h=`<p class="small muted" style="margin-top:0">${head}</p>`+mwCheckHtml();
 // ① 创建 WiFi
 h+=`<div class="step"><div class="sth"><span class="stn">1</span><b>创建 WiFi</b><span class="muted small">只建 WiFi 和独立网段，节点在第 3 步再分配</span></div>
  <div class="form" style="grid-template-columns:120px 1fr">
  <label>每个频段建几个</label><div class="bandin">${d.radios.map(r=>`<label class="bnd"><span><b>${esc(r.band||r.id)}</b> <span class="${r.count>r.limit?"bad":"muted"} small">已有 ${r.count} 个 · 建议最多 ${r.limit}</span></span>
   <input type="number" min="0" max="${Math.max(0,16-r.count)}" value="0" class="mwBand" data-band="${esc(r.band)}" data-left="${r.limit-r.count}" oninput="mwPrev()" style="width:90px"></label>`).join("")}
   <span class="muted small">${d.radios.some(r=>r.chip==="高通")?"高通芯片：单频段超过 7 个 WiFi，后面的可能搜不到":"单个频段一般最多 16 个 WiFi"}</span></div>
  <label>WiFi 名前缀</label><input id="mwPre" value="${esc(d.prefix)}" oninput="mwPrev()">
  <label>起始编号</label><input id="mwStart" type="number" min="1" max="254" value="${nextN}" style="width:120px" oninput="mwPrev()">
  <label>WiFi 密码</label><input id="mwPw" type="text" autocomplete="off" placeholder="${d.has_password?"留空 = 沿用现有多 WiFi 的密码":"必填，8 位以上"}">
  <label></label><div><div id="mwPrev" class="small muted" style="margin-bottom:8px"></div><button class="pri" onclick="mwCreate(this)">创建 WiFi</button></div></div></div>`;
 // ② 导入节点
 h+=`<div class="step"><div class="sth"><span class="stn">2</span><b>导入节点</b><span class="muted small">这台现在有 ${d.nodes.length} 个节点</span></div>
  <textarea id="mwLinks" rows="4" style="width:100%" placeholder="一行一条：hy2://… / vless://… / socks://… / 地址:端口:用户名:密码"></textarea>
  <div style="display:flex;align-items:center;gap:8px;margin-top:8px"><span class="muted small">导入后会出现在第 3 步的节点列表里，并自动勾选</span>
  <button class="pri" style="margin-left:auto" onclick="mwImport(this)">导入节点</button></div></div>`;
 // ③ 匹配节点
 h+=`<div class="step"><div class="sth"><span class="stn">3</span><b>匹配节点到 WiFi</b>${d.groups.length?`<span class="muted small">共 ${d.groups.length} 个 WiFi${unassigned?`，<span class="bad">${unassigned} 个未分配（走「其他设备默认」出口）</span>`:""}</span>`:""}</div>`;
 if(!d.groups.length)h+=`<div class="muted" style="padding:14px 4px">还没有多 WiFi，先在第 1 步创建。</div>`;
 else{
  h+=`<details class="auto" ${unassigned?"open":""}><summary>按顺序自动匹配</summary>
   <div class="muted small" style="margin:6px 0">勾选要用的节点（默认勾选还没被任何 WiFi 用的），按列表顺序依次填到 WiFi 上：</div>
   <div class="mwnodes">${d.nodes.map(n=>`<label class="mwn"><input type="checkbox" class="mwnc" value="${esc(n.id)}" ${(d.fresh&&d.fresh.includes(n.id))||(!d.fresh&&!used.has(n.id))?"checked":""}> ${esc(n.remarks)}${used.has(n.id)?` <span class="muted small">（已在用）</span>`:""}</label>`).join("")||'<span class="muted small">没有节点，先在第 2 步导入</span>'}</div>
   <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-top:8px"><label><input type="checkbox" id="mwAll"> 覆盖全部 WiFi（不勾 = 只填未分配的）</label>
   <button class="sm" style="margin-left:auto" onclick="mwAuto()">填进下面的表格</button></div></details>
  <div style="display:flex;gap:8px;align-items:center;margin:10px 0 8px"><button class="sm" onclick="mwTestAll(this)">全部测速</button>
   <button class="sm danger" onclick="mwDel(this)">删除勾选的 WiFi</button>
   ${nchg?`<button class="sm" onclick="MW.chg={};renderMW()">撤销改动</button>`:""}
   <button class="sm pri" style="margin-left:auto" onclick="mwSave(this)" ${nchg?"":"disabled"}>保存匹配${nchg?"（"+nchg+" 处改动）":""}</button></div>
  <div class="mwtbl"><table><thead><tr><th class="ck"></th><th>WiFi</th><th class="hide-m">网段</th><th>出口节点</th><th>延迟</th></tr></thead><tbody>`+
  d.groups.map(g=>{const cur=mwCur(g);const t=d.lat[g.name];
   return `<tr class="${cur?"":"mwbad"} ${d.chg[g.name]!==undefined?"sel":""}"><td class="ck"><input type="checkbox" ${d.sel.has(g.name)?"checked":""} onchange="this.checked?MW.sel.add('${g.name}'):MW.sel.delete('${g.name}')"></td>
   <td>${g.ssids.length?g.ssids.map(x=>`<div class="${x.disabled?"off":""}"><b>${esc(x.ssid)}</b> <span class="muted small">${esc(x.band)}</span></div>`).join(""):'<span class="off small">（没有 WiFi）</span>'}<div class="muted small">${esc(g.name)}</div></td>
   <td class="hide-m muted small nw">${esc(g.subnet.replace("/255.255.255.0","/24"))}</td>
   <td><select style="max-width:300px;width:100%" onchange="MW.chg['${g.name}']=this.value;renderMW()">${mwOpts(cur)}</select></td>
   <td class="nw">${t===undefined?'<span class="off">—</span>':t==="…"?"测速中…":t.ok?`<span class="ok">${t.ms}ms</span>`:t.ok===null?'<span class="off">—</span>':'<span class="bad">不通</span>'}</td></tr>`}).join("")+`</tbody></table></div>`}
 h+=`</div>`;
 $("mb").innerHTML=h;mwPrev()}
function mwCheckHtml(){const d=MW,c=d.check;
 let h=`<div class="step chk"><div class="sth"><span class="stn">🩺</span><b>体检</b><span class="muted small">逐个 WiFi 实测出口 IP、DNS 归属、TikTok 能不能打开，并检查已知的软件问题</span>
  <button class="sm pri" style="margin-left:auto" onclick="mwCheck(this)">${c?"重新体检":"开始体检"}${d.sel.size?`（只测勾选的 ${d.sel.size} 个）`:""}</button></div>`;
 if(d.checking)h+=`<div class="muted">体检中…（${d.checking} 个 WiFi，大约 ${Math.max(1,Math.ceil(d.checking/3*15/60))} 分钟）</div>`;
 if(!c)return h+"</div>";
 const v=c.diag.versions||{};
 h+=`<div class="small muted" style="margin-bottom:8px">${esc(c.diag.board||"")} · ${esc(c.diag.firmware||"")} · PassWall ${esc(v["luci-app-passwall"]||v["luci-app-passwall2"]||"?")} · Xray ${esc(v["xray-core"]||"?")} · sing-box ${esc(v["sing-box"]||"?")}<br>
  FakeDNS bug：${c.diag.fakedns_bug?'<b class="bad">有</b>':c.diag.fakedns_patched?'<span class="ok">已修补</span>':'<span class="ok">无</span>'} · FakeDNS：${c.diag.fakedns_active?'<b class="warn">开启</b>':c.diag.fakedns_active===false?"关闭":"?"} · 嗅探覆盖目标地址：${c.diag.override?'<span class="ok">开</span>':"关"} · 默认出口：${esc(c.default_node==="_direct"?"直连":((c.nodes.find(n=>n.id===c.default_node)||{}).remarks||c.default_node||"—"))}${c.live&&c.live.uptime!=null?` · 开机 ${c.live.uptime<3600?Math.round(c.live.uptime/60)+" 分钟":Math.round(c.live.uptime/3600)+" 小时"}`:""}</div>`;
 if(!c.issues.length)h+=`<div class="okbox">✅ 没发现问题</div>`;
 else{h+=c.issues.map(i=>`<label class="iss ${i.level}">${i.fix?`<input type="checkbox" class="fixc" value="${i.id}" ${i.level==="bad"||i.id==="override"?"checked":""} data-names="${esc((i.names||[]).join(","))}">`:'<span style="width:15px"></span>'}
   <div><b>${esc(i.title)}</b><div class="small">${esc(i.desc)}</div>${i.need_node?`<div style="margin-top:6px">默认出口改为：<select id="fixNode" style="max-width:260px">${c.nodes.map(n=>`<option value="${esc(n.id)}">${esc(n.remarks)}</option>`).join("")}</select></div>`:""}</div></label>`).join("");
  if(c.issues.some(i=>i.fix))h+=`<div style="text-align:right;margin:8px 0 12px"><button class="pri" onclick="mwFix(this)">一键修复勾选的项目</button></div>`}

 const byName=Object.fromEntries(c.groups.map(g=>[g.name,g]));
 h+=`<div class="mwtbl"><table><thead><tr><th>WiFi</th><th class="hide-m">应走节点</th><th>在线</th><th>出口 IP</th><th>DNS</th><th>TikTok</th></tr></thead><tbody>`+
 c.results.map(r=>{const g=byName[r.name]||{};const dnsBad=r.dns&&/China|中国/.test(r.dns);
  return `<tr><td><b>${esc((g.ssids&&g.ssids[0]&&g.ssids[0].ssid)||r.name)}</b><div class="muted small">${esc(r.name)}</div></td>
  <td class="hide-m small">${esc(g.node_name||(g.special==="_direct"?"直连":"（未分配）"))}</td>
  <td class="nw">${r.clients==null?'<span class="off">—</span>':`${r.clients} 台`}</td>
  <td>${r.error?`<span class="bad small">${esc(r.error)}</span>`:r.ip?`<span class="${r.cc==="CN"?"warn":"ok"}">${esc(r.country)}</span><div class="muted small">${esc(r.ip)}</div>`:'<span class="bad">不通</span>'}</td>
  <td>${r.dns?`<span class="${dnsBad?"bad":"ok"}">${esc(r.dns)}</span>`:'<span class="off">—</span>'}</td>
  <td>${r.tiktok===true?`<span class="ok">✓ ${r.tiktok_ms??""}${r.tiktok_ms!=null?"ms":""}</span>`:r.tiktok===false?'<span class="bad">打不开</span>':'<span class="off">—</span>'}</td></tr>`}).join("")+`</tbody></table></div>`;
 return h+"</div>"}
async function mwCheck(btn){const d=MW;const names=[...d.sel];d.checking=names.length||d.groups.length;renderMW();
 try{const r=await api("/api/mw/check",{id:d.id,names});if(MW&&MW.id===d.id){MW.check=r;MW.checking=0;renderMW()}}
 catch(e){if(MW){MW.checking=0;renderMW()}toast(e.message,8000)}}
async function mwFix(btn){const d=MW;const els=[...document.querySelectorAll(".fixc:checked")];const fixes=els.map(c=>c.value);if(!fixes.length)return toast("先勾选要修复的项目");
 const pe=els.find(c=>c.value==="proc");const proc_rules=pe?pe.dataset.names.split(",").filter(Boolean):[];
 const node=$("fixNode")?$("fixNode").value:null;const T={singbox:"分流总节点改成 Sing-Box（所有 WiFi 合成 1 个程序，省内存；先备份配置）",fw:"重新加载防火墙并加上开机自动修复（不断网）",proc:"单独重启这几个 WiFi 的节点程序："+proc_rules.join("、")+"（几秒，不影响其他 WiFi）",patch:"修补 PassWall 的 FakeDNS bug（先备份原文件）",override:"打开「嗅探覆盖目标地址」",default_exit:"默认出口改为「"+((d.check.nodes.find(n=>n.id===node)||{}).remarks||"")+"」（主网络等也会改走这个节点）"};
 const heavy=fixes.some(f=>!["fw","proc"].includes(f));
 if(!await ask("在「"+R(d.id).name+"」上修复：\n· "+fixes.map(f=>T[f]).join("\n· ")+(heavy?"\n\nPassWall 会重启一次（节点多的盒子约几分钟），期间客户断网。完成后建议再体检一次。":"\n\n不需要重启 PassWall，修完会自动再体检一次。")))return;
 btn.disabled=true;btn.textContent="修复中…";
 try{const r=await api("/api/mw/fix",{id:d.id,fixes,default_node:node,proc_rules});
  if(r.restarting){rsToast(r,"已修复："+r.done.join("、"));closeM();load()}
  else{toast("已修复："+r.done.join("、"),6000);MW.check=null;renderMW();mwCheck()}}
 catch(e){toast(e.message,8000);btn.disabled=false;btn.textContent="一键修复勾选的项目"}}
function mwPrev(){const e=$("mwPrev");if(!e)return;const bands=[...document.querySelectorAll(".mwBand")].map(i=>[i.dataset.band,+i.value||0]).filter(x=>x[1]>0);
 const n=bands.reduce((a,b)=>a+b[1],0);if(!n){e.textContent="填好每个频段要建几个，这里会显示 WiFi 名";return}
 const pre=$("mwPre").value,st=+$("mwStart").value||1;
 const ov=[...document.querySelectorAll(".mwBand")].filter(i=>(+i.value||0)>+i.dataset.left);
 e.innerHTML=(ov.length?`<div class="bad" style="margin-bottom:4px">⚠️ ${ov.map(i=>esc(i.dataset.band)).join("、")} 超过建议数量，多出来的 WiFi 可能搜不到或连不上</div>`:"")+`将创建 <b>${n}</b> 个：`+bands.map(([b,k],j)=>{const s0=st+bands.slice(0,j).reduce((a,x)=>a+x[1],0);return `${esc(b)} ${k} 个（${esc(pre+s0)}${k>1?" ~ "+esc(pre+(s0+k-1)):""}）`}).join("，")+`，网段从 10.0.${st}.x 起`}
async function mwCreate(btn){const d=MW;const bands={};document.querySelectorAll(".mwBand").forEach(i=>{const v=+i.value||0;if(v>0)bands[i.dataset.band]=(bands[i.dataset.band]||0)+v});
 const n=Object.values(bands).reduce((a,b)=>a+b,0);if(!n)return toast("先填每个频段要建几个");
 const pw=$("mwPw").value;if(!pw&&!d.has_password)return toast("请填 WiFi 密码");if(pw&&pw.length<8)return toast("WiFi 密码至少 8 位");
 if(!await ask(`在「${R(d.id).name}」上创建 ${n} 个 WiFi？\n`+Object.entries(bands).map(([b,k])=>`${b}：${k} 个`).join("\n")+`\n\n每个 WiFi 一个独立网段，节点稍后在第 3 步分配（分配前走「其他设备默认」出口）。\n完成后无线会重启，客户断网一会儿（节点多的盒子约几分钟）。`))return;
 btn.disabled=true;btn.textContent="创建中，约 30~60 秒…";
 try{const r=await api("/api/mw/create",{id:d.id,bands,prefix:$("mwPre").value,start:+$("mwStart").value||1,password:pw});
  toast(`已创建 ${r.made.length} 个 WiFi`+(r.shunt_created?"（已自动新建分流总节点）":"")+`。无线和 PassWall 正在重启（${eta(r.eta||60)}），可以接着做第 2、3 步`,8000);await mwReload();load()}
 catch(e){toast(e.message,8000);btn.disabled=false;btn.textContent="创建 WiFi"}}
async function mwReload(fresh){const d=MW;const keep={chg:d.chg,lat:d.lat,sel:d.sel,check:d.check};
 try{const x=await api("/api/mw",{id:d.id});MW={id:d.id,...x,...keep,fresh:fresh||d.fresh};renderMW()}catch(e){toast(e.message)}}
async function mwImport(btn){const d=MW;const link=$("mwLinks").value.trim();if(!link)return toast("先粘贴节点");
 btn.disabled=true;btn.textContent="导入中…";const before=new Set(d.nodes.map(n=>n.id));
 try{const r=await api("/api/add_link",{id:d.id,link,switch:false});toast(`已导入 ${r.added.length} 个节点`,5000);
  await mwReload(r.added.map(n=>n.id).filter(id=>!before.has(id)))}
 catch(e){toast(e.message,8000);btn.disabled=false;btn.textContent="导入节点"}}
function mwAuto(){const d=MW;const nodes=[...document.querySelectorAll(".mwnc:checked")].map(c=>c.value);if(!nodes.length)return toast("先勾选要用的节点");
 const all=$("mwAll").checked;const targets=d.groups.filter(g=>all||!mwCur(g));if(!targets.length)return toast("没有未分配的 WiFi；要重新分配请勾「覆盖全部 WiFi」");
 const k=Math.min(nodes.length,targets.length);for(let i=0;i<k;i++)d.chg[targets[i].name]=nodes[i];
 renderMW();toast(`已填好 ${k} 个 WiFi`+(nodes.length<targets.length?`，还有 ${targets.length-k} 个没有节点可分`:"")+(nodes.length>targets.length?`，多出 ${nodes.length-k} 个节点没用上`:"")+"。确认无误后点「保存匹配」",7000)}
async function mwSave(btn){const d=MW;const m=d.chg;if(!Object.keys(m).length)return;
 const nm=id=>!id?"（未分配）":id==="_direct"?"直连":((d.nodes.find(n=>n.id===id)||{}).remarks||id);
 if(!await ask("修改这些 WiFi 的出口节点？\n"+Object.entries(m).map(([k,v])=>`${k} → ${nm(v)}`).join("\n")+"\n\nPassWall 会重启，客户断网一会儿（节点多的盒子约几分钟）。"))return;
 btn.disabled=true;btn.textContent="保存中…";
 try{const r=await api("/api/mw/set",{id:d.id,mapping:m});rsToast(r,"已保存匹配");MW.chg={};closeM();load()}catch(e){toast(e.message,7000);btn.disabled=false;btn.textContent="保存匹配"}}
async function mwDel(btn){const d=MW;const names=[...d.sel];if(!names.length)return toast("先勾选要删除的 WiFi");
 if(!await ask(`删除这 ${names.length} 个 WiFi？\n${names.join("、")}\n会同时删掉对应的网段、DHCP 和分流规则（节点本身保留）。`))return;
 btn.disabled=true;btn.textContent="删除中…";
 try{const r=await api("/api/mw/del",{id:d.id,names});rsToast(r,`已删除 ${names.length} 个 WiFi`);closeM();load()}catch(e){toast(e.message,7000);btn.disabled=false;btn.textContent="删除勾选"}}
async function mwTestAll(btn){const d=MW;btn.disabled=true;const id=d.id;
 for(const g of d.groups){if(!MW||MW.id!==id)break;const nid=d.chg[g.name]??g.node;if(!nid||nid.startsWith("_"))continue;
  d.lat[g.name]="…";renderMW();try{d.lat[g.name]=(await api("/api/test_node",{id,node:nid})).t}catch(e){d.lat[g.name]={ok:false}}renderMW()}
 if(btn)btn.disabled=false}
function renderWifi(){const d=WIFI;
 $("mb").innerHTML=`<div class="mwbar"><span>想让不同 WiFi 走不同 IP？</span><button class="sm pri" onclick="openMW('${d.id}')">多 WiFi 分 IP →</button></div><p class="muted small">直接改名字或密码，然后点「保存」。密码留空 = 不设密码（开放 WiFi）。保存后无线会重启，客户的设备会断开几秒再自动重连（改了名字或密码的要重新连）。</p>
 <table><thead><tr><th>频段</th><th>WiFi 名</th><th>密码</th><th>开启</th></tr></thead><tbody>`+
 d.items.map((w,i)=>`<tr><td class="nw muted">${esc(w.band||"—")}</td>
 <td><input id="ws${i}" value="${esc(w.ssid)}" maxlength="32" style="width:100%"></td>
 <td><div style="display:flex;gap:4px"><input id="wk${i}" type="password" value="${esc(w.key)}" placeholder="无密码" style="width:100%"><button class="sm" onclick="const e=$('wk${i}');e.type=e.type==='password'?'text':'password'">显示</button></div></td>
 <td><input type="checkbox" id="wd${i}" ${w.disabled?"":"checked"}></td></tr>`).join("")+
 `</tbody></table><div style="display:flex;gap:10px;align-items:center;margin-top:12px">
 ${d.items.length>1?'<button onclick="wifiSync()">把第一行的名字和密码同步到全部</button>':""}
 <span id="wmsg" class="small" style="margin-left:auto"></span><button class="pri" id="wsave" onclick="saveWifi()">保存</button></div>`}
function wmsg(t,c){const e=$("wmsg");if(e){e.textContent=t;e.className="small "+(c||"muted")}}
function wifiSync(){wmsg("已填好，确认后点保存");WIFI.items.forEach((w,i)=>{if(i){$("ws"+i).value=$("ws0").value;$("wk"+i).value=$("wk0").value}})}
async function saveWifi(){const ch=[],msg=[];
 WIFI.items.forEach((w,i)=>{const s=$("ws"+i).value.trim(),k=$("wk"+i).value,on=$("wd"+i).checked;
  if(s!==w.ssid||k!==w.key||on===w.disabled){ch.push({id:w.id,ssid:s,key:k,disabled:!on});
   msg.push(`${w.band||""} ${w.ssid}${s!==w.ssid?" → 名字改为「"+s+"」":""}${k!==w.key?(k?" → 改密码":" → 去掉密码"):""}${on===w.disabled?(on?" → 开启":" → 关闭"):""}`)}});
 if(!ch.length)return wmsg("没有改动：先改名字或密码，再点保存","warn");
 if(ch.some(c=>c.key&&c.key.length<8))return wmsg("WiFi 密码至少 8 位","bad");
 if(!await ask("确认修改：\n"+msg.join("\n")+"\n\n保存后无线会重启，客户设备会断开几秒。"))return;
 const b=$("wsave");b.disabled=true;b.textContent="保存中…";wmsg("正在保存并重启无线，约 10~30 秒…");
 try{const r=await api("/api/wifi/save",{id:WIFI.id,changes:ch});toast(r.changed===-1?"已提交，无线正在重启":"已保存，无线已重启生效",5000);await load();if(WIFI)openWifi(WIFI.id)}
 catch(e){wmsg(e.message,"bad");b.disabled=false;b.textContent="保存"}}
async function quickEnable(id,btn){if(!await ask(`打开「${R(id).name}」的 PassWall？`))return;btn.disabled=true;btn.textContent="打开中…";
 try{const r=await api("/api/pw_set",{id,enabled:true});rsToast(r,"已打开 PassWall");load()}
 catch(e){toast(e.message,6000);btn.disabled=false;btn.textContent="打开PassWall"}}
async function restartPW(id,btn){if(!await ask(`重启「${R(id).name}」的 PassWall？客户会断网一会儿（节点多的盒子约几分钟）。`))return;
 const t=btn?btn.textContent:"";if(btn){btn.disabled=true;btn.textContent="重启中…"}
 try{const r=await api("/api/restart",{id});rsToast(r,"已发送重启");closeM();load()}
 catch(e){toast(e.message,5000)}finally{if(btn){btn.disabled=false;btn.textContent=t}}}
async function autofix(id){openM(R(id).name+" · 一键修复",'<div class="log" id="flog">正在检测当前网络，并给备用节点测速、切换，可能要 1~2 分钟…</div>');
 try{const r=await api("/api/autofix",{id});$("flog").textContent=r.log.join("\n");if(!r.fixed)$("mb").insertAdjacentHTML("beforeend",`<div style="margin-top:10px"><button class="pri" onclick="openNodes('${id}')">打开节点列表 / 添加新节点</button></div>`);load()}
 catch(e){$("flog").textContent="出错："+e.message}}
function editRouter(id){const r=id?R(id):{};
 openM(id?"编辑盒子":"添加盒子",`<div class="form"><label>名称</label><input id="f_name" value="${esc(r.name||"")}" placeholder="客户名 / 位置">
 <label>备注</label><input id="f_note" value="${esc(r.note||"")}" placeholder="微信名、电话等">
 <label>远程端口</label><input id="f_port" value="${esc(r.port||"")}" placeholder="frp 里这个盒子后台的端口">
 <label>主机</label><input id="f_host" value="${esc(r.host||"")}" placeholder="留空 = 设置里的默认 IP">
 <label>后台用户名</label><input id="f_user" value="${esc(r.user||"")}" placeholder="留空 = 默认（root）">
 <label>后台密码</label><input id="f_pw" type="password" placeholder="${r.has_password?"已单独设置，留空不改":"留空 = 用默认密码"}">
 ${r.has_password?'<label></label><label><input type="checkbox" id="f_clr"> 清除单独密码，改用默认密码</label>':""}
 <label>服务到期日</label><div><input id="f_exp" type="date" value="${esc(r.expire||"")}">
 <div class="muted small" style="margin-top:4px">留空 = 自动从节点名/备注里识别（如"2027.8.27"、"1.13到期"）${r.status&&r.status.expire_auto?`，当前识别到 <b>${esc(r.status.expire_auto.date)}</b>`:""}</div></div>
 <label>frp 代理名</label><input id="f_frp" value="${esc(r.frp_name||"")}" placeholder="用来对应 frp 在线状态（可选）">
 <label>HTTPS 后台</label><label><input type="checkbox" id="f_https" ${r.https?"checked":""}> 后台是 https</label>
 <div class="full" style="display:flex;gap:8px;margin-top:6px">${id?`<button class="danger" onclick="delRouter('${id}')">删除</button>`:""}
 <button class="pri" style="margin-left:auto" onclick="saveRouter('${id||""}')">保存</button></div></div>`)}
async function saveRouter(id){const b={id:id||undefined,expire:$("f_exp").value,name:$("f_name").value,note:$("f_note").value,port:$("f_port").value,host:$("f_host").value,
 user:$("f_user").value,password:$("f_pw").value,frp_name:$("f_frp").value,https:$("f_https").checked,clear_password:$("f_clr")?$("f_clr").checked:false};
 try{const r=await api("/api/router/save",b);closeM();await load();toast("已保存，正在检测…");S=await api("/api/check",{id:r.id});render()}catch(e){toast(e.message)}}
async function delRouter(id){if(!await ask("确定删除这个盒子？（只是从面板移除，不影响路由器）"))return;try{await api("/api/router/delete",{id});closeM();load()}catch(e){toast(e.message)}}
async function openImport(){openM("从 frps 导入",'<p class="muted">正在读取 frps 代理列表，并探测哪些端口是软路由后台…</p>');
 try{const r=await api("/api/frps/scan",{});if(!r.items.length){$("mb").innerHTML='<p class="muted">frps 里没有 TCP 代理。</p>';return}
 $("mb").innerHTML=`<p class="muted small">已勾选「像软路由后台」且还没加过的。导入后用设置里的默认后台密码登录；个别密码不同的，导入后点「编辑」单独填。</p>
 <table><thead><tr><th><input type="checkbox" onclick="document.querySelectorAll('.imp').forEach(c=>c.checked=this.checked)"></th><th>frp 代理名</th><th>端口</th><th>frp</th><th>后台探测</th></tr></thead><tbody>`+
 r.items.map((p,i)=>`<tr><td><input type="checkbox" class="imp" data-i="${i}" ${p.luci&&!p.exists?"checked":""} ${p.exists?"disabled":""}></td><td>${esc(p.name)}</td><td>${esc(p.port)}</td>
 <td>${p.online?'<span class="ok">在线</span>':'<span class="bad">离线</span>'}</td><td>${p.exists?'<span class="muted">已添加</span>':p.luci?'<span class="ok">像软路由后台</span>':p.luci===false?'<span class="muted">不像</span>':'<span class="off">离线没测</span>'}</td></tr>`).join("")+
 `</tbody></table><div style="text-align:right;margin-top:12px"><button class="pri" id="impBtn">导入选中</button></div>`;
 $("impBtn").onclick=async()=>{const items=[...document.querySelectorAll(".imp:checked")].map(c=>r.items[+c.dataset.i]);if(!items.length)return toast("没选");
  try{const x=await api("/api/router/bulk_add",{items});closeM();toast(`导入了 ${x.added} 台，开始检测…`);await load();checkAll()}catch(e){toast(e.message)}}}
 catch(e){$("mb").innerHTML=`<p class="bad">${esc(e.message)}</p>`}}
async function runNightly(){if(!await ask("现在跑一次早间巡检？\n会扫描所有盒子的隐患，并给多 WiFi 盒子逐个体检（几分钟），完成后推送汇总。"))return;
 try{await api("/api/nightly/run",{});toast("早间巡检已开始，完成后会推送汇总",6000)}catch(e){toast(e.message,6000)}}
async function openSettings(){const s=await api("/api/settings");const ph=x=>x?"已设置，留空不改":"";
 openM("设置",`<div class="form"><div class="sec" style="border:0;padding:0;margin:0">frps 面板</div>
 <label>frps 面板地址</label><input id="s_fu" value="${esc(s.frps.url)}"><label>frps 用户名</label><input id="s_fn" value="${esc(s.frps.user)}">
 <label>frps 密码</label><input id="s_fp" type="password" placeholder="${ph(s.frps_password_set)}">
 <label>新盒子自动加入</label><label style="display:flex;gap:6px;align-items:center"><input type="checkbox" id="s_ai" ${s.auto_import!==false?"checked":""}> frps 里出现新的软路由后台端口时，自动加进面板并通知你</label>
 <div class="sec">软路由后台（默认值）</div><label>默认 IP</label><input id="s_rh" value="${esc(s.router_host)}">
 <label>默认用户名</label><input id="s_du" value="${esc(s.default_luci_user)}"><label>默认密码</label><input id="s_dp" type="password" placeholder="${ph(s.default_luci_password_set)}">
 <div class="sec">检测</div><label>自动检测间隔（分钟）</label><input id="s_iv" value="${esc(s.check_interval_min)}" placeholder="0 = 关闭">
 <label>早间巡检时间（北京时间几点，-1 = 关闭）</label><input id="s_nh" value="${esc(s.nightly_hour??5)}" placeholder="5">
 <div class="muted small">每天这个时间：扫描隐患 + 多 WiFi 盒子逐个体检，卡死的节点程序和防火墙自动修，完成后推送汇总。<a href="#" onclick="event.preventDefault();runNightly()">现在跑一次</a></div>
 <label>一键标准化加的「每天自动重启」时间（北京时间几点）</label><input id="s_rh" value="${esc(s.reboot_hour??7)}" placeholder="7">
 <label>外网测试地址</label><input id="s_tu" value="${esc(s.test_url)}">
 <div class="sec">自动切换节点</div><label>全部盒子</label><div style="display:flex;gap:8px"><button type="button" onclick="autoAll(true)">全部开启</button><button type="button" onclick="autoAll(false)">全部关闭</button></div>
 <div class="sec">掉线通知（可选）</div><label>企业微信/钉钉机器人 Webhook</label><input id="s_wh" value="${esc(s.notify_webhook)}">
 <label>Telegram Bot Token</label><input id="s_tt" value="${esc(s.telegram.bot_token)}"><label>Telegram Chat ID</label><input id="s_tc" value="${esc(s.telegram.chat_id)}">
 <div class="sec">面板登录与安全</div><label>面板用户名</label><input id="s_pu" value="${esc(s.panel_user)}"><label>新面板密码</label><input id="s_pp" type="password" placeholder="留空不改">
 <label>访问白名单</label><div><input id="s_ip" value="${esc(s.allow_ips||"")}" placeholder="留空 = 不限制；例如 1.2.3.4, 5.6.7.0/24" style="width:100%">
  <div class="muted small" style="margin-top:4px">你现在的 IP：<b>${esc(s.client_ip||"")}</b> <a href="javascript:void 0" onclick="const e=$('s_ip');e.value=(e.value?e.value+', ':'')+'${esc(s.client_ip||"")}'">加进去</a>。家里宽带 IP 会变的话慎用。密码连续错 5 次会锁定该 IP 30 分钟。</div></div>
 <label>备份 / 恢复</label><div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center"><a href="/api/backup" download><button type="button">⬇ 下载备份</button></a>
  <button type="button" onclick="$('s_rf').click()">⬆ 从备份恢复</button><input type="file" id="s_rf" accept=".json,application/json" hidden onchange="restoreCfg(this)">
  <span class="muted small">备份里有所有盒子的后台密码，请妥善保存</span></div>
 <div class="sec">面板版本</div><label>当前版本</label><div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap"><b>${esc(s.version||"未知")}</b>
  <button type="button" id="upBtn" onclick="checkUpdate()">检查更新</button><span id="upInfo" class="small muted"></span></div>
 <div class="full" style="display:flex;gap:8px;margin-top:6px"><button onclick="testNotify()">发送测试通知</button><button class="pri" style="margin-left:auto" onclick="saveSettings()">保存</button></div></div>`)}
async function restoreCfg(inp){const f=inp.files[0];inp.value="";if(!f)return;let c;
 try{c=JSON.parse(await f.text())}catch(e){return toast("读不了这个文件："+e.message)}
 if(!c||!Array.isArray(c.routers))return toast("这不是面板的备份文件");
 if(!await ask(`用这个备份覆盖当前配置？\n备份里有 ${c.routers.length} 台盒子。当前的盒子列表和设置都会被替换。`))return;
 try{const r=await api("/api/restore",{config:c});toast(`已恢复 ${r.count} 台盒子。如果面板密码不同，请用备份里的密码重新登录`,6000);closeM();setTimeout(()=>location.reload(),1500)}catch(e){toast(e.message,6000)}}
async function checkUpdate(){const b=$("upBtn"),info=$("upInfo");b.disabled=true;b.textContent="检查中…";
 try{const r=await api("/api/update/check",{});
  if(!r.has_update){info.innerHTML=`已经是最新版（${esc(r.latest)}）`;b.textContent="检查更新";b.disabled=false;return}
  info.innerHTML=`有新版本 <b>${esc(r.latest)}</b>（${esc(r.date)}）：${esc(r.message)}`;b.textContent="立即更新";b.disabled=false;b.classList.add("pri");b.onclick=doUpdate}
 catch(e){info.textContent=e.message;b.textContent="检查更新";b.disabled=false}}
async function doUpdate(){if(!await ask("更新面板？更新时面板会重启，大约 5 秒后自动刷新。\n（只更新面板程序，不会动你的盒子和配置）"))return;
 const b=$("upBtn");b.disabled=true;b.textContent="更新中…";
 try{const r=await api("/api/update/do",{});$("upInfo").textContent=`已更新到 ${r.version}，正在重启面板…`;
  for(let i=0;i<30;i++){await new Promise(z=>setTimeout(z,1500));try{const x=await fetch("/api/state");if(x.ok){location.reload();return}}catch(e){}}
  $("upInfo").textContent="面板还没起来，请稍后手动刷新"}
 catch(e){toast(e.message,6000);b.disabled=false;b.textContent="立即更新"}}
async function saveSettings(){const b={frps:{url:$("s_fu").value,user:$("s_fn").value,password:$("s_fp").value},router_host:$("s_rh").value,default_luci_user:$("s_du").value,
 default_luci_password:$("s_dp").value,check_interval_min:$("s_iv").value,nightly_hour:$("s_nh").value,reboot_hour:$("s_rh").value,test_url:$("s_tu").value,notify_webhook:$("s_wh").value,
 telegram:{bot_token:$("s_tt").value,chat_id:$("s_tc").value},panel_user:$("s_pu").value,panel_password:$("s_pp").value,
 allow_ips:$("s_ip").value,auto_import:$("s_ai").checked};
 try{await api("/api/settings/save",b);closeM();toast(b.panel_password?"已保存，面板密码已改，请重新登录":"已保存");load()}catch(e){toast(e.message)}}
async function testNotify(){try{await api("/api/settings/save",{frps:{},telegram:{bot_token:$("s_tt").value,chat_id:$("s_tc").value},notify_webhook:$("s_wh").value});await api("/api/settings/test_notify",{});toast("已发送，去看看收到没")}catch(e){toast(e.message)}}
load();setInterval(()=>{if(!CHK&&(S.checking||S.routers.some(r=>r.restarting)||Date.now()%20000<6000))load()},3000);
</script></body></html>"""


def main():
    host, port = CFG.get("listen_host", "0.0.0.0"), int(CFG.get("listen_port", 8899))
    if len(sys.argv) > 1 and sys.argv[1].isdigit():
        port = int(sys.argv[1])
    srv = ThreadingHTTPServer((host, port), Handler)
    load_status()
    threading.Thread(target=bg_loop, daemon=True).start()
    print(f"PassWall 面板已启动： http://{'127.0.0.1' if host in ('0.0.0.0','') else host}:{port}")
    print(f"登录账号：{CFG['panel_user']}   密码：{CFG['panel_password']}")
    print(f"配置文件：{CONFIG_PATH}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
