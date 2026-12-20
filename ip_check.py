# -*- coding: utf-8 -*-
"""查 IP 质量（顾客自检软件的查 IP 模块）。

只用标准库。规则来源：代理配置提示词\\查IP\\规则讨论_12-10.md（12-11 用户定稿）。
对外函数：
    check_ip(ip, proxy=None)      查一个 IP 的质量
    check_my_exit(proxy=None)     先拿当前出口 IP（拿到中国 IP = 没走代理），再查它的质量
    to_text(r)                    纯文本报告
proxy: None = 用系统代理；'' = 直连；'http://127.0.0.1:7897' = 指定代理。

结果里每一项都带：网站、项目、查到的值、状态、判据、网址（r['items']）。
状态：fail 不合格 / warn 注意 / ok 合格 / info 只显示。有一项 fail，整体就不合格。
分流测试、Cloudflare 定位、电脑时区不归本模块（归日常体检）。
"""
import base64
import gzip
from html import unescape
import contextlib
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import urllib.request
import urllib.error
import urllib.parse
import ipaddress
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed

VERSION = '2.11 (rules = 规则讨论_12-10.md, 2026-12-19)'
UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131 Safari/537.36'
TIMEOUT = 15
NOTE = '合格只代表能用，不代表马上能用；最准的还是用浏览器搜几次 Google，看弹不弹验证。'

# 主流运营商（按名字关键词匹配；香港 IP 直接不合格，所以不列）
CARRIERS = {
    'US': ['Verizon', 'AT&T', 'Comcast', 'Charter', 'Spectrum', 'Cox', 'T-Mobile', 'CenturyLink', 'Lumen',
           'Frontier', 'Optimum', 'Altice'],
    'GB': ['British Telecommunications', 'BT ', 'EE ', 'Sky ', 'Virgin Media', 'TalkTalk', 'Vodafone', 'O2',
           'Telefonica', 'Three', 'Hutchison', 'Hyperoptic', 'Plusnet'],
    'JP': ['NTT', 'OCN', 'Docomo', 'KDDI', 'SoftBank', 'Rakuten', 'So-net', 'Sony Network', 'NURO', 'BIGLOBE',
           'J:COM', 'JCOM', 'Jupiter Telecommunications', 'ASAHI Net'],
    'SG': ['Singtel', 'SingNet', 'StarHub', 'M1 ', 'M1 Limited', 'MyRepublic', 'ViewQwest'],
}
# Claude 明确不支持的地区（直接不合格）；其它不在官方支持名单里的国家只提醒
CLAUDE_DENY = {'CN': '中国大陆', 'HK': '香港', 'MO': '澳门', 'RU': '俄罗斯', 'BY': '白俄罗斯', 'IR': '伊朗',
               'KP': '朝鲜', 'CU': '古巴', 'SY': '叙利亚', 'VE': '委内瑞拉', 'AF': '阿富汗', 'MM': '缅甸'}
# 来源：https://www.anthropic.com/legal/supported-regions（12-11 抓取）。用国家代码。
UA_EXCLUDED = re.compile(r'crimea|sevastopol|simferopol|donetsk|mariupol|kherson|lu[hg]ansk|zaporizh|zaporozh', re.I)
CLAUDE_OK = set('''AL DZ AD AO AG AR AM AU AT AZ BS BH BD BB BE BZ BJ BT BO BA BW BR BN BG BF BI CV KH CM CA CF TD CL CO
KM CG CD CR CI HR CY CZ DK DJ DM DO EC EG SV GQ ER EE SZ ET FJ FI FR GA GM GE DE GH GR GD GT GN GW GY HT HN HU IS IN ID
IQ IE IL IT JM JP JO KZ KE KI KW KG LA LV LB LS LR LY LI LT LU MG MW MY MV ML MT MH MR MU MX FM MD MC MN ME MA MZ NA NR
NP NL NZ NI NE NG MK NO OM PK PW PS PA PG PY PE PH PL PT QA RO RW KN LC VC WS SM ST SA SN RS SC SL SG SK SI SO SB ZA KR
SS ES LK SD SR SE CH TW TJ TZ TH TL TG TO TT TN TR TM TV UG UA AE GB US UY UZ VU VA VN ZM ZW'''.split())

TZ_STD = {'America/New_York': -5, 'America/Detroit': -5, 'America/Chicago': -6, 'America/Denver': -7,
          'America/Phoenix': -7, 'America/Los_Angeles': -8, 'America/Anchorage': -9, 'Pacific/Honolulu': -10,
          'Europe/London': 0, 'Asia/Tokyo': 9, 'Asia/Singapore': 8, 'Asia/Hong_Kong': 8, 'Asia/Shanghai': 8}
CV_MANUAL_RULE = ('AbuseIPDB 大于 0 → 注意；多源投票（VPN/代理/Tor/机房/威胁/匿名）有一类 2/3 判是 → 不合格，1/3 → 注意；'
                  '11 源一致率低于 80% → 注意')

SITE = {'ip-api': 'ip-api.com', 'ipinfo': 'ipinfo.io', 'scamalytics': 'Scamalytics', 'iping': 'iping.cc',
        'coffee': 'ip.net.coffee', 'ip2location': 'IP2Location', 'ippure': 'IPPure', 'ipinfocv': 'IPinfo.CV'}
URL = {'ip-api': 'http://ip-api.com/json/{ip}', 'ipinfo': 'https://ipinfo.io/{ip}',
       'scamalytics': 'https://scamalytics.com/ip/{ip}', 'iping': 'https://www.iping.cc/ip/{ip}',
       'coffee': 'https://ip.net.coffee/ip/{ip}', 'ip2location': 'https://www.ip2location.com/{ip}',
       'ippure': 'https://ippure.com/?ip={ip}', 'ipinfocv': 'https://ipinfo.cv/ip/{ip}'}
IPAPI_FIELDS = ('status,message,query,country,countryCode,regionName,city,timezone,offset,'
                'isp,org,as,reverse,mobile,proxy,hosting')


# ---------------- 网络 ----------------
def _opener(proxy):
    if proxy is None:
        return urllib.request.build_opener()                       # 系统代理
    if proxy == '':
        return urllib.request.build_opener(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(urllib.request.ProxyHandler({'http': proxy, 'https': proxy}))


# 独立运行沿用标准库。由桌面版接入当前任务的停止信号。
pause = time.sleep

def log_way(row):
    IPPURE_LOG.append(row)

capture = subprocess.run

def checkpoint():
    pass

def _get(url, proxy):
    checkpoint()
    req = urllib.request.Request(url, headers={'User-Agent': UA})
    with _opener(proxy).open(req, timeout=TIMEOUT) as r:
        return r.read().decode('utf-8', 'replace')


def _try(fn, *a):
    t = time.time()
    try:
        return {'ok': True, 'data': fn(*a), 'error': '', 'sec': round(time.time() - t, 1)}
    except Exception as e:  # noqa
        return {'ok': False, 'data': None, 'error': (str(e) if isinstance(e, _Quota) else f'{type(e).__name__}: {e}'), 'sec': round(time.time() - t, 1)}


def no_retry(error):
    # 明确拒绝、限流、配额用尽时不自动重复同一请求
    return bool(re.search(r'HTTP Error (?:401|403|429)\b', str(error)) or QUOTA_MSG in str(error))

def _try_retry(fn, *a):
    """抓失败就隔几秒再试一次。"""
    checkpoint()
    r = _try(fn, *a)
    if r['ok'] or no_retry(r['error']) or r['sec'] >= RETRY_ONLY_IF_FAST:          # 第一次已经耗到时限了，再来一次多半还是一样，别再拖
        return r
    pause(RETRY_WAIT)
    r2 = _try(fn, *a)
    r2['sec'] = round(r['sec'] + RETRY_WAIT + r2['sec'], 1)          # 两次加起来的总耗时
    r2['tries'] = 2
    return r2


RETRY_WAIT = 3
RETRY_ONLY_IF_FAST = 30                                     # 第一次超过这么多秒就不重试


# 12-16：网页流量走代理，但 WebRTC 的 UDP 不归 --proxy-server 管；没开 TUN 的电脑上，被查的网站可能看到真实 IP → 不许它绕过代理
NO_RTC = '--force-webrtc-ip-handling-policy=disable_non_proxied_udp'
_BROWSERS = [r'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe',
             r'C:\Program Files\Microsoft\Edge\Application\msedge.exe',
             r'C:\Program Files\Google\Chrome\Application\chrome.exe',
             r'C:\Program Files (x86)\Google\Chrome\Application\chrome.exe']


def _render(url, proxy, budget_ms=12000, timeout=45):
    """用本机 Edge/Chrome 无界面打开网页，等 JS 跑完再取页面。Edge 返回空就换下一个浏览器。"""
    exes = _browsers()
    if not exes:
        raise RuntimeError('本机没有 Edge/Chrome')
    out = b''
    deadline = time.time() + timeout                       # 几个浏览器共用一个总时限，不是各 45 秒
    for exe in exes:
        left = deadline - time.time()
        if left < 3:
            break
        prof = tempfile.mkdtemp(prefix='ipcheck_')            # 每次单独的配置目录，几个页面可以同时开
        args = [exe, '--headless', '--disable-gpu', '--no-first-run', '--disable-extensions', NO_RTC,
                '--user-data-dir=' + prof, f'--virtual-time-budget={budget_ms}', '--dump-dom', url]
        if proxy == '':
            args.insert(1, '--no-proxy-server')
        elif proxy:
            args.insert(1, '--proxy-server=' + proxy)
        try:
            out = capture(args, capture_output=True, timeout=left, stdin=subprocess.DEVNULL,
                                 creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0)).stdout
            if len(out) <= 1000:
                _BAD_EXE.add(exe)                          # 没超时却什么都没给：这个浏览器在这台电脑上用不了，后面先用别的
        except subprocess.TimeoutExpired:
            out = b''
        finally:
            shutil.rmtree(prof, ignore_errors=True)
        if len(out) > 1000:
            break
    if len(out) <= 1000:
        raise RuntimeError('无界面浏览器没取到页面')
    return out.decode('utf-8', 'replace')


# ---------------- 边开边看的取页面方式（IPPure 用）----------------
# 老办法 _render 要等浏览器自己把整页跑完才一次性拿 DOM，慢的电脑超过 45 秒就白跑。
# 这里让浏览器开着，每 0.4 秒看一眼页面，要的内容齐了就收；时限还是 45 秒，收尾一定关浏览器、删临时资料。
class _RenderTimeout(RuntimeError):
    def __init__(self, msg, html=''):
        super().__init__(msg)
        self.html = html                                   # 超时前最后看到的页面，用来判断真正原因


class _Refused(RuntimeError):
    """网页打开了，但网站不给后台浏览器数据（12-16：有的电脑上 IPPure 的数据接口回 403）。"""


class _Quota(RuntimeError):
    """网站说今天的免费次数用完了（按出口 IP 算）。换什么浏览器都一样，不再试。"""


IPPURE_LOG = []                                            # IPPure 每一步用的什么办法、几秒、成没成：[(办法, 秒, 结果)]，软件写进报告
_QUOTA_AT = {}                                             # 哪个网站、什么时候说用完的：1 小时内不再去问
# 12-16：用用户自己的 Chrome 正常开一个窗口，读窗口里显示的字。由软件接上（参数 url, ready，返回网页内容）；
# 单独用本模块时是 None，就如实报「网站拒绝了后台查询」。
REAL_PAGE = None
_REAL_FIRST = set()                                        # 后台被拒绝过的网站：这次运行里后面直接用上面的办法，不再白等
_BAD_EXE = set()                                           # 一启动就退出的浏览器：这次运行里后面跳过它


def _browsers():
    have = [b for b in _BROWSERS if os.path.exists(b)]
    return [b for b in have if b not in _BAD_EXE] or have


class _WS:
    """只够用的 WebSocket 客户端（DevTools 协议），只用标准库。"""

    def __init__(self, url, timeout=15):
        host, rest = url[len('ws://'):].split('/', 1)
        h, port = host.split(':')
        self.s = socket.create_connection((h, int(port)), timeout=timeout)
        self.s.settimeout(timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        self.s.sendall((f'GET /{rest} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
                        f'Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n').encode())
        buf = b''
        while b'\r\n\r\n' not in buf:
            chunk = self.s.recv(4096)
            if not chunk:
                raise RuntimeError('DevTools 连接被关闭')
            buf += chunk
        self.buf = buf.split(b'\r\n\r\n', 1)[1]
        self.n = 0
        self.ev = []                                       # 浏览器推来的网络事件，看网站有没有拒绝

    def _read(self, n):
        while len(self.buf) < n:
            chunk = self.s.recv(65536)
            if not chunk:
                raise RuntimeError('DevTools 连接被关闭')
            self.buf += chunk
        d, self.buf = self.buf[:n], self.buf[n:]
        return d

    def _send(self, obj):
        data = json.dumps(obj).encode()
        n = len(data)
        hdr = bytearray([0x81])
        if n < 126:
            hdr.append(0x80 | n)
        elif n < 65536:
            hdr += bytes([0x80 | 126]) + struct.pack('>H', n)
        else:
            hdr += bytes([0x80 | 127]) + struct.pack('>Q', n)
        mask = os.urandom(4)
        self.s.sendall(bytes(hdr) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def _recv(self):
        msg = b''
        while True:
            b1, b2 = self._read(2)
            n = b2 & 0x7f
            if n == 126:
                n = struct.unpack('>H', self._read(2))[0]
            elif n == 127:
                n = struct.unpack('>Q', self._read(8))[0]
            msg += self._read(n)
            if b1 & 0x80:
                return json.loads(msg)

    def call(self, method, **params):
        self.n += 1
        self._send({'id': self.n, 'method': method, 'params': params})
        while True:
            m = self._recv()
            if m.get('id') == self.n:
                return m.get('result', m)
            if str(m.get('method', '')).startswith('Network.') and len(self.ev) < 4000:
                self.ev.append(m)

    def js(self, expr):
        r = self.call('Runtime.evaluate', expression=expr, returnByValue=True)
        return r.get('result', {}).get('value')

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


_LOCAL = urllib.request.build_opener(urllib.request.ProxyHandler({}))      # 连本机调试口不走代理


def _kill_tree(p):
    """只结束我们自己开的这个浏览器和它的子进程，不碰用户自己的窗口。"""
    try:
        subprocess.run(['taskkill', '/F', '/T', '/PID', str(p.pid)], capture_output=True, timeout=15,
                       stdin=subprocess.DEVNULL, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    except Exception:  # noqa
        pass
    try:
        p.kill()
    except Exception:  # noqa
        pass
    try:
        p.wait(5)
    except Exception:  # noqa
        pass


def _rm_dir(path, tries=20, wait=0.5):
    for _ in range(tries):                                 # 浏览器的子进程刚退出时文件还可能被占着，等一下再删
        try:
            shutil.rmtree(path)
        except FileNotFoundError:
            pass
        except OSError:
            time.sleep(wait)
            continue
        time.sleep(0.3)                                    # 刚被结束的进程可能还补写一下，隔一会儿确认真没了
        if not os.path.exists(path):
            return True
    shutil.rmtree(path, ignore_errors=True)
    return not os.path.exists(path)


def _sweep_stale(max_age=3600):
    """清掉以前异常退出遗留的临时资料目录（只动本模块建的 ipcheck_ 开头、超过 1 小时没动过的）。"""
    tmp = tempfile.gettempdir()
    try:
        names = os.listdir(tmp)
    except OSError:
        return
    for n in names:
        d = os.path.join(tmp, n)
        try:
            if n.startswith('ipcheck_') and os.path.isdir(d) and time.time() - os.path.getmtime(d) > max_age:
                shutil.rmtree(d, ignore_errors=True)
        except OSError:
            pass


@contextlib.contextmanager
def _browser_page(exe, proxy, deadline, *, window=False, flags=()):
    """开一个独立浏览器（临时资料目录、随机调试端口），给出连好的页面；出来时一定关掉并删资料。"""
    prof = tempfile.mkdtemp(prefix='ipcheck_')
    p = ws = None
    try:
        args = [exe, '--headless', '--disable-gpu', '--no-first-run', '--disable-extensions', NO_RTC,
                '--remote-debugging-port=0', '--user-data-dir=' + prof, 'about:blank']
        if proxy == '':
            args.insert(1, '--no-proxy-server')
        elif proxy:
            args.insert(1, '--proxy-server=' + proxy)
        start = {}
        if window:
            args.remove('--headless')
            args[1:1] = ['--no-default-browser-check', '--disable-sync', '--disable-background-networking', *flags]
            if os.name == 'nt':
                si = subprocess.STARTUPINFO()
                si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
                si.wShowWindow = 7  # SW_SHOWMINNOACTIVE，不抢焦点
                start['startupinfo'] = si
        checkpoint()
        p = subprocess.Popen(args, **start, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                             creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        port, port_file, gone = None, os.path.join(prof, 'DevToolsActivePort'), None
        while time.time() < deadline and port is None:
            if p.poll() is not None:                       # 有的电脑上 Edge 会换个进程接着跑，多等 5 秒再下结论
                gone = gone or time.time()
                if time.time() - gone > 5:
                    _BAD_EXE.add(exe)
                    raise RuntimeError('浏览器一启动就退出了')
            try:
                with open(port_file, encoding='utf-8') as f:
                    lines = f.read().split('\n')
                if len(lines) > 1 and lines[1]:
                    port = int(lines[0])
            except (OSError, ValueError):
                pass
            if port is None:
                pause(0.2)
        if port is None:
            raise _RenderTimeout('浏览器没在时限内启动')
        tabs = json.loads(_LOCAL.open(f'http://127.0.0.1:{port}/json/list', timeout=5).read())
        ws = _WS(next(t for t in tabs if t.get('type') == 'page')['webSocketDebuggerUrl'])
        yield ws
    finally:
        if ws:
            try:
                ws.call('Browser.close')                   # 先请浏览器自己正常退出
            except Exception:  # noqa
                pass
            ws.close()
        if p:
            try:
                p.wait(4)
            except Exception:  # noqa
                _kill_tree(p)                              # 4 秒还没退出就强制结束我们开的这个进程树
        _rm_dir(prof)


def _poll_until(get_html, ready, deadline, settle=8, log=None, now=time.time, sleep=time.sleep):
    """反复看页面。ready(html) 返回 0=还没有 / 1=够用但可能还有字段在加载 / 2=齐了。
    2 立刻收；1 再等 settle 秒（页面本来就没有的字段不能一直等），到点或到时限就收当时最新的那份；一直是 0 到时限就报超时。"""
    t0 = now()
    since, best, html = None, '', ''
    while True:
        html = get_html()
        lv = ready(html)
        if log:
            log(round(now() - t0, 1), html, lv)
        if lv >= 2:
            return html
        if lv == 1:
            best = html
            since = since if since is not None else now()
            if now() - since >= settle:
                return best
        else:
            since = None
        if now() >= deadline:
            if best:
                return best
            raise _RenderTimeout('页面在时限内没加载出要的内容', html)
        checkpoint()
        sleep(0.4)


def _render_until(url, proxy, ready, timeout=45, settle=8, log=None, block=(), refused=None):
    deadline = time.time() + timeout
    exes = _browsers()
    if not exes:
        raise RuntimeError('本机没有 Edge/Chrome')
    _sweep_stale()
    errs, last = [], ''
    for exe in exes:
        if time.time() >= deadline:
            break
        try:
            with _browser_page(exe, proxy, deadline) as ws:
                if block:                                  # 不下载用不着的图片/地图，省带宽
                    ws.call('Network.enable')
                    ws.call('Network.setBlockedURLs', urls=list(block))
                elif refused:
                    ws.call('Network.enable')
                ws.call('Page.navigate', url=url)

                def look():
                    h = ws.js('document.documentElement.outerHTML') or ''
                    if refused and not ready(h):
                        _quota_check(ws)
                    if refused and not ready(h) and refused(ws.ev):
                        raise _Refused('网站拒绝了后台查询')
                    return h
                return _poll_until(look, ready, deadline, settle, log)
        except (_Refused, _Quota):                         # 换个后台浏览器也一样，直接交给上一层
            raise
        except _RenderTimeout as e:                        # 时限用完了，不再换浏览器
            last = e.html or last
            errs.append(f'{os.path.basename(exe)}：{e}')
            break
        except Exception as e:  # noqa  这个浏览器起不来/连不上，换下一个
            errs.append(f'{os.path.basename(exe)}：{type(e).__name__}: {e}')
    msg = '；'.join(errs) or '无界面浏览器没取到页面'
    if time.time() >= deadline:
        raise _RenderTimeout(msg, last)
    raise RuntimeError(msg)                                # 不是超时：浏览器起不来/连不上


# ---------------- 解析（单独拆出来，方便离线测试） ----------------
def _flat(html):
    t = re.sub(r'<!--.*?-->|<script.*?</script>|<style.*?</style>|<svg.*?</svg>', '', html, flags=re.S)
    t = re.sub(r'<[^>]+>', '|', t)
    t = t.replace('&nbsp;', ' ').replace('&amp;', '&')
    return [x.strip() for x in re.split(r'\s*\|\s*', t) if x.strip()]


def _after(tk, label, start=0, skip_long=True):
    """label 那一格后面的第一个值（跳过 ⓘ 和长说明文字）。"""
    for i in range(start, len(tk)):
        if tk[i] == label:
            for v in tk[i + 1:i + 6]:
                if v == 'ⓘ' or (skip_long and (len(v) > 40 or v.endswith('。'))):
                    continue
                return v
    return None


def _idx(tk, label, start=0):
    for i in range(start, len(tk)):
        if tk[i] == label:
            return i
    return -1


def _pct(s):
    m = re.search(r'([\d.]+)\s*%', s or '')
    return float(m.group(1)) if m else None


def parse_ipapi(text):
    d = json.loads(text)
    if d.get('status') != 'success':
        raise ValueError(d.get('message') or 'ip-api failed')
    return d


def parse_ipinfo(html):
    tk = _flat(html)
    s = _idx(tk, 'Summary')
    if s < 0:
        raise ValueError('ipinfo 页面没有 Summary')
    loc = _after(tk, 'Location', s) or ''
    li = _idx(tk, 'Location', s)
    cc = ''
    for v in tk[li + 1:li + 8]:
        if re.fullmatch(r'[A-Z]{2}', v):
            cc = v
            break
    ai = _idx(tk, 'ASN', s)
    asn = ' '.join(x for x in tk[ai + 1:ai + 4] if x not in ('—', '-'))
    asn = re.sub(r'\s*#\d+$', '', asn)
    an = _idx(tk, 'Anonymization')
    d = {'city': loc.rstrip(', '), 'country': cc, 'asn': asn,
         'hostname': _after(tk, 'Hostname', s), 'company': _after(tk, 'Company', s),
         'hosted_domains': _after(tk, 'Hosted domains', s), 'privacy': _after(tk, 'Privacy', s),
         'anycast': _after(tk, 'Anycast', s), 'as_type': _after(tk, 'AS Type', s),
         'abuse': _after(tk, 'Abuse contact', s), 'timezone': _after(tk, 'Timezone', s)}
    for k in ('VPN', 'Proxy', 'Tor', 'Relay', 'Hosting', 'Residential Proxy'):
        d['anon_' + k] = _after(tk, k, an) if an >= 0 else None
    if d['privacy'] is None or d['as_type'] is None:
        raise ValueError('ipinfo 页面缺字段')
    return d


SCAM_PROXY = ['Anonymizing VPN', 'Tor Exit Node', 'Server', 'Public Proxy', 'Web Proxy', 'Search Engine Robot',
              'Residential Proxy']
SCAM_BL = ['Firehol', 'IP2ProxyLite', 'IPsum', 'Spamhaus', 'X4Bnet Spambot']


def parse_scamalytics(html):
    m = re.search(r'Fraud Score:\s*(\d+)', html)
    if not m:
        raise ValueError('no Fraud Score in page')
    tk = _flat(html)
    lv = re.search(r'potentially\s*(?:<[^>]+>\s*)*(very high|high|medium|low)', html, re.I)
    d = {'score': int(m.group(1)), 'level': (lv.group(1).lower() if lv else ''),
         'own_traffic': 'have no visibility into the web traffic directly' not in html,
         'isp': _after(tk, 'ISP Name'), 'country': _after(tk, 'Country Code')}
    di = _idx(tk, 'Does the connecting device reside in a datacenter?')
    d['Datacenter'] = _after(tk, 'Datacenter', di) if di >= 0 else None
    for k in SCAM_PROXY + SCAM_BL:
        d[k] = next((tk[i + 1] for i in range(len(tk) - 1) if tk[i] == k and tk[i + 1] in ('Yes', 'No')), None)
    return d


def parse_iping(html):
    t = re.sub(r'[\r\n]', ' ', html)
    t = re.sub(r'<[^>]*>', '|', t)
    tk = re.sub(r'\|[\|\s]*', '|', t)

    def g(pat, n=1):
        m = re.search(pat, tk)
        return ' '.join(m.group(i).strip() for i in range(1, n + 1)) if m else ''
    d = {'ip_type': g(r'IP Type:\|([^|]+)\|'),
         'usage': g(r'Usage Type[^|]{0,2}\|([^|]+)\|'),
         'threat': g(r'IP Threat Level:\|([^|]+)\|([^|]+)\|', 2),
         'is_proxy': g(r'Is Proxy[^|]{0,2}\|([^|]+)\|'),
         'shared': g(r'IP shared user count:\|[^|]*\|([^|]+)\|([^|]+)\|', 2)}
    if not any(d.values()):
        raise ValueError('iping page has no data')
    return d


def parse_coffee(html):
    """ip.net.coffee/ip/<ip> 浏览器渲染后的整页。"""
    tk = _flat(html)
    i = _idx(tk, '100 可信')
    score = None
    if i >= 0 and re.fullmatch(r'\d{1,3}', tk[i + 1]):
        score = int(tk[i + 1])
    else:
        m = re.search(r'"value":\s*"(\d+)/100"', html)
        score = int(m.group(1)) if m else None
    hu = next((x for x in tk if x.startswith('人类 ')), '')
    bo = next((x for x in tk if x.startswith('机器 ') and '%' in x), '')
    ni = _idx(tk, 'IP 原生性')
    d = {'score': score,
         'native': next((v for v in tk[ni + 1:ni + 4] if 'IP' in v), None) if ni >= 0 else None,
         'mark': _after(tk, '标记'), 'carrier_type': _after(tk, '运营商类型'),
         'human': _pct(hu), 'bot': _pct(bo), 'ai_app': _after(tk, 'AI应用'),
         'provider': _after(tk, '服务商'), 'asn_owner': _after(tk, 'ASN归属'), 'asn_type': _after(tk, 'ASN 自报类型'),
         'company': _after(tk, '企业信息'), 'bogon': _after(tk, 'Bogon / 广播'), 'risk_mark': _after(tk, '风险标记'),
         'abuse': _after(tk, '滥用等级'), 'honeypot': _after(tk, 'HTTP 蜜罐黑名单'), 'rpki': _after(tk, 'RPKI 状态'),
         'vpn': _after(tk, 'VPN'), 'proxy': _after(tk, '代理 (Proxy)'), 'tor': _after(tk, 'Tor'),
         'crawler': _after(tk, '爬虫/机器人'), 'location': None}
    li = _idx(tk, '综合地理源定位：')
    if li >= 0:
        d['location'] = tk[li + 1].split('（')[0] + (f'（各源最远相差 {tk[li + 2]}）' if 'km' in tk[li + 2] else '')
    if d['score'] is None and d['mark'] is None:
        raise ValueError('net.coffee 结果没加载出来')
    return d


def parse_coffee_score(html):
    """不渲染时的兜底：只从 JSON-LD 拿总分。"""
    m = re.search(r'"value":\s*"(\d+)/100"', html)
    if not m:
        raise ValueError('no trust score in page')
    return {'score': int(m.group(1)), 'score_only': True}


def _ip2_tokens(html):
    # 网站有时在表头里放入全角冒号、不换行空格或换行。
    return [' '.join(unescape(t).split()).rstrip(':：').rstrip() for t in _flat(html)]


def parse_ip2location(html):
    return _ip2_rows(_ip2_tokens(html))


def _ip2_rows(tk):
    start = _idx(tk, 'Geolocation Data')
    if start < 0: raise ValueError('no result table in page')
    end = _idx(tk, 'IP2Location.io IP Geolocation API', start + 1)
    if end < 0: raise ValueError('no result table in page')
    tk = tk[start:end]
    pi = _idx(tk, 'Proxy Data')
    ci = _idx(tk, 'Country')
    country = next((s[1:-1] for s in tk[ci+1:ci+4] if re.fullmatch(r'\[[A-Z]{2}\]', s)), '') if ci >= 0 else ''
    geo = {'usage_type':'Usage Type', 'as_usage_type':'AS Usage Type', 'category':'Category',
           'isp':'ISP', 'asn':'ASN', 'domain':'Domain', 'timezone':'Olson Time Zone',
           'city':'City', 'net_speed':'Net Speed'}
    proxy = {'anonymous_proxy':'Anonymous Proxy', 'proxy_type':'Proxy Type', 'proxy_usage_type':'Proxy Usage Type',
             'threat':'Threat', 'last_seen':'Last Seen', 'provider':'Provider', 'fraud_score':'Fraud Score'}
    labels = set(geo.values()) | set(proxy.values()) | {
        'IP Address','Country','Region','Zip Code','ZIP Code','Latitude','Longitude','Time Zone',
        'Proxy Data','Geolocation Data','AS','Address Type','District','Continent','MCC','MNC','Mobile Brand'}
    def value(part, label):
        v = _after(part, label, skip_long=False)
        return None if v in labels else v
    d = {k: value(tk[:pi] if pi >= 0 else tk, label) for k, label in geo.items()}
    d.update({k: value(tk[pi:], label) if pi >= 0 else None for k, label in proxy.items()})
    d['country'] = country
    raw = d.get('fraud_score') or ''
    d['fraud_score'] = int(raw) if re.fullmatch(r'\d{1,3}',raw) and int(raw)<=100 else None
    if d['anonymous_proxy'] not in ('Yes','No'): d['anonymous_proxy'] = None
    if not any(_loaded(d[k]) for k in ('usage_type','as_usage_type','anonymous_proxy','proxy_type')) and d['fraud_score'] is None:
        raise ValueError('ip2location fields missing')
    return d



def parse_ippure(html, ip):
    tk = _flat(html)
    i = -1
    for k in range(len(tk) - 1):
        if tk[k] == 'IP' and tk[k + 1] == ip:
            i = k
            break
    if i < 0:
        raise ValueError('IPPure 页面里没有这个 IP 的结果')
    tk = tk[i:i + 200]
    d = {'source': _after(tk, 'IP来源'), 'type': _after(tk, 'IP属性'), 'score': _after(tk, 'IPPure系数'),
         'asn': _after(tk, 'ASN')}
    bot = next((x for x in tk if x.startswith('bot ')), '')
    d['bot'] = _pct(bot)
    d['score_pct'] = _pct(d['score'])
    if not d['type'] and not d['score']:
        raise ValueError('IPPure 结果没加载出来')
    return d


class _CVAddressError(ValueError):
    pass


def _cv_check_target(tk, ip, pos):
    # 只认主卡片和详细信息的地址。标题、URL、附近 IP 列表里出现目标字符串不算命中。
    target = ipaddress.ip_address(ip)
    found = False
    for n in range(max(0,pos-18), min(len(tk)-1,pos+22)):
        if tk[n] not in ('IP','IP 地址','IP地址'): continue
        try:
            value = ipaddress.ip_address(tk[n+1])
        except ValueError:
            continue
        if value != target: raise _CVAddressError('网页 IP 与查询目标不符')
        found = True
    if not found: raise ValueError('网页没有可核对的 IP 地址')


def parse_ipinfocv(html, ip=None):
    """同一个解析器读取首次公开快照和渲染结果。查询路径必须提供目标地址。"""
    tk = [' '.join(unescape(t).split()) for t in _flat(html)]
    labels = {'网络类型','风险等级','安全标记','国家代码','时区','数据来源数','组织','详细信息',
              '运营商','省份 / 州','城市','缓存网段','国家 / 地区','IP 地址','IP地址','IP','这组数据说明什么'}
    tk = [v.rstrip(':：') if v.rstrip(':：') in labels else v for v in tk]
    pos = _idx(tk,'网络类型')
    if pos < 0: raise ValueError('IPinfo.CV 页面没有结果')
    if ip is not None: _cv_check_target(tk, ip, pos)
    tk = tk[pos:pos+65]
    if '这组数据说明什么' in tk: tk = tk[:tk.index('这组数据说明什么')]
    def values(label, count=1):
        j = _idx(tk,label)
        group = []
        if j >= 0:
            for v in tk[j+1:j+1+count]:
                if v in labels: break
                if _loaded(v) and v not in ('查询中','待加载'): group.append(v[:150])
        return group
    def val(label):
        return next(iter(values(label)),None)
    risk = values('风险等级',5)
    match = re.search(r'(?<![\d.\-])(\d{1,3})\s*/\s*100(?!\d)', ' '.join(risk))
    score = int(match[1]) if match and int(match[1]) <= 100 else None
    flag = '、'.join(values('安全标记',8)) or None
    country = val('国家代码')
    if country and not re.fullmatch('[A-Z]{2}', country): country = None
    return {'net_type':val('网络类型'), 'risk_level':risk[0] if risk and not re.match(r'^\d',risk[0]) else None,
            'score':score, 'flags':flag, 'country':country, 'timezone':val('时区'),
            'sources':val('数据来源数'), 'org':val('组织')}


def parse_cvtech(text, ip=None):
    """登记信息只作参考，不能替代安全分和网络类型。"""
    d = json.loads(text)
    if ip is not None: _same_ip(d,ip)
    if d.get('available') is not True:
        raise ValueError('IPinfo.CV 登记信息没有')
    result = {'registered_at':(d.get('registered_at') or '')[:10], 'last_changed':(d.get('last_changed') or '')[:10],
              'allocation_type':d.get('allocation_type'), 'netblock':d.get('netblock'),
              'network_name':d.get('network_name'), 'reg_org':d.get('org'), 'rpki':(d.get('rpki') or {}).get('status')}
    if not any(result.values()): raise ValueError('IPinfo.CV 登记信息没有')
    return result


# ---------------- 抓取 ----------------
def _f_ipapi(ip, proxy): return parse_ipapi(_get(f'http://ip-api.com/json/{ip}?fields={IPAPI_FIELDS}', proxy))
def _f_ipinfo(ip, proxy): return parse_ipinfo(_get(f'https://ipinfo.io/{ip}', proxy))
def _f_scam(ip, proxy): return parse_scamalytics(_get(f'https://scamalytics.com/ip/{ip}', proxy))
def _f_iping(ip, proxy): return parse_iping(_get(f'https://www.iping.cc/ip/{ip}', proxy))
def _resource(url, proxy, accept, timeout):
    checkpoint()
    req = urllib.request.Request(url, headers={'User-Agent':'ProxySelfCheck/4.9.11', 'Accept':accept, 'Accept-Encoding':'gzip'})
    with _opener(proxy).open(req, timeout=timeout) as response:
        encoding = response.headers.get('Content-Encoding','').lower()
        if encoding == 'gzip':
            with gzip.GzipFile(fileobj=response) as body:
                data = body.read(2_000_001)
        elif encoding in ('', 'identity'):
            data = response.read(2_000_001)
        else: raise ValueError('无法读取网站的压缩格式')
    checkpoint()
    if len(data) > 2_000_000:
        raise ValueError('查询响应过大')
    return data.decode('utf-8-sig', 'replace')


def _api_json(url, proxy):
    return json.loads(_resource(url, proxy, 'application/json', 6))


def _same_ip(d, target):
    if not isinstance(d, dict) or d.get('error') or not isinstance(d.get('ip'), str):
        raise ValueError('接口没有返回有效结果')
    if ipaddress.ip_address(d['ip']) != ipaddress.ip_address(target):
        raise ValueError('接口返回的 IP 与查询目标不符')


def parse_ip2_api(d, ip):
    """IP2Location.io 免密接口。AS 不等于 ISP，UTC 偏移不能当作 Olson 时区。"""
    _same_ip(d, ip)
    cc = d.get('country_code')
    if not isinstance(cc, str) or not re.fullmatch('[A-Z]{2}', cc) or type(d.get('is_proxy')) is not bool:
        raise ValueError('IP2Location 接口缺少国家或代理标记')
    result = {'country':cc, 'anonymous_proxy':'Yes' if d['is_proxy'] else 'No'}
    if isinstance(d.get('city_name'), str) and d['city_name'] not in ('', '-'):
        result['city'] = d['city_name'][:120]
    return result


def _ip2_page(ip, proxy):
    raw = _resource(URL['ip2location'].format(ip=ip), proxy, 'text/html', 6)
    tokens = _ip2_tokens(raw)
    start = _idx(tokens,'Geolocation Data')
    if start < 0: raise ValueError('IP2Location 未找到详情表')
    target = _after(tokens, 'IP Address', start)
    if not target or ipaddress.ip_address(target) != ipaddress.ip_address(ip):
        raise ValueError('IP2Location 未找到目标 IP 的详情表')
    return _ip2_rows(tokens)


def _short_error(error):
    text = str(error)
    m = re.search(r'HTTP(?: Error)? (\d{3})\b', text)
    if m: return 'HTTP ' + m[1]
    if '次数用完' in text: return '次数已用完'
    if '不符' in text: return 'IP 不匹配'
    if '人机验证' in text: return '需要人机验证'
    if '登记信息没有' in text: return '暂无记录'
    if 'Timeout' in text or 'timed out' in text or '超时' in text: return '超时'
    if '连接失败' in text: return '连接失败'
    return '未取得有效数据'


def _two_sources(api, page, early=None):
    # 不管哪一路先返回，先展示已核对的数据。最终判断仍等两路合并，以免掩盖冲突。
    if not api: return None, _try(page)
    with ThreadPoolExecutor(max_workers=2) as pool:
        web, basic = pool.submit(_try, page), pool.submit(_try, api)
        for future in as_completed((web, basic)):
            checkpoint()
            result = future.result()
            if early and result['ok']:
                early(result['data'])
                early = None
    checkpoint()
    return basic.result(), web.result()


def _proof(data, api, page, fields, methods=('官方接口','网页')):
    # 复核只展示白名单内的本次读数，绝不保存整页、原始响应、Cookie 或请求头。
    rows = []
    for method, part in zip(methods,(api,page)):
        if not part: continue
        values = part.get('data') or {}
        cells = []
        for k, name in fields:
            v = values.get(k)
            if v is None or v == '': continue
            if k == 'bot': v = f'{v:g}%'
            if k == 'score' and name == 'CV 安全分': v = f'{v}/100'
            cells.append([name, str(v)[:130]])
        rows.append({'method':method, 'seconds':part['sec'], 'fields':cells,
                     'error':'' if part['ok'] else _short_error(part['error'])})
    return dict(data, proof=rows)


_IP2_FIELDS = (('country','国家'),('city','城市'),('anonymous_proxy','代理标记'),('usage_type','用途'),
               ('as_usage_type','AS 用途'),('fraud_score','欺诈分'),('proxy_type','代理类型'),
               ('proxy_usage_type','代理用途'),('provider','代理商'),('threat','威胁'),('last_seen','上次发现'),
               ('isp','运营商'),('timezone','时区'),('asn','ASN'),('category','类别'),('net_speed','线路类型'))
_PURE_FIELDS = (('type','IP 属性'),('source','IP 来源'),('score','IPPure 系数'),('bot','机器占比'),('asn','ASN'))


def _f_ip2l(ip, proxy, early=None):
    target = str(ipaddress.ip_address(ip))
    api_url = 'https://api.ip2location.io/?ip=' + urllib.parse.quote(target)
    api, page = _two_sources(lambda: parse_ip2_api(_api_json(api_url, proxy), ip),
                             lambda: _ip2_page(target, proxy), early)
    base = api['data']
    if not page['ok']:
        if not base:
            raise RuntimeError('IP2Location 官方接口' + _short_error(api['error']) + '，网页' + _short_error(page['error']))
        result = dict(base, partial='官方接口已返回国家和代理标记。网页' + _short_error(page['error']) + '，缺用途、欺诈分等详情')
    else:
        result = dict(page['data'])
        missing = []
        if not _loaded(result.get('usage_type')):
            result.pop('usage_type',None)
            missing.append('用途')
        if result.get('fraud_score') is None: missing.append('欺诈分')
        if not result.get('anonymous_proxy'): missing.append('代理标记')
        if base:
            for key in ('country', 'city', 'anonymous_proxy'):
                if not _loaded(result.get(key)) and base.get(key): result[key] = base[key]
            if base['anonymous_proxy'] == 'Yes' and result['anonymous_proxy'] == 'No':
                result.update(anonymous_proxy='Yes', discrepancy='官方接口标为代理，网页未标记')
        if missing: result['partial'] = '网页缺少' + '、'.join(missing)
    return _proof(result, api, page, _IP2_FIELDS)



def parse_pure_api(d, ip):
    """my.ippure.com 只返回访问者。校验地址和类型，保留合法零分。"""
    _same_ip(d, ip)
    score = d.get('fraudScore')
    if (type(score) not in (int, float) or not 0 <= score <= 100 or
            type(d.get('isResidential')) is not bool or type(d.get('isBroadcast')) is not bool):
        raise ValueError('IPPure 接口缺少属性、来源或有效系数')
    return {'type': '住宅IP' if d['isResidential'] else '机房IP',
            'source': '广播IP' if d['isBroadcast'] else '原生IP',
            'score': f'{score:g}%', 'score_pct':score}


# 只取结果区域附近的可读文字。没有匹配的 IP 就不带回任何字段。
_PURE_TEXT = r"""(()=>{
  const body=document.body;if(!body)return '';
  const tree=document.createTreeWalker(body,NodeFilter.SHOW_TEXT);
  let node,prev='',rows=[];
  while((node=tree.nextNode())&&rows.length<170){
    const el=node.parentElement;
    if(!el||el.closest('script,style,svg,noscript,template,[hidden]'))continue;
    const s=node.data.trim().replace(/\s+/g,' ').replace(/[<>|]/g,' ').slice(0,250);
    if(!s)continue;
    if(/quota is exhausted|今日查询次数已用完/i.test(s))return '今日查询次数已用完';
    if(prev==='IP'&&/^[0-9a-f:.]+$/i.test(s)){
      if(rows.length)break;
      rows.push('IP');
    }
    if(rows.length)rows.push(s);
    prev=s.replace(/[:：]$/,'').trim();
  }
  return rows.join('|');
})()"""


def _pure_piece(html, ip):
    # 一帧里可能只有比例，也可能只有属性。必须先在同一结果区核对 IP。
    tk = [re.sub(r'(?<!:)[:：]$', '', ' '.join(t.split())) for t in _flat(html)]
    start = _idx(tk, 'IP')
    if start < 0 or start+1 >= len(tk): return {}
    try:
        if ipaddress.ip_address(tk[start+1]) != ipaddress.ip_address(ip): return {}
    except ValueError:
        return {}
    tk = tk[start+2:start+172]
    if 'IP' in tk: tk = tk[:tk.index('IP')]
    piece = {}
    for key,label,pattern in [('type','IP属性',r'住宅|机房|数据中心|IDC|托管|家庭|商业'),
                              ('source','IP来源',r'原生|广播'),('asn','ASN',r'^(?:AS)?\s*\d+')]:
        value = _after(tk,label)
        if _loaded(value) and re.search(pattern,value,re.I): piece[key] = value
    # 百分号、bot 和数字可能分别位于几个相邻的 span。禁止把别的字段误当成比例。
    for idx, word in enumerate(tk):
        line = ' '.join(tk[idx:idx+4])
        bot = re.match(r'^bot\s*[:：]?\s*(\d{1,3}(?:\.\d+)?)\s*[%％]',line,re.I)
        if bot and float(bot[1]) <= 100: piece['bot'] = float(bot[1])
        if word == 'IPPure系数':
            score = re.match(r'^IPPure系数\s+(\d{1,3}(?:\.\d+)?)\s*[%％]',line)
            if score and float(score[1]) <= 100:
                piece.update(score=score[1]+'%',score_pct=float(score[1]))
    return piece


def _pure_core(d):
    return bool(d.get('type')) and d.get('score_pct') is not None


def _pure_page(ip, proxy, exe, flags=()):
    """每次只访问一个目标页。只加载所需内容，在每帧内核对地址后再合并分批出现的字段。"""
    if not exe: raise RuntimeError('本机未找到浏览器')
    deadline = time.monotonic() + 20
    flags = (*flags, '--disable-background-timer-throttling', '--disable-renderer-backgrounding',
             '--disable-backgrounding-occluded-windows')
    with _browser_page(exe, proxy, deadline=time.time()+max(0,deadline-time.monotonic()), window=True, flags=flags) as ws:
        ws.call('Network.enable')
        # 只省略装饰性资源，保留样式、脚本和验证页面。
        ws.call('Network.setBlockedURLs', urls=['*.woff', '*.woff2', '*.ttf', '*.ico'])
        checkpoint()
        ws.call('Page.navigate', url=URL['ippure'].format(ip=ip))
        got = {}
        last = None
        settle = None
        checked = -1
        while True:
            checkpoint()
            text = ws.js(_PURE_TEXT) or ''
            if 'quota is exhausted' in text.lower() or '今日查询次数已用完' in text:
                _QUOTA_AT['ippure'] = time.time()
                raise _Quota(QUOTA_MSG)
            if text and text != last:
                last = text
                got.update(_pure_piece(text,ip))
                if _pure_core(got):
                    if got.get('source') and got.get('bot') is not None: return got
                    if settle is None: settle = time.monotonic() + 4
            if len(ws.ev) != checked:
                checked = len(ws.ev)
                _quota_check(ws)
                problem = _ippure_problem(ws.ev)
                if problem:
                    if _pure_core(got): return got
                    raise _Refused(problem)
            left = min(deadline,settle or deadline)-time.monotonic()
            if left <= 0:
                if _pure_core(got) or got.get('bot') is not None: return got
                raise _RenderTimeout('网页加载超时')
            pause(min(left, .15 if got else .24))



def _pure_basic(ip, proxy):
    result = _try(lambda: parse_pure_api(_api_json('https://my.ippure.com/v1/info', proxy), ip))
    log_way(('官方接口', result['sec'], '目标 IP 一致' if result['ok'] else _short_error(result['error'])))
    if not result['ok']: raise RuntimeError(_short_error(result['error']))
    return result['data']


def desktop_ippure(ip, proxy, current_exit, exe, flags=(), early=None):
    if time.time() - _QUOTA_AT.get('ippure', 0) < 3600: raise _Quota(QUOTA_MSG)
    ip = str(ipaddress.ip_address(ip))
    def page():
        frame = _pure_page(ip, proxy, exe, flags)
        d = frame if isinstance(frame,dict) else _pure_piece(frame,ip)
        if not _pure_core(d) and (not current_exit or d.get('bot') is None):
            raise ValueError('网页没有目标 IP 的属性和系数')
        return d
    def progress(data):
        if early and _pure_core(data): early(data)
    api, web = _two_sources((lambda: _pure_basic(ip, proxy)) if current_exit else None, page, progress)
    base = api and api['data']
    detail = dict(web['data'] or {})
    reason = _short_error(web['error'])
    log_way(('独立浏览器', web['sec'], '读到人机流量' if detail.get('bot') is not None else '部分字段' if detail else reason))
    if not detail:
        if base:
            result = dict(base,partial='官方接口已返回属性、来源和系数。网页' + reason + '，缺人机流量')
            return _proof(result,api,web,_PURE_FIELDS)
        if QUOTA_MSG in web['error']: raise _Quota(QUOTA_MSG)
        raise RuntimeError('IPPure ' + (('官方接口' + _short_error(api['error']) + '，') if api else '') + '网页' + reason)
    if base:
        # 只从已核对为同一 IP 的接口补值，保留两处各自的原始读数以供复核。
        for k in ('type','source','score_pct','score'):
            if detail.get(k) is None: detail[k] = base[k]
        conflict = []
        if ('住宅' in detail['type']) != ('住宅' in base['type']):
            conflict.append('属性')
            if '住宅' not in base['type']: detail['type'] = base['type']
        if ('原生' in detail['source']) != ('原生' in base['source']):
            conflict.append('来源')
            if '原生' not in base['source']: detail['source'] = base['source']
        if base['score_pct'] != detail['score_pct']:
            conflict.append('系数')
            if base['score_pct'] > detail['score_pct']:
                detail.update(score_pct=base['score_pct'], score=base['score'])
        if conflict: detail['discrepancy'] = '接口与网页的' + '、'.join(conflict) + '不同，按风险较高的结果判断'
    if not _pure_core(detail): raise RuntimeError('IPPure 网页缺少目标 IP 的属性和系数')
    missing = [name for key,name in [('source','来源'),('bot','人机流量')] if detail.get(key) is None]
    if missing: detail['partial'] = '网页缺少' + '、'.join(missing)
    return _proof(detail,api,web,_PURE_FIELDS)



def query_source(key, fn, ip, proxy):
    # 两路已经独立请求，禁止再把两路一起自动重跑。
    once = key in ('ip2location', 'coffee', 'ipinfocv') or (key == 'ippure' and REAL_PAGE)
    return (_try if once else _try_retry)(fn, ip, proxy)


_LOADING = re.compile(r'loading|加载|^[\s.…·\-–—]*$', re.I)


def _loaded(v):
    return bool(v) and not _LOADING.search(v)


def _ippure_level(ip):
    """IPPure 页面加载到哪了：0 还没有（含 IP 对不上、系数还是 Loading...）；1 类型和系数有了；2 来源、人机流量也有了。"""
    def level(html):
        try:
            d = parse_ippure(html, ip)
        except ValueError:
            return 0
        if not (_loaded(d['type']) and _loaded(d['score']) and d['score_pct'] is not None):
            return 0
        return 2 if _loaded(d['source']) and d['bot'] is not None else 1
    return level


def _cv_level(ip):
    def level(html):
        try:
            data = parse_ipinfocv(html, ip)
        except ValueError:
            return 0
        if not data['net_type']: return 0
        return 2 if data['score'] is not None else 1
    return level


def _why(parse, ip, loading_msg):
    """超时后，根据最后看到的页面说清是哪种原因（IP 对不上 / 一直在加载）。"""
    def f(html):
        if ip not in html:
            return '页面里没有这个 IP 的结果'
        try:
            parse(html)
        except ValueError as v:
            return str(v)
        return loading_msg
    return f


# 这些页面会下几 MB 的广告图、地图图块，和结果无关，挡掉更快（结果实测完全一样）
RENDER_BLOCK = ('*.png', '*.jpg', '*.jpeg', '*.gif', '*.woff2', '*tile.openstreetmap.org*', '*cloudflareinsights.com*')
IPPURE_BLOCK = RENDER_BLOCK


def _render_fast(url, proxy, level, name, why, budget_ms=12000, refused=None):
    """边开边看地取页面（最多 45 秒）。取不到就抛 RuntimeError，写明原因；调试口用不了才退回老办法。"""
    t0 = time.time()
    try:
        return _render_until(url, proxy, level, block=RENDER_BLOCK, refused=refused)
    except (_Refused, _Quota):
        raise
    except _RenderTimeout as e:
        if not e.html:
            raise RuntimeError(f'{name} 没取到页面（{e}）') from None
        raise RuntimeError(f'{name} {why(e.html)}（等满 45 秒）') from None
    except RuntimeError:                                   # 浏览器起不来/被拦 → 退回老办法，只用剩下的时间
        left = 45 - (time.time() - t0)
        if left < 10:
            raise
        return _render(url, proxy, budget_ms=budget_ms, timeout=int(left))


def _quota_check(ws):
    """IPPure 的数据接口回了 {"ok":false,"message":"The quota is exhausted, come back tomorrow"} 就抛 _Quota。"""
    seen = ws.__dict__.setdefault('quota_seen', set())
    urls = {}
    for m in list(ws.ev):
        p = m.get('params') or {}
        i = p.get('requestId')
        if m['method'] == 'Network.requestWillBeSent':
            r = p.get('request') or {}
            if r.get('method') != 'OPTIONS' and re.search(r'/api/info/(ip-basic|ip-risk)/', r.get('url', '')):
                urls[i] = 1
        elif m['method'] == 'Network.loadingFinished' and i in urls and i not in seen:
            seen.add(i)
            body = str((ws.call('Network.getResponseBody', requestId=i) or {}).get('body') or '')
            if re.search(r'"ok"\s*:\s*false', body) and 'quota' in body.lower():
                _QUOTA_AT['ippure'] = time.time()
                raise _Quota(QUOTA_MSG)


QUOTA_MSG = 'IPPure 今天的免费次数用完了（它按出口 IP 每天限次数），明天再查'


def _ippure_problem(ev):
    """IPPure 结果栏要的两个数据接口（ip-basic / ip-risk）被拒绝或没要到，结果栏就不会出来，不用再等。"""
    ids = {}
    for m in ev:
        p = m.get('params') or {}
        i = p.get('requestId')
        if m['method'] == 'Network.requestWillBeSent':
            r = p.get('request') or {}
            k = re.search(r'/api/info/(ip-basic|ip-risk)/', r.get('url', ''))
            if k and r.get('method') != 'OPTIONS':
                ids[i] = [k.group(1), None]
        elif i in ids:
            if m['method'] == 'Network.loadingFailed' and not p.get('canceled'):
                ids[i][1] = '连接失败'
            elif m['method'] == 'Network.responseReceived':
                status = (p.get('response') or {}).get('status', 0)
                ids[i][1] = f'HTTP {status}' if status >= 400 else ''
    by = {}
    for k, ok in ids.values():
        by.setdefault(k, []).append(ok)
    if len(by) == 2 and all(all(v) for v in by.values()):
        return '、'.join(k + ' ' + v[-1] for k, v in by.items())
    return ''

def _ippure_refused(ev):
    return bool(_ippure_problem(ev))

def _f_ippure(ip, proxy):
    url, lv = f'https://ippure.com/?ip={ip}', _ippure_level(ip)
    html = err = None
    problem = ''
    def refused(events):
        nonlocal problem
        problem = _ippure_problem(events)
        return bool(problem)
    if time.time() - _QUOTA_AT.get('ippure', 0) < 3600:
        raise _Quota(QUOTA_MSG)
    if 'ippure' not in _REAL_FIRST or not REAL_PAGE:
        t0 = time.time()
        try:
            html = _render_fast(url, proxy, lv, 'IPPure', _why(lambda h: parse_ippure(h, ip), ip, '结果一直停在「加载中」'),
                                refused=refused)
            log_way(('后台浏览器', round(time.time() - t0, 1), '读到了'))
        except _Quota:
            log_way(('后台浏览器', round(time.time() - t0, 1), '今天次数用完'))
            raise
        except RuntimeError as e:
            err = e
            log_way(('后台浏览器', round(time.time() - t0, 1), problem or ('接口没返回结果' if isinstance(e, _Refused) else '没读到')))
            if 'HTTP 429' in problem:
                raise RuntimeError('IPPure HTTP Error 429') from None
            if isinstance(e, _Refused):
                _REAL_FIRST.add('ippure')
    if html is None:
        checkpoint()
        if not REAL_PAGE:
            raise RuntimeError('IPPure 网站拒绝了后台查询') if isinstance(err, _Refused) else err
        html = REAL_PAGE(url, lv)                          # 后台不行 → 用用户自己的 Chrome 开一个窗口读
    d = parse_ippure(html, ip)
    if not _loaded(d['source']):
        d['source'] = None                                 # 页面没给来源，照旧当没有
    return d


_CV_FIELDS = (('net_type','网络类型'),('risk_level','风险等级'),('score','CV 安全分'),('flags','安全标记'),
              ('country','国家代码'),('timezone','时区'),('org','组织'),('sources','数据来源数'),
              ('registered_at','登记日期'),('last_changed','最近变更'),('allocation_type','分配类型'),
              ('reg_org','登记组织'),('network_name','网络名称'),('netblock','登记网段'),('rpki','RPKI'))


def _cv_merge(first, later):
    # 首屏已有的风险信息不能因二次渲染缺字段而消失。
    result = {**first, **{k:v for k,v in later.items() if v is not None}}
    if first.get('score') is not None and (later.get('score') is None or first['score'] < later['score']):
        result.update(score=first['score'],risk_level=first['risk_level'])
    if re.search('机房|云',first.get('net_type') or ''): result['net_type'] = first['net_type']
    result['flags'] = '、'.join(dict.fromkeys(x for row in (first,later) for x in (row.get('flags') or '').split('、') if x)) or None
    return result


def _cv_read(url, proxy, accept):
    # 仅对快速发生的临时网关错误或连接中断再试一次。限流、拒绝、超时不重发。
    start = time.monotonic()
    try:
        return _resource(url, proxy, accept, 6)
    except urllib.error.HTTPError as e:
        if e.code not in (502,503,504) or e.headers.get('Retry-After'): raise
    except (ConnectionResetError, ConnectionAbortedError):
        pass
    if time.monotonic()-start > 2: raise RuntimeError('连接失败')
    pause(.3)
    return _resource(url, proxy, accept, 4)


def _f_cv(ip, proxy, early=None):
    """普通快照和登记信息并行。正常首屏只下载一次；仅缺动态内容时使用临时浏览器。"""
    ip = str(ipaddress.ip_address(ip))
    url = URL['ipinfocv'].format(ip=ip)
    deadline = time.monotonic()+12
    browser = False
    def page():
        nonlocal browser
        raw = _cv_read(url,proxy,'text/html')
        checkpoint()
        if re.search(r'请(?:先)?完成(?:下方的?)?人机验证|verify you are human|<title>Just a moment',raw,re.I):
            raise _Refused('网页需要人机验证')
        try:
            first = parse_ipinfocv(raw,ip)
        except _CVAddressError:
            raise
        except ValueError:
            first = {}
        if first.get('net_type') and first.get('score') is not None:
            return first
        # 页面本身没有给出全部判定字段。保留一切已核实的字段，不延长本轮等待预算。
        left = deadline-time.monotonic()
        try:
            if left <= 0: raise _RenderTimeout('网页加载超时')
            checkpoint()
            browser = True
            html = _render_until(url,proxy,_cv_level(ip),timeout=left,settle=2,block=RENDER_BLOCK)
            data = _cv_merge(first,parse_ipinfocv(html,ip))
        except Exception:
            if not (first.get('net_type') or first.get('score') is not None or first.get('flags')): raise
            data = first
        if not (data.get('net_type') or data.get('score') is not None or data.get('flags')):
            raise ValueError('网页没有有效读数')
        return data

    def registry():
        target = 'https://ipinfo.cv/api/ip/technical?ip=' + urllib.parse.quote(ip)
        return parse_cvtech(_cv_read(target,proxy,'application/json'),ip)

    tech, web = _two_sources(registry,page,early)
    result = {**(web['data'] or {}), **(tech['data'] or {})}
    problem = _short_error(web['error'])
    if problem == 'HTTP 404':
        result['no_snapshot'] = True
        problem = '未收录这个 IP（404）'
    if not web['ok'] and not tech['ok']:
        raise RuntimeError('IPinfo.CV 网页' + problem + '，登记信息' + _short_error(tech['error']))
    messages = []
    if not web['ok']:
        messages.append('只查到登记信息，网页' + problem + '，没有网络类型和安全分')
    else:
        missing = [name for key,name in (('net_type','网络类型'),('score','安全分')) if result.get(key) is None]
        if missing: messages.append('网页缺少' + '、'.join(missing))
    if not tech['ok']: messages.append('登记信息' + _short_error(tech['error']))
    if messages: result['partial'] = '。'.join(messages)
    return _proof(result,tech,web,_CV_FIELDS,methods=('登记信息','网页快照（含浏览器补查）' if browser else '网页快照'))


def _f_coffee(ip, proxy):
    page = _try_retry(lambda: parse_coffee(_render(f'https://ip.net.coffee/ip/{ip}', proxy, budget_ms=15000)))
    if page['ok']:
        return page['data']
    return parse_coffee_score(_get(f'https://ip.net.coffee/ip/{ip}', proxy))   # 渲染两次都失败就只拿总分


SOURCES = {'ip-api': _f_ipapi, 'ipinfo': _f_ipinfo, 'scamalytics': _f_scam, 'iping': _f_iping,
           'coffee': _f_coffee, 'ip2location': _f_ip2l, 'ippure': _f_ippure, 'ipinfocv': _f_cv}


def fetch_all(ip, proxy=None):
    with ThreadPoolExecutor(max_workers=len(SOURCES)) as ex:
        # 每站自己处理必要的回退，外层不重复整组查询
        futs = {k: ex.submit(query_source, k, f, ip, proxy)
                for k, f in SOURCES.items()}
        return {k: f.result() for k, f in futs.items()}


# ---------------- 判断 ----------------
ST_ORDER = {'fail': 0, 'warn': 1, 'ok': 2, 'info': 3}
ST_ZH = {'fail': '❌ 不合格', 'warn': '⚠️ 注意', 'ok': '✅ 合格', 'info': 'ℹ️ 说明'}


def _bot_status(p):
    if p is None:
        return 'info'
    return 'ok' if p < 30 else ('warn' if p < 50 else 'fail')


def _carriers_hit(cc, *names):
    for c in CARRIERS.get(cc, []):
        if any(c.strip().lower() in (n or '').lower() for n in names):
            return c.strip()
    return None


def judge(ip, src):
    items = []

    def add(site, key, label, value, status, rule, code=None):
        items.append({'site': SITE.get(site, site), 'src': site, 'key': key, 'label': label,
                      'value': '' if value is None else str(value), 'status': status, 'rule': rule,
                      'url': URL[site].format(ip=ip) if site in URL else '', 'code': code or f'{site}.{key}'})

    def D(k):
        v = src.get(k)
        return v['data'] if v and v['ok'] and v['data'] else None

    a, b, sc, pg, cf, i2, pu, cv = (D(k) for k in SITE)

    # ---- ip-api
    if a:
        add('ip-api', 'hosting', '是否机房 hosting', a.get('hosting'), 'fail' if a.get('hosting') else 'ok',
            'True → 不合格；False → 合格')
        add('ip-api', 'proxy', '是否代理/VPN proxy', a.get('proxy'), 'fail' if a.get('proxy') else 'ok',
            'True → 不合格；False → 合格')
        add('ip-api', 'isp', '运营商 AS / ISP / Org', f"{a.get('as', '')} / {a.get('isp', '')} / {a.get('org', '')}",
            'info', '只显示；运营商是否主流、是否转租见下方「运营商」')
        if a.get('mobile'):
            add('ip-api', 'mobile', '手机网络', 'True', 'info', '只显示')
        if a.get('reverse'):
            add('ip-api', 'rdns', '反查域名', a['reverse'], 'info', '只显示；看一眼是不是以前某公司的服务器')

    # ---- ipinfo.io
    if b:
        add('ipinfo', 'privacy', 'Privacy', b['privacy'], 'fail' if b['privacy'] == 'True' else 'ok',
            'True → 不合格；False → 合格')
        add('ipinfo', 'anycast', 'Anycast', b['anycast'], 'fail' if b['anycast'] == 'True' else 'ok',
            'True → 不合格（CDN/大服务器 IP）；False → 合格')
        t = (b['as_type'] or '').lower()
        add('ipinfo', 'as_type', 'AS Type', b['as_type'],
            'ok' if t == 'isp' else 'fail' if t == 'hosting' else 'info' if t == 'business' else 'warn',
            'ISP → 合格；hosting → 不合格；business → 只显示；其它 → 注意')
        for k in ('VPN', 'Proxy', 'Tor', 'Relay', 'Hosting', 'Residential Proxy'):
            v = b.get('anon_' + k)
            if v is not None:
                add('ipinfo', 'anon_' + k, f'匿名检测 {k}', v, 'ok' if v == 'Not detected' else 'fail',
                    '检测到 → 不合格；Not detected → 合格')
        hd = b.get('hosted_domains')
        if hd is not None:
            n = int(re.sub(r'\D', '', hd) or 0)
            add('ipinfo', 'hosted_domains', 'Hosted domains（IP 上挂的网站数）', hd, 'warn' if n > 0 else 'ok',
                '大于 0 → 注意（家宽一般不挂网站）；0 → 合格')
        hn = b.get('hostname')
        if hn and hn not in ('—', '-'):
            bad = re.search(r'vps|server|cloud|host|dedicated|colo', hn, re.I)
            add('ipinfo', 'hostname', 'Hostname（主机名）', hn, 'warn' if bad else 'ok',
                '含 vps/server/cloud/host → 注意；运营商格式 → 合格')
        ab = b.get('abuse') or ''
        if ab:
            words = [w for w in re.findall(r'[a-z]{4,}', (b.get('asn') or '').lower()) if w not in ('communications', 'cable', 'business', 'internet', 'services', 'network')]
            own = any(w in ab.lower() for w in words)
            add('ipinfo', 'abuse', 'Abuse 联系人', ab, 'ok' if own else 'info',
                '是运营商的邮箱 → 合格（段还归运营商管）；是别家 → 只显示（段已转给它管）')

    # ---- Scamalytics
    if sc:
        lv, s_ = sc['level'], sc['score']
        if s_ < 10:
            st = 'ok'
        else:
            st = 'fail' if lv in ('high', 'very high') else 'warn'
        add('scamalytics', 'score', '欺诈分', f"{s_}（{lv or '?'}）" + ('' if sc['own_traffic'] else '，运营商平均分'), st,
            '<10 合格；10 以上注意；它判 high/very high → 不合格')
        add('scamalytics', 'datacenter', 'Datacenter', sc['Datacenter'],
            'fail' if sc['Datacenter'] == 'Yes' else 'ok' if sc['Datacenter'] == 'No' else 'info', 'Yes → 不合格；No → 合格')
        bad_p = [k for k in SCAM_PROXY if sc.get(k) == 'Yes']
        bad_b = [k for k in SCAM_BL if sc.get(k) == 'Yes']
        if not bad_p and not bad_b:
            add('scamalytics', 'all_green', '黑名单 5 项、代理 6 项、住宅代理 1 项', '全绿（都是 No）', 'ok',
                '代理/住宅代理任一 Yes → 不合格；黑名单任一 Yes → 注意')
        for k in bad_p:
            add('scamalytics', k, k, 'Yes', 'fail', 'Yes → 不合格')
        for k in bad_b:
            add('scamalytics', k, f'黑名单 {k}', 'Yes', 'warn', 'Yes → 注意（家宽 IP 循环分配，可能是上一个用户留下的）')

    # ---- iping
    if pg:
        t = (pg['ip_type'] or '').lower()
        if t:
            add('iping', 'ip_type', 'IP 类型（原生/广播）', pg['ip_type'], 'ok' if t == 'native' else 'fail',
                'native 原生 → 合格；其它（广播）→ 不合格')
        if pg['usage']:
            dc = re.search(r'DCH|IDC|Data|Hosting', pg['usage'], re.I)
            add('iping', 'usage', '使用类型', pg['usage'], 'fail' if dc else 'ok', '像机房（DCH/IDC/Hosting）→ 不合格')
        if pg['is_proxy']:
            add('iping', 'is_proxy', '是否代理', pg['is_proxy'], 'fail' if pg['is_proxy'].lower() == 'true' else 'ok',
                'true → 不合格')
        if pg['shared']:
            add('iping', 'shared', '共用人数', pg['shared'], 'ok' if '1-10' in pg['shared'] else 'warn',
                '1-10 → 合格；更多 → 注意')
        if pg['threat']:
            add('iping', 'threat', '威胁百分比', pg['threat'], 'info', '只显示（每次查都会变）')

    # ---- ip.net.coffee
    if cf:
        if cf.get('score') is not None:
            add('coffee', 'score', '评分', f"{cf['score']}/100", 'ok' if cf['score'] > 90 else 'warn',
                '>90 合格；≤90 注意')
        if not cf.get('score_only'):
            def cadd(key, label, v, st, rule):
                if v is not None:
                    add('coffee', key, label, v, st, rule)
            v = cf.get('native')
            cadd('native', 'IP 原生性', v, 'ok' if v and '原生' in v else 'fail', '原生 → 合格；广播 → 不合格')
            v = cf.get('mark')
            cadd('mark', '标记（IP 属性）', v, 'ok' if v and '住宅' in v else 'fail' if v and re.search('机房|数据中心|托管', v)
                 else 'warn', '住宅 → 合格；机房 → 不合格；其它 → 注意')
            cadd('carrier_type', '运营商类型', cf.get('carrier_type'), 'info', '只显示（Business 也能用）')
            cadd('bot', '人机流量（机器占比）', None if cf.get('bot') is None else f"机器 {cf['bot']}% / 人类 {cf.get('human')}%",
                 _bot_status(cf.get('bot')), '机器 <30% 合格；30~50% 注意；≥50% 不合格')
            v = cf.get('ai_app')
            cadd('ai_app', '场景评估 AI应用', v, 'ok' if v in ('极佳', '推荐') else 'warn', '极佳/推荐 → 合格；其它 → 注意')
            v = (cf.get('asn_type') or '').lower()
            cadd('asn_type', 'ASN 自报类型', cf.get('asn_type'),
                 'fail' if 'hosting' in v else 'ok' if re.search('residential|isp|backbone|cable|dsl|mobile', v) else 'info',
                 'residential/isp/backbone → 合格；hosting → 不合格')
            v = cf.get('bogon')
            cadd('bogon', 'Bogon / 广播', v, 'ok' if v and v.startswith('否') else 'fail', '否（公网可达）→ 合格；是 → 不合格')
            for key, label in (('risk_mark', '风险标记'), ('abuse', '滥用等级'), ('honeypot', 'HTTP 蜜罐黑名单')):
                v = cf.get(key)
                cadd(key, label, v, 'ok' if v and re.search('未发现|纯净', v) else 'warn', '无/纯净 → 合格；有记录 → 注意')
            v = cf.get('rpki')
            cadd('rpki', 'RPKI', v, 'warn' if v and 'Invalid' in v else 'ok', 'Valid/NotFound → 合格；Invalid → 注意（疑似路由劫持）')
            for key, label in (('vpn', 'VPN'), ('proxy', '代理'), ('tor', 'Tor'), ('crawler', '爬虫/机器人')):
                v = cf.get(key)
                cadd(key, label, v, 'ok' if v == '未检测到' else 'fail', '未检测到 → 合格；检测到 → 不合格')
            cadd('location', '多源地理位置', cf.get('location'), 'info', '只显示（城市对不上是正常的）')

    # ---- IP2Location
    if i2:
        for key, label in (('usage_type', 'Usage Type（用途）'), ('as_usage_type', 'AS Usage Type')):
            v = i2.get(key) or ''
            if v:
                add('ip2location', key, label, v, 'fail' if 'DCH' in v else 'ok' if re.search(r'\((ISP|MOB)\)', v) else 'warn',
                    'ISP/MOB → 合格；含 DCH（机房）→ 不合格；其它（COM/ORG…）→ 注意')
        v = i2.get('anonymous_proxy')
        if v in ('Yes', 'No'):
            add('ip2location', 'anonymous_proxy', 'Anonymous Proxy', v, 'fail' if v == 'Yes' else 'ok', 'Yes → 不合格')
        for key, label in (('proxy_type', 'Proxy Type'), ('proxy_usage_type', 'Proxy Usage Type'), ('provider', 'Provider（代理商）')):
            v = i2.get(key)
            if v is not None:
                add('ip2location', key, label, v, 'ok' if v in ('-', '') else 'fail', '- → 合格；有值（被代理库收录）→ 不合格')
        for key, label, rule in (('threat', 'Threat', '有标记 → 注意'), ('last_seen', 'Last Seen', '有日期（以前当过代理）→ 注意')):
            v = i2.get(key)
            if v is not None:
                add('ip2location', key, label, v, 'ok' if v in ('-', '') else 'warn', '- → 合格；' + rule)
        fs = i2.get('fraud_score')
        if fs is not None:
            add('ip2location', 'fraud_score', 'Fraud Score', fs, 'ok' if fs < 10 else 'warn' if fs < 70 else 'fail',
                '<10 合格；10~69 注意；70 以上（高风险）不合格')
        for key, label in [('category','Category'),('net_speed','Net Speed（线路类型）'),('country','国家'),('city','城市')]:
            if i2.get(key): add('ip2location', key, label, i2[key], 'info', '只显示')

    # ---- IPPure
    if pu:
        v = pu.get('type') or ''
        add('ippure', 'type', 'IP属性', v, 'ok' if '住宅' in v else 'fail' if re.search('机房|数据中心|IDC|托管', v) else 'warn',
            '住宅 → 合格；机房 → 不合格')
        v = pu.get('source') or ''
        if v:
            add('ippure', 'source', 'IP来源', v, 'ok' if '原生' in v else 'fail', '原生 → 合格；广播 → 不合格')
        p = pu.get('score_pct')
        add('ippure', 'score', 'IPPure系数', pu.get('score'), 'ok' if p is not None and p <= 15 else 'warn',
            '0~15% 极度纯净 → 合格；其它 → 注意')
        if pu.get('bot') is not None:
            add('ippure', 'bot', '人机流量（机器占比）', f"{pu['bot']}%", _bot_status(pu['bot']),
                '机器 <30% 合格；30~50% 注意；≥50% 不合格')

    for key, data in (('ip2location', i2), ('ippure', pu), ('ipinfocv', cv)):
        for field, label in (('partial','部分结果'),('discrepancy','来源差异')):
            if data and data.get(field): add(key, field, label, data[field], 'info', '仅按查到的字段判断')

    # ---- IPinfo.CV
    if cv:
        v = cv.get('net_type') or ''
        if v:
            add('ipinfocv', 'net_type', '网络类型', v, 'ok' if re.search('住宅|宽带|移动', v) else
                'fail' if re.search('机房|云', v) else 'warn', '住宅/宽带 → 合格；机房/云服务 → 不合格')
        else:                                              # 没数据不等于有问题
            add('ipinfocv', 'net_type', '网络类型',
                'IPinfo.CV 没有收录这个 IP' if cv.get('no_snapshot') else 'IPinfo.CV 这次没读到', 'info',
                '没有数据 → 只说明，不影响结果')
        if cv.get('score') is not None:
            add('ipinfocv', 'score', 'CV 安全分', f"{cv['score']}/100" + (f"（{cv['risk_level']}）" if cv.get('risk_level') else ''),
                'ok' if cv['score'] >= 90 else 'warn', '≥90 合格；<90 注意')
        if cv.get('flags'):
            hard = re.search('数据中心|机房|代理|VPN|Tor|匿名', cv['flags'])
            add('ipinfocv', 'flags', '安全标记', cv['flags'], 'fail' if hard else 'warn', '数据中心/代理/VPN → 不合格；其它标记 → 注意')
        if cv.get('sources'):
            add('ipinfocv', 'sources', '多源交叉的数据源数', cv.get('sources'), 'info', '只显示')
        if cv.get('registered_at'):
            add('ipinfocv', 'registered', 'RIR 登记日期 / 最近变更', f"{cv['registered_at']} / {cv.get('last_changed') or '?'}",
                'info', '只显示（最近才登记或刚换过主人的段，可能是新转租出去的）')
        if cv.get('allocation_type'):
            add('ipinfocv', 'allocation', '分配类型 / 登记名', f"{cv['allocation_type']} / {cv.get('reg_org') or '?'}（{cv.get('netblock')}）",
                'info', '只显示（Assignment = 运营商分给某个客户用）')
    items.append({'site': 'IPinfo.CV', 'src': 'ipinfocv', 'key': 'manual', 'label': 'AbuseIPDB、多源投票（可选，想看就自己查）',
                  'value': '程序不查这几项。想看的话：打开网址 → 输入这个 IP → 点查询 → 过一下人机验证',
                  'status': 'info', 'rule': CV_MANUAL_RULE, 'url': 'https://ipinfo.cv/', 'code': 'ipinfocv_manual'})

    # ---- 跨站：国家、Claude 地区、运营商、所在时区
    loc = _location(a, b, i2, cv, sc, cf)
    cc = loc['country']
    if cc:
        if cc in CLAUDE_DENY:
            add('ip-api', 'region', 'Claude 支持地区', f'{CLAUDE_DENY[cc]}（{cc}）', 'fail', 'Claude 不支持的地区 → 不合格',
                code='claude_region')
        elif cc not in CLAUDE_OK:
            add('ip-api', 'region', 'Claude 支持地区', cc, 'fail', '不在 Anthropic 官方支持名单（anthropic.com/legal/supported-regions）→ 不合格',
                code='claude_region')
        elif cc == 'UA':
            val, st = _ua_region(a, b, i2, cf)
            add('ip-api', 'region', 'Claude 支持地区', val, st,
                '官方名单写明乌克兰的克里米亚、顿涅茨克、赫尔松、卢甘斯克、扎波罗热除外：是这些地区 → 不合格；'
                '别的地区 → 合格；查不出地区 → 注意', code='claude_region')
        else:
            add('ip-api', 'region', 'Claude 支持地区', cc, 'ok', '在 Anthropic 官方支持名单里 → 合格',
                code='claude_region')
        if len(loc['country_votes']) > 1:
            add('ip-api', 'country_votes', '各网站说的国家', _votes_txt(loc['country_votes']), 'warn',
                '各网站国家一致 → 合格；有网站说是别的国家 → 注意', code='country_disagree')
    _carrier_items(ip, a, b, cf, i2, cc, add)
    if loc['timezone']:
        add('ip-api', 'tz', '最终所在地 → 建议时区', f"{loc['final']}（投票：{_votes_txt(loc['tz_votes'])}）", 'info',
            '时区按各网站多数为准，平票以 ipinfo 为准；城市取投中这个时区的网站；各网站不一致但同一国家 → 只显示',
            code='ip_timezone')

    # ---- 汇总
    items.sort(key=lambda x: ST_ORDER[x['status']])
    fails = [x for x in items if x['status'] == 'fail']
    warns = [x for x in items if x['status'] == 'warn']
    ok_n = sum(1 for v in src.values() if v['ok'])
    if fails:
        verdict = 'FAIL'
        head = '不合格：' + '；'.join(f"{x['site']} {x['label']}={x['value']}" for x in fails[:4]) + \
               (f' 等 {len(fails)} 项' if len(fails) > 4 else '')
    elif ok_n == 0:
        verdict, head = 'ERROR', '所有网站都没查到，检查网络/代理后重试'
    else:
        verdict = 'PASS'
        head = f'合格：查了 {ok_n} 个网站，没有一项不合格' + (f'（有 {len(warns)} 条注意）' if warns else '')
    partial_n = sum(bool((v.get('data') or {}).get('partial')) for v in src.values() if v.get('ok'))
    if partial_n:
        head += f'（{partial_n} 家只返回部分结果）'
    r = {'ip': ip, 'verdict': verdict, 'head': head, 'items': items, 'location': loc,
         'matrix': _matrix(a, b, sc, pg, cf, i2, pu, cv, loc, items), 'sources': src,
         'sources_failed': [k for k, v in src.items() if not v['ok']],
         'failed_detail': [{'key': k, 'site': SITE.get(k, k), 'error': v.get('error', ''), 'seconds': v.get('sec')}
                           for k, v in src.items() if not v['ok']],       # 每个没查到的网站：原因 + 耗时（写进报告用）
         'manual_links': [{'name': SITE[k], 'url': URL[k].format(ip=ip)} for k, v in src.items() if not v['ok']] +
                         [{'name': 'IPinfo.CV 实时查询（可选：AbuseIPDB / 多源投票）', 'url': 'https://ipinfo.cv/'}],
         'note': NOTE, 'version': VERSION}
    _compat(r)
    return r


def _carrier_items(ip, a, b, cf, i2, cc, add):
    """运营商：主流且自用 ✅；主流但转租 ⚠️；非主流 ⚠️（不推荐）；非主流且 IP2Location 用途不是 ISP/MOB ❌。"""
    asname = ' / '.join(dict.fromkeys(x for x in [(a or {}).get('as'), (b or {}).get('asn'), (cf or {}).get('provider'),
                                                  (cf or {}).get('asn_owner')] if x))
    if not asname:
        return
    users = [x for x in [(a or {}).get('isp'), (a or {}).get('org'), (b or {}).get('company'), (cf or {}).get('company'),
                         (i2 or {}).get('isp')] if x]
    ev = f"ASN：{asname}；实际使用公司：{' / '.join(dict.fromkeys(users)) or '?'}"
    if cc not in CARRIERS:
        add('ip-api', 'carrier', '运营商', ev, 'info', f'没有 {cc} 的主流运营商名单，只显示', code='carrier')
        return
    hit = _carriers_hit(cc, asname)
    if hit:
        leased = [u for u in users if hit.lower() not in u.lower() and not _carriers_hit(cc, u)]
        if leased:
            add('ip-api', 'carrier', '运营商', f"{hit} 的段转租给了 {' / '.join(dict.fromkeys(leased))}（{ev}）", 'warn',
                '主流运营商自用 → 合格；主流但转租给别家 → 注意（多数能用，出问题概率高一点）', code='leased')
        else:
            add('ip-api', 'carrier', '运营商', f'{hit} 自己在用（{ev}）', 'ok', '主流运营商自用 → 合格', code='carrier_own')
        return
    ut = (i2 or {}).get('usage_type') or ''
    if ut and not re.search(r'\((ISP|MOB)\)', ut):
        add('ip-api', 'carrier', '运营商', f'不是主流运营商，IP2Location 用途 {ut}（{ev}）', 'fail',
            '非主流运营商且用途不是 ISP/手机 → 不合格（多半是包装出来的）', code='not_carrier')
    else:
        add('ip-api', 'carrier', '运营商', f'不是主流运营商（{ev}）', 'warn',
            '非主流运营商 → 注意：不推荐，建议换主流运营商的 IP', code='not_carrier')


def _ua_region(a, b, i2, cf):
    """乌克兰 IP：看各站给的地区/城市名是不是官方除外的 5 个地区。返回（显示值, 状态）。"""
    region = (a or {}).get('regionName') or ''
    texts = [region, (a or {}).get('city'), (b or {}).get('city'), (i2 or {}).get('city'), (cf or {}).get('location')]
    hit = UA_EXCLUDED.search(' | '.join(t for t in texts if t))
    if hit:
        return f'UA 除外地区（{hit.group(0)}）', 'fail'
    if region:
        return f'UA，{region}', 'ok'
    return 'UA，查不出是哪个地区', 'warn'


def _votes_txt(v):
    return '；'.join(f"{k}：{'、'.join(s)}" for k, s in sorted(v.items(), key=lambda x: -len(x[1])))


def _location(a, b, i2, cv, sc, cf):
    tzv, ccv = {}, {}

    def vote(dic, val, site):
        if val:
            dic.setdefault(val, []).append(site)
    vote(tzv, (a or {}).get('timezone'), 'ip-api')
    vote(tzv, (b or {}).get('timezone'), 'ipinfo')
    vote(tzv, (i2 or {}).get('timezone'), 'IP2Location')
    vote(tzv, (cv or {}).get('timezone'), 'IPinfo.CV')
    vote(ccv, (a or {}).get('countryCode'), 'ip-api')
    vote(ccv, (b or {}).get('country'), 'ipinfo')
    vote(ccv, (i2 or {}).get('country'), 'IP2Location')
    vote(ccv, (cv or {}).get('country'), 'IPinfo.CV')
    vote(ccv, (sc or {}).get('country'), 'Scamalytics')

    def pick(dic):
        if not dic:
            return ''
        top = max(len(s) for s in dic.values())
        cands = [k for k, s in dic.items() if len(s) == top]
        for k in cands:
            if 'ipinfo' in dic[k]:
                return k
        return cands[0]
    tz, cc = pick(tzv), pick(ccv)
    cities = [((b or {}).get('timezone'), (b or {}).get('city')),
              ((a or {}).get('timezone'), ', '.join(x for x in [(a or {}).get('city'), (a or {}).get('regionName')] if x)),
              ((i2 or {}).get('timezone'), (i2 or {}).get('city'))]
    city = next((c for t, c in cities if c and t == tz), '') or next((c for t, c in cities if c), '')
    off = None
    if a and a.get('timezone') == tz and a.get('offset') is not None:
        off = a['offset'] / 3600
    elif tz in TZ_STD:
        off = TZ_STD[tz]
    utc = '' if off is None else 'UTC' + (f'{off:+g}' if off else '')
    final = f"{city or '?'}（{cc}）→ {tz}" + (f'（{utc}）' if utc else '') if tz else ''
    return {'timezone': tz, 'utc': utc, 'tz_votes': tzv, 'country': cc, 'country_votes': ccv, 'city': city,
            'final': final, 'coffee_location': (cf or {}).get('location', '')}


def _matrix(a, b, sc, pg, cf, i2, pu, cv, loc, items=()):
    """同一件事各网站怎么说，排成一行（多源对照）。yes 判断「这个站说是」，用来算 x/n。"""
    rows = []

    def row(dim, vals, rule, status_fn, yes=None, word=''):
        vals = {k: v for k, v in vals.items() if v not in (None, '')}
        if not vals:
            return
        r = {'dim': dim, 'values': vals, 'status': status_fn(vals), 'rule': rule, 'count': ''}
        if yes:
            n = sum(1 for v in vals.values() if yes(v))
            r['count'] = f'{n}/{len(vals)} 站说是{word}'
            r['status'] = 'fail' if n else 'ok'
        rows.append(r)
    a, b, sc, pg, cf, i2, pu, cv = (x or {} for x in (a, b, sc, pg, cf, i2, pu, cv))
    dc = {'ip-api': ('机房' if a.get('hosting') else '非机房') if a else None,
          'ipinfo': ('机房' if b.get('anon_Hosting') not in (None, 'Not detected') or (b.get('as_type') or '').lower() == 'hosting'
                     else '非机房') if b else None,
          'Scamalytics': {'Yes': '机房', 'No': '非机房'}.get(sc.get('Datacenter')),
          'iping': ('机房' if re.search(r'DCH|IDC|Data|Hosting', pg.get('usage') or '', re.I) else pg.get('usage')) if pg.get('usage') else None,
          'ip.net.coffee': cf.get('mark'), 'IP2Location': i2.get('usage_type'), 'IPPure': pu.get('type'),
          'IPinfo.CV': cv.get('net_type')}
    row('住宅还是机房', dc, '任一网站说是机房 → 不合格', lambda v: 'ok',
        yes=lambda x: x != '非机房' and bool(re.search('机房|数据中心|DCH|托管|云服务', x)), word='机房')
    nat = {'iping': pg.get('ip_type'), 'ip.net.coffee': cf.get('native'), 'IPPure': pu.get('source')}
    row('原生还是广播', nat, '任一网站说是广播 → 不合格', lambda v: 'ok',
        yes=lambda x: not ('native' in x.lower() or '原生' in x), word='广播')
    px = {'ip-api': ('代理' if a.get('proxy') else '无') if a else None,
          'ipinfo': ('、'.join(k for k in ('VPN', 'Proxy', 'Tor', 'Relay', 'Residential Proxy')
                              if b.get('anon_' + k) not in (None, 'Not detected')) or '无') if b else None,
          'Scamalytics': ('、'.join(k for k in SCAM_PROXY if sc.get(k) == 'Yes') or '无') if sc else None,
          'iping': ('代理' if (pg.get('is_proxy') or '').lower() == 'true' else '无') if pg.get('is_proxy') else None,
          'ip.net.coffee': ('、'.join(k for k in ('vpn', 'proxy', 'tor', 'crawler') if cf.get(k) not in (None, '未检测到')) or '无')
          if cf and not cf.get('score_only') else None,
          'IP2Location': (i2['proxy_type'] if i2.get('proxy_type') not in (None, '-', '')
                          else {'Yes':'代理', 'No':'无'}.get(i2.get('anonymous_proxy')))}
    row('代理 / VPN', px, '任一网站检测到 → 不合格', lambda v: 'ok', yes=lambda x: x != '无', word='代理')
    # 纯净度 / 欺诈分：状态取各站对应项里最差的
    pure_codes = {'scamalytics.score', 'coffee.score', 'ippure.score', 'ip2location.fraud_score', 'ipinfocv.score'}
    pure_st = [x['status'] for x in items if x['code'] in pure_codes and x['status'] != 'info']
    pure = {'Scamalytics 欺诈分': sc.get('score'), 'ip.net.coffee 评分': cf.get('score'),
            'IPPure 系数': pu.get('score'), 'IP2Location 欺诈分': i2.get('fraud_score'),
            'IPinfo.CV 安全分': cv.get('score'), 'iping 威胁': pg.get('threat')}
    row('纯净度 / 欺诈分', pure, '各站自己的线（见上面各项）；有一项注意 → 注意',
        lambda v: min(pure_st, key=lambda s_: ST_ORDER[s_]) if pure_st else 'info')
    # 人机流量、国家：各站一致就按那个，有分歧（少数派）→ 注意
    bot = {'ip.net.coffee': cf.get('bot'), 'IPPure': pu.get('bot')}

    def bot_st(v):
        sts = {_bot_status(x) for x in v.values()}
        return sts.pop() if len(sts) == 1 else 'warn'
    row('人机流量（机器占比 %）', bot, '各站都 <30% 合格；都 ≥50% 不合格；各站说法不一样 → 注意', bot_st)
    row('国家', {s_: k for k, ss in loc['country_votes'].items() for s_ in ss}, '都一致 → 合格；有少数派 → 注意',
        lambda v: 'ok' if len(set(v.values())) == 1 else 'warn')
    row('时区', {s_: k for k, ss in loc['tz_votes'].items() for s_ in ss}, '多数为准；同一国家内不一致只显示',
        lambda v: 'info')
    co = {'ip-api': f"{a.get('isp', '')} / {a.get('org', '')}" if a else None, 'ipinfo': b.get('company'),
          'ip.net.coffee': cf.get('company'), 'IP2Location': i2.get('isp'), 'IPinfo.CV 登记': cv.get('reg_org')}
    row('实际使用公司', co, '和 ASN 运营商不是同一家 → 转租（注意，见「运营商」项）', lambda v: 'info')
    return rows


def _compat(r):
    """兼容旧界面字段：fails / warns / goods / infos（每条带 evidence），checked，head_evidence。"""
    def conv(x):
        return {'code': x['code'], 'msg': f"{x['site']}　{x['label']}：{x['value']}",
                'evidence': [{'site': x['site'], 'text': f"查到 {x['value']}；判据：{x['rule']}", 'url': x['url']}]}
    by = {'fail': 'fails', 'warn': 'warns', 'ok': 'goods', 'info': 'infos'}
    for k in by.values():
        r[k] = []
    for x in r['items']:
        r[by[x['status']]].append(conv(x))
    src = r['sources']
    r['checked'] = []
    for k, name in SITE.items():
        if k not in src:
            continue
        mine = [x for x in r['items'] if x['src'] == k]
        cnt = Counter(x['status'] for x in mine)
        res = ('；'.join(f"{ST_ZH[s]} {n}" for s, n in sorted(cnt.items(), key=lambda y: ST_ORDER[y[0]]))
               if src[k]['ok'] else '这次没自动查到，请在浏览器里看（下方链接）')
        partial = (src[k].get('data') or {}).get('partial') if src[k]['ok'] else ''
        if partial: res = '部分结果，' + partial + '。' + res
        r['checked'].append({'name': name, 'ok': src[k]['ok'], 'result': res, 'url': URL[k].format(ip=r['ip'])})
    r['head_evidence'] = [{'site': c['name'], 'text': c['result'], 'url': c['url']} for c in r['checked']]


def check_ip(ip, proxy=None):
    t0 = time.time()
    ip = ip.strip()
    r = judge(ip, fetch_all(ip, proxy))
    r['seconds'] = round(time.time() - t0, 1)
    return r


# ---------------- 查当前出口 ----------------
def check_my_exit(proxy=None):
    """拿当前出口 IP 再查质量。电脑时区对比不在这里做（归日常体检）。"""
    t0 = time.time()
    e1 = _try(lambda: json.loads(_get(f'http://ip-api.com/json/?fields={IPAPI_FIELDS}', proxy)))
    e2 = _try(lambda: json.loads(_get('https://ipinfo.io/json', proxy)))
    ip = (e1['data'] or {}).get('query') or (e2['data'] or {}).get('ip')
    base = {'exit': {'ip-api': e1, 'ipinfo': e2}, 'exit_ip': ip}
    if not ip:
        return {**base, 'ip': '', 'verdict': 'ERROR', 'head': '拿不到出口 IP，检查网络/代理后重试', 'items': [],
                'fails': [], 'warns': [], 'goods': [], 'infos': [], 'seconds': round(time.time() - t0, 1)}
    cc = (e1['data'] or {}).get('countryCode') or (e2['data'] or {}).get('country')
    if cc == 'CN':
        it = {'site': 'ip-api.com', 'src': 'ip-api', 'key': 'exit', 'label': '当前出口', 'value': f'中国 IP {ip}',
              'status': 'fail', 'rule': '出口是中国 IP → 没走代理', 'url': 'http://ip-api.com/json/', 'code': 'no_proxy'}
        r = {**base, 'ip': ip, 'verdict': 'NO_PROXY', 'head': f'这次没走代理：出口是国内 IP {ip}。先打开代理再查',
             'items': [it], 'sources': {}, 'note': NOTE, 'version': VERSION}
        _compat(r)
        r['seconds'] = round(time.time() - t0, 1)
        return r
    r = check_ip(ip, proxy)
    r.update(base)
    ip2 = (e2['data'] or {}).get('ip') if e2['ok'] else None
    if ip2 and ip2 != ip:
        r['items'].append({'site': 'ip-api / ipinfo', 'src': 'ip-api', 'key': 'exit_mismatch', 'label': 'http 和 https 出口',
                           'value': f'{ip} / {ip2}', 'status': 'warn', 'rule': '两个出口不一样 → 注意（有流量走了别的线路）',
                           'url': 'http://ip-api.com/json/', 'code': 'exit_mismatch'})
        r['items'].sort(key=lambda x: ST_ORDER[x['status']])
        _compat(r)
    r['seconds'] = round(time.time() - t0, 1)
    return r


# ---------------- 文本报告 ----------------
def to_text(r):
    out = [r['head'], f"IP：{r.get('ip', '')}   用时 {r.get('seconds', '?')} 秒   规则版本 {VERSION}"]
    loc = r.get('location') or {}
    if loc.get('final'):
        out.append(f"最终所在地：{loc['final']}")
    for st in ('fail', 'warn', 'ok', 'info'):
        xs = [x for x in r.get('items', []) if x['status'] == st]
        if xs:
            out.append(f'【{ST_ZH[st]}】')
            for x in xs:
                out.append(f"  - {x['site']}　{x['label']}：{x['value']}")
                out.append(f"      判据：{x['rule']}　{x['url']}")
    if r.get('matrix'):
        out.append('【多源对照】')
        for m in r['matrix']:
            vals = '；'.join(f'{k}={v}' for k, v in m['values'].items())
            cnt = f"，{m['count']}" if m.get('count') else ''
            out.append(f"  - {m['dim']}（{ST_ZH[m['status']]}{cnt}）：{vals}")
    if r.get('sources_failed'):
        out.append('没查到的网站：' + '、'.join(SITE.get(k, k) for k in r['sources_failed']))
        for d in r.get('failed_detail', []):
            out.append(f"  {d['site']}：{d['error'] or '没有返回'}" + (f"（用了 {d['seconds']} 秒）" if d.get('seconds') is not None else ''))
    for l in r.get('manual_links', []):
        out.append(f"手动再看：{l['name']} {l['url']}")
    out.append(r.get('note', NOTE))
    return '\n'.join(out)


if __name__ == '__main__':
    import sys
    args = sys.argv[1:]
    print(to_text(check_ip(args[0]) if args else check_my_exit()))
