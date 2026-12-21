# 代理自检 v2（2026-12-08 Claude 写）。Windows + Clash Verge Rev（Mihomo），带界面，打包成 exe 给顾客用。
# 合并：代理体检.py v1.2、电脑干净检查_只读.ps1、查IP\check-ip.ps1（只调用）、断线自查的分段判定、断网开关 guard status / off。
# 规矩：默认只读；不 DELETE /connections；不切跳板、不选 DIRECT；会改东西的只有「关闭断网开关」，要二次确认；报告里打码凭据。
import base64, shutil, hashlib, os, re, sys, json, time, glob, socket, ctypes, tempfile, threading, subprocess, queue, urllib.request, urllib.parse, winreg
import http.server, secrets

from concurrent.futures import ThreadPoolExecutor
import select
from functools import wraps

import ipaddress
from contextlib import contextmanager
VERSION = 'v4.9.23'
NOT_EXIT_IPS = []          # 出口 IP 不能是这些（比如 VPS 的 IP）；不填就只查是不是海外
DNS_SITES_MAX = 60         # DNS 泄露测试网站最多等的秒数（从开跑算起）
SLOW_MS = 1500             # Claude（经出口）测速超过这个毫秒数算慢（12-12：平时 270–490ms，取约 3 倍）
BROWSER_SECONDS = 90       # 浏览器实测最长秒数；最少 30 秒，Claude 连上后 15 秒没有新网站就提前结束
NOWIN = 0x08000000         # 子进程不弹黑窗口

HERE = getattr(sys, '_MEIPASS', os.path.dirname(os.path.abspath(__file__)))
def script(name):
    p = os.path.join(HERE, '脚本', name)
    if os.path.exists(p): return p
    src = {'check-ip.ps1': r'..\..\查IP\check-ip.ps1', '电脑干净检查_只读.ps1': r'..\..\电脑干净检查_只读.ps1'}[name]
    return os.path.normpath(os.path.join(HERE, src))
GUARD = r'C:\ProgramData\clash-guard'

# 每次启动分配新编号。每日两段共用一个信号，独立查 IP 和单站重查各自隔离。
class CheckStopped(BaseException):
    """只在检查边界处理，不能被各站的 except Exception 当成网络故障。"""

_check = threading.local()

def current_job():
    return getattr(_check, 'job', None)

def checkpoint():
    job = current_job()
    if job and job.stop.is_set(): raise CheckStopped()

def check_sleep(seconds):
    job = current_job()
    if not job: return time.sleep(seconds)
    if job.stop.wait(seconds): raise CheckStopped()

def check_readable(sock):
    if not current_job(): return
    end = time.monotonic() + (sock.gettimeout() or 90)
    while True:
        checkpoint()
        if select.select([sock], [], [], .25)[0]: return
        if time.monotonic() >= end: raise socket.timeout()

def check_capture(cmd, *, timeout, capture_output=True, **kwargs):
    # 只结束自己刚创建且仍持有句柄的子进程。清理及管理员脚本不走这里。
    if not current_job():
        return subprocess.run(cmd, capture_output=capture_output, timeout=timeout, **kwargs)
    checkpoint()
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs) as p:
        end = time.monotonic() + timeout
        try:
            while True:
                checkpoint()
                try:
                    out, err = p.communicate(timeout=max(.01, min(.25, end-time.monotonic())))
                    checkpoint()
                    return subprocess.CompletedProcess(cmd, p.returncode, out, err)
                except subprocess.TimeoutExpired:
                    if time.monotonic() >= end: raise
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()

def with_job(job, fn, *args, **kwargs):
    prev = current_job()
    _check.job = job
    try: return fn(*args, **kwargs)
    finally: _check.job = prev

class CheckJob:
    def __init__(self, key):
        self.key, self.id = key, secrets.token_hex(10)
        self.stop = threading.Event()
        self.children, self.lock = set(), threading.Lock()
        self.committed = False
        self.ip_progress, self.ip_log = {}, []
        self.started_mono = time.monotonic()
        self.phase_done = threading.Event()
        self.daily_costs = []
        self.daily_active = {}
        self.timed_daily = False

    def launch(self, fn, *args):
        threading.Thread(target=with_job, args=(self, fn, *args), daemon=True).start()

    def drain(self):
        while True:
            with self.lock: children = list(self.children)
            if not children: return
            for t in children: t.join()

# 计时名称只用内置常量，HTTP 和报告沿用同一份白名单。
ADAPTER_WAITS = {'IPv6':'IPv6 等共享网卡结果', '代理和虚拟网卡':'代理检查等共享网卡结果'}
DAILY_COST_LABELS = {'Google 连接观察','清理测试 Chrome','等分段测速结果','其他未细分时间','探路和代测',
                     '等后台任务结束','等待网页检测线程退出','等待无插件浏览器结果',
                     *ADAPTER_WAITS.values(), *(name+' 自身处理' for name in ADAPTER_WAITS)}


@contextmanager
def daily_span(name):
    job = current_job()
    if not job or job.key != 'daily':
        yield
        return
    start, ident, tid = time.monotonic(), object(), threading.get_ident()
    waits = []
    with job.lock:
        job.timed_daily = True
        job.daily_active[ident] = (name, start, tid, waits)
    try:
        yield
    finally:
        end = time.monotonic()
        def row(label, a, b):
            return [label, round(a-job.started_mono,3), round(b-a,3)]
        with job.lock:
            job.daily_active.pop(ident, None)
            job.daily_costs.append(row(name, start, end))
            if name in ADAPTER_WAITS.values():
                for parent, _, owner, intervals in job.daily_active.values():
                    if owner == tid and ADAPTER_WAITS.get(parent) == name:
                        intervals.append((start,end))
            # 总项保留原口径，另列等待与实际处理区间，保持时间轴上的真实位置。
            if waits:
                cursor = start
                for a,b in waits + [(end,end)]:
                    if a-cursor >= .001: job.daily_costs.append(row(name+' 自身处理',cursor,a))
                    cursor = b


def daily_timer(label):
    DAILY_COST_LABELS.add(label)
    def decorate(fn):
        @wraps(fn)
        def timed(*args, **kwargs):
            job = current_job()
            if not job or job.key != 'daily': return fn(*args, **kwargs)
            name = label
            if label == '复制 Chrome 资料':
                purpose = args[1] if len(args)>1 else kwargs.get('purpose', '探路')
                name = COPY_LABELS.get(purpose, label)
            if label == '系统 DNS 网站' and args: name = '系统 DNS · ' + args[0]
            if label == '检测网页' and len(args)>1:
                name = ('DNS ' if args[1][0]=='d' else 'WebRTC ') + args[1][1]
            with daily_span(name):
                return fn(*args, **kwargs)
        return timed
    return decorate


def daily_timeline(job, elapsed):
    with job.lock:
        rows = sorted(job.daily_costs, key=lambda row:row[1])
    # 合并并发区间后只补可见空档；不把未计时的时间推断为某个网站或某项清理。
    if job.timed_daily and not job.stop.is_set() and elapsed and len(rows)<64:
        cursor, gaps = 0, []
        for _,offset,secs in rows + [('',elapsed,0)]:
            if offset <= elapsed and offset-cursor >= .25:
                gaps.append(['其他未细分时间',round(cursor,3),round(offset-cursor,3)])
            cursor = max(cursor,offset+secs)
        rows = sorted(rows+gaps[:64-len(rows)],key=lambda row:row[1])
    return rows[:64]


class CheckThread(threading.Thread):
    def start(self):
        self.job = current_job()
        if not self.job: return super().start()
        with self.job.lock:
            super().start()
            self.job.children.add(self)

    def run(self):
        if not self.job: return super().run()
        try:
            if not self.job.stop.is_set(): with_job(self.job, super().run)
        except CheckStopped: pass
        finally:
            with self.job.lock: self.job.children.discard(self)

class CheckPool(ThreadPoolExecutor):
    def submit(self, fn, /, *args, **kwargs):
        job = current_job()
        def run_task():
            checkpoint()
            return fn(*args, **kwargs)
        return super().submit(with_job, job, run_task)

def desktop():
    buf = ctypes.create_unicode_buffer(260)
    if ctypes.windll.shell32.SHGetFolderPathW(None, 0x10, None, 0, buf) == 0: return buf.value
    return os.path.join(os.path.expanduser('~'), 'Desktop')

# ---------------- Clash 控制接口（只读） ----------------
CFG = os.path.expandvars(r'%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\clash-verge.yaml')
SECRET = ['']
def api():
    s = open(CFG, encoding='utf-8').read()
    m = re.search(r'^external-controller:\s*["\']?([^"\'\s]+)', s, re.M)
    if not m or not m.group(1): raise RuntimeError('external-controller 没开')
    k = re.search(r'^secret:\s*["\']?([^"\'\n]*)', s, re.M)
    SECRET[0] = k.group(1).strip() if k else ''
    return 'http://' + m.group(1), {'Authorization': 'Bearer ' + SECRET[0]}
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))   # 不走系统代理
def get(path, timeout=10):
    checkpoint()
    base, h = api()
    return json.load(OPENER.open(urllib.request.Request(base + path, headers=h), timeout=timeout))
def q(name): return urllib.parse.quote(name)
def delay(proxy, url, ms=5000):
    try: return get(f'/proxies/{q(proxy)}/delay?timeout={ms}&url={q(url)}', ms / 1000 + 3)['delay']
    except Exception: return None

def run(cmd, timeout=60, enc='utf-8', require_success=False):
    try:
        r = check_capture(cmd, capture_output=True, timeout=timeout, creationflags=NOWIN)
        if require_success and r.returncode: return ''
        return r.stdout.decode(enc, 'replace').strip()
    except Exception: return ''
def ps(cmd, timeout=60):
    return run(['powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command',
                '[Console]::OutputEncoding=[Text.Encoding]::UTF8;' + cmd], timeout)
VPROXY = [None]   # v2rayN 模式：http://127.0.0.1:入站端口；Clash（TUN）模式为 None，直接走系统网络
def netargs(): return ['-x', VPROXY[0]] if VPROXY[0] else ['--noproxy', '*']
def curl(url): return run(['curl.exe', '-s'] + netargs() + ['--max-time', '15', url], 25)
def curl_direct(url): return run(['curl.exe', '-s', '--noproxy', '*', '--max-time', '15', url], 25)

def mask(t):
    t = re.sub(r'([a-zA-Z0-9]+://)[^:@\s/]+:[^@\s/]+@', r'\1***:***@', t)
    t = re.sub(r'(?i)((?:password|passwd|username|user|secret|token)\s*[=:]\s*)\S+', r'\1***', t)
    if SECRET[0]: t = t.replace(SECRET[0], '***')
    return t

# ---------------- 管理员运行（弹 Windows 确认框，等结果） ----------------
TICK = [None]   # 正在做的那一项的状态栏回调，用来告诉顾客「在等你点是」还是「已经在查」
LAST_ELEV = ['']
UAC_LOG = []   # 12-16：每次要点「是」的过程（几点弹出、几点点的、脚本做完没有），写进报告，免得拿旧结果当新结果
def run_elevated(ps1, args='', extra_after='', timeout=300, steps=('', '')):
    """以管理员身份跑一个 ps1，返回 (输出文本, 退出码)；用户点了「否」返回 (None, None)。"""
    # 不用 tempfile.mkdtemp：3.12 起它只给当前权限访问，管理员写进去的结果普通权限读不了
    checkpoint()
    d = os.path.join(tempfile.gettempdir(), 'ProxySelfCheck', secrets.token_hex(6)); os.makedirs(d, exist_ok=True)
    LAST_ELEV[0] = d
    out, done, wrap = os.path.join(d, 'out.txt'), os.path.join(d, 'done.txt'), os.path.join(d, 'wrap.ps1')
    # 12-16：脚本每做到一步就往 prog.txt 写一行步骤名，界面边跑边读；steps = (脚本开始时, 脚本做完、开始收尾时)
    prog = os.path.join(d, 'prog.txt'); mark = lambda n: f"'{n}' | Out-File -FilePath '{prog}' -Encoding utf8 -Append\n" if n else ''
    body = (f"$ErrorActionPreference='Continue'\n$psc_prog='{prog}'\n{mark(steps[0])}"
            f"try {{ & '{ps1}' {args} *>&1 | Out-File -FilePath '{out}' -Encoding utf8 -Width 400 }} catch {{ \"出错: $_\" | Out-File -FilePath '{out}' -Encoding utf8 -Append }}\n"
            f"$code = $LASTEXITCODE\n{mark(steps[1])}{extra_after}\n"
            f"\"$code\" | Out-File -FilePath '{done}' -Encoding ascii\n")
    open(wrap, 'w', encoding='utf-8-sig').write(body)
    owner = ctypes.windll.user32.GetForegroundWindow()   # 顾客刚点卡片，前台就是自检窗口；把它当主人，确认框才会弹到最前面
    try: ctypes.windll.user32.AllowSetForegroundWindow(-1)
    except Exception: pass
    if TICK[0]: TICK[0]('等你点「是」：Windows 弹出了「是否允许更改」，请点「是」。没看到弹窗就点任务栏里闪烁的盾牌图标。')
    wt = {'on': True}; ua = time.strftime('%H:%M:%S'); ut = time.time()
    def left(t1=time.time()):   # 12-15：Windows 的确认框约 2 分钟没人点会自己关 → 等的时候每秒报还剩多久
        while wt['on']:
            s = 120 - int(time.time() - t1)
            if TICK[0] and wt['on']: TICK[0]('等你点「是」：Windows 弹出了「是否允许更改」，请点「是」。没看到弹窗，就点任务栏里闪烁的盾牌图标。' + (f'还剩约 {s} 秒' if s > 5 else '马上要超时了'))
            time.sleep(1)
    threading.Thread(target=left, daemon=True).start()
    r = ctypes.windll.shell32.ShellExecuteW(owner, 'runas', 'powershell.exe',
                                            f'-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{wrap}"', None, 0)
    wt['on'] = False
    if r <= 32: UAC_LOG.append(f'{ua} 弹出，等了 {int(time.time() - ut)} 秒没点「是」（点了「否」或超时），没查'); return None, None
    ub = time.strftime('%H:%M:%S')
    if TICK[0]: TICK[0]('已经点了「是」，正在检查，请稍等……')
    t0 = time.time(); end = t0 + timeout; nf = ''
    gstep(steps[0])
    while time.time() < end and not os.path.exists(done):
        time.sleep(0.5)
        try:
            for l in open(prog, encoding='utf-8-sig', errors='replace').read().replace(chr(0xfeff), '').splitlines():
                if l.startswith('#'): nf = gsub(l.strip())
                else: gstep(l.strip())
        except OSError: pass
        if int((time.time() - t0) * 2) % 2: continue
        if not TICK[0] or int(time.time() - t0) % 2: continue
        sec = int(time.time() - t0); el = f'{sec // 60} 分 {sec % 60} 秒' if sec >= 60 else f'{sec} 秒'
        TICK[0](f'已经点了「是」，正在检查：' + (f'{nf}，' if nf else '') + f'已用 {el}' + ('' if 'ban.txt' in extra_after else '') + '，请稍等……')
    time.sleep(0.5)
    txt = open(out, encoding='utf-8-sig', errors='replace').read() if os.path.exists(out) else ''
    code = open(done).read().strip() if os.path.exists(done) else '超时'
    UAC_LOG.append(f"{ua} 弹出，{ub} 点了「是」，" + (f"{time.strftime('%H:%M:%S')} 做完" if code != '超时' else f'{timeout} 秒没做完，算超时'))
    checkpoint()
    return txt, code

# ---------------- 各项检查：每个函数用 say(结果, 名称, 详情) / head(标题) 输出 ----------------
# 不通过时显示的标题（内部仍用原名查找）；值是 {'bad': 标题, 'note': 标题}，只给一个字符串就两种都用
DISP = {
    'GLOBAL 没有选直连': 'GLOBAL 选的是直连（DIRECT）',
    '运行模式是「规则」': '运行模式不是「规则」',
    '虚拟网卡（TUN）开着': '虚拟网卡（TUN）没开',
    '海外 UDP 拒绝规则位置正确': '海外 UDP 拒绝规则位置不对',
    'DNS 都交给了 Clash（198.18 开头的假地址）': 'DNS 没有全交给 Clash',
    'UDP 去 Google/Claude 没有走直连': {'bad': 'UDP 去 Google/Claude 有直连'},
    '防火墙默认拦截出站（断网开关在工作）': '断网开关没装（防火墙没有默认拦截出站）',
    '桌面版现有连接都走代理': '桌面版有连接没走代理',
    '出口 IP 不是不该出现的那些': '出口 IP 是不该用的 IP',
    '没有暴露本地 IPv6': '暴露了本地 IPv6',
    '能打开 Google': {'bad': '打不开 Google'},
    'Claude 的路线没问题': {'bad': 'Claude 的路线不对'},
    'Claude 的连接都走住宅': 'Claude 有连接没走住宅',
    '90 秒内没有去海外的直连': '90 秒内有去海外的直连',
    '名叫 Claude.exe 的程序走住宅': {'bad': '名叫 Claude.exe 的程序没走住宅'},
    'Claude 页面用到的其他网站也不会直连': {'bad': 'Claude 页面用到的其他网站会直连'},
    'Claude 路线的 UDP 没有走直连': 'Claude 路线的 UDP 有直连',
    '没有别的代理/VPN 软件在运行': '有别的代理/VPN 软件在运行',
    '没有别的虚拟网卡在用': '有别的虚拟网卡在用',
    '系统代理没有被别的软件占用': '系统代理被别的软件占用了',
    'v2rayN 拦掉了 UDP 443（QUIC）': 'v2rayN 没拦 UDP 443（QUIC）',
    'v2rayN 没有让 Google/Claude 直连': 'v2rayN 让 Google/Claude 直连了',
    '现在去 Google/Claude 的连接没有直连': '现在去 Google/Claude 的连接有直连',
    '打开 Google 时 0 条直连': '打开 Google 时有直连',
    '没发现已知木马特征': '发现已知木马特征',
    'winlogon 里没有没签名的 DLL': {'bad': 'winlogon 里有没签名的 DLL'},
    '放行 Clash 的规则都在': '放行 Clash 的规则缺了',
    '没有别的程序偷偷放行': '有别的程序偷偷放行',
    '自动修复任务在（重启后会自己恢复）': '自动修复任务不在',
    '断网开关整体在工作': '断网开关没在工作',
    '防火墙三个配置都默认拦出站': '防火墙没有全部默认拦出站',
    '断网开关没被手动关掉': '断网开关被手动关了',
    '断网开关已关闭，防火墙恢复原样': '断网开关没关干净',
    '电脑时区和出口 IP 一致': '电脑时区和出口 IP 不一致',
    'WebRTC 没有露出真实 IP': {'bad': 'WebRTC 露出了真实 IP'},
    '自动设置路由（auto-route）开着': '自动设置路由（auto-route）没开',
    '严格路由（strict-route）开着': '严格路由（strict-route）没开',
    'Clash 系统服务装了且在运行': 'Clash 系统服务没装或没运行',
    '系统代理关着': '系统代理开着',
    'Tailscale 没有接管 DNS': 'Tailscale 接管了 DNS',
    'Clash 开机自启，重启后自动打开 TUN': 'Clash 开机不会自动拉起代理和 TUN',
    'Clash 里关了 IPv6': 'Clash 里没关 IPv6',
    '在用的网卡都关了 IPv6': '在用的网卡还开着 IPv6',
    '电脑能上网': '电脑没联网',
    '代理能连出去': '海外多站预检未通过',
    '规则 9 条顺序和内容都对': '规则顺序或内容不对',
    'Clash 能认出是哪个程序发的连接（find-process-mode 不是 off）': 'find-process-mode 是 off，程序规则不生效',
    'Claude 程序的连接都按规则走住宅': 'Claude 程序的连接没按规则走住宅',
    'Claude 域名 TCP/UDP 443 都走代理或被拒绝（按规则模拟）': 'Claude 域名有的不走代理（按规则模拟）',
    'Claude 最终走的是记下的住宅节点': 'Claude 最终走的不是记下的住宅节点',
    '「记住选择」没问题': '「记住选择」关着，重启后会换节点',
    'GLOBAL 选的是出口组': 'GLOBAL 选的不是出口组',
    'Clash DNS 设置对': 'Clash DNS 设置不对',
    '出口 IP 和记下的住宅 IP 一样': '出口 IP 和记下的住宅 IP 不一样',
    '系统地区和出口 IP 一致': '系统地区和出口 IP 不一致',
    '浏览器实测期间没有去海外的直连': '浏览器实测期间有去海外的直连',
    '无插件浏览器 WebRTC 只露出住宅 IP 或什么都不露': '无插件浏览器 WebRTC 露出了别的 IP',
    '探路网页 DNS 没有国内服务器': '探路网页查到国内 DNS 服务器',
}
def disp(kind, a):
    v = DISP.get(a)
    if not v or kind not in ('bad', 'note'): return a
    return v if isinstance(v, str) else v.get(kind, a)

# 12-15 用户定：每个会出红 / 黄的问题有固定编号（总表：问题编号.json）。编号跟着标题走，标题文字随便改，编号不变、不挪作他用
class T(str):
    code = ()
def titled(name, code):
    t = T(name); t.code = (code,) if isinstance(code, str) else tuple(code); return t
def codes(a): return list(dict.fromkeys(c for c in getattr(a, 'code', ()) if c))

def evidence(text, label, cols, rows, hint='', url=''):
    """附在这一条结果上的本机快照。作为字符串仍是原摘要，导出报告不带表格。"""
    value = T(text)
    data = []
    for row in rows:
        if len(data) >= 500:
            hint += ' 只展示前 500 条。'
            break
        data.append([mask(str(x))[:240] if x is not None else '—' for x in row])
    value.review = dict(label=label, cols=cols, rows=data, hint=hint, url=url)
    return value

def dns_evidence(text, rows, source):
    def entries():
        for ip, cc, desc in rows:
            desc = str(desc).strip()
            if desc.startswith(ip): desc = desc[len(ip):].strip(' |')
            yield ip, cc if cc and cc != '?' else '未知', desc or '—'
    return evidence(text, f'查看 {len(rows)} 条 DNS 记录', ['服务器 IP', '地区', '运营商与位置'], entries(),
                    source + '。CN 表示中国大陆，未知表示未识别归属地。')

class Out:
    def __init__(self, emit): self.emit, self.fails, self.skipped, self.blocked, self.stopped = emit, [], False, '', ''
    def say(self, ok, name, detail='', code=''):
        scope = getattr(detail,'notice_scope','')
        if ok is None and scope in _NOTICE_SCOPES and code in _NOTICE_SCOPES[scope][2]:
            return self.emit(*_notice_row(name,code,detail))
        if code: name = titled(name, code)
        if ok is False: self.fails.append(name)
        self.emit(('ok' if ok is True else 'bad' if ok is False else 'note'), name, detail)
    def head(self, t): self.emit('head', t, '')
    def info(self, name, detail=''): self.emit('info', name, detail)

def rep(o, name, detail=''):
    # 12-13 用户定：给我们自己看的技术细节只写进导出的报告，界面上不显示
    e = getattr(o, 'emit', None)
    if callable(e): e('rep', name, detail)
    elif hasattr(o, 'calls'): o.calls.append(('emit', 'rep', name, detail))

def route_hops(chain):
    # 链路 [组, 节点, '前置:', 跳板组, 跳板节点] → 实际顺序：电脑 → 跳板 → 节点 → 网站
    ch = [x for x in chain if x]
    if '前置:' in ch:
        i = ch.index('前置:'); return [('跳板', ch[i + 1:][-1] if ch[i + 1:] else '?'), ('出口节点', ch[:i][-1] if ch[:i] else '?')]
    return [('出口节点', ch[-1] if ch else '?')]

class Rec:
    # 12-12 提速：在后台跑一项检查时先把它要写的结果记下来，轮到它时按原来的顺序原样写进结果（检查内容一点不变）
    def __init__(self): self.calls, self.fails, self.stopped, self.blocked, self.skipped = [], [], '', '', False
    def say(self, ok, name, detail='', code=''):
        self.calls.append(('say', ok, name, detail, code))
        if ok is False: self.fails.append(name)
    def head(self, t): self.calls.append(('head', t))
    def info(self, name, detail=''): self.calls.append(('info', name, detail))
    def emit(self, kind, a, b=''): self.calls.append(('emit', kind, a, b))
def bg(fn, *a):
    r = Rec()
    def go():
        try: fn(r, *a)
        except Exception as e: r.say(False, '程序出错', repr(e)[:300], code='SYS-ERROR')
    t = CheckThread(target=go, daemon=True); t.start()
    return t, r
def replay(o, job, name, limit=90):
    t, r = job; t.join(limit)
    if t.is_alive(): o.say(None, f'{name}这次没查到', f'{limit} 秒还没查完（超时），结果不完整，可以再体检一次', code='SYS-TIMEOUT'); return
    for c in r.calls: getattr(o, c[0])(*c[1:])
def fut(fn, *a):
    box = {}
    def go():
        try: box['v'] = fn(*a)
        except Exception as e: box['e'] = e
    t = CheckThread(target=go, daemon=True); t.start()
    def get(limit=60):
        t.join(limit)
        if 'e' in box: raise box['e']
        return box.get('v')
    return get

def leaf(name):
    # 顺着策略组一路往下，找到最终实际用的那个节点：返回 (经过的名字列表, 最终节点类型)
    chain, typ = [name], ''
    for _ in range(8):
        try: p = get('/proxies/' + q(chain[-1]))
        except Exception: return chain, ''
        typ = p.get('type', '')
        if typ not in ('Selector', 'URLTest', 'Fallback', 'LoadBalance') or not p.get('now'): break
        chain.append(p['now'])
    return chain, typ

DIRECT_T = ('Direct', 'Compatible', 'Pass')
# 只有明确标注的历史日志和未启用模式下的提示可确认。其他黄项、所有红项都走原路径。
_NOTICE_SCOPES = {
    'gd_daily': ('quick','route',('RULE-GLOBAL-DIRECT-LOG',)),
    'gd_deep': ('deep','',('RULE-GLOBAL-DIRECT-LOG',)),
    'global_idle': ('quick','route',('RULE-GLOBAL-REJECT','RULE-GLOBAL-OTHER-NODE')),
}
def _notice_path(scope):
    return os.path.join(os.path.dirname(choice_file()),'notice_'+scope+'.json')

def _notice_source(scope, facts, detail):
    raw = T(detail)
    raw.review = dict(getattr(detail,'review',{}))
    raw.notice_scope = scope
    raw.notice_key = hashlib.sha256(json.dumps([scope,facts],ensure_ascii=False,sort_keys=True).encode()).hexdigest()
    return raw

def _notice_row(name, code, raw, seen=None):
    scope = raw.notice_scope
    if seen is None: seen = _choice_seen(raw.notice_key, _notice_path(scope))
    detail = T(raw)
    detail.notice_source = (name,code,raw)
    detail.review = dict(raw.review,noticeId=secrets.token_hex(16),noticeSection=_NOTICE_SCOPES[scope][0])
    if seen: return 'info', name+'（已确认）',detail
    return 'note',titled(name,code),detail

def _global_tip(text, mode, gc, gt, exit_name, ec=(), et=''):
    # 正在使用全局模式、直连、读取失败、或规则直接引用 GLOBAL 时，不能收起。
    if mode!='rule' or not gt or not exit_name or exit_name in ('GLOBAL','DIRECT','REJECT'):
        return text
    if not ec: ec,et=leaf(exit_name)
    if not et or et in DIRECT_T or et.startswith('Reject') or 'GLOBAL' in ec or gt in GROUPS or et in GROUPS:
        return text
    detail=evidence(text,'查看本次选择',['选项','路线'],[('GLOBAL',' → '.join(gc)),('规则出口',' → '.join(ec) or exit_name)],
                    '只确认本次备用选择。当前路线、直连、出口 IP 等检查照常进行。')
    return _notice_source('global_idle',[gc,gt,exit_name,ec,et],detail)

def global_check(o, mode, EXIT, referenced=False):
    # 封号顾客1：GLOBAL 没人选过，停在第一个成员 DIRECT；托盘里点一下「全局」，claude.ai 就用国内 IP 直连了
    gc, gt = leaf('GLOBAL')
    idle = mode if not referenced else ''
    if idle!='rule': _choice_seen('',_notice_path('global_idle'))
    path = ' → '.join(gc)
    direct = gt in DIRECT_T or gc[-1] == 'DIRECT'
    if direct and mode == 'global':
        o.say(False, '现在正在直连（全局模式 + GLOBAL 选了直连）', f'{path}。现在所有网站都用国内真实 IP 出去，不要登录 Claude / Google；先在 Clash Verge 里切回「规则」模式，再告诉帮你配置的人', code='RULE-GLOBAL-DIRECT-NOW')
    o.say(not direct, 'GLOBAL 没有选直连', path + ('' if not direct else '。切到「全局」模式就会直连，用国内真实 IP 连 Claude，容易封号；不要切全局，并告诉帮你配置的人'), code='RULE-GLOBAL-DIRECT')
    if direct:
        _choice_seen('',_notice_path('global_idle'))
        return
    if gt.startswith('Reject') or gc[-1] == 'REJECT':
        o.say(None, 'GLOBAL 选的是「拒绝」', _global_tip(path + '。切到「全局」模式会完全上不了网，别切全局',idle,gc,gt,EXIT), code='RULE-GLOBAL-REJECT')
    elif EXIT:
        ec, et = leaf(EXIT)
        if ec[-1] != gc[-1]:
            o.say(None, 'GLOBAL 和出口用的不是同一个节点', _global_tip(f'GLOBAL：{path}；出口：{" → ".join(ec)}。切到「全局」模式时出口 IP 会变，别切全局',idle,gc,gt,EXIT,ec,et), code='RULE-GLOBAL-OTHER-NODE')
        elif gt and et: _choice_seen('',_notice_path('global_idle'))

SVC_USERS = r'C:\ProgramData\clash-verge-service\users'
def gd_parse(line):
    # 一行日志 → (时间, 目标)；只认含 GLOBAL[DIRECT] 的行
    ts = re.search(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2})?', line)
    tg = re.findall(r'(?:-->|\])\s*([^\s\[\]]+?):\d+\s', line)
    stamp=T(ts.group(0).replace('T',' ') if ts else '')
    stamp.line_key=hashlib.sha256(line.encode('utf-8')).hexdigest()
    return stamp, tg[-1] if tg else '未识别目标'

def global_direct_log(days=30):
    # 读 Clash Verge 日志，找「没命中规则、走了 GLOBAL[DIRECT]」的记录（只读）。
    # 服务日志在 ProgramData 下，很多电脑普通权限读不了：读不了就记 denied，不能当成「没有记录」
    denied = False
    if os.path.isdir(SVC_USERS):
        try:
            for u in os.listdir(SVC_USERS):
                lg = os.path.join(SVC_USERS, u, 'logs')
                if os.path.isdir(lg):
                    try: os.listdir(lg)
                    except PermissionError: denied = True
        except PermissionError: denied = True
    pats = [SVC_USERS + r'\*\logs\service_*.log',
            os.path.expandvars(r'%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\logs\*.log')]
    files = [f for pt in pats for f in glob.glob(pt)]
    cut = time.time() - days * 86400
    hits, nread = [], 0
    for f in files:
        try:
            if os.path.getmtime(f) < cut: continue
            with open(f, 'rb') as fh:
                fh.seek(max(0, os.path.getsize(f) - 8 * 1024 * 1024))   # 只看每个文件最后 8MB
                data = fh.read()
            nread += 1
            hits += [gd_parse(l) for l in data.decode('utf-8', 'replace').splitlines() if 'GLOBAL[DIRECT]' in l]
        except PermissionError:
            if f.startswith(SVC_USERS): denied = True
        except Exception: pass
    hits.sort()
    return nread, hits, denied

def gd_report(o, nf, hits, where):
    scope='gd_deep' if where else 'gd_daily'
    if hits:
        key = [h for h in hits if re.search(r'claude|anthropic|google|youtube|gstatic', h[1])]
        last = '；'.join(f'{t} {d}' for t, d in hits[-5:])
        msg = (f'{where}近 30 天的日志文件里查到 {len(hits)} 条' + (f'，其中 Claude/Google 相关 {len(key)} 条' if key else '') +
               f'。最近几条为 {last}。这条记录反映过去的连接，当前路线请看本次检查。')
        detail = evidence(msg,'查看直连历史',['日志时间','目标'],reversed(hits),
                          '仅确认本次读到的历史记录。有新增或内容变化会重新提醒。当前直连风险仍单独检查。')
        # 比较所有实际读到的行，保留重复次数。行序变化忽略，时间相同的不同连接也能分辨。
        if all(ts for ts,_ in hits):
            keys=sorted(getattr(ts,'line_key',None) or json.dumps([ts,host]) for ts,host in hits)
            detail=_notice_source(scope,keys,detail)
        o.say(None, '日志里有走过直连的记录（GLOBAL[DIRECT]）',detail,code='RULE-GLOBAL-DIRECT-LOG')
    elif nf:
        _choice_seen('',_notice_path(scope))
        o.info('日志里没有走过直连的记录', f'{where}查了 {nf} 个日志文件（最近 30 天）')

NET_PS = r"""@(Get-NetAdapter -Physical -EA SilentlyContinue | Where-Object { $_.Status -eq 'Up' }).Count"""
def overseas_check(site, url):
    # 沿用当前测试路径，不跟随重定向，不把页面正文或站点返回的 IP 写进报告。
    result = run(['curl.exe', '-q', '-sS'] + netargs() +
                 ['--max-time', '8', '-w', '\n%{http_code}', url], 12, require_success=True)
    body, _, status = result.rpartition('\n')
    if not result or status == '000': return False, '未收到完整响应'
    want = '204' if site == 'Google' else '200'
    if status != want: return False, 'HTTP ' + status if re.fullmatch(r'\d{3}', status) else '响应异常'
    invalid = (False, 'HTTP ' + status + '，内容不符合预期')
    if site == 'Google':
        if body: return invalid
    else:
        try:
            if site == 'Cloudflare':
                ips = re.findall(r'^ip=([^\s]+)\r?$', body, re.M)
                locs = re.findall(r'^loc=([A-Z]{2})\r?$', body, re.M)
                if len(ips) != 1 or len(locs) != 1: return invalid
                ip = ips[0]
            else:
                data = json.loads(body)
                if not isinstance(data, dict) or not re.fullmatch('[A-Z]{2}', str(data.get('country'))): return invalid
                ip = data.get('ip')
            if not isinstance(ip, str) or not ipaddress.ip_address(ip).is_global: return invalid
        except (ValueError, TypeError): return invalid
    return True, 'HTTP ' + status + '，响应正常'


@daily_timer('联网预检')
def net_precheck(o):
    # 无网时停止。海外预检只判断站点响应，出口、规则和防漏仍由后续各项独立核实。
    o.head('联网预检')
    code = lambda u, a: run(['curl.exe', '-s'] + a + ['-o', 'NUL', '-w', '%{http_code}', '--max-time', '6', u], 10).strip()
    U, got = ('https://www.baidu.com', 'https://www.qq.com', 'https://www.taobao.com'), {}
    ts = [CheckThread(target=lambda u=u: got.__setitem__(u, code(u, ['--noproxy', '*'])), daemon=True) for u in U]   # 三个一起试，没网时最多等 6 秒
    for t in ts: t.start()
    for t in ts: t.join(12)
    dom = next((u for u in U if got.get(u) not in (None, '', '000')), None)
    if not dom:
        try: up = int((ps(NET_PS, 20) or '0').strip() or 0)
        except Exception: up = -1
        o.say(False, '电脑能上网', '连不上国内网站（百度、QQ、淘宝都打不开）。连上 Wi-Fi 或网线后再体检。'
              + ('网卡显示已连接：如果网络明明是好的，可能是 Clash 卡住了，退出 Clash Verge 再打开，等 1 分钟再试。' if up > 0 else ''), code='NET-ONLINE')
        o.stopped = '电脑没联网'; o.head('停下了'); o.info('后面的都没查', '没联网时查了也不准，连上网络后再点「重新体检」'); return False
    o.say(True, '电脑能上网', evidence(f'国内网站能打开（{dom.split("//")[1]}）', '查看连通性', ['网站', 'HTTP 状态码'], ((u.split('//')[1], got.get(u) or '无响应') for u in U), '本机联网预检，000 表示没有收到 HTTP 响应。'), code='NET-ONLINE')
    rows = []
    o.net_uncertain = o.net_recheck = False
    for attempt in (1, 2):
        ok, status = overseas_check('Cloudflare', 'https://www.cloudflare.com/cdn-cgi/trace')
        rows.append((f'Cloudflare 第 {attempt} 次', status))
        if ok:
            o.say(True, '代理能连出去', evidence('Cloudflare 预检通过，出口和路线另行检查', '查看预检结果', ['网站','结果'], rows), code='NET-PROXY')
            return True
    o.net_recheck = True
    checks = [('Google','https://www.google.com/generate_204'), ('IPinfo','https://ipinfo.io/json')]
    with CheckPool(max_workers=2) as pool:
        jobs = [(site, pool.submit(overseas_check, site, url)) for site, url in checks]
        passed = []
        for site, job in jobs:
            ok, status = job.result()
            rows.append((site, status))
            if ok: passed.append(site)
    def proof(text):
        return evidence(text + '。' + '，'.join(f'{s} {v}' for s,v in rows) + '。出口和路线另行检查', '查看预检结果', ['网站','结果'], rows)
    if len(passed) == 2:
        o.say(None, 'Cloudflare 预检异常，另外两站可达', proof('单站异常，建议稍后复查'), code='NET-PROXY-PARTIAL')
    elif passed:
        o.net_uncertain = True
        o.say(None, '海外预检没查到一致结果', proof('仅 ' + passed[0] + ' 响应正常，连通性待确认，请重新体检'), code='NET-PROXY-UNKNOWN')
    else:
        o.say(False, '代理能连出去', proof('国内网站可达，三个海外站点均未通过，原因待核查'), code='NET-PROXY')
    return True

@daily_timer('规则及路线')
def rules_part(o, cfg, home, go=lambda EXIT: None):
    # ③ 段：规则、出口组（体检和单独重查共用），返回出口组名
    mode = str(cfg.get('mode', '')).lower()
    o.head('规则')
    rules = get('/rules')['rules']
    idx = lambda pred: next((i for i, r in enumerate(rules) if pred(r)), -1)
    EXIT = rules[-2]['proxy'] if len(rules) >= 2 and rules[-2]['type'] == 'Match' else None
    go(EXIT)
    geo = idx(lambda r: r['type'] == 'GeoSite' and 'geolocation-!cn' in r['payload'] and r['proxy'] != 'REJECT')
    udp = idx(lambda r: r['type'] == 'AND' and 'udp' in r['payload'].lower() and r['proxy'] == 'REJECT')
    cn = idx(lambda r: r['type'] in ('RuleSet', 'GeoSite', 'GeoIP') and r['proxy'] == 'DIRECT' and 'cn' in r['payload'].lower() and '!cn' not in r['payload'].lower())
    o.say(geo >= 0 and udp == geo + 1 and (cn < 0 or udp < cn), '海外 UDP 拒绝规则位置正确', f'海外名单第 {geo+1} 条，UDP 拒绝第 {udp+1} 条，国内名单第 {cn+1} 条', code='RULE-UDP-POSITION')
    o.say(EXIT not in (None, 'DIRECT', 'REJECT') and rules[-1]['type'] == 'Match' and rules[-1]['proxy'] == 'REJECT',
          '最后两条是「其余走出口」和「兜底拒绝」', str([(r['type'], r['proxy']) for r in rules[-2:]]), code='RULE-LAST-TWO')

    rules8(o, EXIT, rules)      # C1
    fpm = str(cfg.get('find-process-mode') or 'strict').lower()   # 12-12：程序规则（PROCESS-NAME,Claude.exe）要 Clash 能认出程序才生效
    o.say(fpm != 'off', 'Clash 能认出是哪个程序发的连接（find-process-mode 不是 off）', f'现在是 {fpm}' + ('：程序规则（比如 PROCESS-NAME,Claude.exe）不会生效，Claude 桌面版的连接可能按别的规则走。Clash Verge → 设置 → 把「进程匹配模式 / find-process-mode」改成 strict（或在扩展配置里删掉 find-process-mode: off）' if fpm == 'off' else '，程序规则能生效'), code='CLASH-FIND-PROCESS')
    rules_update(o)             # C2
    global_check(o, mode, EXIT, any(r.get('proxy')=='GLOBAL' for r in rules))
    chain_check(o, EXIT, home)  # C3、D1–D4
    o.head('C 规则（模拟 Claude 走哪）'); page_sim(o)
    nf, hits, denied = global_direct_log()
    gd_report(o, nf, hits, '')
    if denied: o.info('Clash 服务日志要管理员权限才能看', '这里没查；点「电脑安全检查」（会弹「是否允许更改」）时会一起查')
    return EXIT
def v6_part(o, cfg, api64, job):
    o.head('B IPv6')            # B3（12-12 挪到规则后面，和首页 ④ 防漏 IP 的顺序一致）
    o.say(cfg.get('ipv6') is False, 'Clash 里关了 IPv6', '关着' if cfg.get('ipv6') is False else 'Clash Verge → 设置 → 关掉「IPv6」', code='CLASH-IPV6')
    try: v6 = api64(30) or ''
    except Exception: v6 = ''
    o.say(':' not in v6, '没有暴露本地 IPv6', v6 or '（无返回）', code='LEAK-IPV6-LOCAL')
    replay(o, job, 'IPv6 网卡')
@daily_timer('DNS 和 UDP')
def dns_part(o, cfg):
    mode = str(cfg.get('mode', '')).lower()
    o.head('E DNS 和 UDP')
    hosts = ['www.google.com', 'accounts.google.com', 'www.youtube.com']   # UDP 只往 Google 发；claude.ai 只看系统解析（假地址不出网）
    def fip(h):
        try: return socket.gethostbyname(h)
        except Exception: return None
    fips = {h: fip(h) for h in hosts + ['claude.ai']}
    o.say(all(ip and ip.startswith('198.18.') for ip in fips.values()), 'DNS 都交给了 Clash（198.18 开头的假地址）', evidence(', '.join(f'{h}={ip}' for h, ip in fips.items()), '查看每个域名的解析', ['域名', '本机解析结果'], fips.items(), '这是本机系统解析的结果。核对是否返回 198.18 开头的 Clash 假地址。'), code='LEAK-DNS-FAKEIP')
    for h, ip in fips.items():
        if h not in hosts: continue
        if not ip or not ip.startswith('198.18.'): continue   # 只往假 IP 发（进 TUN 由 Clash 按规则处理），绝不直接发到真实 IP
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            for _ in range(3): s.sendto(os.urandom(1200), (ip, 443))
            s.close()
        except Exception: pass
    check_sleep(1)   # 12-12：2 → 1 秒，等 Clash 连接表记下这几条 UDP
    conns = [c for c in (get('/connections').get('connections') or []) if c['metadata'].get('network') == 'udp' and c['metadata'].get('host') in hosts]
    direct = [c for c in conns if c['chains'][0] == 'DIRECT' or (not c['rule'] and mode == 'rule')]
    if conns: o.say(not direct, 'UDP 去 Google/Claude 没有走直连', evidence(f"Google/YouTube {len(conns)} 条，走 {sorted(set(c['chains'][0] for c in conns))}" + (f'；直连 {len(direct)} 条！' if direct else ''), '查看 UDP 连接', ['目标', '出口', '规则'], ((c['metadata'].get('host'), c['chains'][0], c.get('rule') or '未命中') for c in conns)), code='LEAK-UDP')
    else: o.say(True, 'UDP 去 Google/Claude 没有走直连', '都被拒绝规则拦下了', code='LEAK-UDP')

    clash_dns(o)                # E2
@daily_timer('Clash 配置读取（含重试等待）')
def initial_clash_config():
    # 只计控制接口的读取和原有等待。备用模式探测和后续检查另算。
    for _ in range(6):
        try: return get('/configs'), ''
        except Exception as e:
            if 'external-controller' in str(e) or isinstance(e, FileNotFoundError):
                return None, None
            err = repr(e)[:200]
            check_sleep(5)
    return None, err

def segment_reason(fails):
    # 失败列表存的是检查名，给用户的说明和红色结果必须使用同一套显示文案。
    return '有红色项：' + '、'.join(disp('bad', f) for f in fails[:3])


def quick_check(o):
    if not net_precheck(o): return None
    o.head('Clash')
    cfg, err = initial_clash_config()
    if not cfg:
        v = find_v2rayn()
        if v: return v2rayn_quick(o, v)
        if err is None:
            o.say(False, '连不上 Clash 控制接口', '打开 Clash Verge → 设置 → 「外部控制」打开', code='CLASH-API'); return None
        o.say(False, 'Clash 没在运行', '打开 Clash Verge，等 1 分钟后再点「开始体检」（' + err + '）', code='CLASH-RUNNING'); return None
    MODE[0] = 'clash'; VPROXY[0] = None
    # 12-12 提速：几项只读的本机检查（PowerShell）在这里就同时开跑，轮到它们时按原顺序写结果；都不联网碰 Claude
    # 本轮共用同一份网卡列表。只在每天检查中复用，不跨重查、跨进程或跨轮次。
    job = current_job()
    adapters = fut(adapter_snapshot) if job and job.key == 'daily' else None
    pre = {'op': bg(other_proxies, cfg, None, adapters), 'guard': bg(guard_now), 'auto': bg(autostart_check), 'v6': bg(v6_check, adapters), 'api64': fut(curl_direct, 'https://api64.ipify.org'),
           'lock': bg(lock_history), 'dns': fut(pc_dns), 'desk': bg(claude_desktop, True)}   # 12-14：「锁有没有断过」要 5～10 秒，单独在后台跑，最后才收结果，不挡住后面
    home = home_load()
    if home: o.info('记下的住宅 IP', f"{home['ip']}（{home.get('date', '')} 记下，节点「{home.get('node') or '?'}」）")
    else: o.info('还没设定住宅 IP', '最后「G 出口 IP」那一项会是红色：先做最上面的「设定住宅 IP」（只用做一次）。其余项照常查')
    def ready():   # 12-16 提速：DNS 测漏网站、出口 IP、Google、时区在这里同时开跑，轮到它们时按原来的顺序写结果
        pre['sites'] = dns_sites_start(); pre['net'] = bg(net_part, False)
        if home: TZ_PRE[home['ip']] = fut(ip_tz, home['ip'])
    TZ_PRE.clear()
    if not a_checks(o, cfg, pre['op'], pre['dns'], ready):   # A 段有红就停（12-12 定）：TUN 没开时也不往下查 UDP
        o.stopped = 'A 段先决条件有红色'
        o.head('停下了')
        lock_late(o, pre['lock'])
        o.say(None, '后面的检查都没做', 'A 段（TUN、自动设置路由、严格路由、系统服务、系统代理、运行模式、别的代理）有红色。先照红色项后面的说明改好，再点「重新体检」', code='SYS-STOPPED')
        return cfg
    mode = str(cfg.get('mode', '')).lower()
    if 'sites' not in pre: ready()
    dnsbg = DNS_BG[0] = pre['sites']   # 三个 DNS 泄露测试网站比较慢，先在后台跑，F 段之前收结果
    seg = {'job': None}
    def seg_go(EXIT):   # 12-12：分段测速只是诊断，平时不做；一出现红色项就在后台开跑，最后按原位置写结果
        if not seg['job'] and (o.fails or getattr(o, 'net_recheck', False)):
            why = segment_reason(o.fails) if o.fails else '海外预检有异常，补做分段测速'
            seg['job'] = bg(segments, EXIT, why)
    replay(o, pre['guard'], '断网开关')        # B1
    replay(o, pre['auto'], '开机自启')         # B2
    EXIT = rules_part(o, cfg, home, seg_go)
    seg_go(EXIT)
    v6_part(o, cfg, pre['api64'], pre['v6'])
    dns_part(o, cfg)
    chrome_daily(o)             # E3（安全 DNS）、H1–H4、F1
    other_browsers(o)
    location_check(o)
    dns_sites(o, dnsbg)         # E4：放在实际连接之前
    seg_go(EXIT)
    claude_code(o, True); replay(o, pre['desk'], 'Claude 桌面版'); desk_lang(o)   # F4：不主动打开桌面版
    replay(o, pre['net'], '出口 IP 和 Google'); o.g_ok = getattr(pre['net'][1], 'g_ok', False)
    seg_go(EXIT)
    pip = claude_last(o, EXIT, home)  # F2 探路（不在支持地区就停）→ 同路线代测（不连 Claude）
    if not o.stopped: g_checks(o, pip, home)   # G1、G2
    # 12-12 用户定：分段测速只是诊断，平时不做；有红色项（含联网预检「代理不通」）、中途停下、或 Claude 路线测速明显慢/断时才自动做
    why = segment_reason(o.fails) if o.fails else ('检查停下了：' + o.stopped) if o.stopped else getattr(o, 'slow', None)
    if seg['job']:
        with daily_span('等分段测速结果'): replay(o, seg['job'], '分段测速', 60)
    elif why: segments(o, EXIT, why)
    else: o.info('分段测速：一切正常，没做（出问题时会自动做）', '这次没有红色项，Claude 路线测速也正常')
    lock_late(o, pre['lock'])   # 12-14：放在最末尾（它自己带小标题，不会把前后的项拉到 ② 里）
    return cfg

# ---------------- v4.6：按「日常体检验收清单」（12-12 定稿）加的检查 ----------------
HOME_F = os.path.join(os.environ.get('LOCALAPPDATA', tempfile.gettempdir()), 'ProxySelfCheck', 'home_ip.json')
CUR_PROF = [None]   # 这次体检查的 Chrome 用户（顾客平时上 Claude 的那个）
def home_load():
    try: h = json.load(open(HOME_F, encoding='utf-8'))
    except Exception: return None
    return h if isinstance(h, dict) and h.get('ip') else None
def home_save(h):
    os.makedirs(os.path.dirname(HOME_F), exist_ok=True)
    json.dump(h, open(HOME_F, 'w', encoding='utf-8'), ensure_ascii=False)

# 不装 yaml 库：按缩进读 Clash Verge 的运行配置 clash-verge.yaml（只读）
def vyaml():
    try: return open(CFG, encoding='utf-8', errors='replace').read()
    except Exception: return ''
def ysec(y, key):
    m = re.search(r'^' + re.escape(key) + r':[^\n]*\n((?:[ \-][^\n]*\n|\n)*)', y, re.M)
    return m.group(1) if m else ''
def yval(sec, key, ind=2):
    m = re.search(r'^' + ' ' * ind + re.escape(key) + r':[ \t]*([^\n]*)$', sec, re.M)
    return m.group(1).strip().strip('\'"') if m else None
def ylist(sec, key, ind=2):
    m = re.search(r'^' + ' ' * ind + re.escape(key) + r':[ \t]*\n((?:' + ' ' * ind + r'-[^\n]*\n|' + ' ' * (ind + 2) + r'-[^\n]*\n)*)', sec, re.M)
    if not m:
        v = yval(sec, key, ind) or ''
        return [x.strip().strip('\'"') for x in v.strip('[]').split(',') if x.strip()] if v.startswith('[') else []
    return [x.strip()[1:].strip().strip('\'"') for x in m.group(1).splitlines() if x.strip()]

def sysproxy_on():
    try:
        k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\Internet Settings')
        def g(n):
            try: return winreg.QueryValueEx(k, n)[0]
            except OSError: return None
        en, srv, pac = g('ProxyEnable'), g('ProxyServer') or '', g('AutoConfigURL') or ''
        return bool(en) or bool(pac), f'开关={en or 0} 地址={srv or "无"} PAC={pac or "无"}'
    except OSError: return False, '没设'

@daily_timer('系统 DNS')
def pc_dns(): return ps("(Get-DnsClientServerAddress -EA SilentlyContinue | % ServerAddresses) -join ','", 20)
def a_checks(o, cfg, pre_op=None, pre_dns=None, ready=None):
    # A 段：先决条件，有一项红就停（12-12 定）
    o.head('A 先决条件（有一项不过就停）')
    n0 = len(o.fails)
    tun = cfg.get('tun') or {}
    ty = ysec(vyaml(), 'tun')
    g = lambda k: tun.get(k) if k in tun else (yval(ty, k) == 'true')
    on = tun.get('enable') is True
    o.say(on, '虚拟网卡（TUN）开着', '开着' if on else 'Clash Verge → 设置 → 打开「虚拟网卡模式」。没开 TUN 时后面都不查，开好后再点「重新体检」', code='CLASH-TUN')
    ar, sr = bool(g('auto-route')), bool(g('strict-route'))
    o.say(ar, '自动设置路由（auto-route）开着', '开着' if ar else '流量不会进虚拟网卡。Clash Verge → 设置 → 虚拟网卡模式右边的齿轮 → 打开「自动设置路由」', code='CLASH-AUTO-ROUTE')
    o.say(sr, '严格路由（strict-route）开着', '开着' if sr else 'Clash Verge → 设置 → 虚拟网卡模式右边的齿轮 → 打开「严格路由」', code='CLASH-STRICT-ROUTE')
    sv = run(['sc.exe', 'query', 'clash_verge_service'], 15, 'gbk')
    svc = 'RUNNING' in sv
    o.say(svc, 'Clash 系统服务装了且在运行', '在运行' if svc else ('装了但没运行' if 'STATE' in sv else '没装') + '。Clash Verge → 设置 → 「系统服务」点安装 / 启用', code='CLASH-SERVICE')
    sp, spd = sysproxy_on()
    o.say(not sp, '系统代理关着', spd + ('' if not sp else '。开着 TUN 时不要再开系统代理：Clash Verge → 设置 → 关掉「系统代理」；是别的软件开的就退出那个软件'), code='CLASH-SYSPROXY')
    mode = str(cfg.get('mode', '')).lower()
    o.say(mode == 'rule', '运行模式是「规则」', cfg.get('mode') if mode == 'rule' else f"现在是「{cfg.get('mode')}」。Clash Verge 首页 → 切回「规则」", code='CLASH-MODE')
    if ready and len(o.fails) == n0: ready()   # 12-16 提速：TUN 这几项都过了，要联网的几项先在后台开跑，不等「别的代理」查完
    if pre_op: replay(o, pre_op, '别的代理 / VPN')
    else: other_proxies(o, cfg)
    dns = (pre_dns(30) if pre_dns else pc_dns()) or ''
    ts = '100.100.100.100' in dns
    o.say(not ts, 'Tailscale 没有接管 DNS', 'DNS 服务器里有 100.100.100.100：Tailscale 接管了 DNS，域名会绕过 Clash。在 Tailscale 里关掉「Use Tailscale DNS」，或退出 Tailscale' if ts else '没有', code='NET-TAILSCALE-DNS')
    return len(o.fails) == n0

AUTO_PS = r"""
$r=@()
foreach($k in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'){ $p=Get-ItemProperty $k -EA SilentlyContinue; if($p){ $p.PSObject.Properties | ? { $_.Name -notlike 'PS*' } | % { $r += "$($_.Name)|$($_.Value)" } } }
$w=New-Object -ComObject WScript.Shell
foreach($d in "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup","$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp"){ Get-ChildItem $d -Filter *.lnk -EA SilentlyContinue | % { $r += "$($_.Name)|$($w.CreateShortcut($_.FullName).TargetPath)" } }
Get-ScheduledTask -EA SilentlyContinue | ? State -ne 'Disabled' | % { $n=$_.TaskName; foreach($a in $_.Actions){ if($a.Execute){ $r += "$n|$($a.Execute)" } } }
$r -join "`n"
"""
@daily_timer('开机自启')
def autostart_check(o):
    # B2：Clash 开机自启，重启后自动拉起代理和 TUN
    o.head('B 开机自启')
    t = ps(AUTO_PS, 60)
    hit = sorted(set(l.split('|')[0] for l in t.splitlines() if re.search(r'clash[- ]?verge', l, re.I)))
    try: vy = open(os.path.join(VERGE, 'verge.yaml'), encoding='utf-8', errors='replace').read()
    except Exception: vy = ''
    al, tm = re.search(r'^enable_auto_launch:\s*true', vy, re.M), re.search(r'^enable_tun_mode:\s*true', vy, re.M)
    auto = bool(hit) or bool(al)
    why = []
    if not auto: why.append('Clash Verge 没设开机自启：Clash Verge → 设置 → 打开「开机自启」')
    if not tm: why.append('Clash Verge 没记住「虚拟网卡模式」，重启后 TUN 不会自己打开：在 Clash Verge 设置里把「虚拟网卡模式」关掉再打开一次')
    o.say(auto and bool(tm), 'Clash 开机自启，重启后自动打开 TUN', ('开机自启：' + ('、'.join(hit) if hit else 'Clash Verge 设置里打开了') + '；重启后 TUN 会自动打开') if auto and tm else '；'.join(why), code='CLASH-AUTOSTART')

CLAUDE5 = ('claude.ai', 'claude.com', 'anthropic.com', 'claudeusercontent.com', 'claudemcpclient.com')
def yrules(y):
    out = []
    for x in ysec(y, 'rules').splitlines():
        x = x.strip()
        if not x.startswith('-'): continue
        x = x[1:].strip().strip('\'"')
        t = x.split(',', 1)[0].strip().upper()
        if t in ('AND', 'OR', 'NOT'):
            m = re.match(r'\w+\s*,\s*(\(.*\))\s*,\s*([^,]+)(.*)$', x)
            out.append((t, m.group(1) if m else '', (m.group(2) if m else '').strip(), (m.group(3) if m else '').lower(), x))
        else:
            p = [s.strip() for s in x.split(',')]
            if t == 'MATCH': out.append((t, '', p[1] if len(p) > 1 else '', '', x))
            else: out.append((t, p[1] if len(p) > 1 else '', p[2] if len(p) > 2 else '', ','.join(p[3:]).lower(), x))
    return out

def merge_exit():
    # 12-15：当前订阅「扩展配置」里，claude.ai 走的那个组叫什么（订阅脚本可能会改名）。只取这一个名字
    c = verge_current() or {}
    if not c.get('merge'): return ''
    try: txt = open(os.path.join(VERGE, 'profiles', c['merge'] + '.yaml'), encoding='utf-8').read()
    except Exception: return ''
    m = re.search(r'^\s*-\s*[\'"]?DOMAIN-SUFFIX,\s*claude\.ai\s*,\s*([^,\'"#\r\n]+)', txt, re.M | re.I)
    return m.group(1).strip() if m else ''

PREFIX_STOP = '前置规则影响没查到，暂停探路和浏览器实测'


# 报告只带与提醒有关的规则摘要。不要拼入整条配置、附加参数或内核对象。
def rule_label(value):
    if not value: return '未读到'
    if (len(value) > 128 or re.search(r'[\x00-\x1f\x7f:/\\@?=#<>\[\]{}|%&"`〔〕。→\u202a-\u202e\u2066-\u2069]', value)
            or re.search(r'(?i)(?:\d{1,3}\.){3}\d{1,3}|[a-z0-9_]{28,}|[0-9a-f]{8}-(?:[0-9a-f-]{4,}-){3}[0-9a-f]{12}|(?:token|password|passwd|secret|api[-_]?key)\b', value)):
        return '已隐藏'
    return mask(value)


def rule_brief(i, t, host, target, direct=False):
    """只显示实际读到的匹配项与目标。目标名不证明业务用途或配置来源。"""
    kind = {'DOMAIN':'', 'DOMAINSUFFIX':'域名后缀 ', 'DOMAINKEYWORD':'域名关键词 ',
            'RULESET':'规则集 ', 'PROCESSNAME':'程序 ', 'GEOSITE':'域名列表 ', 'GEOIP':'IP 地区 '}.get(t)
    if kind is not None:
        match = kind + rule_label(host)
    elif t == 'MATCH':
        match = '全部流量'
    else:
        match = (rule_label(t) if t else '类型未读到') + '（匹配内容未展开）'
    dest = rule_label(target)
    if direct or target == 'DIRECT': dest += '（直连）'
    elif target in ('REJECT', 'REJECT-DROP'): dest += '（拒绝）'
    return f'第 {i} 条 · {match} → {dest}'


def prefix_difference(config, active):
    for i in range(max(len(config), len(active))):
        a = config[i] if i < len(config) else None
        b = active[i] if i < len(active) else None
        if a != b:
            def describe(rule):
                return rule_brief(i+1, *rule) if rule else f'第 {i+1} 条 · 没有对应项'
            return f'配置与内核不一致。内核中的{describe(b)}。配置中的{describe(a)}'


def direct_target_lookup(targets):
    # 按本轮内核对象的实际类型核实别名。组当前选中 DIRECT 也不等于固定直连。
    proxies = None
    def check_target(name):
        nonlocal proxies
        if proxies is None:
            try:
                found = get('/proxies')['proxies']
                proxies = found if isinstance(found, dict) else {}
            except Exception:
                proxies = {}
        item = proxies.get(name)
        if not isinstance(item, dict): return '内核没有返回该目标的类型，无法确认去向'
        if item.get('name', name) != name: return '内核返回的目标名称与规则不一致'
        if item.get('disabled'): return '目标已停用，无法核实去向'
        if item.get('all') or item.get('now') or item.get('type') in ('Selector','URLTest','Fallback','LoadBalance'):
            return '目标是可切换的代理组，不能确认它始终直连'
        if item.get('dialer-proxy') or item.get('dialerProxy'): return '目标还经过其他代理，无法确认最终去向'
        if item.get('type') not in ('Direct', 'DIRECT'): return '内核未确认该目标为固定直连'
        targets[name] = {k:item[k] for k in ('interface-name','interfaceName','routing-mark','udp','provider-name') if k in item}
        return ''
    return check_target


def domain_prefix(rules, exit_group, live=False, check_target=None):
    """只分析覆盖五个域名之前的规则。用于对照的原始值与显示用的脱敏说明分开。"""
    pending = set(CLAUDE5)
    protected = set(CLAUDE_HOSTS + CLAUDE_PAGE_HOSTS + PROBE_HOSTS + ('www.google.com', 'ipinfo.io'))
    prefix, conflicts, unknown, extras = [], [], [], []
    for i, rule in enumerate(rules, 1):
        if not pending: break
        if live:
            if not isinstance(rule, dict):
                prefix.append(('', '', ''))  # 保留行号，避免后续规则错位
                unknown.append(f'第 {i} 条内核规则无法读取')
                continue
            t, host, target = (str(rule.get(k) or '') for k in ('type', 'payload', 'proxy'))
            extra = rule.get('extra') or {}
            if not isinstance(extra, dict) or rule.get('disabled') or extra.get('disabled'):
                prefix.append((t.upper().replace('-', ''), host.lower(), 'DIRECT' if target=='Direct' else target))
                unknown.append(rule_brief(i, t.upper().replace('-', ''), host, target) + '。内核规则已停用或状态不明')
                if t.upper().replace('-', '') == 'DOMAINSUFFIX': pending.discard(host.lower())
                continue
        else:
            t, host, target, options, raw = rule
            if options: unknown.append(rule_brief(i, t.replace('-', ''), host, target) + '。配置带有额外条件，需核对')
        t, host = t.upper().replace('-', ''), host.lower()
        if target in ('Direct','DIRECT'): target = 'DIRECT'
        prefix.append((t, host, target))
        to_exit = bool(exit_group and target == exit_group and target.upper() not in ('DIRECT','PASS','REJECT','REJECT-DROP'))
        if t == 'DOMAINSUFFIX' and host in pending:
            if not to_exit: conflicts.append(rule_brief(i, t, host, target) + '。受保护域名未指向指定出口')
            pending.remove(host)
            continue
        if t in ('DOMAIN','DOMAINSUFFIX') and to_exit:
            if not host: unknown.append(rule_brief(i, t, host, target) + '。缺少匹配域名')
            continue
        if not target or not t:
            unknown.append(rule_brief(i, t, host, target) + '。缺少规则类型或去向')
            continue
        overlap = any(host == d or host.endswith('.'+d) for d in pending | protected)
        if t == 'DOMAINSUFFIX':
            overlap |= any(d.endswith('.'+host) for d in pending | protected)
        elif t == 'DOMAINKEYWORD':
            overlap = bool(host) and any(host in d for d in pending | protected)
        elif t != 'DOMAIN':
            overlap = t == 'MATCH'
        if overlap and not to_exit and target.upper() != 'PASS':
            conflicts.append(rule_brief(i, t, host, target) + '。会抢先匹配受保护域名或探路网站，未指向指定出口')
        else:
            if t != 'DOMAIN' or overlap:
                why = '无法排除对受保护域名或探路网站的影响'
            elif len(host) > 253 or not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}', host):
                why = '无法确认这是有效的精确域名'
            elif target == 'DIRECT':
                why = ''
            elif check_target is None:
                why = '未读到内核规则，无法核实目标'
            else:
                why = check_target(target)
            if why:
                unknown.append(rule_brief(i, t, host, target) + '。' + why)
            else:
                extras.append(((host,target),rule_brief(i, t, host, target, direct=True)))
    if pending: unknown.append('未确认以下域名的有效规则 ' + '、'.join(sorted(pending)))
    return prefix, conflicts, unknown, extras, pending


# 只记住经配置和运行内核双重核实的无关精确直连。规则每次照查，条号仅供显示。
PREFIX_OK = '额外规则已确认，未发现抢先匹配'

def _prefix_entries(found, exit_name, yaml, targets):
    # 相同别名下更换绑定网卡也应重报。忽略延迟、连接历史和前面插入的其他规则。
    bindings = {}
    for block in re.split(r'(?m)^ *- +(?=[\w-]+:|\{)',ysec(yaml+'\n','proxies'))[1:]:
        name = re.search(r'(?:^|[\n{,])\s*name:\s*([^,\n}]+)',block)
        if name:
            alias = name[1].strip().strip('\'"')
            if alias in targets:
                bindings[alias] = block.strip()
    counts, entries = {}, []
    for (host,target),label in found:
        pair = host,target
        counts[pair] = counts.get(pair,0)+1
        facts = [1,'DOMAIN',host,target,counts[pair],exit_name,targets.get(target),bindings.get(target)]
        key = hashlib.sha256(json.dumps(facts,sort_keys=True,ensure_ascii=False).encode('utf-8')).hexdigest()
        entries.append((key,label))
    return entries

def _prefix_saved():
    state = _rj(_notice_path('rule_prefix'),{})
    values = state.get('confirmed') if isinstance(state,dict) else None
    if not isinstance(values,list): return set()
    return {v for v in values if isinstance(v,str) and re.fullmatch('[a-f0-9]{64}',v)}

def _prefix_save(seen):
    return _atomic_json(_notice_path('rule_prefix'),{'confirmed':sorted(seen)})

def _prefix_current(entries):
    # 只在拿到可靠的规则列表后清除已经消失的规则，删除后再添加也会重新提醒。
    with CHOICE_LOCK:
        saved = _prefix_saved()
        current = saved.intersection(k for k,_ in entries)
        if saved!=current: _prefix_save(current)
        return current

def _emit_prefix(o, entries, rows, seen):
    pending = [label for key,label in entries if key not in seen]
    visible = pending or [label for _,label in entries]
    text = '。'.join(visible[:5])
    if len(visible)>5: text += f'。另有 {len(visible)-5} 条，详见本机规则清单'
    text += '。只匹配列出的完整域名，未抢先匹配 Claude 的 5 个域名。配置和内核一致，实际路线另行检查。'
    if not pending: text += '已确认，规则变化时会重新提醒。'
    checklist = [('已确认' if k in seen else '精确域名',s) for k,s in entries]
    detail = evidence(text, '查看规则清单', ['状态','检查内容'], checklist + rows)
    detail.prefix_source = (entries,rows)
    detail.review['prefixActions'] = [
        dict(id=secrets.token_hex(16),label=label,seen=key in seen) for key,label in entries]
    if pending:
        o.say(None, '规则顺序与模板不同，未发现抢先匹配', detail, code='RULE-PREFIX-NOTICE')
    else:
        o.say(True, PREFIX_OK, detail)

def rules8(o, EXIT, live=None):
    # C1：通用版提示词配的 9 条规则（12-12 加了 PROCESS-NAME,Claude.exe），顺序和内容都要对
    o.head('C 规则（模拟 Claude 走哪）')
    y = vyaml(); R = yrules(y)
    if not R: o.say(False, '规则 9 条顺序和内容都对', '读不到 Clash Verge 的运行配置（clash-verge.yaml），没法核对', code=['RULE-ORDER', 'RULE-CONFIG-UNREADABLE']); return
    prov = {}
    for n, body in re.findall(r'^  ([^\s#][^:\n]*):[ \t]*\n((?:    [^\n]*\n)*)', ysec(y, 'rule-providers'), re.M):
        prov[n.strip().strip('\'"')] = (yval(body, 'behavior', 4) or '').lower()
    out = lambda tgt: tgt not in ('DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', '')
    find = lambda pred: next((i for i, r in enumerate(R) if pred(r)), -1)
    geo = find(lambda r: r[0] == 'GEOSITE' and r[1].lower() == 'geolocation-!cn' and out(r[2]))
    udp = find(lambda r: r[0] == 'AND' and 'udp' in r[1].lower() and 'geolocation-!cn' in r[1].lower() and r[2].upper() == 'REJECT')
    cn = [i for i, r in enumerate(R) if r[2].upper() == 'DIRECT' and (r[0] == 'RULE-SET' or (r[0] == 'GEOSITE' and r[1].lower() == 'cn') or (r[0] == 'GEOIP' and r[1].upper() == 'CN'))]
    bad, good, badc = [], [], []   # badc：每种原因的编号
    # ① 只对两份规则一致且可证明无关的精确直连规则作区分，保留后续全部路线实测。
    targets = {}
    check_target = direct_target_lookup(targets) if live is not None else None
    prefix, conflict, unknown, found, missing = domain_prefix(R, EXIT, check_target=check_target)
    extras = [label for _,label in found]
    if live is not None:
        actual, risks, uncertain, _, _ = domain_prefix(live, EXIT, True, check_target)
        conflict.extend(risks)
        unknown.extend(uncertain)
        if actual != prefix: unknown.insert(0, prefix_difference(prefix, actual))
    elif extras:
        unknown.extend(x + '。未读到内核规则，无法比对' for x in extras)
    # 摘要和附带界面共用相同的脱敏内容。完整清单按条展开，超长列表不挤占整份报告。
    def preview(lines):
        return '。'.join(lines[:5]) + (f'。另有 {len(lines)-5} 条，详见本机规则清单' if len(lines)>5 else '')
    conflict = list(dict.fromkeys(conflict))
    unknown = list(dict.fromkeys(unknown))
    notice = ''
    if missing:
        bad.append('①缺少 ' + '、'.join(sorted(missing)))
        badc.append('RULE-CLAUDE-DOMAINS')
    if conflict:
        bad.append('①' + preview(conflict))
        badc.append('RULE-CLAUDE-CONFLICT')
    if not missing and not conflict:
        if unknown:
            o.stopped = PREFIX_STOP
            notice = preview(unknown) + '。请核对规则后重新完整体检。'
        elif not extras:
            good.append('①Claude 5 个域名走指定出口，前面没有冲突')
    lim = geo if geo >= 0 else len(R)
    lan = ['10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']
    lm = [c for c in lan if find(lambda r, c=c: r[0] == 'IP-CIDR' and r[1] == c and r[2].upper() == 'DIRECT') not in range(0, lim)]
    (bad if lm else good).append('②' + ('局域网直连缺 ' + '、'.join(lm) + '（或排在海外名单后面）' if lm else '局域网和保留地址直连'))
    if lm: badc.append('RULE-LAN')
    bili = find(lambda r: r[1].lower() in ('bilibili.com',) and r[2].upper() == 'DIRECT')
    wx = find(lambda r: ((r[0] == 'PROCESS-NAME' and r[1].lower() in ('weixin.exe', 'wechat.exe')) or r[1].lower() in ('weixin.qq.com', 'wechat.com', 'servicewechat.com')) and r[2].upper() == 'DIRECT')
    bw = [n for n, i in (('B 站', bili), ('微信', wx)) if not (0 <= i < lim)]
    # ③（12-12 通用版新加）PROCESS-NAME,Claude.exe 走出口：在局域网直连之后、B 站微信直连之前（规则从 8 条变 9 条）
    lan_last = max([i for i, r in enumerate(R) if r[0] in ('IP-CIDR', 'IP-CIDR6') and r[2].upper() == 'DIRECT' and i < lim] or [-1])
    pn = find(lambda r: r[0] == 'PROCESS-NAME' and r[1].lower() == 'claude.exe' and out(r[2]))
    bwmin = min([i for i in (bili, wx) if i >= 0] or [len(R)])
    if pn < 0: badc.append('RULE-CLAUDEEXE-MISSING'); bad.append('③缺 PROCESS-NAME,Claude.exe,' + str(EXIT or '出口') + '（Claude 桌面版的所有连接走出口）')
    elif R[pn][2] != EXIT: badc.append('RULE-CLAUDEEXE-TARGET'); bad.append(f'③PROCESS-NAME,Claude.exe 走的是「{R[pn][2]}」，要走出口组')
    elif not (lan_last < pn < bwmin): badc.append('RULE-CLAUDEEXE-POSITION'); bad.append('③PROCESS-NAME,Claude.exe 位置不对：要放在局域网直连后面、B 站和微信直连前面')
    else: good.append('③PROCESS-NAME,Claude.exe 走出口，在局域网直连后、B 站微信直连前')
    (bad if bw else good).append('④' + ('没有' + '、'.join(bw) + '直连（或排在海外名单后面）' if bw else 'B 站、微信直连'))
    if bw: badc.append('RULE-BILI-WECHAT')
    ok4 = geo >= 0 and R[geo][2] == EXIT and (not cn or geo < min(cn))
    (good if ok4 else bad).append('⑤' + ('海外名单走出口，在国内名单前' if ok4 else ('没有 GEOSITE,geolocation-!cn 走出口' if geo < 0 else '海外名单排在国内名单后面，或没走出口组')))
    if not ok4: badc.append('RULE-OVERSEAS')
    ok5 = udp >= 0 and udp == geo + 1
    (good if ok5 else bad).append('⑥' + ('海外 UDP 拒绝紧跟在海外名单后' if ok5 else '没有海外 UDP 拒绝，或位置不对'))
    if not ok5: badc.append('RULE-UDP-REJECT')
    after = [i for i in cn if i > max(udp, geo)]
    nores = [R[i][4] for i in after if (R[i][0] == 'GEOIP' or 'ip' in prov.get(R[i][1], '')) and 'no-resolve' not in R[i][3]]
    ok6 = bool(after) and not nores
    (good if ok6 else bad).append('⑦' + ('国内名单直连，IP 名单带 no-resolve' if ok6 else ('UDP 拒绝后面没有国内名单直连' if not after else '这些 IP 名单没带 no-resolve：' + '、'.join(nores))))
    if not ok6: badc.append('RULE-CHINA')
    ok7 = len(R) >= 2 and R[-2][0] == 'MATCH' and out(R[-2][2])
    (good if ok7 else bad).append('⑧' + ('倒数第二条 MATCH 走出口' if ok7 else '倒数第二条不是 MATCH 走出口'))
    if not ok7: badc.append('RULE-MATCH-EXIT')
    ok8 = R[-1][0] == 'MATCH' and R[-1][2].upper() == 'REJECT'
    (good if ok8 else bad).append('⑨' + ('最后一条 MATCH,REJECT' if ok8 else '最后一条不是 MATCH,REJECT'))
    if not ok8: badc.append('RULE-MATCH-REJECT')
    mg = merge_exit() if bad else ''
    names = f'。出口组的名字：扩展配置里叫「{mg}」，正在用的规则里叫「{EXIT}」' if mg and EXIT and mg != EXIT else ''
    rows = [('冲突',x) for x in conflict] + [('待核查',x) for x in unknown]
    rows.extend(('需核对',x) for x in bad if not (conflict and x.startswith('①第 ')))
    rows.extend(('符合',x) for x in good)
    def checked(text):
        return evidence(text, '查看规则清单', ['状态', '检查内容'], rows)
    if bad:
        o.say(False, '规则 9 条顺序和内容都对', checked('不对的：' + '；'.join(bad) + '。请先核对以上规则。对的：' + '；'.join(good) + names), code=['RULE-ORDER'] + badc)
    if notice:
        o.say(None, '前置规则影响没查到', checked(notice), code='RULE-PREFIX-UNKNOWN')
    elif not missing and not conflict and not unknown and live is not None:
        # 只确认前置例外。其他检查失败时，原红项已独立保留。
        entries = _prefix_entries(found, EXIT, y, targets) if found else []
        seen = _prefix_current(entries)
        if entries:
            _emit_prefix(o,entries,rows,seen)
            return
    if not bad and not notice:
        o.say(True, '规则 9 条顺序和内容都对', checked('；'.join(good)), code='RULE-ORDER')

def node_of(chain):
    # 链路里真正出去的那个节点：有前置（dialer-proxy）时是「前置:」前面那个
    c = [x for x in chain]
    if '前置:' in c: c = c[:c.index('前置:')]
    return c[-1] if c else ''

# D4 是可选节点提醒，不改变任何路由检查。仅保留最近一次确认的摘要，不记录节点明文。
CHOICE_SEEN = '出口组有其他可选项（已确认）'
CHOICE_LOCK = threading.RLock()

def choice_file():
    # 同一 Windows 用户的本机测试版共享本项确认，和正式版、住宅 IP 记录分开。
    folder = DATA
    if re.fullmatch(r'ProxySelfCheck_Test_v\d+_\d+_\d+', os.path.basename(DATA)):
        folder = os.path.join(os.path.dirname(DATA), 'ProxySelfCheck_Test')
    return os.path.join(folder,'exit_choices.json')

def _write_choice(key, path=None):
    return _atomic_json(path or choice_file(),{'confirmed':key})

def _atomic_json(path,data):
    tmp = None
    try:
        os.makedirs(os.path.dirname(path),exist_ok=True)
        with tempfile.NamedTemporaryFile('w',encoding='utf-8',dir=os.path.dirname(path),delete=False) as f:
            tmp = f.name
            json.dump(data,f,ensure_ascii=False)
        os.replace(tmp,path)
        return True
    except OSError:
        if tmp:
            try: os.remove(tmp)
            except OSError: pass
        return False

def _choice_seen(key,path=None):
    with CHOICE_LOCK:
        state = _rj(path or choice_file(),{})
        saved = state.get('confirmed') if isinstance(state,dict) else ''
        if not saved: return False
        if saved == key: return True
        # 观察到另一套选项（包括只剩一个节点）时就作废，改回旧配置也应再提醒。
        _write_choice('',path)
        return False

def _choice_endpoints(yaml):
    # 只识别运行配置中常见的分行写法。字段缺失时仍比较核心提供的组、名称和类型。
    results = {}
    for block in re.split(r'(?m)^ *- +(?=[\w-]+:)',ysec(yaml+'\n','proxies'))[1:]:
        fields = {k:v.strip().strip('\'"') for k,v in re.findall(
            r'(?m)^ *(name|type|server|port|dialer-proxy|network):[ \t]*([^\r\n]*)',block)}
        name = fields.pop('name',None)
        if name and fields: results[name] = fields
    return results

def _choice_key(exit_name, paths, proxies, yaml):
    # 顺序有意义。比较全体成员和关联子组，忽略每次测速会变的时延、在线状态、历史和运行 ID。
    available = _choice_endpoints(yaml)
    stable = ('type','now','all','provider-name','dialer-proxy','server','port','network','udp','xudp')
    todo = [name for path in paths for name in path]
    nodes = {}
    while todo:
        name = todo.pop()
        if name in nodes: continue
        proxy = proxies.get(name) or {}
        nodes[name] = [{k:proxy[k] for k in stable if k in proxy},available.get(name)]
        if proxy.get('type') in GROUPS: todo.extend(proxy.get('all') or [])
    data = json.dumps([1,exit_name,sorted(paths),nodes],sort_keys=True,ensure_ascii=False,separators=(',',':'))
    return hashlib.sha256(data.encode('utf-8')).hexdigest()

def _choice_detail(key, summary, review, seen):
    message = ('选项有变化时会再次提醒。' if seen else
               '切换到其他节点会改变出口 IP，选中直连可能会绕过代理。')
    detail = T(summary + '。' + message)
    # 只有本机后端保留摘要。按钮凭本次结果的临时编号操作，旧页面不能确认新结果。
    detail.choice_key = key
    detail.choice_summary = summary
    detail.review = dict(review, choiceId=secrets.token_hex(16))
    return detail

def _emit_choice(o, detail, seen):
    if seen: o.info(CHOICE_SEEN,detail)
    else: o.say(None,'出口组里还有别的节点或直连，注意别点错',detail,code='NODE-EXTRA-CHOICES')

def choice_check(o, exit_name, paths, proxies, yaml):
    groups = sorted({g for path in paths for g in path[:-1] if (proxies.get(g) or {}).get('type') in GROUPS})
    extra, rows = [],[]
    for g in groups:
        p = proxies[g]
        current, members = p.get('now'), p.get('all') or []
        other = [n for n in members if n != current]
        if other:
            extra.append(f"「{g}」里还有 {'、'.join(other[:6])}" + (f'…（共 {len(other)} 个）' if len(other)>6 else ''))
        rows.extend((g,str(j),n,'当前选中' if n == current else '备选') for j,n in enumerate(members,1))
    if not extra:
        if paths and proxies and all((proxies.get(g) or {}).get('all') for g in groups):
            _choice_seen('')
            o.info('出口组里只有住宅节点', '没有别的可选，不会点错')
        else: o.info('未能核实出口组选项', '本次没有读到完整的出口组，未变更确认记录。')
        return
    key = _choice_key(exit_name,paths,proxies,yaml)
    seen = _choice_seen(key)
    review = evidence('', '查看出口组选项', ['组名','顺序','节点或选项','状态'], rows,
                      '确认只对这次的选项有效。增删、改名、调序或切换选中项后会重新提醒。不会更改代理设置。').review
    detail = _choice_detail(key,'；'.join(extra),review,seen)
    _emit_choice(o, detail, seen)

def chain_check(o, EXIT, home):
    # C3 + D1 + D2 + D3 + D4（12-12 定）：顺着 Claude 的规则找到最终节点
    SIMC.clear(); RSET.clear()
    try: P = get('/proxies')['proxies']
    except Exception: P = {}
    bad3, nodes, paths, routes, choice_paths = [], set(), {}, [], set()
    for h, net, pr in [(h, net, pr) for h in CLAUDE_HOSTS + ('claudemcpclient.com',) for net in ('tcp', 'udp') for pr in ('chrome.exe', 'Claude.exe')]:   # 网页和桌面版两种程序都算
            r = route_of(h, pr, net)
            if not routes: preload_routes(CLAUDE_HOSTS + ('claudemcpclient.com',))
            routes.append(route_row(h, pr, net, r))
            if r['kind'] == 'reject': continue
            if r['kind'] != 'proxy': bad3.append(f"{h} {net.upper()}：{r['rule']}；{r['why'] or r['kind']}"); continue
            n = node_of(r['chain']); nodes.add(n); paths[n] = r['chain'][:r['chain'].index('前置:')] if '前置:' in r['chain'] else r['chain']   # 跳板（前置）怎么配不管，只看到住宅节点为止
            choice_paths.add(tuple(paths[n]))
    o.say(not bad3, 'Claude 域名 TCP/UDP 443 都走代理或被拒绝（按规则模拟）', evidence('；'.join(bad3[:6]) if bad3 else f"{len(CLAUDE_HOSTS) + 1} 个域名、TCP 和 UDP、网页和桌面版都算了一遍", '查看逐条模拟结果', ROUTE_COLS, routes, ROUTE_HINT), code='RULE-CLAUDE-SIM')
    o.head('D 出口组')
    auto = []
    for n, ch in paths.items():
        for g in ch:
            t = (P.get(g) or {}).get('type', '')
            if t in ('URLTest', 'Fallback', 'LoadBalance', 'Smart'): auto.append(f'「{g}」（{t}）')
    want = (home or {}).get('node')
    if not nodes: o.say(False, 'Claude 最终走的是记下的住宅节点', '模拟不出 Claude 最终走哪个节点', code=['NODE-HOME', 'NODE-UNKNOWN'])
    elif auto: o.say(False, 'Claude 最终走的是记下的住宅节点', f"路上有自动切换类的组：{'、'.join(sorted(set(auto)))}。住宅 IP 一掉线会自动换成别的节点。请帮你配置的人改成「手动选择」（select）类型", code=['NODE-HOME', 'NODE-AUTO-SWITCH'])
    elif len(nodes) > 1: o.say(False, 'Claude 最终走的是记下的住宅节点', 'Claude 的几个域名走到了不同节点：' + '、'.join(sorted(nodes)), code=['NODE-HOME', 'NODE-MULTIPLE'])
    elif not want: o.say(None, 'Claude 最终走的节点', f"「{next(iter(nodes))}」。还没设定住宅 IP，没法核对是不是那个节点（先做最上面的「设定住宅 IP」）", code='NODE-NO-HOME-SET')
    else:
        n = next(iter(nodes)); CUR_NODE[0] = n
        # 12-14 用户定：认住宅 IP，不认节点名字（订阅里改个名字很常见）。名字不一样只提醒，⑤ 用出口 IP 核对；IP 一样就自动记下新名字
        if n == want: o.say(True, 'Claude 最终走的是记下的住宅节点', f'「{n}」', code='NODE-HOME')
        else: o.say(None, 'Claude 走的住宅节点名字和记下的不一样', f'现在是「{n}」，记下的是「{want}」。只是改了名字的话没关系，以出口 IP 为准（⑤ 会核对，IP 一样就自动记下新名字）；出口 IP 也不一样才是选错了节点', code='NODE-RENAMED')
    # D2：记住选择关着，且住宅节点不在组里第一位 → 重启后会自动改选第一个
    yaml = vyaml()
    ss = yval(ysec(yaml, 'profile'), 'store-selected')
    first_bad = []
    for n, ch in paths.items():
        for i, g in enumerate(ch[:-1]):
            x = P.get(g) or {}
            if x.get('type') == 'Selector' and (x.get('all') or [None])[0] != ch[i + 1]: first_bad.append(f"「{g}」第一位是「{(x.get('all') or ['?'])[0]}」，现在选的是「{ch[i + 1]}」")
    if ss == 'true': o.say(True, '「记住选择」没问题', '「记住选择」开着，重启后还是现在选的节点', code='NODE-REMEMBER')
    elif first_bad: o.say(False, '「记住选择」没问题', '「记住选择」关着，' + '；'.join(sorted(set(first_bad))) + '。重启 Clash 后会自动改选第一个。打开「记住选择」（profile: store-selected: true），或让帮你配置的人把住宅节点放到组里第一位', code='NODE-REMEMBER')
    else: o.say(True, '「记住选择」没问题', '「记住选择」关着，但住宅节点在组里第一位，重启后还是它', code='NODE-REMEMBER')
    # D3：GLOBAL 选中的是出口组
    try: gnow = get('/proxies/GLOBAL').get('now')
    except Exception: gnow = None
    o.say(gnow == EXIT and EXIT is not None, 'GLOBAL 选的是出口组', f'GLOBAL 选的是「{gnow}」' + ('' if gnow == EXIT else f'，应该是「{EXIT}」。Clash Verge → 代理 → 切到「全局」看一眼 GLOBAL 组，选「{EXIT}」，再切回「规则」'), code='NODE-GLOBAL-GROUP')
    choice_check(o, EXIT, choice_paths, P, yaml)

CN_DNS = re.compile(r'(^|[/@\s])(223\.5\.5\.5|223\.6\.6\.6|119\.29\.29\.29|119\.28\.28\.28|114\.114\.11[45]\.11[45]|180\.76\.76\.76|1\.2\.4\.8|210\.2\.4\.8|101\.226\.4\.6|218\.30\.118\.6|dns\.alidns\.com|doh\.pub|dot\.pub|doh\.360\.cn|dns\.pub)', re.I)
def clash_dns(o):
    # E2：fake-ip、不返回 IPv6、海外域名用海外 DNS 经出口、国内域名用 223.5.5.5/119.29.29.29
    d = ysec(vyaml(), 'dns')
    if not d: o.say(False, 'Clash DNS 设置对', '读不到运行配置里的 dns 部分', code=['DNS-CONFIG', 'DNS-UNREADABLE']); return
    bad, badc = [], []
    if yval(d, 'enable') == 'false': badc.append('DNS-OFF'); bad.append('DNS 没开（enable: false）')
    em = yval(d, 'enhanced-mode')
    if em != 'fake-ip': badc.append('DNS-NOT-FAKEIP'); bad.append(f"不是 fake-ip（现在是 {em or '没设'}）")
    if yval(d, 'ipv6') != 'false': badc.append('DNS-IPV6'); bad.append('会返回 IPv6（ipv6 没设成 false）')
    ns = ylist(d, 'nameserver')
    rr = yval(d, 'respect-rules') == 'true'
    if not ns: badc.append('DNS-NO-NAMESERVER'); bad.append('没设海外 DNS（nameserver 是空的）')
    cnns = [x for x in ns if CN_DNS.search(x)]
    if cnns: badc.append('DNS-OVERSEAS-VIA-CHINA'); bad.append('海外域名会用国内 DNS：' + '、'.join(cnns))
    noexit = [x for x in ns if '#' not in x and not CN_DNS.search(x)]
    if noexit and not rr: badc.append('DNS-NOT-VIA-EXIT'); bad.append('海外 DNS 没经出口（没写 #出口，也没开 respect-rules）：' + '、'.join(noexit[:3]))
    # nameserver-policy 里，Claude/Google 这些海外域名不能指到国内 DNS
    pol, cur = [], None
    m = re.search(r'^  nameserver-policy:[ \t]*\n((?:    [^\n]*\n)*)', d, re.M)
    for line in (m.group(1) if m else '').splitlines():
        k = re.match(r"^    ['\"]?([^'\"\n]+?)['\"]?:\s*(.*)$", line)
        if k and not line.startswith('    -'): cur = k.group(1); val = k.group(2)
        else: val = line
        if cur and re.search(r'claude|anthropic|google|youtube|gstatic|geolocation-!cn', cur, re.I) and CN_DNS.search(val): pol.append(cur)
    if pol: badc.append('DNS-POLICY-CHINA'); bad.append('这些海外域名指定了国内 DNS：' + '、'.join(sorted(set(pol))))
    if not re.search(r'223\.5\.5\.5|119\.29\.29\.29', d): badc.append('DNS-CHINA-SERVER'); bad.append('国内域名没用 223.5.5.5 / 119.29.29.29')
    # 复核只显示配置选项与解析器类型，不把用户的 DoH 路径、参数和账号做成网页链接。
    opts = [(k, yval(d, k) or '未设置') for k in ('enable','enhanced-mode','ipv6','respect-rules')]
    for i, server in enumerate(ns, 1):
        addr = server.split('#',1)[0].split('?',1)[0].split('://')[-1].split('/',1)[0].split('@')[-1]
        opts.append((f'nameserver {i}', addr + ('（指定出口）' if '#' in server else '')))
    msg = '；'.join(bad) + '。请告诉帮你配置的人' if bad else f"fake-ip、不返回 IPv6；海外 DNS：{'、'.join(ns[:2])}；国内用 223.5.5.5 / 119.29.29.29"
    o.say(not bad, 'Clash DNS 设置对', evidence(msg, '查看 DNS 配置', ['配置项','本次读到的值'], opts), code=['DNS-CONFIG'] + badc)

def region_check(o, cc):
    try: geo = str(winreg.QueryValueEx(winreg.OpenKey(winreg.HKEY_CURRENT_USER, r'Control Panel\International\Geo'), 'Name')[0]).upper()
    except OSError: geo = ''
    if not geo or not cc: o.say(None, '系统地区（没查到）', f'系统地区 {geo or "读不到"}，出口 IP 国家 {cc or "没查到"}。等一下再体检一次', code='PC-REGION-UNKNOWN'); return
    o.say(geo == cc, '系统地区和出口 IP 一致', f'系统地区 {geo}，出口 IP 在 {cc}' + ('' if geo == cc else f'。Windows 设置 → 时间和语言 → 语言和区域 → 「国家或地区」改成出口 IP 所在的国家（{cc}）'), code='PC-REGION')

CUR_NODE = [None]
def node_renamed(lines):
    # 12-15：③ 先看到节点名字变了，⑤ 才核对出口 IP。都查完后，IP 确实一样才把那句改成「不用处理」；没核对或不一样，原话不动
    same = any(k == 'ok' and 'EXIT-HOME-IP' in codes(a) for k, a, b in lines) and not any(k in ('bad', 'note') and 'EXIT-HOME-IP' in codes(a) for k, a, b in lines)
    return [(k, titled('住宅节点名字变了，出口 IP 已核对相同，不用处理', 'NODE-RENAMED'), '出口 IP 和记下的一样，只是节点改了名字，软件已经记下新名字') if same and k == 'note' and 'NODE-RENAMED' in codes(a) else (k, a, b) for k, a, b in lines]

def g_checks(o, pip, home):
    o.head('G 出口 IP 和地区')
    if not pip: o.say(None, '出口 IP 没比对', '前面探路没通过，没查', code='EXIT-NOT-COMPARED'); return
    if not home: o.say(False, '出口 IP 和记下的住宅 IP 一样', f'还没设定住宅 IP（这次 Claude 线路的出口是 {pip}）。先做最上面的「设定住宅 IP」', code=['EXIT-HOME-IP', 'EXIT-HOME-IP-UNKNOWN'])
    else: o.say(pip == home['ip'], '出口 IP 和记下的住宅 IP 一样', f"这次 Claude 线路的出口 {pip}，记下的是 {home['ip']}（{home.get('date', '')}）" + ('' if pip == home['ip'] else '。可能没开节点、选错了节点，或者住宅 IP 换了。确认换了 IP 的话，点最上面的「重新设定」'), code='EXIT-HOME-IP')
    if home and pip == home['ip'] and CUR_NODE[0] and CUR_NODE[0] != home.get('node'):
        old = home.get('node'); home['node'] = CUR_NODE[0]; home_save(home)
        o.info('住宅节点改了名字，已记下新名字', f'出口 IP 还是 {pip}，节点名字从「{old}」改成「{CUR_NODE[0]}」')
    d = tz_check(o, pip) or {}
    region_check(o, (d.get('countryCode') or getattr(o, 'loc', '') or '').upper())

def overseas(ip, host=''):
    # 直连的目的地是不是海外：先看 IP（Clash 的 GeoIP 库），看不了再看域名（GeoSite cn）；都判断不了当海外（宁可多报）
    import ipaddress
    ip = re.sub(r':\d+$', '', str(ip or '')) if str(ip or '').count(':') == 1 else str(ip or '')
    try:
        a = ipaddress.ip_address(ip)
        if a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified or ip.startswith(('198.18.', '198.19.')): return False
        cn = geoip_has('CN', ip)
        if cn is None: cn = geoip_has('cn', ip)
        if cn is not None: return not cn
    except Exception: pass
    if host:
        g = geosite_has('cn', host)
        if g is not None: return not g
    return True

def geo_rows(servers):
    # DNS 服务器的归属地。12-17 提速：先用 ip-api 批量接口一次查完（走代理，不碰 Claude），没查到的再去 net.coffee 同时查
    # （原来反过来：net.coffee 一个个查要 7 秒，还容易被限流；20 个样本对比，在不在中国两边判断一样）
    got, S = {}, servers[:20]
    if S:
        try:
            out = run(['curl.exe', '-s'] + netargs() + ['--max-time', '12', '-H', 'Content-Type: application/json', '--data', json.dumps(S),
                       'http://ip-api.com/batch?fields=query,countryCode,country,city,isp'], 20)
            for x in json.loads(out or '[]'):
                if isinstance(x, dict) and x.get('countryCode'):
                    got[x.get('query')] = {'country_code': x['countryCode'], 'country': x.get('country'), 'city': x.get('city'), 'isp': x.get('isp')}
        except Exception: pass
    def one(ip):
        try: got[ip] = json.loads(curl(f'https://ip.net.coffee/api/geoip/{ip}'))
        except Exception: got[ip] = {}
    ts = [CheckThread(target=one, args=(ip,), daemon=True) for ip in S if ip not in got]
    for x in ts: x.start()
    end = time.time() + 20
    for x in ts: x.join(max(0.1, end - time.time()))
    rows = []
    for ip in servers[:20]:
        g = got.get(ip) or {}
        rows.append((ip, (g.get('country_code') or '').upper(), ' '.join(x for x in (g.get('country'), g.get('city'), g.get('isp')) if x)))
    return rows

@daily_timer('探路 DNS')
def dns_coffee_result(tok):
    servers = []
    for _ in range(3):
        try: servers = json.loads(curl(f'https://ip.net.coffee/api/dns/result/{tok}')).get('dns_servers') or []
        except Exception: servers = []
        if servers: break
        check_sleep(2)
    return geo_rows(servers)

# ---------------- DNS 泄露测试网站（顾客平时手动看的那几个，自动跑一遍） ----------------
# 看「帮我们解析域名的 DNS 服务器」在哪：出现中国的服务器 = DNS 漏回国内了
def dns_rows(html):
    # 把网页里的表格行拆成 (IP, 国家代码, 文字)，browserleaks 和 IPPure 都是一行一个 DNS 服务器
    out = []
    for tr in re.findall(r'<tr[^>]*>(.*?)</tr>', html, re.S):
        txt = re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', ' | ', re.sub(r'<svg.*?</svg>', '', tr, flags=re.S))).strip(' |')
        ip = re.search(r'\b(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7})\b', txt, re.I)
        cc = re.search(r'flags?/([A-Za-z]{2})\.(?:png|svg)', tr)
        if ip and cc and not re.match(r'(Your )?IP Address\b', txt): out.append((ip.group(1), cc.group(1).upper(), re.sub(r'\s+(browserleaks|surfshark|fastly|ipleak|INFO)\b.*$', '', ' '.join(x.strip() for x in txt.split('|') if x.strip()))))
    return out

def dns_coffee(rounds=8):
    # ip.net.coffee/dns 的「深度测试」：访问 8 个随机子域名，再问它的服务器是哪些 DNS 来查的
    tok = secrets.token_hex(8)
    ts = [CheckThread(target=run, args=(['curl.exe', '-s'] + netargs() + ['-o', 'NUL', '--max-time', '4', f'https://{tok}-{i}.d.ip.net.coffee/pixel.gif'], 8), daemon=True) for i in range(1, rounds + 1)]
    for t in ts: t.start()
    for t in ts: t.join(10)
    check_sleep(2)
    servers = []
    for _ in range(3):
        try: servers = json.loads(curl(f'https://ip.net.coffee/api/dns/result/{tok}')).get('dns_servers') or []
        except Exception: servers = []
        if servers: break
        check_sleep(2)
    return geo_rows(servers)

def dns_sites_start(only=None):
    res = {}
    @daily_timer('系统 DNS 网站')
    def one(key, fn):
        try: res[key] = fn()
        except Exception as e: res[key] = e
    def rend(key, url):   # 两个要跑 JS 的网站用无界面浏览器（12-12：改成同时跑，各用各的临时目录）
        if not ip_check: res[key] = RuntimeError('缺查 IP 模块'); return
        one(key, lambda: dns_rows(ip_check._render(url, None, budget_ms=30000, timeout=90)))
    ts = [CheckThread(target=rend, args=('BrowserLeaks', 'https://browserleaks.com/dns'), daemon=True),
          CheckThread(target=rend, args=('IPPure', 'https://ippure.com/DNS-Leak-Detect.html'), daemon=True),
          CheckThread(target=lambda: one('net.coffee 深度测试', dns_coffee), daemon=True)]
    if only: ts = [t for t, k in zip(ts, DNS_URL) if k == only]
    for t in ts: t.start()
    res['_t0'] = time.time()
    return ts, res

DNS_BG = [None]   # 这次体检后台那 3 个 DNS 网站；慢的电脑上收结果时还没查完，后面查到了再补（Api.late_dns）
DNS_URL = {'BrowserLeaks': 'https://browserleaks.com/dns', 'IPPure': 'https://ippure.com/DNS-Leak-Detect.html', 'net.coffee 深度测试': 'https://ip.net.coffee/dns/'}
@daily_timer('等系统 DNS 结果')
def dns_sites(o, bg, only=None, wait=DNS_SITES_MAX):
    ts, res = bg
    o.head('DNS 泄露测试网站')
    end = res.get('_t0', time.time()) + wait   # 12-12：从开跑算起最多等 40 秒，超时标「没查到」= 结果不完整
    for t in ts: t.join(max(1, end - time.time()))
    for key in ([only] if only else DNS_URL):
        r = res.get(key)
        name = f'{key}：DNS 服务器没有在国内'
        if r is None or isinstance(r, Exception) or not r:
            o.say(None, f'{key} 这次没查到', '（' + ('超时' if r is None else str(r)[:60] if isinstance(r, Exception) else '网页没给结果') + f'），可以在浏览器里打开 {DNS_URL[key]} 自己看', code='SITE-DNS-UNKNOWN'); continue
        cn = [x for x in r if x[1] == 'CN']
        ccs = sorted(set(x[1] for x in r if x[1]))
        eg = cn[0][2][:50] if cn and cn[0][2].startswith(cn[0][0]) else (cn[0][0] + ' ' + cn[0][2][:40] if cn else '')
        msg = (f'有 {len(cn)} 个 DNS 服务器在中国（如 {eg}）：DNS 漏回国内了，告诉帮你配置的人' if cn else
               f'{len(r)} 个 DNS 服务器，都在 {"、".join(ccs) or "海外"}' + (f'（{r[0][2][:50]}）' if r else ''))
        o.say(not cn, name, dns_evidence(msg, r, '网络检查 · ' + key), code='SITE-DNS')

# ---------------- 算路线 + 同路线代测（v4.7）：软件任何时候都不连 Claude 的服务器 ----------------
CLAUDE_HOSTS = ('claude.ai', 'claude.com', 'anthropic.com', 'api.anthropic.com', 'statsig.anthropic.com', 'claudeusercontent.com')
# 12-15 用户定：软件全程不连 Claude 的服务器，只在本机按规则算它走哪，再用走同一条路的网站代测。
# Claude 网页会用到的其他网站（人机验证、付款、Google 登录和字体、统计、客服）。按公开资料列的，没有逐个抓包核对；我们自己维护，多列无害：海外网站本来就不该直连
CLAUDE_PAGE_HOSTS = ('challenges.cloudflare.com', 'accounts.google.com', 'apis.google.com', 'fonts.googleapis.com', 'fonts.gstatic.com', 'storage.googleapis.com', 'www.googletagmanager.com', 'www.google-analytics.com',
                     'js.stripe.com', 'api.stripe.com', 'm.stripe.network', 'widget.intercom.io', 'js.intercomcdn.com', 'api-iam.intercom.io', 'cdn.segment.com', 'api.segment.io', 'featureassets.org', 'statsigapi.net',
                     'prodregistryv2.org', 'browser-intake-us5-datadoghq.com', 'sentry.io', 'cdn.jsdelivr.net')
ROUTE_COLS = ['域名', '程序', '协议', '结果', '命中规则']
ROUTE_HINT = '按当前规则模拟 443 端口的去向。没有访问表中的网站，也不能用它证明实际发生过连接。'
def route_row(h, pr, net, result):
    what = {'proxy':'代理', 'reject':'拒绝', 'direct':'直连'}.get(result.get('kind'), '未知')
    return (h, pr, net.upper(), what, result.get('rule') or result.get('why') or '—')

@daily_timer('网页路线模拟')
def page_sim(o):
    # 页面会用到的第三方网站逐个模拟（TCP、UDP 443；网页和桌面版两种程序）。有一个会直连就红；看不懂规则算没查到，不给绿
    if MODE[0] == 'clash' and 'rules' in SIMC:   # 先把地址一起查好（走 Clash 自己的 DNS），后面就不用一个个等
        def pre(h):
            for _ in range(2):   # 偶尔一次没查到就再查一次，免得一个网站没解析就整条写「没查到」
                try: SIMC['ip'][h] = next((a['data'] for a in get(f'/dns/query?name={q(h)}&type=A').get('Answer') or [] if a.get('type') == 1), None)
                except Exception: SIMC['ip'][h] = None
                if SIMC['ip'][h]: break
        th = [CheckThread(target=pre, args=(h,)) for h in CLAUDE_PAGE_HOSTS if h not in SIMC['ip']]
        [t.start() for t in th]; [t.join(12) for t in th]
    bad, unk, routes = {}, {}, []
    for h in CLAUDE_PAGE_HOSTS:
        for pr in ('chrome.exe', 'Claude.exe'):
            for net in ('tcp', 'udp'):
                x = route_of(h, pr, net)
                routes.append(route_row(h, pr, net, x))
                if x['kind'] == 'direct': bad.setdefault(h, f"{h}（{net.upper()}：{x['rule']}）")
                elif x['kind'] not in ('proxy', 'reject'): unk.setdefault(h, f"{h}：{x['why'] or x['rule']}")
    if bad: o.say(False, 'Claude 页面用到的其他网站也不会直连', evidence(f'有 {len(bad)} 个会直连：' + '；'.join(list(bad.values())[:6]) + '。打开 Claude 网页时，它们会看到你的国内 IP，告诉帮你配置的人', '查看网站和规则', ROUTE_COLS, routes, ROUTE_HINT), code='CLAUDE-PAGE')
    elif unk: o.say(None, 'Claude 页面用到的其他网站没查到走哪', evidence(f'有 {len(unk)} 个看不懂规则：' + '；'.join(list(unk.values())[:3]), '查看网站和规则', ROUTE_COLS, routes, ROUTE_HINT), code=['CLAUDE-PAGE', 'CLAUDE-PAGE-UNKNOWN'])
    else: o.say(True, 'Claude 页面用到的其他网站也不会直连', evidence(f'{len(CLAUDE_PAGE_HOSTS)} 个网站（人机验证、付款、Google 登录等）按规则算了一遍，都走代理或被拦下', '查看网站和规则', ROUTE_COLS, routes, ROUTE_HINT), code='CLAUDE-PAGE')
PROBE_HOSTS = ('www.cloudflare.com', 'one.one.one.one', 'blog.cloudflare.com', 'developers.cloudflare.com', 'speed.cloudflare.com')
BADLOC = ('CN', 'HK', 'MO', 'RU', 'BY', 'IR', 'KP', 'CU', 'SY')
GATE = {}
V2 = [None]

def _varint(b, i):
    r = sh = 0
    while True:
        x = b[i]; i += 1; r |= (x & 0x7f) << sh; sh += 7
        if x < 0x80: return r, i
def _fields(b, i, end):
    while i < end:
        k, i = _varint(b, i); f, w = k >> 3, k & 7
        if w == 0: v, i = _varint(b, i); yield f, v
        elif w == 2: n, i = _varint(b, i); yield f, (i, i + n); i += n
        elif w == 5: i += 4
        elif w == 1: i += 8
        else: raise ValueError('pb')
GEOIDX = {}
def geo_entry(path, code):
    # 读 geosite.dat / geoip.dat（protobuf），找到某个分类那一段
    if path not in GEOIDX:
        try:
            b = open(path, 'rb').read(); idx = {}
            for f, v in _fields(b, 0, len(b)):
                if f != 1: continue
                for f2, v2 in _fields(b, v[0], v[1]):
                    if f2 == 1: idx[b[v2[0]:v2[1]].decode('utf-8', 'replace').upper()] = v; break
            GEOIDX[path] = (b, idx)
        except Exception: GEOIDX[path] = None
    if not GEOIDX[path]: return None, None
    b, idx = GEOIDX[path]
    return b, idx.get(code.upper(), False)
def geo_files(name):
    ds = [VERGE] if MODE[0] == 'clash' else [V2[0]['dir'], os.path.join(V2[0]['dir'], 'bin')] if V2[0] else []
    return next((os.path.join(d, name) for d in ds if os.path.exists(os.path.join(d, name))), None)
GEOLST = {}   # 12-16 提速：每个分类只拆一次（原来每问一个网站就把整份名单重拆一遍，慢电脑上要 8 秒），逐条比对的顺序和结果不变
def geosite_list(f, code):
    b, e = geo_entry(f, code)
    if not b or not e: return b, e
    k = (f, code.upper(), id(b))
    if k in GEOLST: return b, GEOLST[k]
    out = []
    for f1, v in _fields(b, e[0], e[1]):
        if f1 != 2: continue
        typ, val, attrs = 0, '', set()
        for f2, v2 in _fields(b, v[0], v[1]):
            if f2 == 1: typ = v2
            elif f2 == 2: val = b[v2[0]:v2[1]].decode('utf-8', 'replace').lower()
            elif f2 == 3:
                for f3, v3 in _fields(b, v2[0], v2[1]):
                    if f3 == 1: attrs.add(b[v3[0]:v3[1]].decode('utf-8', 'replace'))
        out.append((typ, val, attrs))
    GEOLST[k] = out
    return b, out
def geosite_has(code, host):
    attr = None
    if '@' in code: code, attr = code.split('@', 1)
    f = geo_files('geosite.dat')
    if not f: return None
    b, e = geosite_list(f, code)
    if b is None: return None
    if e is False: return False
    h = host.lower()
    for typ, val, attrs in e:
        if attr and attr not in attrs: continue
        if (typ == 0 and val in h) or (typ == 2 and (h == val or h.endswith('.' + val))) or (typ == 3 and h == val): return True
        if typ == 1:
            try:
                if re.search(val, h): return True
            except re.error: return None
    return False
def geoip_has(code, ip):
    import ipaddress
    if not ip: return None
    if code.lower() in ('private', 'lan'): return ipaddress.ip_address(ip).is_private
    f = geo_files('geoip.dat')
    if not f: return None
    b, e = geo_entry(f, code)
    if b is None: return None
    if e is False: return False
    a = ipaddress.ip_address(ip); rev = False; hit = False
    for f1, v in _fields(b, e[0], e[1]):
        if f1 == 3: rev = bool(v)
        if f1 != 2: continue
        raw, pre = b'', 0
        for f2, v2 in _fields(b, v[0], v[1]):
            if f2 == 1: raw = b[v2[0]:v2[1]]
            elif f2 == 2: pre = v2
        if len(raw) in (4, 16) and (len(raw) == 4) == (a.version == 4):
            if a in ipaddress.ip_network((ipaddress.ip_address(raw), pre), strict=False): hit = True; break
    return hit != rev

def dom_match(kind, pat, host):
    pat, h = str(pat).lower().strip().rstrip('.'), host.lower()
    if kind == 'domain': return h == pat
    if kind == 'domainsuffix': return h == pat or h.endswith('.' + pat)
    if kind == 'domainkeyword': return pat in h
    if kind == 'domainregex':
        try: return bool(re.search(pat, h))
        except re.error: return None
    if kind == 'domainwildcard':
        import fnmatch; return fnmatch.fnmatch(h, pat)
def set_match(e, h):
    e = e.strip().strip('\'"').lower()
    if e.startswith('+.'): return h == e[2:] or h.endswith(e[1:])
    if e.startswith('.'): return h.endswith(e)
    if e.startswith('*.'): return h.endswith(e[1:]) and h.count('.') == e.count('.')
    return h == e
def ip_in(cidr, ip):
    import ipaddress
    if not ip: return None
    try:
        n = ipaddress.ip_network(cidr.strip().strip('\'"'), strict=False); a = ipaddress.ip_address(ip)
        return a.version == n.version and a in n
    except ValueError: return None
def port_in(spec, port):
    for part in re.split(r'[/,]', str(spec)):
        part = part.strip()
        if '-' in part:
            a, b = part.split('-', 1)
            if a.isdigit() and b.isdigit() and int(a) <= port <= int(b): return True
        elif part.isdigit() and int(part) == port: return True
    return False

RSET = {}
def ruleset(name):
    # 规则集：从 Clash Verge 的运行配置里找文件，yaml/text 能读，mrs（二进制）读不了
    if name in RSET: return RSET[name]
    r = None
    try:
        info = get('/providers/rules').get('providers', {}).get(name) or {}
        y = open(os.path.join(VERGE, 'clash-verge.yaml'), encoding='utf-8', errors='replace').read()
        m = re.search(r'\n  ' + re.escape(name) + r':\s*\n((?:    .*\n)+)', y)
        path = (re.search(r'path:\s*[\'"]?([^\'"\n]+)', m.group(1)) or [None, None])[1] if m else None
        fmt = str(info.get('format', '')).lower(); beh = str(info.get('behavior', '')).lower()
        if path and 'mrs' not in fmt:
            fp = os.path.normpath(os.path.join(VERGE, path))
            lines = [l.strip() for l in open(fp, encoding='utf-8', errors='replace')]
            if 'yaml' in fmt: lines = [l[1:].strip() for l in lines if l.startswith('-')]
            lines = [l.strip('\'"') for l in lines if l and not l.startswith('#') and l != 'payload:']
            r = (beh, lines)
    except Exception: r = None
    RSET[name] = r
    return r

def _split_logic(p):
    p = p.strip()
    while p.startswith('(') and p.endswith(')'):
        d = 0
        for i, ch in enumerate(p):
            d += ch == '('; d -= ch == ')'
            if d == 0 and i < len(p) - 1: break
        else: p = p[1:-1].strip(); continue
        break
    parts, d, cur, op = [], 0, '', None
    i = 0
    while i < len(p):
        if p[i] == '(': d += 1
        if p[i] == ')': d -= 1
        if d == 0 and p[i:i+4] in (' && ', ' || '):
            op = p[i+1:i+3]; parts.append(cur.strip()); cur = ''; i += 4; continue
        cur += p[i]; i += 1
    parts.append(cur.strip())
    return op, parts

def clash_rule(typ, pay, req):
    t = re.sub(r'[-_]', '', str(typ)).lower(); h = req['host']
    if t in ('domain', 'domainsuffix', 'domainkeyword', 'domainregex', 'domainwildcard'): return dom_match(t, pay, h)
    if t == 'geosite': return geosite_has(pay, h)
    if t in ('ipcidr', 'ipcidr6'): return ip_in(pay, req['ip'])
    if t == 'geoip': return geoip_has(pay, req['ip']) if req['ip'] else None
    if t == 'dstport': return port_in(pay, req['port'])
    if t == 'network': return str(pay).lower() == req['net']
    if t == 'processname': return False if req['nofind'] else str(pay).lower() == req['proc'].lower()
    if t == 'processnameregex':
        if req['nofind']: return False
        try: return bool(re.search(pay, req['proc'], re.I))
        except re.error: return None
    if t == 'match': return True
    if t == 'ruleset':
        rs = ruleset(pay)
        if not rs: return None
        beh, lines = rs
        if beh == 'domain': return any(set_match(e, h) for e in lines)
        if beh == 'ipcidr': return None if not req['ip'] else any(ip_in(e, req['ip']) for e in lines)
        res = False
        for l in lines:
            a = l.split(',')
            if len(a) < 2: continue
            x = clash_rule(a[0], a[1], req)
            if x: return True
            if x is None: res = None
        return res
    if t in ('and', 'or', 'not'):
        op, parts = _split_logic(str(pay))
        vals = []
        for part in parts:
            q2 = part.strip()
            while q2.startswith('(') and q2.endswith(')'): q2 = q2[1:-1]
            if q2.startswith('!'): vals.append(None); continue
            a = q2.split(',', 1)
            vals.append(clash_rule(a[0], a[1] if len(a) > 1 else '', req) if len(a) > 1 else None)
        if t == 'not': return (not vals[0]) if len(vals) == 1 and vals[0] is not None else None
        if t == 'and': return False if False in vals else None if None in vals else True
        return True if True in vals else None if None in vals else False
    return None   # 别的规则类型（来源 IP、入站、用户……）看不懂

GROUPS = ('Selector', 'URLTest', 'Fallback', 'LoadBalance', 'Relay', 'Smart')
DIRECTS = ('Direct', 'Compatible', 'Pass', 'PassRule')
def clash_chain(name, P, main=True, depth=0):
    # 从策略组一路追到最终节点；main=True 时，路上的组里只要有「直连」可选就算危险
    hops, cur = [], name
    for _ in range(12):
        x = P.get(cur)
        if not x: return hops + [cur], 'unknown', f'找不到「{cur}」'
        t = x.get('type', ''); hops.append(cur)
        if t in GROUPS:
            mem = x.get('all') or []
            if t == 'Relay': return hops + mem, 'proxy', ''
            if t in ('LoadBalance',): return hops, 'proxy', ''
            cur = x.get('now')
            if not cur: return hops, 'unknown', f'策略组「{cur}」没选节点'
            continue
        if t in DIRECTS: return hops, 'direct', f'最后落到「{cur}」（直连）'
        if t in ('Reject', 'RejectDrop'): return hops, 'reject', ''
        dp = x.get('dialer-proxy')
        if dp and depth < 3:
            sub, k, w = clash_chain(dp, P, False, depth + 1)
            return hops + ['前置:'] + sub, 'proxy', ''
        return hops, 'proxy', ''
    return hops, 'unknown', '策略组嵌套太深'

SIMC = {}
def clash_a(host):
    try: return next((a['data'] for a in get(f'/dns/query?name={q(host)}&type=A').get('Answer') or [] if a.get('type') == 1), None)
    except Exception: return None

def preload_routes(hosts):
    if MODE[0] != 'clash' or 'rules' not in SIMC: return
    ips = SIMC['ip']
    todo = [h for h in hosts if h not in ips]
    if not todo: return
    # 仅提前查本阶段原本就会查的域名。失败留给原逐项读取再试，不在工作线程写 SIMC。
    with CheckPool(max_workers=4) as pool:
        for h, ip in zip(todo, pool.map(clash_a, todo)):
            checkpoint()
            if ip: ips[h] = ip

def clash_sim(host, proc, net='tcp', port=443):
    if 'rules' not in SIMC:
        c = get('/configs')
        SIMC.update(rules=get('/rules')['rules'], P=get('/proxies')['proxies'], mode=str(c.get('mode', '')).lower(), nofind=str(c.get('find-process-mode', '')).lower() == 'off', ip={})
    if host not in SIMC['ip']:
        SIMC['ip'][host] = clash_a(host)
    req = {'host': host, 'ip': SIMC['ip'][host], 'proc': proc, 'net': net, 'port': port, 'nofind': SIMC['nofind']}
    if SIMC['mode'] == 'direct': return {'kind': 'direct', 'rule': '运行模式是「直连」', 'idx': -1, 'ipr': False, 'chain': ['DIRECT'], 'why': '运行模式是「直连」'}
    if SIMC['mode'] == 'global': tgt, idx, desc, ipr = 'GLOBAL', -1, '运行模式是「全局」（不看规则）', False
    else:
        tgt = None
        for i, r in enumerate(SIMC['rules']):
            if (r.get('extra') or {}).get('disabled'): continue
            m = clash_rule(r['type'], r.get('payload', ''), req)
            desc = f"第 {i + 1} 条：{r['type']},{r.get('payload', '')} → {r['proxy']}"
            if m is None: return {'kind': 'unknown', 'rule': desc, 'idx': i, 'ipr': False, 'chain': [], 'why': f'看不懂第 {i + 1} 条规则（{r["type"]},{r.get("payload", "")[:60]}），没法确认'}
            if m: tgt, idx, ipr = r['proxy'], i, re.sub(r'[-_]', '', r['type']).lower() in ('ipcidr', 'ipcidr6', 'geoip', 'ruleset') and 'ip' in str((ruleset(r.get('payload')) or ('',))[0]) or re.sub(r'[-_]', '', r['type']).lower() in ('ipcidr', 'ipcidr6', 'geoip'); break
        if tgt is None: return {'kind': 'direct', 'rule': '没有一条规则命中', 'idx': -1, 'ipr': False, 'chain': ['DIRECT'], 'why': '没有规则命中时 Clash 默认直连'}
    chain, kind, why = clash_chain(tgt, SIMC['P'])
    return {'kind': kind, 'rule': desc, 'idx': idx, 'ipr': ipr, 'chain': chain, 'why': why}

def v2_chain(cfg, tag):
    outs = {o.get('tag'): o for o in cfg.get('outbounds') or []}
    hops = []
    for _ in range(6):
        ob = outs.get(tag)
        if not ob: return hops + [str(tag)], 'unknown', f'找不到出口「{tag}」'
        hops.append(tag); pr = ob.get('protocol') or ob.get('type')
        if pr in ('freedom', 'direct'): return hops, ('direct' if len(hops) == 1 else 'proxy'), '' if len(hops) > 1 else f'出口「{tag}」是直连'
        if pr in ('blackhole', 'block'): return hops, 'reject', ''
        if pr in ('selector', 'urltest'): return hops, 'unknown', f'出口「{tag}」是自动选择组，读不到现在选的是哪个'
        nxt = (ob.get('proxySettings') or {}).get('tag') or ((ob.get('streamSettings') or {}).get('sockopt') or {}).get('dialerProxy') or ob.get('detour')
        if not nxt: return hops, 'proxy', ''
        hops.append('前置:'); tag = nxt
    return hops, 'proxy', ''

def v2_sim(host, proc, net='tcp', port=443):
    v = V2[0] or {}; cfg = v.get('cfg') or {}
    if not cfg: return {'kind': 'unknown', 'rule': '', 'idx': -1, 'ipr': False, 'chain': [], 'why': '没读到 v2rayN 的运行配置'}
    if 'route' in cfg:   # sing-box 内核：只认最常见的几种规则
        rt = cfg['route']
        for i, r in enumerate(rt.get('rules') or []):
            keys = set(r) - {'outbound', 'action', 'invert'}
            if r.get('action') in ('sniff', 'resolve', 'hijack-dns'): continue
            if r.get('invert') or keys - {'domain', 'domain_suffix', 'domain_keyword', 'domain_regex', 'port', 'network', 'protocol', 'inbound', 'ip_is_private', 'process_name'}:
                if keys & {'domain', 'domain_suffix', 'domain_keyword', 'rule_set', 'geosite', 'ip_cidr', 'geoip', 'logical', 'type'} or not keys <= {'inbound'}:
                    return {'kind': 'unknown', 'rule': json.dumps(r)[:80], 'idx': i, 'ipr': False, 'chain': [], 'why': f'看不懂 sing-box 第 {i + 1} 条规则，没法确认'}
            ok = True
            L = lambda k: r[k] if isinstance(r[k], list) else [r[k]]
            if 'domain' in r: ok &= host in L('domain')
            if 'domain_suffix' in r: ok &= any(dom_match('domainsuffix', d.lstrip('.'), host) for d in L('domain_suffix'))
            if 'domain_keyword' in r: ok &= any(d in host for d in L('domain_keyword'))
            if 'port' in r: ok &= port in [int(x) for x in L('port')]
            if 'network' in r: ok &= net in L('network')
            if 'protocol' in r: ok &= ('quic' if net == 'udp' else 'tls') in L('protocol')
            if 'ip_is_private' in r: ok &= False
            if 'process_name' in r: ok &= proc.lower() in [x.lower() for x in L('process_name')]
            if 'inbound' in r: ok &= False
            if ok:
                if r.get('action') == 'reject': return {'kind': 'reject', 'rule': f'第 {i + 1} 条', 'idx': i, 'ipr': False, 'chain': ['reject'], 'why': ''}
                ch, k, w = v2_chain(cfg, r.get('outbound'))
                return {'kind': k, 'rule': f'第 {i + 1} 条 → {r.get("outbound")}', 'idx': i, 'ipr': False, 'chain': ch, 'why': w}
        fin = rt.get('final') or (cfg.get('outbounds') or [{}])[0].get('tag')
        ch, k, w = v2_chain(cfg, fin)
        return {'kind': k, 'rule': f'兜底 final → {fin}', 'idx': 999, 'ipr': False, 'chain': ch, 'why': w}
    rt = cfg.get('routing') or {}; ds = rt.get('domainStrategy', 'AsIs')
    inb = next((ib.get('tag') for ib in cfg.get('inbounds') or [] if ib.get('protocol') in ('mixed', 'socks', 'http')), None)
    sniff = any((ib.get('sniffing') or {}).get('enabled') for ib in cfg.get('inbounds') or [])
    ip = [None]
    def get_ip():
        if ip[0] is None:
            try: ip[0] = socket.gethostbyname(host)
            except Exception: ip[0] = ''
        return ip[0] or None
    def dm(d):
        d = str(d)
        if d.startswith('geosite:'): return geosite_has(d[8:], host)
        if d.startswith('domain:'): return dom_match('domainsuffix', d[7:], host)
        if d.startswith('full:'): return host == d[5:].lower()
        if d.startswith('regexp:'): return dom_match('domainregex', d[7:], host)
        if d.startswith('keyword:'): return d[8:].lower() in host
        if ':' in d: return None
        return d.lower() in host
    def im(x, use_ip):
        if not use_ip: return False
        a = get_ip()
        if not a: return None
        x = str(x)
        if x.startswith('geoip:'):
            neg = x[6:].startswith('!'); r = geoip_has(x[6:].lstrip('!'), a)
            return None if r is None else (r != neg)
        if x.startswith('ext:'): return None
        return ip_in(x, a)
    def any3(vals):
        vals = list(vals)
        return True if True in vals else None if None in vals else False
    def run_rules(use_ip):
        for i, r in enumerate(rt.get('rules') or []):
            if r.get('balancerTag'): return {'kind': 'unknown', 'rule': f'第 {i + 1} 条', 'idx': i, 'ipr': False, 'chain': [], 'why': f'第 {i + 1} 条规则用了负载均衡，没法确认'}
            if set(r) & {'source', 'sourcePort', 'user', 'attrs', 'localIP', 'localPort', 'vlessRoute', 'process'}:
                return {'kind': 'unknown', 'rule': f'第 {i + 1} 条', 'idx': i, 'ipr': False, 'chain': [], 'why': f'看不懂第 {i + 1} 条规则，没法确认'}
            conds = []
            if 'inboundTag' in r: conds.append(inb in r['inboundTag'])
            if 'domain' in r: conds.append(any3(dm(d) for d in r['domain']))
            if 'ip' in r: conds.append(any3(im(x, use_ip) for x in r['ip']))
            if 'port' in r: conds.append(port_in(r['port'], port))
            if 'network' in r: conds.append(net in str(r['network']).replace(' ', '').split(','))
            if 'protocol' in r: conds.append(sniff and ('quic' if net == 'udp' else 'tls') in r['protocol'])
            if not conds: continue
            if False in conds: continue
            if None in conds: return {'kind': 'unknown', 'rule': f'第 {i + 1} 条', 'idx': i, 'ipr': False, 'chain': [], 'why': f'看不懂第 {i + 1} 条规则（{json.dumps(r, ensure_ascii=False)[:80]}），没法确认'}
            ch, k, w = v2_chain(cfg, r.get('outboundTag'))
            return {'kind': k, 'rule': f'第 {i + 1} 条 → {r.get("outboundTag")}', 'idx': i, 'ipr': 'ip' in r, 'chain': ch, 'why': w}
        return None
    res = run_rules(ds == 'IPOnDemand')
    if res is None and ds == 'IPIfNonMatch': res = run_rules(True)
    if res is None:
        first = (cfg.get('outbounds') or [{}])[0].get('tag')
        ch, k, w = v2_chain(cfg, first)
        res = {'kind': k, 'rule': f'没有规则命中 → 第一个出口 {first}', 'idx': 999, 'ipr': False, 'chain': ch, 'why': w}
    return res

def route_of(host, proc, net='tcp', port=443):
    try: return v2_sim(host, proc, net, port) if MODE[0] == 'v2rayn' else clash_sim(host, proc, net, port)
    except Exception as e: return {'kind': 'unknown', 'rule': '', 'idx': -1, 'ipr': False, 'chain': [], 'why': f'模拟出错：{e!r}'[:120]}

def dns_kind(host):
    if VPROXY[0] or MODE[0] == 'v2rayn': return '交给代理软件解析（经代理端口按域名发出）'
    try: a = socket.gethostbyname(host)
    except Exception: return '解析失败'
    return '交给 Clash（198.18 假 IP）' if a.startswith('198.18.') or a.startswith('198.19.') else '真实 IP'

def ct(ch): return ' → '.join(ch).replace('前置: → ', '前置 ')

@daily_timer('探路规则核对')
def gate_static(o, proc, label, probe_proc=None):
    # 第 1、2 步：模拟 Claude 会走哪条路；再挑一个「五样全同」的探路网站。返回探路网站域名，不合格返回 None
    o.head(f'先探路（{label}，不碰 Claude）')
    SIMC.clear(); RSET.clear()
    pp = probe_proc or proc
    R = {CLAUDE_HOSTS[0]: route_of(CLAUDE_HOSTS[0], proc)}
    preload_routes(CLAUDE_HOSTS[1:])
    R.update((h,route_of(h,proc)) for h in CLAUDE_HOSTS[1:])
    def routes(msg):
        return evidence(msg, '查看域名去向', ROUTE_COLS, (route_row(h, proc, 'tcp', r) for h,r in R.items()), ROUTE_HINT)
    for h, r in R.items():
        if r['kind'] == 'direct': o.say(False, 'Claude 会走直连，别用', routes(f"{h}：{r['rule']}；{r['why']}"), code='GATE-CLAUDE-DIRECT'); return None
        if r['kind'] == 'reject': o.say(False, 'Claude 被规则拦掉了', routes(f"{h}：{r['rule']}"), code='GATE-CLAUDE-REJECT'); return None
        if r['kind'] != 'proxy': o.say(None, '没法确认 Claude 走哪条路，所以不做实测', routes(f"{h}：{r['why']}"), code='GATE-ROUTE-UNKNOWN'); return None
    c = R['claude.ai']
    o.say(True, 'Claude 会走代理', routes(''), code='GATE-ROUTE')
    rep(o, 'Claude 走哪条路（按规则一条条模拟）', f"claude.ai 命中{c['rule']}；链路 {ct(c['chain'])}")
    other = [h for h, r in R.items() if r['chain'] != c['chain']]
    if other: o.say(None, 'Claude 的几个域名走的链路不一样，没法用一个探路网站代表', '、'.join(f"{h}（{ct(R[h]['chain'])}）" for h in other), code='GATE-ROUTE-SPLIT'); return None
    U = route_of('claude.ai', proc, 'udp')
    if U['kind'] == 'reject': rep(o, 'Claude 的 UDP 443（QUIC）被拦掉了', U['rule'])
    elif U['kind'] == 'proxy' and U['chain'] == c['chain']: rep(o, 'Claude 的 UDP 443 和 TCP 走同一个出口', U['rule'])
    elif U['kind'] == 'unknown': o.say(None, '没法确认 Claude 的 UDP 443 走哪', U['why'], code='GATE-UDP-UNKNOWN'); return None
    else: o.say(False, 'Claude 的 UDP 443 会走直连或别的出口', f"{U['rule']}；{U['why']}。加一条规则拦掉 UDP 443", code='GATE-UDP-DIRECT'); return None
    byproc = False
    if pp != proc:
        names = {proc.lower(), pp.lower()}
        rules = SIMC.get('rules') or []
        byproc = any(re.sub(r'[-_]', '', r['type']).lower().startswith('process') and (str(r.get('payload', '')).lower() in names or 'regex' in r['type'].lower() or 'path' in r['type'].lower()) for r in rules)
    best = None
    for h in PROBE_HOSTS:
        r = route_of(h, pp)
        if r['kind'] != 'proxy': continue
        # 12-12：规则里有 PROCESS-NAME,Claude.exe 时，探路程序（curl）和 Claude 程序命中的规则不同；只要两者打这个网站走的整条链路一样就能探路
        if byproc and route_of(h, proc)['chain'] != r['chain']: continue
        same_rule = r['idx'] == c['idx']
        if r['chain'] != c['chain']: continue
        if r['ipr'] != c['ipr'] or (r['ipr'] and not same_rule): continue
        if dns_kind(h) != dns_kind('claude.ai'): continue
        if same_rule: best = (h, r); break
        best = best or (h, r)
    if not best: o.say(None, '找不到和 Claude 走同一条路线的探路网站，所以不做实测', '探路网站要和 Claude 走同一条规则或同一条完整链路、同样的 DNS 处理、同一个程序', code='GATE-NO-PROBE-SITE'); return None
    h, r = best
    five = [('规则', '同一条规则' if r['idx'] == c['idx'] else f"探路网站命中{r['rule']}，Claude 命中{c['rule']}"),
            ('链路', ct(r['chain'])), ('协议端口', 'TCP 443'), ('DNS', dns_kind(h)),
            ('程序', pp if pp == proc else f'{pp}（Claude 是 {proc}；' + ('规则里按程序分流，但两者走的链路一样' if byproc else '规则里没有按这两个程序分流') + '）')]
    same = r['idx'] == c['idx']
    o.say(True, f'用 {h} 代替 Claude 先走一遍', evidence('它和 Claude 走的是同一条路', '查看路线对照', ['核对项', '模拟结果'], five, '用同路线网站代测，网页只显示当前浏览器的出口。', trace_url(h)), code='GATE-PROBE-SITE')
    rep(o, f'探路网站 {h} 和 Claude 走同一条路线' + ('（命中同一条规则）' if same else '（命中的规则不同，但整条链路完全一样）'), '；'.join(f'{a}：{b}' for a, b in five))
    if callable(getattr(o, 'emit', None)): o.emit('route', json.dumps({'hops': route_hops(c['chain']), 'probe': h}, ensure_ascii=False), '')
    return h

def trace_url(host):
    return f'https://{host}/cdn-cgi/trace' if host in PROBE_HOSTS else ''

def judge_trace(o, tr, label, host=None):
    def trace_info(msg):
        values = [tuple(x.split('=',1)) for x in (tr or '').splitlines() if re.match(r'^(ip|loc|colo|http|tls|warp)=',x)]
        return evidence(msg, '查看探路回执', ['Cloudflare 字段', '返回值'], values,
                        'ip 是探路出口，loc 是地区代码。浏览器手动查询的路线可能不同。', trace_url(host))
    loc = (re.search(r'^loc=(\w+)', tr or '', re.M) or [None, None])[1]
    ip = (re.search(r'^ip=(\S+)', tr or '', re.M) or [None, None])[1]
    if not loc: o.say(None, f'{label}探路网站没打开', trace_info('探路没结果，没往下测'), code='GATE-PROBE-FAILED'); o.stopped = o.stopped or '探路网站没打开'; return None
    okset = getattr(ip_check, 'CLAUDE_OK', None) if ip_check else None
    if loc in BADLOC or (okset and loc not in okset):
        o.say(False, f'{label}探路发现出口在 {loc}', trace_info(f'IP {ip}。{loc} 不在 Anthropic 支持的地区，Claude 会看到同样的地区。先停下，别用 Claude，告诉帮你配置的人'), code='GATE-EXIT-REGION')
        o.stopped = o.stopped or f'探路出口在 {loc}，不在 Anthropic 支持地区'; return None
    o.say(True, f'{label}探路通过：出口在 {loc}', trace_info(f'IP {ip}（在 Anthropic 支持的地区里）'), code='GATE-EXIT-REGION')
    if callable(getattr(o, 'emit', None)): o.emit('routex', json.dumps({'loc': loc, 'ip': ip}), '')
    o.loc = loc
    return ip

def claude_code(o, tun):
    native = os.path.expanduser(r'~\.local\bin\claude.exe')
    npm = os.path.join(os.environ.get('APPDATA', ''), 'npm', 'claude.cmd')
    if not (os.path.exists(native) or os.path.exists(npm)): return
    o.head('Claude Code')
    env = {}
    for hk, sub in ((winreg.HKEY_CURRENT_USER, 'Environment'), (winreg.HKEY_LOCAL_MACHINE, r'SYSTEM\CurrentControlSet\Control\Session Manager\Environment')):
        for n in ('HTTPS_PROXY', 'HTTP_PROXY', 'ALL_PROXY'):
            try: env.setdefault(n, winreg.QueryValueEx(winreg.OpenKey(hk, sub), n)[0])
            except OSError: pass
    try: env.update({k.upper(): v for k, v in (json.load(open(os.path.expanduser(r'~\.claude\settings.json'), encoding='utf-8-sig')).get('env') or {}).items() if k.upper() in ('HTTPS_PROXY', 'HTTP_PROXY', 'ALL_PROXY')})
    except Exception: pass
    px = env.get('HTTPS_PROXY') or env.get('HTTP_PROXY') or env.get('ALL_PROXY') or ''
    o.info('Claude Code 的代理设置', f'HTTPS_PROXY 等 = {px or "没设"}；TUN {"开着" if tun else "没开"}')
    if not px and not tun: o.say(False, 'Claude Code 会直连', '没开 TUN，也没设 HTTPS_PROXY。Claude Code 不认系统代理，会用国内 IP 直连。打开 TUN，或设置环境变量 HTTPS_PROXY=http://127.0.0.1:代理端口', code='CODE-DIRECT'); return
    if px and not re.match(r'https?://(127\.0\.0\.1|localhost):\d+', px): o.say(None, 'Claude Code 的代理不是本机代理软件', f'{px}：没法确认它走哪，探路跳过', code='CODE-OTHER-PROXY'); return
    node = run(['where', 'node'], 10).splitlines()
    node = next((x.strip() for x in node if x.strip().lower().endswith('.exe')), None)
    if not node: o.info('Claude Code 探路', '电脑上没有 node，没法探路；按上面的设置看' + ('没问题' if tun or px else '')); return
    proc = 'claude.exe' if os.path.exists(native) else 'node.exe'
    if o.fails or o.stopped: o.say(None, 'Claude Code 没探路', o.stopped or '上面有红色项，先修好', code='CODE-NOT-PROBED'); return
    old = VPROXY[0]; VPROXY[0] = px or None
    try: h = gate_static(o, proc, 'Claude Code', 'node.exe')
    finally: VPROXY[0] = old
    if not h: return
    JS = r"""const u=process.env.HTTPS_PROXY||process.env.HTTP_PROXY||process.env.ALL_PROXY||'';const H=process.argv[1];const tls=require('tls'),net=require('net'),https=require('https');
function done(s){process.stdout.write(String(s));process.exit(0)}setTimeout(()=>done(''),15000);
if(u){const p=new URL(u);const s=net.connect(+p.port||80,p.hostname,()=>s.write('CONNECT '+H+':443 HTTP/1.1\r\nHost: '+H+':443\r\n\r\n'));s.on('error',()=>done(''));
s.once('data',d=>{if(!/^HTTP\/1\.[01] 200/.test(d.toString()))return done('');const t=tls.connect({socket:s,servername:H},()=>t.write('GET /cdn-cgi/trace HTTP/1.1\r\nHost: '+H+'\r\nConnection: close\r\n\r\n'));let b='';t.on('data',x=>b+=x);t.on('end',()=>done(b));t.on('error',()=>done(b))})}
else https.get('https://'+H+'/cdn-cgi/trace',r=>{let b='';r.on('data',x=>b+=x);r.on('end',()=>done(b))}).on('error',()=>done(''));"""
    e2 = {k: v for k, v in os.environ.items() if k.upper() not in ('HTTPS_PROXY', 'HTTP_PROXY', 'ALL_PROXY')}
    if px: e2['HTTPS_PROXY'] = px
    try: tr = check_capture([node, '-e', JS, h], capture_output=True, timeout=25, env=e2, creationflags=NOWIN).stdout.decode('utf-8', 'replace')
    except Exception: tr = ''
    judge_trace(o, tr, 'Claude Code（node）', h)

def claude_desktop(o, tun):
    try: paths = [x for x in ps("(Get-Process claude -EA SilentlyContinue).Path", 20).splitlines() if x.strip()]
    except Exception: paths = []
    desk = [x for x in paths if '.local\\bin' not in x.lower() and 'npm' not in x.lower()]
    o.head('Claude 桌面版')
    if desk and MODE[0] == 'clash':
        try: cs = [c for c in get('/connections').get('connections') or [] if str(c['metadata'].get('process', '')).lower() == 'claude.exe'
                   and str(c['metadata'].get('processPath', '')).lower() in [d.lower() for d in desk]]
        except Exception: cs = []
        if cs:
            bad = [c['metadata'].get('host') or c['metadata'].get('destinationIP') for c in cs if not c['chains'] or c['chains'][0] in ('DIRECT',) or not c.get('rule')]
            o.say(not bad, '桌面版现有连接都走代理', f'看了 {len(cs)} 条现有连接（只看，没新开）' + (f'；直连 {len(bad)} 条：{"、".join(map(str, bad[:5]))}' if bad else ''), code='DESK-DIRECT')
            return
    if not desk: o.info('Claude 桌面版', '没在运行（不会替你打开），按设置推断')
    else: o.info('Claude 桌面版', '在运行，但现在看不到它的连接，按设置推断')
    if tun: o.say(True, '桌面版会走代理（推断）', 'TUN 开着，所有程序都进代理', code='DESK-ROUTE')
    else: o.say(None, '桌面版只靠系统代理（推断）', '没开 TUN 时，桌面版个别连接可能不走代理。建议打开 TUN', code='DESK-SYSPROXY-ONLY')

@daily_timer('网络出口')
def net_part(o, v6=True):
    # 出口 IP、能不能打开 Google/Claude（v2rayN 模式下 curl 走它的入站端口）
    o.head('出口 IP')
    exit_ip = None
    j = None
    for u in ('https://ipinfo.io/json', 'https://ipinfo.io/json', 'http://ip-api.com/json/?fields=query,countryCode,isp'):
        try:
            j = json.loads(curl(u)); j = {'ip': j.get('ip') or j.get('query'), 'country': j.get('country') or j.get('countryCode'), 'org': j.get('org') or j.get('isp')}
            if j['ip']: break
        except Exception: j = None
    try:
        exit_ip = j['ip']; c = j['country']
        o.say(c not in (None, 'CN', 'HK', 'MO'), '出口 IP 在海外', evidence(f"{exit_ip} {c} {j.get('org') or ''}", '查看出口信息', ['数据来源','出口 IP','地区','运营商'], [('IPinfo' if 'ipinfo.io' in u else 'ip-api',exit_ip,c,j.get('org'))], '外部网站显示浏览器当前的出口，可与上面的地址对照。', 'https://ipinfo.io/json' if 'ipinfo.io' in u else 'https://ip-api.com/'), code='EXIT-OVERSEAS')
        if NOT_EXIT_IPS: o.say(exit_ip not in NOT_EXIT_IPS, '出口 IP 不是不该出现的那些', exit_ip, code='EXIT-BANNED-IP')
    except Exception:
        o.say(False, '出口 IP', '查不到（海外可能还没通，等 1 分钟再试）', code='EXIT-UNKNOWN')
    o.info('国内网站看到的是本地 IP（正常）', curl_direct('https://myip.ipip.net')[:60])
    if v6:
        v6s = curl_direct('https://api64.ipify.org')
        o.say(':' not in v6s, '没有暴露本地 IPv6', v6s or '（无返回）', code='LEAK-IPV6-LOCAL')
        v6_check(o)
    if exit_ip and not ip_check: ip_type(o, exit_ip)   # 有查 IP 模块时，IP 质量只在「设定住宅 IP」和「输入 IP 查」里查
    if exit_ip and v6: tz_check(o, exit_ip)

    o.head('能不能打开 Google')
    gc = run(['curl.exe', '-s'] + netargs() + ['-o', 'NUL', '-w', '%{http_code}', '--max-time', '15', 'https://www.google.com/generate_204'], 25)
    o.g_ok = gc == '204'
    o.say(o.g_ok, '能打开 Google', evidence('正常' if o.g_ok else f'打不开（{"超时" if gc in ("", "000") else "返回 " + gc}）', '查看请求结果', ['目标', 'HTTP 状态码'], [('www.google.com/generate_204', gc or '超时')], '204 表示请求成功且没有正文。手动复核打开 Google 首页。'), code='SITE-GOOGLE')

def claude_last(o, EXIT=None, home=None):
    # 最后一步：前面没有会漏 IP 的红色，才用「和 Claude 走同一条路」的网站代测出口、UDP 和速度，再用改名的替身测 Claude.exe。全程不连 Claude
    o.usable = False; HD = 'Claude 的路线（用走同一条路的网站代测，不打开 Claude）'
    def no(why, stop):
        o.head(HD); o.say(None, 'Claude 的路线没查到', why, code=['CLAUDE-ROUTE', 'CLAUDE-ROUTE-NOT-TESTED']); o.stopped = o.stopped or stop
    if o.stopped == PREFIX_STOP: return no(PREFIX_STOP, PREFIX_STOP)
    if leak_fails(o): return no('上面有红色项，先修好再测', '有会漏 IP 的红色项，没探路')   # 语言是中文要改，但不是泄露，不挡
    with daily_span('探路和代测'):
        host = gate_static(o, 'curl.exe', '快速体检')
        tr0 = ''
        for _ in range(3 if host else 0):   # 住宅出口偶尔慢，最多试 3 次
            tr0 = curl(f'https://{host}/cdn-cgi/trace')
            if 'loc=' in tr0: break
        pip = judge_trace(o, tr0, '', host) if host else None
        if not pip or leak_fails(o): return no('探路没通过，见上面「先探路」', '探路没通过')
        o.head(HD)
        home = home or home_load(); loc = getattr(o, 'loc', '') or ''
        if home and pip != home['ip']: good = False; o.say(False, 'Claude 的路线没问题', f"{host} 和 Claude 走同一条路，但出口是 {pip}，不是记下的住宅 IP {home['ip']}。先别用 Claude", code=['CLAUDE-ROUTE', 'CLAUDE-ROUTE-EXIT'])
        elif not home and MODE[0] == 'clash': good = False; o.say(None, 'Claude 的路线没查到', f'代测的出口是 {pip}（{loc}），但还没设定住宅 IP，没法核对', code=['CLAUDE-ROUTE', 'CLAUDE-ROUTE-NOT-TESTED'])
        else: good = True; o.say(True, 'Claude 的路线没问题', f'{host} 和 Claude 走同一条路，' + ('出口就是记下的住宅 IP' if home else '出口在支持的地区') + f'（{pip}，{loc}）。软件没有打开 Claude', code='CLAUDE-ROUTE')
        o.usable = bool(getattr(o, 'g_ok', False) and good and not getattr(o, 'net_uncertain', False))
        if MODE[0] == 'clash':
            first_delay = None
            SU = f'https://{host}/cdn-cgi/trace'
            uc, uh = route_of('claude.ai', 'curl.exe', 'udp'), route_of(host, 'curl.exe', 'udp')
            try: ip = socket.gethostbyname(host)
            except Exception: ip = ''
            if ip.startswith('198.18.') and uc['kind'] == uh['kind'] and uc['chain'] == uh['chain']:   # UDP 也同路才代测；只往假 IP 发（进 TUN 由 Clash 按规则处理）
                try:
                    so = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    for _ in range(3): so.sendto(os.urandom(1200), (ip, 443))
                    so.close()
                except Exception: pass
                if EXIT: first_delay = fut(delay, EXIT, SU)
                check_sleep(1)
                cs = [c for c in (get('/connections').get('connections') or []) if c['metadata'].get('network') == 'udp' and c['metadata'].get('host') == host]
                d = [c for c in cs if not c['chains'] or c['chains'][0] == 'DIRECT' or not c.get('rule')]
                o.say(not d, 'Claude 路线的 UDP 没有走直连', f'用 {host} 代测：' + (f"{len(cs)} 条，走 {sorted(set(c['chains'][0] for c in cs))}" if cs else '都被拒绝规则拦下了') + (f'；直连 {len(d)} 条！' if d else ''), code='CLAUDE-UDP')
            else: o.say(None, 'Claude 路线的 UDP 没查到', f'{host} 的 UDP 和 Claude 不是同一条路，没法代测', code=['CLAUDE-UDP', 'CLAUDE-UDP-UNKNOWN'])
            if EXIT:   # 12-12 用户定：平时只测 1 次；慢（超过 SLOW_MS）或断了才补测 4 次，还慢 / 有断 → 自动做分段测速
                r = [first_delay(None) if first_delay else delay(EXIT, SU)]
                checkpoint()
                if r[0] is None or r[0] > SLOW_MS:
                    more = [fut(delay, EXIT, SU) for _ in range(4)]
                    for g in more:
                        try: r.append(g(15))
                        except Exception: r.append(None)
                got = sorted(v for v in r if v is not None)
                if len(r) > 1 and (len(got) < len(r) or not got or got[len(got) // 2] > SLOW_MS):
                    o.slow = f"Claude 路线测速慢或有断（{' '.join('断' if v is None else f'{v}ms' for v in r)}）"
                o.info(f'Claude 路线测速（测的是 {host}）', ' '.join('断' if v is None else f'{v}ms' for v in r) + ('（正常，只测 1 次；慢或断时会补测 4 次）' if len(r) == 1 else '（第 1 次慢或断，补测了 4 次）'))
        standin_check(o, host, home)
        return pip

# ---------------- Claude.exe 替身：把系统自带的 curl.exe 复制到自己的临时文件夹、改名 Claude.exe，连普通网站，看 Clash 把它当 Claude 程序时走哪。不动真的 Claude ----------------
STANDIN_PRE = 'psc_claude_'
STANDIN_CN = ('www.baidu.com', 'www.qq.com', 'www.163.com', 'www.taobao.com')   # 平时直连的国内网站：替身去它们也应该走住宅，才说明程序规则真的生效
def standin_make():
    sweep_tmp()
    d = tempfile.mkdtemp(prefix=STANDIN_PRE); exe = os.path.join(d, 'Claude.exe')
    try: shutil.copyfile(os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32', 'curl.exe'), exe)
    except OSError: shutil.rmtree(d, ignore_errors=True); raise
    return d, exe
def standin_go(d, exe, host, trace):
    """让替身连一个普通网站（限速，好让连接多留几秒），同时从 Clash 连接里找它。返回 {'c': 连接, 'trace': 出口文字, 'err': 没测成的原因}"""
    tf = os.path.join(d, 'trace.txt'); t0 = time.time() - 2; tag = os.path.basename(d).lower(); got = anon = None
    args = [exe, '-s', '--noproxy', '*', '--max-time', '15', '--limit-rate', '4k'] + (['-o', tf, f'https://{host}/cdn-cgi/trace'] if trace else []) + ['-o', 'NUL', f'https://{host}/']
    try: p = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=NOWIN)
    except OSError as e: return {'err': f'替身被系统拦住了（{getattr(e, "winerror", "") or e}）'}
    try:
        end = time.time() + 14
        while time.time() < end:
            try: cs = get('/connections').get('connections') or []
            except Exception: cs = []
            for c in cs:
                m = c['metadata']
                if tag in str(m.get('processPath') or '').lower(): got = c   # 靠临时文件夹的名字认，真的 Claude 不会被算进来
                elif m.get('host') == host and not m.get('process') and conn_start(c) >= t0: anon = c
            txt = open(tf, encoding='utf-8', errors='replace').read() if trace and os.path.exists(tf) else ''
            if got and (not trace or 'ip=' in txt): break
            if p.poll() is not None: check_sleep(0.3); break
            check_sleep(0.3)
        txt = open(tf, encoding='utf-8', errors='replace').read() if trace and os.path.exists(tf) else ''
        if got: return {'c': got, 'trace': txt, 'err': ''}
        if anon: return {'err': 'Clash 没认出它是哪个程序'}
        return {'err': f'Clash 里没看到它的连接（替身退出代码 {p.poll()}）'}
    finally:
        if p.poll() is None:   # 只结束自己开的这个替身
            try: p.kill(); p.wait(5)
            except Exception: pass
def standin_judge(c, node):
    """一条替身的连接对不对。返回 ''（对）或 (原因编号, 说明)"""
    rl, pl, ch = c.get('rule') or '', str(c.get('rulePayload') or ''), (c.get('chains') or [''])[0]
    h = c['metadata'].get('host') or c['metadata'].get('destinationIP') or '?'
    if ch in ('DIRECT', '') or not rl: return 'CLAUDE-PROGRAM-DIRECT', f'去 {h} 的连接直连了（{rl or "没命中规则"}）'
    if rl != 'ProcessName' or pl.lower() != 'claude.exe': return 'CLAUDE-PROGRAM-RULE', f'去 {h} 的连接命中的是 {rl},{pl}，不是 PROCESS-NAME,Claude.exe'
    if node and ch != node: return 'CLAUDE-PROGRAM-NODE', f'去 {h} 的连接走的是「{ch}」，不是住宅节点「{node}」'
    return ''
@daily_timer('程序代测')
def standin_check(o, host, home=None):
    o.head('Claude 程序（用改名的替身测，不动真的 Claude）')
    unk = lambda why: o.say(None, 'Claude 程序的路线没查到', why + '。没查到不算通过，可以再体检一次', code=['CLAUDE-PROGRAM', 'CLAUDE-PROGRAM-UNKNOWN'])
    if MODE[0] != 'clash': o.info('v2rayN 看不到是哪个程序的连接', '所以没用替身测；Claude 程序走哪条路按规则算，见上面'); return
    node = node_of(route_of('claude.ai', 'Claude.exe')['chain']) or (home or {}).get('node')
    cn = next((h for h in STANDIN_CN if route_of(h, 'curl.exe')['kind'] == 'direct'), None)   # 普通程序去它是直连的，才有对比意义
    d = None
    try:
        try: d, exe = standin_make()
        except OSError as e: return unk(f'替身没做成（{e.strerror or e}）')
        res = [standin_go(d, exe, host, True)] + ([standin_go(d, exe, cn, False)] if cn else [])
        bad = [x for x in (standin_judge(r['c'], node) for r in res if r.get('c')) if x]
        ip = (re.search(r'^ip=(\S+)', res[0].get('trace') or '', re.M) or [None, None])[1]
        if not bad and ip and home and ip != home['ip']: bad = [('CLAUDE-PROGRAM-NODE', f"出口是 {ip}，不是记下的住宅 IP {home['ip']}")]
        if bad: o.say(False, '名叫 Claude.exe 的程序走住宅', '；'.join(x[1] for x in bad) + '。Claude 桌面版的部分连接可能漏出去，告诉帮你配置的人', code=['CLAUDE-PROGRAM'] + list(dict.fromkeys(x[0] for x in bad))); return
        err = next((r['err'] for r in res if r.get('err')), '')
        if err: return unk(err)
        if not ip: return unk('替身连上了，但没看到它的出口 IP')
        o.say(True, '名叫 Claude.exe 的程序走住宅', f'替身去 {host}' + (f' 和 {cn}（平时直连）' if cn else '') + f' 都命中 PROCESS-NAME,Claude.exe，走「{node}」，出口 {ip}', code='CLAUDE-PROGRAM')
        if not cn: o.info('没找到平时直连的国内网站', '所以只用海外网站测了替身')
    except Exception as e: unk('出错：' + type(e).__name__); rep(o, 'Claude 替身出错', repr(e)[:200])
    finally:
        for _ in range(10):
            if not d or not os.path.exists(d): break
            shutil.rmtree(d, ignore_errors=True)
            if os.path.exists(d): time.sleep(0.3)

TZ_PRE = {}   # 12-16 提速：出口多半就是记下的住宅 IP，它的时区提前查好；出口不是它就现查
def ip_tz(ip): return curl(f'http://ip-api.com/json/{ip}?fields=status,timezone,offset,countryCode')
def tz_check(o, ip):
    # G2：电脑时区和出口 IP 所在地一致（12-12：不一致标红）。「中国标准时间」一律红；差 1～2 小时不算错（用户：大概在美国就好）
    name = '电脑时区和出口 IP 一致'
    try:
        g = TZ_PRE.pop(ip, None); d = None
        try: d = json.loads(g(20)) if g else None
        except Exception: d = None
        if not d or d.get('status') != 'success': d = json.loads(ip_tz(ip))   # 提前查的没查到，就照原来那样现查
        ipoff, iptz = d.get('offset'), d.get('timezone') or ''
        if d.get('status') != 'success' or ipoff is None: raise ValueError
    except Exception:
        o.say(None, '电脑时区（没查到 IP 的时区）', '查不到出口 IP 的时区，等一下再体检一次', code='PC-TIMEZONE-UNKNOWN'); return {}
    lt = time.localtime()
    sysoff = lt.tm_gmtoff if lt.tm_gmtoff is not None else -(time.altzone if lt.tm_isdst else time.timezone)
    f = lambda sec: f"UTC{'+' if sec >= 0 else '-'}{abs(int(sec)) // 3600}" + (f":{abs(int(sec)) // 60 % 60:02d}" if abs(int(sec)) // 60 % 60 else '')
    win = run(['tzutil', '/g'], 10).strip()
    how = f'Windows 设置 → 时间和语言 → 日期和时间 → 关掉「自动设置时区」，时区选 {iptz} 对应的那个'
    if win == 'China Standard Time' and d.get('countryCode') != 'CN':
        o.say(False, name, f'电脑是「中国标准时间」，出口 IP 在 {iptz}（{f(ipoff)}）。时区名会暴露你在中国。{how}', code=['PC-TIMEZONE', 'PC-TIMEZONE-CHINA']); return d
    diff = abs(int(sysoff) - int(ipoff))
    if diff <= 7200: o.say(True, name, f'电脑 {f(sysoff)}（{win}），IP 在 {iptz}（{f(ipoff)}）' + ('；差 1～2 小时，算一致' if diff else ''), code='PC-TIMEZONE')
    else: o.say(False, name, f'不一致：电脑是 {f(sysoff)}（{win}），IP 在 {iptz}（{f(ipoff)}）。{how}', code='PC-TIMEZONE')
    return d

def ip_type(o, ip):
    txt = run(['powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', script('check-ip.ps1'), ip], 60)
    # 12-16：这里是查 IP 模块缺了时的备用；新版脚本的输出不是这里认的格式（「是否机房 hosting：False」会被当成机房），一律按没查到
    if not txt or 'ip_check' in txt or '判据' in txt: o.say(None, '出口 IP 类型', '没查到：软件里少了查 IP 的文件，可能被杀毒软件删了。重新下载、解压一份再体检', code='EXIT-TYPE-UNKNOWN'); return
    for line in txt.splitlines():
        s = line.strip()
        if s.startswith('ip-api :') or s.startswith('ISP') or s.startswith('AS'): pass
        if not s.startswith('- '): continue
        s = s[2:]
        if s.startswith('GOOD'): o.say(True, '出口 IP 是宽带运营商自己的 IP', s.split('(')[-1].rstrip(')'), code='EXIT-TYPE')
        elif 'hosting' in s: o.say(False, '出口 IP 被数据库标成机房 IP', '容易被 Google/Claude 风控', code=['EXIT-TYPE', 'EXIT-TYPE-DATACENTER'])
        elif 'proxy/VPN' in s: o.say(False, '出口 IP 被数据库标成代理/VPN', '', code=['EXIT-TYPE', 'EXIT-TYPE-PROXY'])
        elif 'leased' in s: o.info('出口 IP 来源（给配置的人看）', '运营商的 IP 段，由代理商转租：' + s.split(':', 1)[-1].strip())
        elif 'not a known US carrier' in s: o.info('出口 IP 来源（给配置的人看）', '不是美国常见宽带运营商')
        elif 'mobile' in s: o.info('出口 IP 来源（给配置的人看）', '手机网络')
        elif 'business' in s: o.info('出口 IP 来源（给配置的人看）', '企业专线')
    m = re.search(r'AS\s*:\s*(.+)', txt)
    if m: o.info('出口 IP 所属网络', m.group(1).strip())

def visible_adapters(read):
    # 默认 Get-NetAdapter 不含隐藏网卡。字段缺失、异常或太慢时，仍用原命令独立读取。
    if read:
        try:
            with daily_span(ADAPTER_WAITS['代理和虚拟网卡']): j, _ = read(4)
            rows = j.get('a')
            if (rows and isinstance(rows,list) and not (j.get('e') or {}).get('a') and
                all(type(x.get('h')) is bool and (x['h'] or (x.get('n') and x.get('d') and x.get('st'))) for x in rows)):
                active = [{'Name':x['n'],'InterfaceDescription':x['d']} for x in rows
                          if not x['h'] and x['st']=='Up']
                if active: return active
        except Exception: pass
    return json.loads(ps("Get-NetAdapter | ? Status -eq 'Up' | Select Name,InterfaceDescription | ConvertTo-Json", 30) or '[]')

@daily_timer('代理和虚拟网卡')
def other_proxies(o, cfg, mine=None, adapters=None):
    o.head('别的代理 / VPN')
    MINE = mine or {'clash-verge', 'clash-verge-service', 'verge-mihomo', 'verge-mihomo-alpha'}
    KEYS = ('clash', 'mihomo', 'v2ray', 'xray', 'sing-box', 'singbox', 'nekoray', 'nekobox', 'hiddify', 'shadowsocks', 'trojan',
            'flclash', 'karing', 'letsvpn', '快连', 'astrill', 'expressvpn', 'nordvpn', 'surfshark', 'protonvpn', 'mullvad', 'openvpn',
            'wireguard', 'lantern', 'psiphon', 'outline', 'ikuuu', 'hysteria', 'tuic', 'naive')
    names = set()
    for line in run(['tasklist', '/fo', 'csv', '/nh'], 30, 'gbk').splitlines():
        n = line.split('","')[0].strip('"').lower()
        n = n[:-4] if n.endswith('.exe') else n
        if n not in MINE and any(k in n for k in KEYS): names.add(n)
    o.say(not names, '没有别的代理/VPN 软件在运行', '、'.join(sorted(names)) if names else '', code='NET-OTHER-PROXY')
    try:
        ad = visible_adapters(adapters)
        ad = ad if isinstance(ad, list) else [ad]
        vpn = [f"{a['Name']}（{a['InterfaceDescription']}）" for a in ad if a['Name'] != 'Mihomo' and 'Meta Tunnel' not in a['InterfaceDescription']
               and re.search(r'TAP|WireGuard|Wintun|VPN|Tunnel|TUN\b|Tailscale|ZeroTier', a['InterfaceDescription'], re.I)]
        o.say(not vpn, '没有别的虚拟网卡在用', '、'.join(vpn), code='NET-OTHER-TUN')
    except Exception: o.say(None, '虚拟网卡', '查不到', code='NET-TUN-UNKNOWN')
    try:
        k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\Internet Settings')
        def rv(n):
            try: return winreg.QueryValueEx(k, n)[0]
            except OSError: return None
        en, srv, pac = rv('ProxyEnable'), rv('ProxyServer') or '', rv('AutoConfigURL') or ''
        port = str((cfg or {}).get('mixed-port') or '')
        bad = (en and port and not srv.endswith(':' + port)) or (pac and port not in pac)
        o.say(None if bad else True, '系统代理没有被别的软件占用', f'开关={en} 地址={srv or "无"} PAC={pac or "无"}（本机{"代理软件" if mine else " Clash"}端口 {port}）', code='NET-SYSPROXY-TAKEN')
    except Exception: pass

@daily_timer('分段测速')
def segments(o, EXIT, why=''):
    o.head('分段测速（哪一段坏了）')
    if why: o.info('为什么做了分段测速', why + '（平时不做，出问题时才自动做）')
    G204 = 'https://www.gstatic.com/generate_204'
    T = {'国内': ('DIRECT', 'https://www.aliyun.com/'), '国外对照1': ('DIRECT', 'https://www.debian.org/'),
         '国外对照2': ('DIRECT', 'https://www.cam.ac.uk/')}
    try: get('/proxies/' + q('跳板')); T['跳板'] = ('跳板', G204)
    except Exception: pass
    if EXIT: T['出口'] = (EXIT, G204); pass
    gw = None
    out = run(['route', 'print', '-4', '0.0.0.0'], 10, 'gbk')
    gws = [l.split()[2] for l in out.splitlines() if l.strip().startswith('0.0.0.0') and len(l.split()) >= 5]
    gws = [g for g in gws if g[0].isdigit() and not g.startswith('198.18.')]
    gw = gws[0] if gws else None
    rounds = []
    for _ in range(5):
        r = {}
        th = [CheckThread(target=lambda k=k, v=v: r.__setitem__(k, delay(*v))) for k, v in T.items()]
        [t.start() for t in th]; [t.join() for t in th]
        p = run(['ping', '-n', '1', '-w', '1000', gw], 5, 'gbk') if gw else ''
        m = re.search(r'[=<](\d+)ms', p)
        r['Wi-Fi/网线'] = int(m.group(1)) if m and 'TTL' in p.upper() else None
        rounds.append(r); check_sleep(1)
    show = lambda v: '断' if v is None else f'{v}ms'
    for k in ['Wi-Fi/网线'] + list(T):
        o.info(k, ' '.join(show(r.get(k)) for r in rounds))
    bad = lambda k: k in rounds[0] and sum(r.get(k) is None for r in rounds) >= 3
    if bad('Wi-Fi/网线') or bad('国内'): v, ok = '连国内都在断 → 是 Wi-Fi 或宽带的问题，跟代理无关。重连 Wi-Fi、重启路由器或换手机热点试试。', None
    elif bad('国外对照1') and bad('国外对照2') and (bad('跳板') or bad('出口')): v, ok = '国外对照网站也在断 → 是宽带出国线路在堵，不是代理的问题。等一会儿或换手机热点。', None
    elif bad('跳板'): v, ok = '只有跳板这段在断 → 跳板（VPS 或机场节点）有问题，告诉帮你配置的人。', None
    elif bad('出口'): v, ok = '跳板是好的，出口那段在断 → 住宅 IP 那边的问题，告诉帮你配置的人。', None
    else:
        few = [k for k in ['Wi-Fi/网线'] + list(T) if 0 < sum(r.get(k) is None for r in rounds) < 3]
        v, ok = '各段都正常。' + (f'（{"、".join(few)} 偶尔断 1、2 次，5 次里断 3 次以上才算有问题）' if few else ''), True
    parts = ['Wi-Fi/网线'] + list(T)
    samples = [[idx] + [show(r.get(k)) for k in parts] for idx,r in enumerate(rounds,1)]
    o.say(ok, '分段结论', evidence(v + ('（只影响网速，不会泄露）' if ok is None else ''), '查看 5 轮测速',
          ['轮次'] + parts, samples, '按行对照同一轮的结果。断表示未收到结果，5 轮中至少 3 次无结果才计为该段异常。'), code='NET-SEGMENTS')

# ---------------- 浏览器实测 ----------------
def find_chrome():
    # 找 chrome.exe：默认位置 → 注册表 App Paths → 卸载项 → 正在运行的 chrome.exe → 开始菜单快捷方式
    c = [os.path.expandvars(r'%ProgramFiles%\Google\Chrome\Application\chrome.exe'),
         os.path.expandvars(r'%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe'),
         os.path.expandvars(r'%LocalAppData%\Google\Chrome\Application\chrome.exe')]
    for hk in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        try: c.append(winreg.QueryValue(winreg.OpenKey(hk, r'SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe'), None))
        except OSError: pass
        for sub in (r'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Google Chrome', r'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Google Chrome'):
            try:
                k = winreg.OpenKey(hk, sub)
                for n in ('InstallLocation', 'DisplayIcon'):
                    try: v = str(winreg.QueryValueEx(k, n)[0]).split(',')[0].strip('"')
                    except OSError: continue
                    c.append(v if v.lower().endswith('.exe') else os.path.join(v, 'chrome.exe'))
            except OSError: pass
    for x in c:
        if x and os.path.exists(x): return x
    try:
        v = ps("(Get-Process chrome -EA SilentlyContinue | ? Path | Select -First 1).Path;"
               "$s=New-Object -ComObject WScript.Shell; Get-ChildItem \"$env:APPDATA\\Microsoft\\Windows\\Start Menu\",\"$env:ProgramData\\Microsoft\\Windows\\Start Menu\" -Recurse -Filter '*Chrome*.lnk' -EA SilentlyContinue | % { $s.CreateShortcut($_.FullName).TargetPath } | ? { $_ -like '*chrome.exe' } | Select -First 1", 30)
        for line in v.splitlines():
            if line.strip().lower().endswith('chrome.exe') and os.path.exists(line.strip()): return line.strip()
    except Exception: pass
    return None
CHROME = find_chrome()
UD = os.path.expandvars(r'%LocalAppData%\Google\Chrome\User Data')
EDGE_UD = os.path.expandvars(r'%LocalAppData%\Microsoft\Edge\User Data')
def edge_profiles():
    try:
        ls = json.load(open(os.path.join(EDGE_UD, 'Local State'), encoding='utf-8'))
        info = (ls.get('profile') or {}).get('info_cache') or {}
        return [('edge:' + d, 'Edge · ' + info[d].get('name', d)) for d in info]
    except Exception: return []

def chrome_profiles():
    try:
        ls = json.load(open(os.path.join(UD, 'Local State'), encoding='utf-8'))
        info = (ls.get('profile') or {}).get('info_cache') or {}
        last = (ls.get('profile') or {}).get('last_used') or 'Default'
        return [(d, info[d].get('name', d)) for d in info], last, ls
    except Exception:
        return [], None, {}

def lang_check(o, name, ls, pref):
    # 浏览器语言：网站能看到（Accept-Language）。用海外 IP 却发中文，建议改成英文
    it = (pref or {}).get('intl') or {}
    langs = it.get('selected_languages') or it.get('accept_languages') or ((ls or {}).get('intl') or {}).get('app_locale') or ''
    L = [x.strip() for x in str(langs).split(',') if x.strip()]
    if not L:
        if win_zh(): o.say(False, f'{name} 语言跟着 Windows，是中文', f'{name} 没单独设语言，用的是 Windows 的中文。请在 {name} 设置 → 语言，添加 English (United States) 并移到最上面，删掉中文', code=['CHROME-LANG', 'CHROME-LANG-FOLLOWS-WINDOWS'])
        else: o.info(f'{name} 语言', '读不到，跟着 Windows 系统语言（不是中文）')
        return
    zh = [x for x in L if x.lower().startswith('zh')]
    how = f'在 {name} 设置 → 语言，把 English (United States) 移到最上面，删掉中文'
    if L[0].lower().startswith('zh'): o.say(False, f'{name} 语言是中文', f'现在是 {",".join(L)}，网站能看到你用中文。用 Claude 的地方不能是中文：请{how}', code=['CHROME-LANG', 'CHROME-LANG-CHINESE'])
    elif zh: o.say(False, f'{name} 语言里还有中文', f'现在是 {",".join(L)}，列表里还有中文，网站也能看到。请在 {name} 设置 → 语言里删掉中文', code=['CHROME-LANG', 'CHROME-LANG-HAS-CHINESE'])
    else: o.say(True, f'{name} 语言是英文', ','.join(L), code='CHROME-LANG')

WRTC_ID = 'npeicpdbkakmehahjeeohfdhnlpdklia'   # Google 官方的 WebRTC Network Limiter
WRTC_OPT = {'default': 'Give me the best media experience（第 1 项）', 'default_public_and_private_interfaces': 'Use my default public and private IP addresses（第 2 项）',
            'default_public_interface_only': 'Use only my default public IP address（第 3 项）', 'disable_non_proxied_udp': 'Use my proxy server (if present)（最后一项）'}
def webrtc_limiter(o, name, pdir):
    url = f'https://chromewebstore.google.com/detail/{WRTC_ID}'
    if not glob.glob(os.path.join(pdir, 'Extensions', WRTC_ID, '*', 'manifest.json')):
        o.say(False, f'{name} 没装 WebRTC Network Limiter', f'必须装上，防止网页通过 WebRTC 看到你的真实 IP：{url}　装好后点插件图标，选最后一项「Use my proxy server (if present)」', code=['CHROME-WEBRTC', 'CHROME-WEBRTC-MISSING']); return
    st = {}
    for f in ('Secure Preferences', 'Preferences'):
        try: st = ((json.load(open(os.path.join(pdir, f), encoding='utf-8')).get('extensions') or {}).get('settings') or {}).get(WRTC_ID) or {}
        except Exception: st = {}
        if st: break
    if st.get('disable_reasons') or st.get('state') == 0:
        o.say(False, f'{name} 的 WebRTC Network Limiter 被停用了', f'在 {name} 右上角 ⋮ → 扩展程序 → 管理扩展程序，把它打开，再选最后一项「Use my proxy server (if present)」', code=['CHROME-WEBRTC', 'CHROME-WEBRTC-DISABLED']); return
    pol = ((st.get('preferences') or {}).get('webrtc.ip_handling_policy')) or 'default'
    if pol == 'disable_non_proxied_udp': o.say(True, f'{name} 装了 WebRTC Network Limiter，选的是最后一项', 'Use my proxy server (if present)', code='CHROME-WEBRTC')
    else: o.say(False, f'{name} 的 WebRTC Network Limiter 没选最后一项', f"现在选的是 {WRTC_OPT.get(pol, pol)}。点浏览器右上角的插件图标（拼图 → WebRTC Network Limiter），选最后一项「Use my proxy server (if present)」", code=['CHROME-WEBRTC', 'CHROME-WEBRTC-OPTION'])

NONLEAK = ('代理能连出去', 'Windows 定位服务开着', 'Chrome 默认允许网站读取位置', 'Chrome 允许 Google/Claude 网站读取位置', 'Chrome 读取位置是「询问」，要改成「阻止」',
           '电脑时区和出口 IP 一致', '系统地区和出口 IP 一致', '「记住选择」没问题', 'GLOBAL 选的是出口组', 'Clash 开机自启，重启后自动打开 TUN',
           '没在「扩展配置/扩展脚本」里找到我们加的规则', '出口 IP 和记下的住宅 IP 一样', 'Claude 最终走的是记下的住宅节点')
def leak_list(fs):
    return [f for f in fs if not ('语言' in f and '中文' in f) and f not in NONLEAK and 'WebRTC Network Limiter' not in f]
def leak_fails(o):
    # 红色项里去掉「语言是中文」「时区」这类：要改，但不会漏 IP，不挡经代理探路、测 Claude
    return leak_list(o.fails)

def win_zh():
    # Windows 显示语言是不是中文（0x04 = 中文）
    try: return ctypes.windll.kernel32.GetUserDefaultUILanguage() & 0x3FF == 0x04
    except Exception: return False

def desk_lang(o):
    # Claude 桌面版自己的语言设置（config.json 里的 locale）
    la = os.environ.get('LOCALAPPDATA', ''); ad = os.environ.get('APPDATA', '')
    fs = glob.glob(os.path.join(la, 'Claude-Data', '*', 'config.json')) + [os.path.join(ad, 'Claude', 'config.json')] + glob.glob(os.path.join(la, 'Packages', 'Claude_*', 'LocalCache', 'Roaming', 'Claude', 'config.json'))
    locs = []
    for f in fs:
        try: v = json.load(open(f, encoding='utf-8-sig')).get('locale')
        except Exception: continue
        if v: locs.append(str(v))
    if not locs: return
    # 12-12 用户定：本地端（桌面版）用中文没问题，只写灰色信息；Chrome 仍然必须英文
    o.info('Claude 桌面版语言（不算问题）', '、'.join(sorted(set(locs))) + '。桌面版用中文可以；Chrome 的语言仍然要英文')

def chrome_settings(o, prof, ls):
    doh = (ls.get('dns_over_https') or {}).get('mode', '')
    try:
        pref = json.load(open(os.path.join(UD, prof, 'Preferences'), encoding='utf-8'))
        doh = ((pref.get('dns_over_https') or {}).get('mode')) or doh
    except Exception: pref = {}
    lang_check(o, BR['name'], ls, pref)
    o.say(doh != 'secure', f"{BR['name']} 没开「安全 DNS」", doh or '默认（关）', code='CHROME-SECURE-DNS')
    bad = []
    for mf in glob.glob(os.path.join(UD, prof, 'Extensions', '*', '*', 'manifest.json')):
        try:
            m = json.load(open(mf, encoding='utf-8-sig'))
            perms = [str(p) for p in (m.get('permissions') or []) + (m.get('optional_permissions') or [])]
            if 'proxy' in perms:
                n = m.get('name', '')
                bad.append(n if not n.startswith('__MSG') else os.path.basename(os.path.dirname(os.path.dirname(mf))))
        except Exception: pass
    o.say(None if bad else True, f"没有能改代理的 {BR['name']} 插件", '、'.join(sorted(set(bad))) + ('（如果是 SwitchyOmega/VPN 插件，请关掉）' if bad else ''), code='CHROME-PROXY-PLUGIN')
    webrtc_limiter(o, BR['name'], os.path.join(UD, prof))

SNAP = os.path.join(os.environ.get('LOCALAPPDATA', tempfile.gettempdir()), 'ProxySelfCheck', 'chrome_snapshot.json')
def chrome_snapshot(prof):
    # Chrome 大版本 + 这个用户装的插件；和上次「浏览器实测」通过时比，变了就提醒再测
    try: ver = open(os.path.join(UD, 'Last Version'), encoding='utf-8').read().strip().split('.')[0]
    except Exception: ver = ''
    ext = sorted(os.path.basename(d) for d in glob.glob(os.path.join(UD, prof or 'Default', 'Extensions', '*')) if os.path.basename(d) != 'Temp')
    return {'ver': ver, 'ext': ext}
def load_snap():
    try: return json.load(open(SNAP, encoding='utf-8'))
    except Exception: return {}
def save_snap(prof):
    checkpoint()
    d = load_snap(); d[prof or 'Default'] = chrome_snapshot(prof)
    try: os.makedirs(os.path.dirname(SNAP), exist_ok=True); json.dump(d, open(SNAP, 'w', encoding='utf-8'))
    except Exception: pass

# ---------------- 其它浏览器 / 定位 / 规则更新（12-10 加） ----------------
# 用 Chromium 内核的浏览器：名字、用户数据目录、是否「目录里直接就是一个用户」（Opera 是）
BROWSERS = [
    ('Edge', r'%LOCALAPPDATA%\Microsoft\Edge\User Data', False),
    ('Brave', r'%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data', False),
    ('Vivaldi', r'%LOCALAPPDATA%\Vivaldi\User Data', False),
    ('Opera', r'%APPDATA%\Opera Software\Opera Stable', True),
    ('Opera GX', r'%APPDATA%\Opera Software\Opera GX Stable', True),
    ('360 浏览器', r'%APPDATA%\360se6\User Data', False),
    ('360 极速浏览器', r'%LOCALAPPDATA%\360Chrome\Chrome\User Data', False),
    ('QQ 浏览器', r'%LOCALAPPDATA%\Tencent\QQBrowser\User Data', False),
    ('搜狗浏览器', r'%APPDATA%\SogouExplorer\Webkit', False),
]

def browser_prefs(ud, single):
    # 返回 (Local State, 最近用的那个用户的 Preferences, 用户目录)；读不到的给空字典
    rd = lambda f: json.load(open(f, encoding='utf-8')) if os.path.exists(f) else {}
    try: ls = rd(os.path.join(ud, 'Local State'))
    except Exception: ls = {}
    pdir = ud if single else os.path.join(ud, (ls.get('profile') or {}).get('last_used') or 'Default')
    try: pref = rd(os.path.join(pdir, 'Preferences'))
    except Exception: pref = {}
    return ls, pref, pdir

def _walk(o, path=''):
    if isinstance(o, dict):
        for k, v in o.items(): yield from _walk(v, path + '.' + str(k))
    else: yield path.lstrip('.'), o

def builtin_vpn(ls, pref):
    # 浏览器自带 VPN / 代理（Edge 安全网络、Opera VPN、Brave VPN 等）：字段名各家不一样、也没公开，
    # 只按名字里带 vpn / secure_network / proxy_switcher 且值是「开」去找，找到只提醒、不判红
    hits = []
    for src in (ls, pref):
        for path, v in _walk(src):
            low = path.lower()
            if not re.search(r'vpn|secure_?network|proxy_switcher', low): continue
            leaf = low.rsplit('.', 1)[-1]
            if v is True and re.search(r'enabl|^on$|active|connected|turned_on', leaf): hits.append(path)
    return hits

def geo_setting(pref, site='claude.ai'):
    # 定位权限：1=允许 2=阻止 其它/没有=询问。返回 (默认, 这个网站)
    p = pref.get('profile') or {}
    dflt = (p.get('default_content_setting_values') or {}).get('geolocation')
    ex = (p.get('content_settings') or {}).get('exceptions') or {}
    site_v = None
    for key in ('geolocation', 'geolocation_with_options'):
        for pat, v in (ex.get(key) or {}).items():
            if site in pat.lower():
                st = v.get('setting') if isinstance(v, dict) else v
                if isinstance(st, dict): st = st.get('setting', st.get('value'))
                if isinstance(st, int): site_v = st
    return dflt, site_v

def proxy_exts(pdir):
    bad = []
    for mf in glob.glob(os.path.join(pdir, 'Extensions', '*', '*', 'manifest.json')):
        try:
            m = json.load(open(mf, encoding='utf-8-sig'))
            perms = [str(x) for x in (m.get('permissions') or []) + (m.get('optional_permissions') or [])]
            if 'proxy' in perms:
                n = m.get('name', '')
                bad.append(n if not n.startswith('__MSG') else os.path.basename(os.path.dirname(os.path.dirname(mf))))
        except Exception: pass
    return sorted(set(bad))

def other_browsers(o):
    o.head('其它浏览器')
    # 12-11 定：只支持 Chrome。别的浏览器只列出来，提醒别用它们上 Claude
    names = [name for name, ud, _ in BROWSERS if os.path.isdir(os.path.expandvars(ud))]
    if names: o.info('这个软件只查 Chrome', f"电脑上还装了 {'、'.join(names)}，不在检查范围。请只用 Chrome 上 Claude，别用这些浏览器打开 Claude")
    else: o.info('这个软件只查 Chrome', '没找到别的常见浏览器')
    return
    found = 0
    for name, ud, single in BROWSERS:
        ud = os.path.expandvars(ud)
        if not os.path.isdir(ud): continue
        found += 1
        key = 'edge' if name == 'Edge' else 'other'
        if key not in sel_browsers():
            o.info(f'{name}：你没选，没细查', '偶尔也用它上 Claude 的话，点首页下面「改选浏览器」勾上'); continue
        ls, pref, pdir = browser_prefs(ud, single)
        if not pref: o.info(f'{name}：装了，但读不到设置', '没用过的话不用管'); continue
        doh = ((pref.get('dns_over_https') or {}).get('mode')) or (ls.get('dns_over_https') or {}).get('mode', '')
        vpn = builtin_vpn(ls, pref)
        ext = proxy_exts(pdir)
        if doh == 'secure': o.say(False, f'{name} 开了「安全 DNS」', '会绕开 Clash 的 DNS，请在这个浏览器的设置里关掉', code='OTHERBROWSER-SECURE-DNS')
        vg = [v for v in vpn if 'global' in v.lower()]
        if vg: o.say(None, f'{name} 的设置文件里记着自带 VPN 开着', f'界面上可能显示关着（设置文件不一定准）。请在 {name} 设置里看一眼' + ('「使用 Microsoft Edge 安全网络」' if name == 'Edge' else '「VPN」') + '，开着就关掉。' + ('要用 Edge 上 Claude，先做一次「浏览器实测」选 Edge，以实测结果为准。' if name == 'Edge' else '') + '（' + '、'.join(vg[:2]) + '）', code='OTHERBROWSER-VPN-SETTING')
        elif vpn: o.say(None, f'{name} 可能开着自带的 VPN / 代理', '、'.join(vpn[:3]) + '。自带 VPN 会绕开 Clash，用它打开 Claude/Google 前请关掉（Edge 叫「安全网络」，Opera 叫「VPN」）', code='OTHERBROWSER-VPN')
        if ext: o.say(None, f'{name} 有能改代理的插件', '、'.join(ext) + '（如果是 SwitchyOmega/VPN 插件，请关掉）', code='OTHERBROWSER-PROXY-PLUGIN')
        if doh != 'secure' and not vpn and not ext: o.say(True, f'{name} 没发现自带 VPN、安全 DNS、代理插件', '', code='OTHERBROWSER-CLEAN')
        if name == 'Edge': lang_check(o, name, ls, pref)
        if name != 'Edge': o.info(f'{name}：目前只能实测 Chrome 和 Edge', f'如果你用 {name} 上 Claude，请点「请人帮我看」联系我们，配合测试后会更新软件')
    if not found: o.info('除了 Chrome，没找到别的常见浏览器', '')

REMIND = '装了新软件、改过防火墙或代理设置、重启电脑、断过网之后，请回来再体检一次再用 Claude。'
GUARD_PS = r"""
$p=@(Get-NetFirewallProfile | % { [pscustomobject]@{n="$($_.Name)";e="$($_.Enabled)";o="$($_.DefaultOutboundAction)"} })
$c=@(Get-NetFirewallRule -Name 'CG-*' -EA SilentlyContinue | % { [pscustomobject]@{n=$_.Name;e="$($_.Enabled)"} })
$s=@(Get-NetFirewallRule -PolicyStore PersistentStore -Direction Outbound -Enabled True -Action Allow -EA SilentlyContinue | ? { $_.Name -notlike 'CG-*' } | % { [pscustomobject]@{n=$_.Name;d=$_.DisplayName} })
[pscustomobject]@{p=$p;c=$c;s=$s} | ConvertTo-Json -Compress -Depth 3
"""
# 12-15：Win10 普通权限下 Get-NetFirewallRule 什么都读不到（不报错），被当成「规则缺了」→ 读不到时改读注册表里的同一份规则（普通用户可读）
FW_REG = r'SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules'
def fw_values():
    out = []
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, FW_REG, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
        for i in range(winreg.QueryInfoKey(k)[1]):
            n, v, _ = winreg.EnumValue(k, i); out.append((n, str(v)))
    return out
def fw_name(s):
    # 规则名写成 @FirewallAPI.dll,-80204 这种的，换成 Windows 显示的名字；换不了就原样
    if not s.startswith('@'): return s
    b = ctypes.create_unicode_buffer(512)
    try: return b.value if ctypes.windll.shlwapi.SHLoadIndirectString(s, b, 512, None) == 0 and b.value else s
    except Exception: return s
def fw_reg():
    # 返回 (断网开关的规则, 别的出站放行规则)，格式和 GUARD_PS 的 c、s 一样；注册表也读不到返回 None
    try: vals = fw_values()
    except Exception: return None
    if not vals: return None
    cg, stray = [], []
    for n, v in vals:
        p = v.split('|'); on = 'Active=TRUE' in p
        if n.startswith('CG-'): cg.append({'n': n, 'e': 'True' if on else 'False'})
        elif on and 'Dir=Out' in p and 'Action=Allow' in p:
            stray.append({'n': n, 'd': fw_name(next((x[5:] for x in p if x.startswith('Name=')), n))})
    return cg, stray

# ---------------- 事后复查（模块 事后复查.py 由 after-check 会话维护，这里只调用它的 collect / analyze） ----------------
def _load_after():
    import importlib.util
    for f in (os.path.join(HERE, 'after_check.py'), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '事后复查', '事后复查.py')):
        if os.path.exists(f):
            try:
                sp = importlib.util.spec_from_file_location('after_check', f); m = importlib.util.module_from_spec(sp); sp.loader.exec_module(m); return m
            except Exception: pass
    return None
AFTER = _load_after()
if AFTER: AFTER.capture = check_capture
AFTER_F = os.path.join(os.environ.get('LOCALAPPDATA', tempfile.gettempdir()), 'ProxySelfCheck', 'after_last.json')   # 我们自己记「上次每天检查查到哪」，不和事后复查小程序共用

def cut_rows(rows, limit):
    # 12-15：太长时按整段截，不切断一句话；后面写还有几段（全文在报告里）
    out, n = [], 0
    for x in rows:
        t = str(x.get('text', '')).rstrip('。')
        if out and n + len(t) > limit: break
        out.append(t); n += len(t)
    more = len(rows) - len(out)
    return '；'.join(out) + (f'；另有 {more} 段' if more else '')

def lock_short(rows):
    # 12-16 用户：提示太长。同一条规则跨了几次睡眠会整句重复 → 去重，每条只留「时间 + 谁」；全文照旧写进报告
    out = []
    for x in rows:
        t = re.sub(r'。这段时间没有保护，可能直连过。?$', '', str(x.get('text', '')))
        for s in re.split(r'；', t.split('这期间锁断过：', 1)[-1]):
            s = re.sub(r'有出站放行规则，它可以不经过 Clash 直接连网', '能绕过 Clash 联网', s).strip('。； ')
            if s and s not in out: out.append(s)
    return '；'.join(out[:3]) + (f'；另有 {len(out) - 3} 处' if len(out) > 3 else '')

LOCK_TITLE = '断网开关的锁断过'
def lock_log(): return os.path.join(os.path.dirname(AFTER_F), 'lock_log.json')
def lock_load():
    # 断过的记录，留 30 天：{'text': 全文, 'short': 一句话, 'found': 哪次体检发现的, 'ack': 什么时候点的「知道了」（0 = 还没点）}
    L = _rj(lock_log(), [])
    return [x for x in L if isinstance(x, dict) and x.get('text') and time.time() - x.get('found', 0) < 30 * 86400] if isinstance(L, list) else []
def lock_save(L):
    return _atomic_json(lock_log(), L)

def _event_id(x):
    # 同一时段的程序清单变化、或同样的程序在另一时段再次出现，都是另一条记录。
    return (int(x.get('s') or 0),str(x.get('text') or ''),int(x.get('e') or 0))

def _lock_state(rows):
    return [(_event_id(x), x.get('found'),x.get('ack')) for x in rows]

def _lock_rows(o, rows, fresh=(), saved=True):
    pending=[x for x in rows if not x.get('ack')]
    confirmed=[x for x in rows if x.get('ack')]
    def describe(text, entries, undo):
        history=[(time.strftime('%m-%d %H:%M',time.localtime(x['found'])),x['text']) for x in entries]
        hint='放行权限不代表真的发生了直连。确认只影响本次历史提醒，记录保留 30 天，不修改防火墙。'
        detail=evidence(text,'查看历史记录',['体检发现时间','事件时间与涉及程序'],history,hint)
        detail.lock_history=True
        if saved and (not undo or not pending):
            detail.lock_state=_lock_state(rows)
            detail.review.update(noticeId=secrets.token_hex(16),noticeSection='quick')
        return detail
    if pending:
        a=[x for x in pending if _event_id(x) in fresh]
        b=[x for x in pending if _event_id(x) not in fresh]
        out=[lock_short(a)+'，那段时间可能直连过'] if a else []
        if b: out.append('以前报过、还没点「我知道了」：'+'；'.join(x['short'] for x in b[-3:])+(f'；另有 {len(b)-3} 次' if len(b)>3 else ''))
        msg='。'.join(out)+('。看过了就点「我知道了」；不放心就点「请人帮我看」发给我们' if saved else '。本机未能保存记录，暂时无法确认。')
        o.say(None, LOCK_TITLE, describe(msg,pending,False), code='FW-LOCK-HISTORY')
    if confirmed:
        o.info(f'最近 30 天断过、已确认的 {len(confirmed)} 次',describe('；'.join(x['short'] for x in confirmed[-5:]),confirmed,True))
    for x in rows:
        rep(o,'断网开关断过的记录（30 天）',f"{time.strftime('%m-%d %H:%M',time.localtime(x['found']))} 体检发现：{x['text']}"+
            (f"（{time.strftime('%m-%d %H:%M',time.localtime(x['ack']))} 已确认）" if x.get('ack') else '（还没确认）'))
    return bool(pending)

def lock_show(o, red=()):
    with CHOICE_LOCK:
        rows=lock_load()
        red=list(red)
        # 兼容旧记录。首次重见同一条时补齐旧版未保存的结束时间，保留确认状态。
        legacy={_event_id(x)[:2]:x for x in rows if 'e' not in x}
        migrated=False
        for x in red:
            key=_event_id(x)
            old=legacy.pop(key[:2],None)
            if old is not None:
                old['e']=key[2]
                migrated=True
        have={_event_id(x) for x in rows}
        fresh=set()
        for x in red:
            key=_event_id(x)
            if key[1] and key not in have:
                rows.append(dict(s=key[0],e=key[2],text=key[1],short=lock_short([x]),found=time.time(),ack=0))
                have.add(key);fresh.add(key)
        return _lock_rows(o,rows,fresh,not (fresh or migrated) or lock_save(rows))

@daily_timer('断网历史')
def lock_history(o):
    # 12-14 用户定：每天检查顺带查「上次体检到现在，断网开关的锁有没有断过」（只读、普通权限、不联网）。
    # 断过先标黄、写清楚哪段时间；怎么核实那段时间有没有直连，以后再定。
    if not os.path.exists(os.path.join(GUARD, 'guard.ps1')): return   # 没装断网开关：不查，也不记时间
    if not AFTER: lock_show(o); o.info('断网开关的锁有没有断过', '事后复查模块没找到，这次没查'); return
    now = time.time()
    try: last = float(json.load(open(AFTER_F, encoding='utf-8'))['last'])
    except Exception: last = None
    start, label = (last - 300, '上次体检到现在') if last and now - last < 30 * 86400 else (now - 7 * 86400, '最近 7 天')
    try:
        D = AFTER.collect(start)
        if isinstance(D.get('now'), dict) and not D['now'].get('c'):   # 12-15：Win10 普通权限读不到规则 → 换成注册表读的
            reg = fw_reg()
            if not reg: lock_show(o); o.info('断网开关的锁有没有断过', '没查成：读不到防火墙规则'); return
            D['now']['c'], D['now']['s'] = reg
        r = AFTER.analyze(D, now, start, label)
    except Exception as e: lock_show(o); o.info('断网开关的锁有没有断过', '没查成，下次体检会接着查'); rep(o, '事后复查出错', repr(e)[:200]); return
    try:
        os.makedirs(os.path.dirname(AFTER_F), exist_ok=True); json.dump({'last': now}, open(AFTER_F, 'w', encoding='utf-8'))
    except Exception: pass
    rows = r.get('rows') or []
    red = [x for x in rows if x.get('verdict') == 'red']
    unk = [x for x in rows if x.get('verdict') == 'unknown']
    rng = f"查的是{r.get('range', '')}"
    if not lock_show(o, red) and not red:
        n = len(rows)
        o.say(True, '断网开关的锁没断过', (f'{rng}：断网、睡眠或 Clash 重启 {n} 次，锁都在' if n else f'{rng}：没有断网或 Clash 崩溃'), code='FW-LOCK-HISTORY')
    if unk: o.info('有的时间段查不到（记录被覆盖了）', cut_rows(unk, 300))
    for x in rows: rep(o, '事后复查', f"[{x.get('verdict')}] {x.get('text', '')}" + ''.join(f'；{d}' for d in x.get('details') or []))
    for t in r.get('others') or []: rep(o, '事后复查（提示）', t)
    rep(o, '事后复查范围', f"{r.get('range', '')}；{r.get('cover', '')}")

def lock_late(o, job):
    # 结果写在一个同名小标题「断网开关（简单看）」下，界面和首页照样归到 ② 那一格
    if not os.path.exists(os.path.join(GUARD, 'guard.ps1')): return   # 没装断网开关：不查（和原来一样）
    o.head('断网开关（简单看）')
    replay(o, job, '断网开关的锁有没有断过', 60)

@daily_timer('防火墙')
def guard_now(o):
    # 每天检查里的断网开关：只看「现在拦不拦」，普通权限、不弹授权框。自动修复任务普通用户看不到，不查
    o.head('断网开关（简单看）')
    try: j = json.loads(ps(GUARD_PS, 60) or '{}')
    except Exception: j = {}
    lst = lambda x: x if isinstance(x, list) else ([x] if x else [])
    prof, cg, stray = lst(j.get('p')), lst(j.get('c')), lst(j.get('s'))
    if not prof: o.say(None, '断网开关', '读不到防火墙设置，等一下再体检一次', code='FW-UNREADABLE'); return
    pv = '；'.join(f"{x.get('n')} 出站={x.get('o')}" for x in prof)
    fw = all(x.get('o') == 'Block' and x.get('e') == 'True' for x in prof)
    if not os.path.exists(os.path.join(GUARD, 'guard.ps1')):
        o.say(fw, '防火墙默认拦截出站（断网开关在工作）', pv + ('' if fw else '。没装断网开关时，代理一断，电脑会直接用国内 IP 连网。请帮你配置的人装上'), code='FW-NOT-INSTALLED'); return
    o.say(fw, '防火墙三个配置都默认拦出站', evidence(pv, '查看防火墙配置', ['配置', '已启用', '默认出站'], ((x.get('n'), x.get('e'), x.get('o')) for x in prof), '在 Windows 高级安全防火墙的属性里核对三个配置。Block 表示拦截。'), code='FW-DEFAULT-BLOCK')
    unread = False
    if not cg:
        reg = fw_reg()
        if reg: cg, stray = reg
        else: unread = True
    try: n = len(json.load(open(os.path.join(GUARD, 'config.json'), encoding='utf-8-sig')).get('programs') or [])
    except Exception: n = 0
    want = [f'CG-Allow-Prog-{i}' for i in range(1, n + 1)] + ['CG-Allow-TUN', 'CG-Allow-LAN4', 'CG-Allow-LAN6', 'CG-Block-LANDNS-UDP', 'CG-Block-LANDNS-TCP']
    have = {x.get('n') for x in cg if x.get('e') == 'True'}
    miss = [w for w in want if w not in have]
    if unread:   # 12-15：真读不到就写「没查到」，不红也不绿
        o.say(None, '断网开关的规则没查到', '这台电脑读不到防火墙规则。请回首页点「断网开关守护检查」再看一次', code='FW-RULES-UNREADABLE')
        off = os.path.exists(os.path.join(GUARD, 'off.flag'))
        o.say(not off, '断网开关没被手动关掉', '有人点过「关闭断网开关」。请帮你配置的人重新打开' if off else '', code='FW-TURNED-OFF')
        if not fw or off: o.say(False, '断网开关整体在工作', '上面红色那行不对：代理一断，电脑可能直接用国内 IP 连网', code='FW-GUARD')
        return
    o.say(not miss, '放行 Clash 的规则都在', evidence(('缺：' + '、'.join(miss)) if miss else f'{len(have)} 条都在、都启用', '逐条核对规则', ['规则名', '状态'], ((w, '已启用' if w in have else '缺失或未启用') for w in dict.fromkeys(want + sorted(str(v) for v in have if v))), '可在高级安全防火墙的出站规则里核对 CG- 开头的规则。'), code='FW-ALLOW-RULES')
    try: kept = json.load(open(os.path.join(GUARD, 'kept-rules.json'), encoding='utf-8-sig'))
    except Exception: kept = []
    stray = [r for r in stray if r.get('n') not in kept]
    win = [r for r in stray if str(r.get('n', '')).startswith(('Microsoft.', 'Microsoft-'))]
    other = [r for r in stray if r not in win]
    if win: o.info('Windows 自带程序有放行规则（正常）', '、'.join(sorted({str(r.get('d') or r.get('n')) for r in win})) + '。断网开关每分钟会自动关掉它；它只连微软，不影响 Google/Claude')
    o.say(not other, '没有别的程序偷偷放行', ('、'.join(sorted({str(r.get('d') or r.get('n')) for r in other})) + '：这些程序能绕过代理直接连网，请帮你配置的人看一下') if other else '', code='FW-STRAY-ALLOW')
    off = os.path.exists(os.path.join(GUARD, 'off.flag'))
    o.say(not off, '断网开关没被手动关掉', '有人点过「关闭断网开关」。请帮你配置的人重新打开' if off else '', code='FW-TURNED-OFF')
    core = fw and not miss and not other and not off
    o.say(core, '断网开关整体在工作', REMIND if core else '上面红色那行不对：代理一断，电脑可能直接用国内 IP 连网', code='FW-GUARD')

def geo_allowed(pref):
    # 单独允许读位置的网站里，有没有 Google/YouTube/Claude/Anthropic（含 [*.]google.com 这种通配）
    ex = ((pref.get('profile') or {}).get('content_settings') or {}).get('exceptions') or {}
    hit = []
    for key in ('geolocation', 'geolocation_with_options'):
        for pat, v in (ex.get(key) or {}).items():
            st = v.get('setting') if isinstance(v, dict) else v
            if isinstance(st, dict): st = st.get('setting', st.get('value'))
            host = pat.lower().split(',')[0]
            if st == 1 and any(d in host for d in ('google.com', 'youtube.com', 'anthropic.com', 'claude.com', 'claude.ai')):
                hit.append(re.sub(r'^https?://|:\d+$', '', host))
    return sorted(set(hit))

def location_check(o):
    o.head('定位')
    base = r'SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location'
    def rv(hk, sub=''):
        try: return winreg.QueryValueEx(winreg.OpenKey(hk, base + sub), 'Value')[0]
        except OSError: return None
    sysv, userv = rv(winreg.HKEY_LOCAL_MACHINE), rv(winreg.HKEY_CURRENT_USER)
    if sysv == 'Deny': o.say(True, 'Windows 定位服务关着', '', code='PC-LOCATION')
    elif userv == 'Deny': o.say(True, 'Windows 定位：不允许应用访问位置', '', code='PC-LOCATION')
    else: o.say(False, 'Windows 定位服务开着', '必须关掉「定位服务」：Win11：设置 → 隐私和安全性 → 位置；Win10：设置 → 隐私 → 位置；或按 Win+R 输入 ms-settings:privacy-location 回车。开着的话，电脑能用 Wi-Fi 等定出你在国内', code='PC-LOCATION')
    lst = [('Chrome', UD, False)] + [(n, os.path.expandvars(u), s1) for n, u, s1 in BROWSERS]
    for name, ud, single in lst:
        if not os.path.isdir(ud): continue
        if {'Chrome': 'chrome', 'Edge': 'edge'}.get(name, 'other') not in sel_browsers(): continue
        ls, pref, pdir = browser_prefs(ud, single)
        if name == 'Chrome' and CUR_PROF[0]:
            try: pref = json.load(open(os.path.join(UD, CUR_PROF[0], 'Preferences'), encoding='utf-8'))
            except Exception: pass
        if not pref: continue
        dflt, _ = geo_setting(pref)
        link = 'edge://settings/content/location' if name == 'Edge' else 'chrome://settings/content/location'
        how = f'{name} 设置 → 隐私和安全 → 网站设置 → 位置 → 选「不允许网站查看你的位置」（也可以把 {link} 复制到地址栏打开）'
        allow = geo_allowed(pref)
        if allow: o.say(False, f'{name} 允许 Google/Claude 网站读取位置', f"单独允许了：{'、'.join(allow)}。在 {link} 的「允许」列表里把它们删掉或改成「阻止」", code=['CHROME-LOCATION', 'CHROME-LOCATION-SITE-ALLOWED'])
        if dflt == 1: o.say(False, f'{name} 默认允许网站读取位置', how, code=['CHROME-LOCATION', 'CHROME-LOCATION-ALLOW'])
        elif dflt == 2: allow or o.say(True, f'{name} 不让网站读取位置', '默认：阻止', code='CHROME-LOCATION')
        else: o.say(False, f'{name} 读取位置是「询问」，要改成「阻止」', how, code=['CHROME-LOCATION', 'CHROME-LOCATION-ASK'])

VERGE = os.path.expandvars(r'%APPDATA%\io.github.clash-verge-rev.clash-verge-rev')
def verge_current():
    # 不装 yaml 库：按缩进简单读 profiles.yaml，拿到当前配置的 type 和 option 里的 merge/script
    try: txt = open(os.path.join(VERGE, 'profiles.yaml'), encoding='utf-8').read()
    except Exception: return None
    m = re.search(r'^current:\s*(\S+)', txt, re.M)
    if not m: return None
    cur = m.group(1).strip('\'"')
    blk = re.search(r'^- uid:\s*' + re.escape(cur) + r'\s*\n(.*?)(?=^- uid:|\Z)', txt, re.M | re.S)
    if not blk: return None
    b = blk.group(1); g = lambda k: (re.search(r'^\s+' + k + r':\s*(\S+)', b, re.M) or [None, None])[1]
    return {'uid': cur, 'type': g('type'), 'name': g('name'), 'merge': g('merge'), 'script': g('script'), 'file': g('file')}

def rules_update(o):
    o.head('规则更新')
    try: prov = get('/providers/rules').get('providers') or {}
    except Exception: prov = None
    if prov is None: o.info('读不到规则集', '')
    elif not prov: o.info('没有用远程规则集', '')
    else:
        old = []
        for n, v in prov.items():
            if str(v.get('vehicleType', '')).upper() != 'HTTP': continue
            t = v.get('updatedAt') or ''
            try:
                import datetime
                days = (datetime.datetime.now(datetime.timezone.utc) - datetime.datetime.fromisoformat(re.sub(r'(\.\d{6})\d+', r'\1', t).replace('Z', '+00:00'))).days
            except Exception: days = None
            if days is None or days > 14: old.append(f"{n}（{'没更新过' if days is None else f'{days} 天没更新'}）")
        if old: o.say(None, '规则集很久没更新了', '、'.join(old) + '。Clash Verge → 规则 → 点右上角「更新全部」，或检查网络', code='RULE-SETS-OLD')
        else: o.say(True, '规则集最近更新过', f'{len(prov)} 个规则集，都在 14 天内', code='RULE-SETS-OLD')
    # 我们加的规则（Claude/Google 走出口、UDP 拒绝、兜底拒绝）要放在「扩展配置/脚本」里，订阅更新才不会冲掉
    c = verge_current()
    if not c: o.info('读不到 Clash Verge 的配置列表', ''); return
    if c['type'] != 'remote':
        o.say(True, '当前配置是本地配置，不会被订阅更新覆盖', '', code='RULE-IN-MERGE'); return
    mine = ''
    for k in ('merge', 'script'):
        f = os.path.join(VERGE, 'profiles', f"{c[k]}.{'yaml' if k == 'merge' else 'js'}") if c.get(k) else None
        if f and os.path.exists(f):
            try: mine += open(f, encoding='utf-8').read()
            except Exception: pass
    for f in ('Merge.yaml', 'Script.js'):   # 全局扩展配置/脚本
        try: mine += open(os.path.join(VERGE, 'profiles', f), encoding='utf-8').read()
        except Exception: pass
    if 'claude.ai' in mine: o.say(True, '我们加的规则在「扩展配置」里，订阅更新不会冲掉', '', code='RULE-IN-MERGE')
    else: o.say(False, '没在「扩展配置/扩展脚本」里找到我们加的规则', '规则只写在订阅文件里，订阅一更新就会被冲掉。请帮你配置的人把规则挪到当前订阅的「扩展配置」里（订阅右键 → 编辑扩展配置）', code='RULE-IN-MERGE')

# ---------------- v2rayN（12-10 加）：Clash 控制接口连不上、但 v2rayN 在跑时走这一套 ----------------
MODE = ['clash']
CORE_NAMES = ('xray', 'sing-box', 'mihomo', 'v2ray')
def find_v2rayn():
    # 从正在运行的进程找 v2rayN（它常被解压到任意文件夹，只能按进程路径找）
    try: lst = json.loads(ps("Get-Process | ? { $_.Name -match '^(v2rayN|xray|sing-box|mihomo|v2ray)$' } | Select Name,Path | ConvertTo-Json", 30) or '[]')
    except Exception: lst = []
    lst = lst if isinstance(lst, list) else [lst]
    gui = next((x for x in lst if str(x.get('Name', '')).lower() == 'v2rayn' and x.get('Path')), None)
    if not gui: return None
    d = os.path.dirname(gui['Path'])
    core = next((x['Name'] for x in lst if str(x.get('Name', '')).lower() in CORE_NAMES and str(x.get('Path') or '').lower().startswith(d.lower())), '')
    rd = lambda f: json.load(open(os.path.join(d, f), encoding='utf-8-sig')) if os.path.exists(os.path.join(d, f)) else {}
    try: gui_cfg = rd(r'guiConfigs\guiNConfig.json')
    except Exception: gui_cfg = {}
    try: core_cfg = rd(r'binConfigs\config.json')
    except Exception: core_cfg = {}
    port = None
    for ib in core_cfg.get('inbounds') or []:
        if (ib.get('protocol') or ib.get('type')) in ('mixed', 'socks', 'http') and (ib.get('port') or ib.get('listen_port')):
            port = ib.get('port') or ib.get('listen_port'); break
    port = port or ((gui_cfg.get('Inbound') or [{}])[0].get('LocalPort'))
    return {'dir': d, 'core': core or '没在运行', 'gui': gui_cfg, 'cfg': core_cfg, 'port': port}

def v2_route(cfg, tag=None):
    # 按 xray 的规则顺序，找某个入站（比如 DNS 模块）或「其余流量」最后走哪个出口
    outs = cfg.get('outbounds') or []
    for r in (cfg.get('routing') or {}).get('rules') or []:
        if tag and tag in (r.get('inboundTag') or []): return r.get('outboundTag')
        keys = set(r) - {'type', 'outboundTag', 'balancerTag', 'ruleTag'}
        if r.get('inboundTag') or r.get('domain') or r.get('ip') or r.get('protocol') or r.get('source') or r.get('user'): continue
        if keys and keys <= {'port', 'network'} and (str(r.get('port', '')) in ('0-65535', '1-65535') or 'tcp' in str(r.get('network', ''))): return r.get('outboundTag')
    return outs[0].get('tag') if outs else None

def v2_is_proxy(cfg, tag):
    ob = next((x for x in cfg.get('outbounds') or [] if x.get('tag') == tag), {})
    return bool(tag) and (ob.get('protocol') or ob.get('type')) not in ('freedom', 'blackhole', 'direct', 'block', 'dns', None)

def v2rayn_quick(o, v):
    MODE[0] = 'v2rayn'; V2[0] = v
    gui, cfg = v['gui'], v['cfg']
    sing = 'route' in cfg
    VPROXY[0] = f"http://127.0.0.1:{v['port']}" if v['port'] else None
    dnsbg = dns_sites_start()
    o.head('v2rayN')
    o.info('用的代理软件是 v2rayN', f"内核 {v['core']}，装在 {v['dir']}")
    tun = ((gui.get('TunModeItem') or {}).get('EnableTun')) or any((ib.get('type') == 'tun') for ib in cfg.get('inbounds') or [])
    sp = (gui.get('SystemProxyItem') or {}).get('SysProxyType', gui.get('SysProxyType'))
    if tun: o.say(True, 'v2rayN 开了 TUN（虚拟网卡）', '所有程序都按规则走', code='V2RAYN-TUN')
    else: o.say(None, 'v2rayN 没开 TUN，只靠系统代理', '不认系统代理的程序和 WebRTC 可能直连。建议在 v2rayN 主界面下方打开「启用 Tun」', code='V2RAYN-TUN')
    if not tun and sp is not None and sp != 1:
        o.say(False, 'v2rayN 没设置系统代理', f'系统代理选项是 {sp}（不是「自动配置系统代理」），TUN 也没开，浏览器不会走代理。v2rayN 主界面下方「系统代理」选「自动配置系统代理」', code='V2RAYN-SYSPROXY')
    ibs = [ib for ib in cfg.get('inbounds') or [] if (ib.get('protocol') or ib.get('type')) in ('mixed', 'socks', 'http')]
    for ib in ibs:
        lis = str(ib.get('listen', '127.0.0.1'))
        o.say(lis in ('127.0.0.1', '::1', 'localhost'), f"v2rayN 入站只给本机用（端口 {ib.get('port') or ib.get('listen_port')}）",
              '' if lis in ('127.0.0.1', '::1', 'localhost') else f'监听在 {lis}：同一个 Wi-Fi 里别人也能用你的代理。v2rayN 设置里关掉「允许来自局域网的连接」', code='V2RAYN-INBOUND')
    if not v['port']: o.say(None, 'v2rayN 入站端口', '没读到端口，下面的上网测试走系统网络', code='V2RAYN-INBOUND-UNKNOWN')
    o.head('v2rayN 规则')
    if not cfg: o.say(None, 'v2rayN 规则', f"没读到 {v['dir']}\\binConfigs\\config.json，规则查不了", code='V2RAYN-RULES-UNKNOWN');
    elif sing:
        fin = (cfg.get('route') or {}).get('final') or ((cfg.get('outbounds') or [{}])[0].get('tag'))
        o.say(v2_is_proxy(cfg, fin), 'v2rayN 其余流量走代理', f'route.final = {fin}', code='V2RAYN-FINAL')
        if (cfg.get('experimental') or {}).get('clash_api'): o.info('v2rayN（sing-box）开了 clash_api', '')
    else:
        rules = (cfg.get('routing') or {}).get('rules') or []
        fin = v2_route(cfg)
        o.say(v2_is_proxy(cfg, fin), 'v2rayN 其余流量走代理', f'最后兜底的出口是「{fin}」' + ('' if v2_is_proxy(cfg, fin) else '：没命中规则的网站会直连，请把路由改成「全局」或「绕过大陆」'), code='V2RAYN-FINAL')
        udp = any(r.get('outboundTag') in ('block',) and 'udp' in str(r.get('network', '')) and '443' in str(r.get('port', '')) for r in rules)
        o.say(True if udp else None, 'v2rayN 拦掉了 UDP 443（QUIC）', '' if udp else '没拦：浏览器的 QUIC 可能不走代理。v2rayN 路由里加一条「UDP 443 → block」', code='V2RAYN-QUIC')
        bad = []
        for r in rules:
            if v2_is_proxy(cfg, r.get('outboundTag')) or r.get('outboundTag') in ('block',): continue
            for d0 in (r.get('domain') or []):
                if re.search(r'google|claude|anthropic|youtube|gstatic', str(d0), re.I): bad.append(str(d0))
        o.say(not bad, 'v2rayN 没有让 Google/Claude 直连', '、'.join(bad[:5]), code='V2RAYN-DIRECT')
        cn = [str(x) for r in rules if r.get('outboundTag') == 'direct' for x in (r.get('domain') or []) + (r.get('ip') or []) if re.search(r'(geosite|geoip):cn\b', str(x))]
        if cn: o.info('有「国内网站直连」规则', '、'.join(sorted(set(cn))) + '。海外网站一般不受影响；如果 Claude 被判在中国，看封号排查')
        dns = cfg.get('dns') or {}
        if dns:
            dtag = dns.get('tag') or 'dns-module'
            dout = v2_route(cfg, dtag)
            o.say(v2_is_proxy(cfg, dout), 'v2rayN 远程 DNS 走代理', f'DNS 查询从「{dout}」出去' + ('' if v2_is_proxy(cfg, dout) else '：DNS 会从国内网络发出，能看出你访问了什么'), code='V2RAYN-DNS')
    if cfg: SIMC.clear(); RSET.clear(); page_sim(o)
    net_part(o)
    o.head('DNS 和 UDP')
    o.say(True if tun else None, 'UDP 去 Google/Claude 没有走直连', 'TUN 开着，UDP 按规则走' if tun else '没开 TUN：浏览器走系统代理时不用 UDP，问题不大；别的程序的 UDP 会直连', code='LEAK-UDP')
    chrome_daily(o)
    other_browsers(o)
    location_check(o)
    claude_code(o, bool(tun)); claude_desktop(o, bool(tun))
    o.head('断网开关（简单看）')
    o.say(None, 'v2rayN 没有断网开关', 'v2rayN 一关或断线，电脑会直接用国内网络。用 Claude 时别关 v2rayN，断线了先别刷新网页', code='V2RAYN-NO-GUARD')
    other_proxies(o, {'mixed-port': v['port']}, mine={'v2rayn', 'xray', 'sing-box', 'mihomo', 'v2ray'})
    dns_sites(o, dnsbg)
    claude_last(o)
    return {'v2rayn': True}

PROBE_MAX = 120   # 探路网页最多等几秒（12-16：很慢的电脑 50 秒不够；平时十几秒就有结果，不会多等）
PROBE = {'k': '', 'res': None, 'go': None, 'res2': None, 'host': ''}
PORT = [0]
PROBE_HTML = """<!doctype html><meta charset=utf-8><title>代理自检 · 浏览器探路</title>
<body style="font:16px system-ui;padding:40px;color:#333"><h2>代理自检正在探路……</h2><p id=s>正在看出口和 WebRTC，不会打开 Claude。测完这个窗口会自动关掉，不用管它。</p>
<script>
(async()=>{const K='__K__',P='__P__',S=document.getElementById('s'),R={langs:navigator.languages};
try{R.trace=await (await fetch('https://'+P+'/cdn-cgi/trace',{cache:'no-store'})).text()}catch(e){R.trace_err=String(e)}
R.cands=[];try{const pc=new RTCPeerConnection({iceServers:[{urls:'stun:stun.l.google.com:19302'},{urls:'stun:stun.cloudflare.com:3478'}]});
pc.createDataChannel('x');pc.onicecandidate=e=>{if(e.candidate)R.cands.push(e.candidate.candidate)};
await pc.setLocalDescription(await pc.createOffer());await new Promise(r=>setTimeout(r,6000));pc.close()}catch(e){R.webrtc_err=String(e)}
await fetch('/probe_result?k='+K,{method:'POST',body:JSON.stringify(R)});
let go=null;for(let i=0;i<60&&go===null;i++){await new Promise(r=>setTimeout(r,500));try{go=(await (await fetch('/probe_go?k='+K,{cache:'no-store'})).json()).go}catch(e){}}
if(go!==true){S.textContent='探路测完了。';return}
const Q={};try{await fetch('https://www.google.com/generate_204',{mode:'no-cors',cache:'no-store'});Q.google=true}catch(e){Q.google=false}
await fetch('/probe_result2?k='+K,{method:'POST',body:JSON.stringify(Q)});S.textContent='测完了。'})();
</script>"""

@daily_timer('Chrome 探路')
def browser_probe(o, prof, tick, then_google, tc, go=lambda: None):
    # 让顾客自己的 Chrome（同一个用户资料）先开探路网站：出口在哪、WebRTC 露没露真实 IP；全程不打开 Claude
    if o.fails: o.blocked = '快速体检有红色项，先修好' if '还没做快速体检' not in o.fails else '先做一次快速体检'; o.say(None, '浏览器实测没做', ('先做一次「快速体检」，没有红色项再测' if '还没做快速体检' in o.fails else '快速体检有红色项，先修好再测'), code='BROWSER-NOT-DONE'); return False
    if prof:
        ex = proxy_exts(os.path.join(UD, prof))
        if ex: o.blocked = f"{BR['name']} 有能改代理的插件"; o.say(None, f"{BR['name']} 有能改代理的插件，没法确认 Claude 和探路网站走同一条路", '、'.join(ex[:5]) + '。先停用这些插件再测', code='BROWSER-PLUGIN-ROUTE'); return False
    realf = fut(curl_direct, 'https://api.ipify.org')   # 12-17 提速：和模拟规则同时查，用到时再收
    host = gate_static(o, BR['proc'], '浏览器')
    if not host: o.blocked = '探路没通过'; return False
    PROBE.update(k=secrets.token_hex(8), res=None, go=None, res2=None, host=host, tok=secrets.token_hex(6), eip=None, wrtc=None, dns=None)
    remote = MODE[0] == 'clash' and not then_google   # Clash 模式用公网上的探路网页（v2rayN 模式还用本机的，要它代开 Google）
    purl = f"{SERVER}/probe?k={PROBE['k']}&p={host}&t={PROBE['tok']}" if remote else f"http://127.0.0.1:{PORT[0]}/probe?k={PROBE['k']}"
    tick(f"浏览器探路中：正在打开测试用的 {BR['name']} 窗口，测完会自己关，别在里面上网……")
    t00 = time.time()
    try: win = tc.open([purl], '探路', 30)
    except Exception as e: o.say(False, '浏览器实测', f"{BR['name']} 打不开：{e!r}"[:200], code='BROWSER-NO-CHROME'); return False
    def wait(key, sec, msg):
        end = time.time() + sec
        while time.time() < end and PROBE[key] is None:
            tick(f'{msg}……'); check_sleep(1)
        return PROBE[key]
    def close():
        nonlocal win
        if win:
            tc.close(win)
            win = None
    if remote:
        r, t1, end = None, time.time(), time.time() + PROBE_MAX
        while time.time() < end and r is None:
            tick(f"浏览器探路中：{BR['name']} 正在打开探路网页（多个 STUN 和 DNS 测试）……"); check_sleep(2)
            try: j = json.loads(curl(f"{SERVER}/probe_result?k={PROBE['k']}") or '{}')
            except Exception: j = {}
            if j.get('k') == PROBE['k']: r = j
        rep(o, '探路网页', f"打开窗口用了 {t1 - t00:.1f} 秒（{'认到了窗口' if win else '没认到窗口'}），{'又过 ' + str(round(time.time() - t1, 1)) + ' 秒收到结果' if r else '等了 ' + str(PROBE_MAX) + ' 秒没收到结果'}")
    else: r = wait('res', 40, f"浏览器探路中：{BR['name']} 正在打开探路网站")
    if r is None: PROBE['go'] = False; close(); o.blocked = '探路网页没打开'; o.say(None, '浏览器探路', f"{PROBE_MAX if remote else 40} 秒内没收到网页的结果（电脑太慢，或者 {BR['name']} 没打开新窗口）。关掉别的占电脑的程序，再点「重查」", code='BROWSER-PROBE-FAILED'); return False
    received = time.monotonic()
    # 页面已完成 STUN 和 DNS。分开读取 DNS 和出口，不占用对方的超时；两项核对完再进入 Google 实测。
    dns_read = fut(dns_coffee_result, PROBE['tok']) if remote else None
    go()   # 先拿到弹窗结果，再启动后台 Chrome，避免拖慢窗口
    eip = judge_trace(o, r.get('trace'), BR['name'] + ' ', host)
    ok = bool(eip)
    real = (realf() or '').strip()
    if eip:
        try: pxip = json.loads(curl('https://ipinfo.io/json') or '{}').get('ip')
        except Exception: pxip = None
        if pxip and pxip != eip:
            ok = False; o.say(False, f"{BR['name']} 的出口和代理出口一样", evidence(f"{BR['name']} 看到的是 {eip}，代理出口是 {pxip}：{BR['name']} 没走代理，或者它自带的 VPN（Edge 叫「安全网络」）在运行。先别用 {BR['name']} 上 Claude", '查看出口对照', ['来源', '地址'], [('浏览器探路',eip),('IPinfo',pxip)]), code='BROWSER-EXIT')
        elif pxip: o.say(True, f"{BR['name']} 的出口和代理出口一样", evidence(f'都是 {eip}' + ('（说明自带 VPN 没在起作用）' if BR['name'] == 'Edge' else ''), '查看出口对照', ['来源', '地址'], [('浏览器探路',eip),('IPinfo',pxip)]), code='BROWSER-EXIT')
    ips = sorted(set(m.group(1) for c in r.get('cands') or [] for m in [re.search(r' (\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]{6,}) \d+ typ srflx', c, re.I)] if m))
    home = (home_load() or {}).get('ip')
    leak = [x for x in ips if x != eip and x != home and (x == real or not x.startswith(('10.', '192.168.', '172.')))]
    PROBE.update(eip=eip, wrtc=(not leak, ips, leak))
    if r.get('stun'): o.info('探路网页：各个 STUN 服务器看到的地址', '；'.join(u.replace('stun:', '') + '：' + ('、'.join(srflx(v)) or '没拿到') for u, v in r['stun'].items()))
    if r.get('cands') is not None and remote: o.info('探路网页：候选地址统计', f"公网 IPv4 {sum(1 for x in ips if ':' not in x)} 个、公网 IPv6 {sum(1 for x in ips if ':' in x)} 个；UDP 候选 {sum(1 for c in r['cands'] if ' udp ' in str(c).lower())} 条、TCP 候选 {sum(1 for c in r['cands'] if ' tcp ' in str(c).lower())} 条（浏览器的 TCP 候选只有本机地址，STUN 只走 UDP）")
    lg = [str(x) for x in (r.get('langs') or [])]
    lzh = any(x.lower().startswith('zh') for x in lg)
    if lg: o.say(not lzh, f"{BR['name']} 实际发给网站的语言" + ('里有中文' if lzh else '是英文'), ','.join(lg) + ('：网站能看到中文。先改成英文（设置 → 语言，删掉中文）再测' if lzh else ''), code='BROWSER-LANG')
    if lzh: ok = False
    def stun_detail(msg):
        values = [(str(u).removeprefix('stun:'), '、'.join(srflx(v)) or '未返回公网地址') for u,v in (r.get('stun') or {}).items()]
        return evidence(msg, '查看 STUN 返回值', ['来源', '候选公网地址'], values or [('探路网页', '、'.join(ips) or '未返回公网地址')], '本次使用探路网页。另开 BrowserLeaks 仅用于对照。')
    if r.get('webrtc_err'): o.info('WebRTC', '这个浏览器关掉了 WebRTC：' + r['webrtc_err'][:60])
    elif leak: ok = False; o.say(False, 'WebRTC 没有露出真实 IP', stun_detail(f"露出了 {'、'.join(leak)}" + ('（就是你的国内 IP）' if real in leak else '') + f"。网站能看到你的真实 IP。打开 TUN（v2rayN / Clash 里都有），或给 {BR['name']} 装「WebRTC Network Limiter」插件并选最后一项「Use my proxy server (if present)」"), code='BROWSER-WEBRTC')
    else: o.say(True, 'WebRTC 没有露出真实 IP', stun_detail(('看到的是 ' + '、'.join(ips)) if ips else 'STUN 没返回公网地址'), code='BROWSER-WEBRTC')
    if remote:
        # 回执已匹配、本页测试已全部完成。等待独立的 DNS 接口时可以收起探路窗口。
        # 仍用原窗口归属和标签页保护；结果未核实前不打开 Google。
        if time.monotonic() - received >= 1: close()
        rows = dns_read(None)
        checkpoint()
        PROBE['dns'] = rows
        cn = [x for x in rows if x[1] == 'CN']
        dns_detail = lambda text: dns_evidence(text, rows, '探路网页 · net.coffee，本次解析结果最多取 20 条')
        if not rows: o.say(None, '探路网页 DNS 这次没查到', 'net.coffee 没给结果', code='BROWSER-PROBE-DNS-UNKNOWN')
        elif not cn and all(not x[1] for x in rows): o.say(None, '探路网页 DNS 这次没查到在哪', dns_detail(f"{len(rows)} 个 DNS 服务器，归属地都没查到（网站限流或网络慢），不算通过，可以再体检一次"), code='BROWSER-PROBE-DNS-UNKNOWN')
        else: o.say(not cn, '探路网页 DNS 没有国内服务器', dns_detail(f"{len(rows)} 个 DNS 服务器，在 " + '、'.join(sorted(set(x[1] for x in rows if x[1]))) + (f"（另有 {sum(1 for x in rows if not x[1])} 个没查到在哪）" if any(not x[1] for x in rows) else '') + (f'；在中国的：{cn[0][0]} {cn[0][2][:40]}' if cn else '')), code='BROWSER-PROBE-DNS')
        if cn: ok = False
    PROBE['go'] = bool(ok and then_google)
    if not ok: close(); o.blocked = '探路没通过'; o.say(None, '浏览器实测没做完', '探路没通过，所以没往下测', code='BROWSER-STOPPED'); return False
    if not then_google:
        # 回执到达后至少留一秒。出口和 DNS 已经花掉的时间也算在内。
        check_sleep(max(0, 1 - (time.monotonic() - received)))
        close()
        return True
    q2 = wait('res2', 30, f"探路通过，正在用 {BR['name']} 打开 Google"); close()
    if q2 is None: o.say(None, '浏览器实测', '30 秒内没收到结果', code='BROWSER-NO-RESULT'); return True
    o.say(bool(q2.get('google')), f"{BR['name']} 打得开 Google", '' if q2.get('google') else '打不开', code='BROWSER-GOOGLE-OPEN')
    return True

def sel_browsers():
    try: v = TELE.s.get('browsers')
    except Exception: v = None
    return {'chrome'}   # 12-11 定：只支持 Chrome，其它浏览器先不查

V6_PS = r"""
$sw=[Diagnostics.Stopwatch]::StartNew(); $e=@{}; $ms=@{}; $a=$null; $b=$null
$dc = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' -EA SilentlyContinue).DisabledComponents
try { $a = @(Get-NetAdapter -IncludeHidden -EA Stop | ForEach-Object { @{n=$_.Name; d=$_.InterfaceDescription; st=[string]$_.Status; h=[bool]$_.Hidden} }) } catch { $e['a']="$_" }
$ms['a']=$sw.ElapsedMilliseconds
try { $b = @(Get-NetAdapterBinding -ComponentID ms_tcpip6 -EA Stop | ForEach-Object { @{n=$_.Name; on=[bool]$_.Enabled} }) } catch { $e['b']="$_" }
$ms['b']=$sw.ElapsedMilliseconds
@{dc=$dc; a=$a; b=$b; e=$e; ms=$ms} | ConvertTo-Json -Depth 4 -Compress
"""
def v6_read(j):
    """网卡和 IPv6 绑定对起来。返回 (在用还开着的, 没在用开着的, 没读到的原因)；原因不空就不能给绿（12-15：原来读不到状态会算成「没在用」，误报绿色）"""
    lst = lambda x: [i for i in (x if isinstance(x, list) else [x] if x else []) if isinstance(i, dict) and i.get('n')]
    A, B = {str(x['n']): x for x in lst(j.get('a'))}, lst(j.get('b'))
    up, idle, why = [], [], []
    if not A: why.append('没读到网卡列表')
    if not B: why.append('没读到各网卡的 IPv6 开关')
    for x in B:
        ad = A.get(str(x['n'])) or {}; st = str(ad.get('st') or '').strip(); y = dict(x, d=ad.get('d'), st=st)
        if not x.get('on') or 'loopback' in f"{x['n']} {ad.get('d')}".lower(): continue
        if st == 'Up': up.append(y)
        elif st: idle.append(y)
        elif A: why.append(f"「{x['n']}」开着 IPv6，但没读到它有没有在用")
    if A and B:
        bn = {str(x['n']) for x in B}; live = [x for x in A.values() if str(x.get('st')) == 'Up' and not x.get('h') and 'loopback' not in f"{x['n']} {x.get('d')}".lower()]
        if not live: why.append('没读到哪块网卡在用')
        why += [f"没读到「{x['n']}」的 IPv6 开关" for x in live if str(x['n']) not in bn]
        why += [f"没读到「{x['n']}」有没有在用" for x in A.values() if not x.get('h') and not str(x.get('st') or '').strip() and str(x['n']) not in bn]
    return up, idle, why

@daily_timer('网卡和 IPv6 绑定')
def adapter_snapshot():
    t0 = time.time()
    try: j = json.loads(ps(V6_PS, 40) or '{}')
    except Exception: j = {}
    if not isinstance(j, dict): j = {}
    secs = round(time.time() - t0, 1)
    return j, secs

@daily_timer('IPv6')
def v6_check(o, adapters=None):
    # IPv6 关干净没有：① 不走代理直接用 IPv6 地址连 Cloudflare（只连 Cloudflare，不碰 Claude）② 网卡上的 IPv6 开关、公网地址、网关
    t = run(['curl.exe', '-s', '-6', '--noproxy', '*', '--max-time', '8', 'https://[2606:4700:4700::1111]/cdn-cgi/trace'], 15)
    ip6 = (re.search(r'^ip=(\S+)', t, re.M) or [None, None])[1]
    loc = (re.search(r'^loc=(\S+)', t, re.M) or [None, ''])[1]
    if ip6 and ':' in ip6:
        o.say(False, '不走代理时 IPv6 能直接连出去', f'连出去了：网站看到你的 IPv6 地址 {ip6[:12]}…（{loc}）。这是国内运营商给的地址，会绕过代理暴露真实位置。先按下面的步骤关掉 IPv6，再体检', code='NET-IPV6-DIRECT')
    else: o.say(True, '不走代理时 IPv6 连不出去', '直接用 IPv6 连 Cloudflare 连不上', code='NET-IPV6-DIRECT')
    snapshot = None
    if adapters:
        with daily_span(ADAPTER_WAITS['IPv6']): snapshot = adapters(None)
    checkpoint()
    j, secs = snapshot or adapter_snapshot()
    rep(o, '读网卡 IPv6', f"用时 {secs} 秒；各步毫秒 {json.dumps(j.get('ms') or {})}；出错 {json.dumps(j.get('e') or {}, ensure_ascii=False)[:300]}" if j else f'什么都没读到，用时 {secs} 秒（40 秒算超时）')
    try: dc = int(j.get('dc') or 0)
    except Exception: dc = 0
    if dc & 0xFF == 0xFF: o.say(True, '在用的网卡都关了 IPv6', '系统里整体关掉了 IPv6（DisabledComponents），所有网卡包括以后新插的都不会开', code='NET-IPV6'); return
    how = ('关法：按 Win+R，输入 ncpa.cpl 回车 → 右键这个网卡 → 属性 → 取消勾选「Internet 协议版本 6 (TCP/IPv6)」→ 确定。'
           'Clash 的虚拟网卡（Mihomo / Meta）只有 Clash 开着时才看得到，也要关。以后插新设备（比如手机 USB 上网、新网卡），Windows 会新建网卡并默认打开 IPv6，记得再体检一次')
    nm = lambda x: f"{x.get('n')}（{x.get('d') or '?'}）" + ('，在用' if str(x.get('st')) == 'Up' else '')
    up, idle, why = v6_read(j)
    def adapter_rows():
        items = lambda x: [v for v in (x if isinstance(x, list) else [x]) if isinstance(v, dict) and v.get('n')]
        cards = {x['n']: x for x in items(j.get('a'))}
        bindings = {x['n']: x.get('on') for x in items(j.get('b'))}
        for name in sorted(cards.keys() | bindings.keys(), key=lambda n: (cards.get(n, {}).get('st') != 'Up', str(n))):
            card = cards.get(name, {})
            yield name, card.get('d'), card.get('st') or '未知', {True:'开启',False:'关闭'}.get(bindings.get(name), '未知')
    def adapters(msg):
        return evidence(msg, '查看网卡和 IPv6 绑定', ['网卡', '说明', '状态', 'IPv6'], adapter_rows(),
                        'Up 表示网卡在用。可在 Windows 网络连接里打开对应网卡的属性，核对 IPv6 勾选状态。绑定开启本身不能证明发生了直连。')
    if up: o.say(False, '在用的网卡都关了 IPv6', adapters(f"这些正在用的网卡还开着 IPv6：{'、'.join(nm(x) for x in up)}。{how}"), code='NET-IPV6')
    elif why: o.say(None, '网卡的 IPv6 开关没查到', adapters(('这次没读到' if not j else '；'.join(why[:4])) + '。没查到不算通过，等一会儿再体检一次；还是这样就点「请人帮我看」'), code='NET-IPV6-UNKNOWN')
    else: o.say(True, '在用的网卡都关了 IPv6', adapters('正在用的网卡（含 Clash 虚拟网卡）都关了'), code='NET-IPV6')
    if idle: o.info('没在用的网卡开着 IPv6（不算问题）', f"这些网卡现在没在用，没有流量，不会漏：{'、'.join(nm(x) for x in idle)}。以后哪块被用上了（插手机共享网络、驱动重装），它就算在用的网卡，软件会直接报红。"
                    '想一次关干净：管理员运行 reg add "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters" /v DisabledComponents /t REG_DWORD /d 255 /f 然后重启。')

RETEST = '不用另外点什么，体检走完就好。前面有红色停下了的话，先修好再体检'
def chrome_daily(o):
    # 每天快速体检顺带查浏览器：不打开 Chrome，只读设置文件 + 看现有连接
    o.head('浏览器（Chrome）')
    if not CHROME: o.info('没找到 Chrome', '这一组只查 Chrome'); return
    if 'chrome' not in sel_browsers(): o.info('你没选 Chrome', '你说平时不用 Chrome 上 Claude，所以没细查。偶尔也用的话，点首页下面「改选浏览器」勾上'); return
    profs, last, ls = chrome_profiles()
    prof = CUR_PROF[0] or last or 'Default'
    o.info('查的 Chrome 用户', next((n for d, n in profs if d == prof), prof) + '（顾客平时上 Claude 的那个）')
    chrome_settings(o, prof, ls)
    hit = lambda h: any(h == x or h.endswith('.' + x) for x in SUF)
    try: conns = [c for c in (get('/connections').get('connections') or []) if hit(c['metadata'].get('host') or '')]
    except Exception: conns = []
    direct = [c for c in conns if (c['chains'][0] if c['chains'] else '') == 'DIRECT' or not c.get('rule')]
    nch = sum(1 for c in conns if 'chrome' in (c['metadata'].get('process') or '').lower())
    if conns: o.say(not direct, '现在去 Google/Claude 的连接没有直连', f'共 {len(conns)} 条（其中 Chrome {nch} 条）' + (f'；直连 {len(direct)} 条！' if direct else ''), code='LEAK-LIVE-DIRECT')
    snap = load_snap().get(prof)
    now = chrome_snapshot(prof)
    if not snap:
        o.info('Chrome 还没实测过，体检的后半段会自动测', RETEST)
    else:
        ch = []
        if snap.get('ver') != now['ver']: ch.append(f'Chrome 从 {snap.get("ver")} 版更新到 {now["ver"]} 版')
        new = [e for e in now['ext'] if e not in snap.get('ext', [])]
        if new: ch.append(f'新装了 {len(new)} 个插件')
        if ch: o.info('Chrome 有变化，体检的后半段会自动重测', '；'.join(ch) + '。' + RETEST)
        else: o.say(True, 'Chrome 和上次实测通过时一样', f'版本 {now["ver"]}，插件 {len(now["ext"])} 个', code='CHROME-CHANGED')

SUF = ('google.com', 'googleapis.com', 'gstatic.com', 'youtube.com', 'ytimg.com', 'googlevideo.com', 'claude.ai', 'claude.com', 'anthropic.com', 'claudeusercontent.com')
BR = {'name': 'Chrome', 'proc': 'chrome.exe'}

def chrome_windows():
    # 当前所有 Chrome 主窗口（有标题、看得见的）
    u = ctypes.windll.user32; k32 = ctypes.windll.kernel32; out = []; cache = {}
    want = BR['proc'].lower()
    def exe(pid):
        if pid not in cache:
            name = ''
            hp = k32.OpenProcess(0x1000, False, pid)   # PROCESS_QUERY_LIMITED_INFORMATION
            if hp:
                buf = ctypes.create_unicode_buffer(520); n = ctypes.c_ulong(520)
                if k32.QueryFullProcessImageNameW(ctypes.c_void_p(hp), 0, buf, ctypes.byref(n)): name = os.path.basename(buf.value).lower()
                k32.CloseHandle(ctypes.c_void_p(hp))
            cache[pid] = name
        return cache[pid]
    CB = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    def cb(h, _):
        pid = ctypes.c_ulong(); u.GetWindowThreadProcessId(ctypes.c_void_p(h), ctypes.byref(pid))
        if u.IsWindowVisible(ctypes.c_void_p(h)) and exe(pid.value) == want and u.IsWindowVisible(ctypes.c_void_p(h)) and u.GetWindowTextLengthW(ctypes.c_void_p(h)) > 0 and not u.GetWindow(ctypes.c_void_p(h), 4):
            buf = ctypes.create_unicode_buffer(64); u.GetClassNameW(ctypes.c_void_p(h), buf, 64)
            if buf.value == 'Chrome_WidgetWin_1': out.append(h)
        return True
    u.EnumWindows(CB(cb), 0)
    return out

def browser_multi(o, items, names, ls, tick, qfails=None):
    blocked = ''
    for i, (prof, pname) in enumerate(zip(items, names)):
        browser_test(o, prof, pname, ls, tick, qfails)
        blocked = blocked or o.blocked; o.blocked = ''
    o.blocked = blocked

def browser_test(o, prof, pname, ls, tick, qfails=None):
    # prof 以 edge: 开头就测 Edge（目前只能实测 Chrome 和 Edge）
    global CHROME, UD
    edge = str(prof or '').startswith('edge:')
    if not edge: return _browser_test(o, prof, pname, ls, tick, qfails)
    c0, u0 = CHROME, UD
    CHROME, UD = EDGE, EDGE_UD
    BR.update(name='Edge', proc='msedge.exe')
    try:
        try: ls = json.load(open(os.path.join(EDGE_UD, 'Local State'), encoding='utf-8'))
        except Exception: ls = {}
        return _browser_test(o, prof[5:] or None, pname, ls, tick, qfails)
    finally:
        CHROME, UD = c0, u0; BR.update(name='Chrome', proc='chrome.exe')

def _browser_test(o, prof, pname, ls, tick, qfails=None):
    tc = TestChrome(prof)
    try: return _browser_test2(o, prof, pname, ls, tick, qfails, tc)
    finally:   # 通过、没通过、中途停下、出错都会走到这里
        tick('正在关掉测试用的 Chrome……')
        with daily_span('清理测试 Chrome'):
            if getattr(tc, 'opening', None): tc.opening.join()
            try: left = with_job(None, lambda: tc.end())
            except Exception as e: left = [('测试用的 Chrome 没确认收拾干净', repr(e)[:150])]
            tc_report(o, left)

PROBE_ONLY = [False]   # 单独重查「探路和实测」时：6 个网站和无插件裸测不重做
def _browser_test2(o, prof, pname, ls, tick, qfails, tc):
    qfails = [f for f in (qfails or []) if f != 'Claude 桌面版语言是中文']
    o.head(f"浏览器实测（{BR['name']}）")
    if not CHROME:
        o.say(False, '浏览器实测', f"没找到 {BR['name']}，实测没做", code='BROWSER-START-FAILED'); return
    try: get('/configs')
    except Exception:
        v = find_v2rayn()
        if not v: o.say(False, '浏览器实测', 'Clash 控制接口连不上，先点「开始体检」看原因', code='BROWSER-START-FAILED'); return
        VPROXY[0] = f"http://127.0.0.1:{v['port']}" if v['port'] else None
        o.info(f"用的 {BR['name']} 用户", pname or '默认'); o.info('代理软件', 'v2rayN（读不到连接列表，改用网页检测）')
        if prof: chrome_settings(o, prof, ls)
        MODE[0] = 'v2rayn'; V2[0] = v
        o.fails[:0] = list(qfails or [])
        if browser_probe(o, prof, tick, True, tc) and prof and BR['name'] == 'Chrome' and not o.fails[len(qfails or []):]: save_snap(prof)
        del o.fails[:len(qfails or [])]
        return
    MODE[0] = 'clash'; VPROXY[0] = None
    o.info(f"用的 {BR['name']} 用户", pname or '默认')
    if prof: chrome_settings(o, prof, ls)
    n0 = len(qfails or []); o.fails[:0] = list(qfails or [])
    # 6 个测泄露网站和无插件浏览器在后台跑（只开测泄露网站，不碰 Claude）。12-17：改成探路网页一有结果就开跑，和后面看 Google 的时间重叠，不再和弹出来的窗口抢电脑
    sb, h8 = None, {}
    def _h8():
        try: h8['r'] = bare_webrtc(bare_url())
        except Exception as e: h8['e'] = e
    t8 = CheckThread(target=_h8, daemon=True)
    def go():
        nonlocal sb
        if PROBE_ONLY[0]: return
        if prof and BR['name'] == 'Chrome' and MODE[0] == 'clash': sb = sites_start(prof)   # H5/H6（后台，不开窗口）
        t8.start()
    passed = browser_probe(o, prof, tick, False, tc, go)
    del o.fails[:n0]
    if not passed: return
    prov = threading.Event() if PROBE_ONLY[0] else sites_live(o, sb)   # 12-14 用户定：6 个网站后台哪个先查完就先把那一格填上（界面用，不进报告；最后正式结果照旧）
    o.head('浏览器实测（探路通过后打开 Google，不打开 Claude）')
    with daily_span('Google 连接观察'):
        URLS = ('https://www.google.com', 'https://accounts.google.com', 'https://www.youtube.com')
        gw = []
        def opener():   # 12-16：三个网址一次开在同一个新窗口里（原来隔 1 秒一个，用户中途点了自己的窗口就会开到那边去、也不会关）
            try: gw.append(tc.open(list(URLS), 'google', 40))   # 12-17：12 → 40 秒，慢电脑上没认出窗口就不会关，一直占着电脑
            except Exception: pass
        top = tc.opening = CheckThread(target=opener, daemon=True); top.start()
        NEED = ('www.google.com', 'accounts.google.com', 'www.youtube.com')
        hit = lambda h: any(h == s or h.endswith('.' + s) for s in SUF)
        seen, end, all_at, odir, omine = {}, time.time() + BROWSER_SECONDS, None, {}, {}
        # 12-12 用户定（B）：最少看 30 秒；Google 页面都连上以后，连续 15 秒没有新的网站出现就提前结束；最多 BROWSER_SECONDS（90）秒
        t_start, hosts, last_new = time.time(), set(), time.time()
        while time.time() < end:
            now_hosts = {v[0] for v in seen.values()} | {v[0] for v in odir.values()} | {v[0] for v in omine.values()}
            if now_hosts - hosts: hosts |= now_hosts; last_new = time.time()
            if set(NEED) <= {v[0] for v in seen.values()} and time.time() - t_start >= 30 and (time.time() - last_new >= 15 or time.time() - t_start >= 40): break   # 12-17：用户自己的 Chrome 会不断连新的 Google 网址，等不到「15 秒没有新的」，所以三个页面都连上后最多看 40 秒
            try:
                for c in get('/connections').get('connections') or []:
                    m = c['metadata']; h = m.get('host') or ''
                    if hit(h): seen[c['id']] = (h, m.get('network'), c['chains'][0] if c['chains'] else '', c.get('rule', ''))
                    if 'chrome' in str(m.get('process') or '').lower() and ((c['chains'][0] if c['chains'] else '') == 'DIRECT' or not c.get('rule')):
                        ip = m.get('remoteDestination') or m.get('destinationIP') or ''
                        if overseas(ip, h): (omine if own_direct(c, h) else odir)[c['id']] = (h or ip, ip, f"{c.get('rule')},{c.get('rulePayload')}" if c.get('rule') else '没命中规则')
            except Exception: pass
            tick(f'浏览器实测中：打开了 Google，正在看连接（连接稳定了就结束，最多 90 秒），已看到 {len(seen)} 条相关连接')
            check_sleep(2)
        t_end = time.time()
        top.join(15)
        bad = [v for v in seen.values() if v[2] == 'DIRECT' or not v[3]]
        nt = sum(1 for v in seen.values() if v[1] == 'tcp')
        if not seen: o.say(None, '浏览器实测', '一条相关连接都没看到，可能网页没打开，再测一次', code='BROWSER-NO-CONNECTIONS')
        else: o.say(not bad, '打开 Google 时 0 条直连', evidence(f'共 {len(seen)} 条（TCP {nt}、UDP {len(seen)-nt}），走 {sorted(set(v[2] for v in seen.values()))}' + (f'；直连/没命中规则 {len(bad)} 条！' if bad else ''), '查看连接记录', ['域名', '协议', '出口', '规则'], seen.values(), '采样自 Clash 连接表，按连接去重。仅展示此次测试关注的域名。'), code='BROWSER-DIRECT')
        for v in bad[:15]: o.say(None, '  有问题的连接', str(v), code='BROWSER-DIRECT-DETAIL')
        o.say(not odir, '浏览器实测期间没有去海外的直连', evidence((f'有 {len(odir)} 条去海外的直连（含第三方网站）：' + '；'.join(f'{h}（{ip}，{rl}）' for h, ip, rl in list(odir.values())[:10]) + '。这些网站会看到你的国内 IP，告诉帮你配置的人') if odir else f'看了 {round(t_end - t_start)} 秒，Chrome 去海外的连接都走了代理（国内网站直连不算）', '查看抽样范围', ['项目', '结果'], [('观察时间', f'{round(t_end-t_start)} 秒'), ('海外直连', len(odir)), ('单独允许的连接', len(omine))], '仅统计本轮浏览器实测期间从 Clash 读到的连接。'), code='BROWSER-OVERSEAS-DIRECT')
        if omine: o.info('你自己写的直连规则或国内名单放行的直连（不算问题）', f'{len(omine)} 条：' + '；'.join(sorted({f'{h}（规则 {rl}）' for h, ip, rl in omine.values()})[:10]) + '。和 Claude 无关；如果是你没加过的规则，告诉帮你配置的人')
        if seen and not bad and not odir and BR['name'] == 'Chrome': save_snap(prof)
        if gw and gw[0]: tc.close(gw[0])
        else: o.info('测试打开的网页', f"没认出测试窗口（可能开在了你原来的 {BR['name']} 里），没有自动关，可以手动关掉这几个标签页")
    tick('浏览器实测做完了，正在收 6 个网站和无插件浏览器的结果……')
    prov.set()
    if not PROBE_ONLY[0]: sites_report(o, sb, h8, t8)

# ---------------- 无界面 Chrome 遥控（CDP，只用标准库）：H5/H6 在顾客 Chrome 用户资料的副本里打开测泄露网站，H8 无插件裸测 ----------------
class CDP:
    def __init__(self, port, timeout=90, ws=None):   # 12-16：40 → 90，慢电脑上网页一忙就答得慢
        self.port = port
        if not ws:
            t = json.loads(OPENER.open(f'http://127.0.0.1:{port}/json', timeout=5).read())
            ws = next(x['webSocketDebuggerUrl'] for x in t if x.get('type') == 'page')
        u = urllib.parse.urlparse(ws)
        s = socket.create_connection((u.hostname, u.port), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        s.sendall(f'GET {u.path} HTTP/1.1\r\nHost: {u.hostname}:{u.port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n'.encode())
        buf = b''
        while b'\r\n\r\n' not in buf:
            check_readable(s)
            c = s.recv(4096)
            if not c: raise EOFError('websocket')
            buf += c
        self.s, self.rest, self.n = s, buf.split(b'\r\n\r\n', 1)[1], 0
    def _send(self, txt):
        d = txt.encode(); m = os.urandom(4); n = len(d)
        h = bytes([0x81]) + (bytes([0x80 | n]) if n < 126 else bytes([0x80 | 126]) + n.to_bytes(2, 'big') if n < 65536 else bytes([0x80 | 127]) + n.to_bytes(8, 'big'))
        self.s.sendall(h + m + bytes(b ^ m[i % 4] for i, b in enumerate(d)))
    def _read(self, k):
        while len(self.rest) < k:
            check_readable(self.s)
            c = self.s.recv(65536)
            if not c: raise EOFError('websocket')
            self.rest += c
        out, self.rest = self.rest[:k], self.rest[k:]
        return out
    def _msg(self):
        msg = b''
        while True:
            h = self._read(2); op, n = h[0] & 0x0F, h[1] & 0x7F
            if n == 126: n = int.from_bytes(self._read(2), 'big')
            elif n == 127: n = int.from_bytes(self._read(8), 'big')
            data = self._read(n)
            if op == 8: raise EOFError('websocket closed')
            if op in (9, 10): continue
            msg += data
            if h[0] & 0x80: return msg.decode('utf-8', 'replace')
    def call(self, method, **params):
        self.n += 1; i = self.n
        self._send(json.dumps({'id': i, 'method': method, 'params': params}))
        while True:
            m = json.loads(self._msg())
            if m.get('id') == i: return m.get('result') or {}
    def js(self, expr):
        r = self.call('Runtime.evaluate', expression=expr, returnByValue=True, awaitPromise=True)
        return (r.get('result') or {}).get('value')
    def close(self):
        try: self.s.close()
        except Exception: pass

def free_port():
    s = socket.socket(); s.bind(('127.0.0.1', 0)); p = s.getsockname()[1]; s.close(); return p

# 12-15：本软件启动的 Chrome 一律解析不了 Claude 的域名。用户装的 Claude 插件、恢复出来的 Claude 标签页也连不出去（用户自己已经开着的 Chrome 不受影响）
NO_CLAUDE = '--host-resolver-rules=' + ','.join(f'MAP {d} ~NOTFOUND,MAP *.{d} ~NOTFOUND' for d in CLAUDE5)
def claude_ext(src, n):
    # 这个插件是不是 Claude 的（看它自己的说明文件里有没有写 Claude 的域名）
    d = os.path.join(src, 'Extensions', n)
    try: vs = os.listdir(d)
    except OSError: return False
    for v in vs:
        try: t = open(os.path.join(d, v, 'manifest.json'), encoding='utf-8-sig', errors='replace').read()
        except OSError: continue
        if re.search('|'.join(map(re.escape, CLAUDE5)), t, re.I): return True
    return False
HJOB, HEAD_WAIT = [None], 60   # 12-16：等后台 Chrome 起来最多 60 秒（原来 20 秒，慢电脑同时开好几个时不够；起来了就不再等）
def headless(ud, prof=None, extra=()):
    # 起一个无界面 Chrome（单独的用户目录），返回 (进程, CDP)；用完调 headless_end
    port = free_port()
    args = [CHROME, '--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', f'--remote-debugging-port={port}',
            f'--user-data-dir={ud}', NO_CLAUDE] + ([f'--profile-directory={prof}'] if prof else []) + list(extra) + ['about:blank']
    checkpoint()
    p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=NOWIN); HJOB[0] = HJOB[0] or new_job(); job_add(HJOB[0], p)
    end = time.time() + HEAD_WAIT
    try:
        while time.time() < end:
            try: return p, CDP(port)
            except Exception: check_sleep(0.5)
    except CheckStopped:
        headless_end(p, None)
        raise
    p.kill(); raise RuntimeError('无界面 Chrome 没起来')

def headless_end(p, c, ud=None):
    try: c and c.close()
    except Exception: pass
    try: subprocess.run(['taskkill', '/F', '/T', '/PID', str(p.pid)], capture_output=True, timeout=15, creationflags=NOWIN)   # 连它的子进程一起结束，不然文件被占着删不掉
    except Exception: pass
    try: p.kill(); p.wait(10)
    except Exception: pass
    if ud: rm_tmp(ud)

TMP_LEFT = set()   # 这次运行里还没删掉的临时资料目录：后台接着删，退出前再删一遍
TMP_LK = threading.Lock(); TMP_ON = [False]
def rm_once(d):
    # 删一次。只读的先改成可写；路径加 \\\\?\\ 前缀，太深的也删得掉
    def fix(fn, p, _):
        try: os.chmod(p, 0o700); fn(p)
        except OSError: pass
    p = os.path.abspath(d)
    try: shutil.rmtree(p if p.startswith('\\\\') else '\\\\?\\' + p, onerror=fix)
    except OSError: pass
    return not os.path.exists(d)
def rm_tmp(d, tries=20):
    # 12-15：副本里有插件的资料，一定要删掉；子进程刚退出时文件可能还被占着，多试几次
    # 12-16：备用电脑上残留过两个 → 删完隔一会儿再确认一次（刚结束的进程可能补写）；还删不掉就交给后台接着删，不再一声不吭
    for _ in range(tries):
        if rm_once(d):
            time.sleep(0.4)
            if not os.path.exists(d): TMP_LEFT.discard(d); return True
        time.sleep(0.5)
    TMP_LEFT.add(d)
    with TMP_LK:
        if not TMP_ON[0]: TMP_ON[0] = True; threading.Thread(target=tmp_janitor, daemon=True).start()
    return False
def tmp_janitor():
    while True:
        for d in list(TMP_LEFT):
            if rm_once(d): TMP_LEFT.discard(d)
        with TMP_LK:
            if not TMP_LEFT: TMP_ON[0] = False; return
        time.sleep(10)
def sweep_tmp(age=3600):
    # 清掉以前没删干净的（只认本软件自己起的名字、1 小时前的）
    t = tempfile.gettempdir()
    try: ns = os.listdir(t)
    except OSError: return
    for n in ns:
        d = os.path.join(t, n)
        try:
            if n.startswith(('psc_prof_', 'psc_bare_', STANDIN_PRE)) and os.path.isdir(d) and time.time() - os.path.getmtime(d) > (min(age, 600) if n.startswith('psc_prof_') else age) and not msg_win(d): shutil.rmtree(d, ignore_errors=True)
        except OSError: pass

@daily_timer('复制 Chrome 资料')
def copy_profile(prof, purpose='探路'):
    # 把顾客那个 Chrome 用户的设置和插件复制一份到临时目录（不复制 Cookie、历史；Claude 的插件和它存的登录信息也不复制），返回临时 User Data 目录
    try: skip = [n for n in os.listdir(os.path.join(UD, prof, 'Extensions')) if claude_ext(os.path.join(UD, prof), n)]
    except OSError: skip = []
    tmp = tempfile.mkdtemp(prefix='psc_prof_')
    try: return copy_into(prof, tmp, skip)
    except BaseException: rm_tmp(tmp, 3); raise   # 12-16：复制到一半出错也要删，不留半份
def copy_into(prof, tmp, skip):
    src, dst = os.path.join(UD, prof), os.path.join(tmp, prof)
    os.makedirs(dst)
    for f in ('Preferences', 'Secure Preferences'):
        if os.path.exists(os.path.join(src, f)): shutil.copy2(os.path.join(src, f), dst)
    for d in ('Extensions', 'Local Extension Settings', 'Extension State', 'Extension Rules', 'Extension Scripts'):
        if os.path.isdir(os.path.join(src, d)): shutil.copytree(os.path.join(src, d), os.path.join(dst, d), ignore=shutil.ignore_patterns('LOCK', '*.log', *skip))
    try: shutil.copy2(os.path.join(UD, 'Local State'), tmp)
    except Exception: pass
    return tmp

# ---------------- 测试用的 Chrome（12-16，v4.8.1） ----------------
# 用户报：开机先开本软件体检，体检完打不开 Claude，要先退出浏览器。原因：用户的 Chrome 没开时，软件带着 NO_CLAUDE 启动了用户自己的 Chrome，
# 这个限制对整个 Chrome 生效，测完只关窗口，进程还在，限制就一直在。
# 根治：用户的 Chrome 没开 → 不启动它，另开一个独立的临时 Chrome（用户设置和插件的副本，不带登录信息），限制只加在它身上，测完整个结束并删掉；
# 用户的 Chrome 开着 → 照旧在里面开测试窗口（它已经在运行，限制加不上去），测完只关我们开的窗口。
def msg_win(ud):
    # Chrome 每个用户目录只有一个主进程，它有一个隐藏窗口，标题就是目录名（Chrome 自己也靠它认「是不是已经开着」）。返回主进程号，没开返回 0
    u = ctypes.windll.user32; f = u.FindWindowExW; f.restype = ctypes.c_void_p; f.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p]
    h = f(ctypes.c_void_p(-3), None, 'Chrome_MessageWindow', os.path.normpath(ud)); return win_pid(h) if h else 0
def win_pid(h):
    p = ctypes.c_ulong(); ctypes.windll.user32.GetWindowThreadProcessId(ctypes.c_void_p(h), ctypes.byref(p)); return p.value
def win_alive(h): return bool(ctypes.windll.user32.IsWindow(ctypes.c_void_p(h)))
def cmd_line(pid): return ps(f'(Get-CimInstance Win32_Process -Filter "ProcessId={int(pid)}").CommandLine', 15) if pid else ''
def tab_count(h):
    # 窗口里有几个标签页；读不到返回 0
    t = ps(f"Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes; $A=[Windows.Automation.AutomationElement]; "
           f"$c=New-Object Windows.Automation.PropertyCondition($A::ControlTypeProperty,[Windows.Automation.ControlType]::TabItem); "
           f"$A::FromHandle([IntPtr]{int(h)}).FindAll([Windows.Automation.TreeScope]::Descendants,$c).Count", 15)
    return int(t) if re.fullmatch(r'\d+', t or '') else 0
def new_job():
    # 一个「本软件没了就跟着结束」的进程组：软件崩溃、被强行结束时，测试用的 Chrome 不会留下
    try:
        k = ctypes.WinDLL('kernel32', use_last_error=True); k.CreateJobObjectW.restype = ctypes.c_void_p
        j = k.CreateJobObjectW(None, None); return j if j and job_limit(j, 0x2000) else None
    except Exception: return None
def job_limit(j, flags):
    class B(ctypes.Structure): _fields_ = [('a', ctypes.c_int64), ('b', ctypes.c_int64), ('flags', ctypes.c_uint32), ('c', ctypes.c_size_t), ('d', ctypes.c_size_t), ('e', ctypes.c_uint32), ('f', ctypes.c_size_t), ('g', ctypes.c_uint32), ('h', ctypes.c_uint32)]
    class X(ctypes.Structure): _fields_ = [('b', B), ('io', ctypes.c_uint64 * 6), ('m', ctypes.c_size_t * 4)]
    x = X(); x.b.flags = flags; return bool(ctypes.windll.kernel32.SetInformationJobObject(ctypes.c_void_p(j), 9, ctypes.byref(x), ctypes.sizeof(x)))
def job_add(j, p):   # p：Popen 或进程号
    try:
        k = ctypes.WinDLL('kernel32', use_last_error=True); k.OpenProcess.restype = ctypes.c_void_p
        h = k.OpenProcess(0x0101, False, p) if isinstance(p, int) else int(p._handle)   # PROCESS_SET_QUOTA | PROCESS_TERMINATE
        ok = bool(j and h and k.AssignProcessToJobObject(ctypes.c_void_p(j), ctypes.c_void_p(h)))
        if isinstance(p, int) and h: k.CloseHandle(ctypes.c_void_p(h))
        return ok
    except Exception: return False
def pid_alive(pid):
    k = ctypes.WinDLL('kernel32'); k.OpenProcess.restype = ctypes.c_void_p; h = k.OpenProcess(0x1000, False, int(pid or 0))
    if not h: return False
    c = ctypes.c_ulong(); k.GetExitCodeProcess(ctypes.c_void_p(h), ctypes.byref(c)); k.CloseHandle(ctypes.c_void_p(h)); return c.value == 259   # STILL_ACTIVE
TEST_NAME = '体检用的临时窗口：会自己关，别在里面登录'
NOTICE_HTML = '''<!doctype html><meta charset=utf-8><title>体检用的临时窗口</title><body style="margin:0;background:#fff4e0;font-family:'Microsoft YaHei UI',sans-serif;display:flex;align-items:center;justify-content:center;height:100vh">
<div style="max-width:620px;padding:32px 40px;background:#fff;border:3px solid #e8850c;border-radius:18px;line-height:1.8;color:#222"><div style="font-size:26px;font-weight:700;color:#c25e00">这是体检用的临时 Chrome</div>
<div style="font-size:18px;margin-top:10px">「代理自检」正在测浏览器，测完会<b>自己关掉</b>，不用管它。</div><div style="font-size:18px;margin-top:10px"><b>别在这里登录账号。</b>这不是你平时用的 Chrome，你自己的 Chrome 没有退出登录。</div></div>'''
KEPT = []   # 用户还在用的临时 Chrome：软件等它关掉、删完临时文件再退出（里面可能有用户刚登录的信息）
class TestChrome:
    def __init__(s, prof): s.prof, s.ud, s.main, s.job, s.wins, s.kept, s.user0 = prof, None, 0, None, {}, [], None
    def open(s, urls, mark='', wait=12):
        # 新开一个窗口（几个网址就是几个标签页），返回窗口；没认出来返回 None
        checkpoint()
        before = set(chrome_windows()); own = [f'--profile-directory={s.prof}'] if s.prof else []
        u0 = msg_win(UD) if s.ud is None else 0
        if u0:   # 用户的 Chrome 开着
            s.user0 = s.user0 or u0
            subprocess.Popen([CHROME, NO_CLAUDE] + own + ['--new-window'] + list(urls)); mine = lambda h: True
        else:
            if s.ud is None: s.ud = copy_profile(s.prof or 'Default'); s.job = new_job()
            own = [f"--profile-directory={s.prof or 'Default'}"]
            # 12-16 真机：用户以为自己的 Chrome 退出登录了，在临时窗口里登录了谷歌 → 窗口标题写明、换成橙色、不开登录页，几个网页一起开时最前面放一页说明
            urls = [u.replace('https://accounts.google.com', 'https://accounts.google.com/robots.txt') for u in urls]
            if len(urls) > 1 and PORT[0]: urls.insert(0, f'http://127.0.0.1:{PORT[0]}/test-window')
            checkpoint()
            subprocess.Popen([CHROME, NO_CLAUDE, f'--user-data-dir={s.ud}'] + own + ['--no-first-run', '--no-default-browser-check', '--disable-sync', f'--window-name={TEST_NAME}', '--install-autogenerated-theme=232,133,12', '--new-window'] + urls)
            # 12-16 真机：Chrome 启动后会换一个进程接着跑，Popen 拿到的进程号不是主进程 → 按我们那个目录问出真正的主进程
            def mine(h):
                n = msg_win(s.ud)
                if n and n != s.main: s.main = n; job_add(s.job, n)
                return bool(n) and win_pid(h) == n
        end = time.time() + wait; got = None
        while time.time() < end and not got:
            time.sleep(0.3); c = [h for h in chrome_windows() if h not in before and mine(h)]
            got = next((h for h in c if s.ud or mark in win_title(h).lower()), None)   # 临时 Chrome 里的一定是我们的
            if not got and len(c) == 1 and time.time() > end - wait / 2: got = c[0]   # 标题没对上：临时 Chrome 里的一定是我们的；用户的 Chrome 里只有一个新窗口才认
        if got:
            s.wins[got] = len(urls)
            if s.ud: threading.Thread(target=s.base, args=(got,), daemon=True).start()
        return got
    def base(s, h):   # 用户设了「启动时打开特定网页」的话，临时 Chrome 第一个窗口会多几个标签页，那不是用户刚开的，算进原来的数里
        time.sleep(3); n = tab_count(h)
        if h in s.wins: s.wins[h] = max(s.wins[h], n)
    def close(s, h):
        # 只关我们开的窗口；用户在里面又开了别的网页就不关
        n = s.wins.pop(h, None)
        if n is None or not win_alive(h): return True
        if tab_count(h) > n: s.kept.append(h); return False
        ctypes.windll.user32.PostMessageW(ctypes.c_void_p(h), 0x0010, 0, 0); return True   # WM_CLOSE
    def kill(s, pid):   # 只按认准了的主进程号结束，连它的子进程；不按名字找
        try: subprocess.run(['taskkill', '/F', '/T', '/PID', str(pid)], capture_output=True, timeout=15, creationflags=NOWIN)
        except Exception: pass
        t = time.time() + 10
        while time.time() < t and pid_alive(pid): time.sleep(0.3)
    def later(s):
        try:
            while msg_win(s.ud): time.sleep(1)
            rm_tmp(s.ud)
        finally: KEPT.remove(s)
    def end(s):
        # 收尾，返回 [(标题, 说明)]：都收干净了就是空的；没确认到的一定写出来
        todo = list(s.wins); [s.close(h) for h in todo]; out = []
        wait = [h for h in todo if h not in s.kept]; t = time.time() + 12
        while time.time() < t and any(win_alive(h) for h in wait): time.sleep(0.5)
        left = [h for h in wait if win_alive(h)]
        if s.ud is None:
            if s.kept: out.append(('测试窗口里有你自己开的网页，所以没关', '用完自己关掉就行，不影响你用 Claude'))
            if left: out.append(('测试窗口没关掉', f'还有 {len(left)} 个，可以手动关，不影响你用 Claude'))
            # 万一用户的 Chrome 正好在我们开窗口的那一刻退出，我们的命令就会变成它的主进程、带着限制：窗口关了它一般会自己退出，等它退
            cur = msg_win(UD)
            if s.user0 and cur and cur != s.user0 and NO_CLAUDE in cmd_line(cur):
                t = time.time() + (0 if s.kept else 15)
                while time.time() < t and pid_alive(cur): time.sleep(0.5)
                if pid_alive(cur) and not [h for h in chrome_windows() if win_pid(h) == cur]: s.kill(cur)   # 启动参数是我们的、又一个窗口都没有了，才结束它
            return out
        if s.kept:   # 临时 Chrome 里有用户开的网页：留着给用户用完，它和用户自己的 Chrome 是两回事；关掉后后台再删
            if s.job: job_limit(s.job, 0)
            KEPT.append(s); threading.Thread(target=s.later, daemon=True).start()
            return [('测试窗口里有你自己开的网页，所以没关', '那是体检用的临时 Chrome，不是你自己的：里面打不开 Claude，登录也不会保留。用完关掉它，临时文件会马上删掉。你自己的 Chrome 没受影响，Claude 能正常打开')]
        s.main = msg_win(s.ud) or s.main
        if s.main and pid_alive(s.main): s.kill(s.main)
        gone = not msg_win(s.ud) and not (s.main and pid_alive(s.main)); clean = gone and rm_tmp(s.ud)
        if not gone: out.append(('测试用的临时 Chrome 没确认退出', '它和你自己的 Chrome 是分开的，不影响你打开 Claude；重启电脑后就没了'))
        elif not clean: out.append(('测试用的临时文件没删干净', '不影响使用，下次打开本软件会再删'))
        return out
def user_chrome_blocked():
    # 用户自己正在用的 Chrome 是不是带着「打不开 Claude」的限制（旧版软件留下的，或上面说的极少见情况）。只看启动参数，不打开 Claude
    return '~NOTFOUND' in cmd_line(msg_win(UD)) if CHROME and UD else False
TC_USED = [False]
def tc_flush(o):
    # 查 IP 用过测试 Chrome 的话，查完核对一次有没有收拾干净
    if not TC_USED[0]: return
    left, TC_USED[0] = TC_LEFT[:], False; TC_LEFT.clear(); tc_report(o, left)
TC_LEFT = []   # 查 IP 时开的测试 Chrome 没收拾干净的话记在这里，查完写出来
def tc_report(o, left):
    if TMP_LEFT: rep(o, '临时资料目录还没删掉', f'{len(TMP_LEFT)} 个，后台接着删：' + '、'.join(os.path.basename(d) for d in TMP_LEFT))
    for a, b in left: o.info(a, b) if '你自己开的网页' in a else o.say(None, '测试用的 Chrome 没确认收拾干净', f'{a}：{b}', code='BROWSER-TEST-LEFT')
    try: bad = user_chrome_blocked()
    except Exception: bad = False
    if bad: o.say(None, '你正在用的 Chrome 打不开 Claude', '旧版软件体检时留下的限制，不是网络问题。把 Chrome 全部关掉再打开就好：右上角三个点 →「退出」。只要做这一次，新版不会再留下', code='CHROME-CLAUDE-BLOCKED')

def srflx(cs): return sorted(set(m.group(1) for c in cs or [] for m in [re.search(r' (\S+) \d+ typ srflx', str(c))] if m))
IPV4 = r'(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])'
IPV6 = r'(?<![0-9a-f:])((?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4})(?![0-9a-f:])'
def pub_ips(text):
    import ipaddress
    out = []
    for x in re.findall(IPV4, text) + re.findall(IPV6, text, re.I):
        try:
            a = ipaddress.ip_address(x)
            if a.is_global and x not in out: out.append(x)
        except ValueError: pass
    return out

CUT = ('📖', '拓展阅读', '什么是 WebRTC', '什么是 DNS', 'What is WebRTC', 'What is a DNS', 'What Is ')
def cut_doc(t):
    i = min([t.find(c) for c in CUT if t.find(c) > 200] or [len(t)])
    return t[:i]

WRTC_SITES = [('BrowserLeaks', 'https://browserleaks.com/webrtc', None), ('IPPure', 'https://ippure.com/Browser-WebRTC-Leak-Detect.html', None), ('net.coffee', 'https://ip.net.coffee/webrtc/', '开始检测')]
DNS_SITES = [('BrowserLeaks', 'https://browserleaks.com/dns', None), ('IPPure', 'https://ippure.com/DNS-Leak-Detect.html', None), ('net.coffee', 'https://ip.net.coffee/dns/', '快速测试')]
CLICK_JS = "(()=>{const b=[...document.querySelectorAll('button,a,[role=button]')].find(e=>(e.innerText||'').trim().includes(%s));if(b%s){b.click();return true}return false})()"

IPPURE_STUN = ('stun.chat.bilibili.com', 'stun.hitv.com', 'stun.miwifi.com', 'stun.l.google.com', 'stun.cloudflare.com', 'global.stun.twilio.com', 'stun.nextcloud.com', 'stun.voip.blackberry.com', 'stun.freeswitch.org')   # 12-12 实测它测的 9 个
SITE_WAIT, SITE_MORE, SITE_STABLE = 25, 25, 3   # 不点按钮的网站：最多等 25 秒（和原来 7+18 一样）；认出最终结果后页面还要 3 秒不变才收
def site_final(key, t):
    # 12-12 用户定：能确认网站显示的是最终结果才提前收；认不出的返回 False → 照旧等满
    t = t or ''
    if key == ('w', 'BrowserLeaks'):   # 「Your WebRTC IP」下面出了结论（No Leak / Leak…），本机地址和公网地址两格都有值
        seg = t.split('Your WebRTC IP', 1)[1] if 'Your WebRTC IP' in t else ''
        return bool(re.search(r'^\s*(No Leak|.*\bLeak\b.*)\s*$', seg.split('Local IP Address', 1)[0], re.M) and re.search(r'Local IP Address\t\S', seg) and re.search(r'Public IP Address\t\S', seg))
    if key == ('w', 'IPPure'):         # 它的表格是一行一行出来的（每个 STUN 服务器出了结果才加一行）：9 个服务器都出了结果才算最终结果
        rows = re.findall(r'stun:([\w.-]+):\d+\s*\n[^\n]*\n\s*\n?\s*(\S[^\n]*)', t.split('STUN Server', 1)[1] if 'STUN Server' in t else '')
        got = {h for h, v in rows if v.strip() and not v.startswith('stun:')}
        return all(h in got for h in IPPURE_STUN)
    return False                       # BrowserLeaks / IPPure 的 DNS 页没有「测完了」的标志，照旧等满

def site_has(key, r): return wrtc_judge(r, ())[0] is not None if key[0] == 'w' else bool(dns_judge(key[1], r))
def site_why(o, kind, key, r):
    # 网站没查到时，把看到的情况写进报告，下次好找原因
    if isinstance(r, dict): t = re.sub(r'\s+', ' ', r.get('text') or ''); why = f'网页 {len(t)} 个字，没有结果。开头：{t[:150]}' if t else '网页是空的'
    else: why = '到时间还没做完' if r is None else repr(r)[:200]
    rep(o, f'网站没查到的原因 {key} {kind}', why)
def nc_clean(t):
    # net.coffee WebRTC 测完、一个 IP 都没发现时的结论行（有 IP 时表格第 1 行会出来，按原办法认）
    return '重新检测' in t and bool(re.search(r'^\s*[✓✔]\s*.*(没有泄露|未检测到)', t, re.M))

def click_when_ready(c, btn):
    # 只提前启动快速测试，结果的等待、稳定和复核规则不动。页面未就绪时保留原来的重试。
    click = CLICK_JS % (json.dumps(btn), '')
    ready = CLICK_JS % (json.dumps(btn), " && document.readyState==='complete' && b.getClientRects().length && !b.disabled && b.getAttribute('aria-disabled')!=='true'")
    end = time.monotonic()+7
    for _ in range(7):
        check_sleep(min(1,max(0,end-time.monotonic())))
        if time.monotonic() >= end: break
        try:
            if c.js(ready): return
        except Exception: break
    check_sleep(max(0,end-time.monotonic()))
    for _ in range(6):
        if c.js(click): return
        check_sleep(2)

@daily_timer('检测网页')
def site_one(c, key, url, btn, out):
    try:
        c.call('Page.navigate', url=url)
        if btn:
            click_when_ready(c, btn)
            prev = None
            for _ in range(25):   # 点了按钮的网站要等结果表出来（net.coffee 快速测试约 25 秒）
                check_sleep(2)
                txt = c.js('document.body.innerText') or ''
                if re.search(r'\n1\t', txt): check_sleep(3); break
                if nc_clean(txt) and txt == prev: break   # 12-12：没有 IP 可列时（插件封住了 WebRTC）表格是空的，认「✓ 没有泄露」结论；隔 2 秒页面没变才收
                prev = txt
        else:
            t0, last, since = time.time(), None, time.time()
            while time.time() - t0 < SITE_WAIT:
                check_sleep(1)
                txt = c.js('document.body.innerText') or ''
                if txt != last: last, since = txt, time.time()
                if site_final(key, txt) and time.time() - since >= SITE_STABLE: break
            while time.time() - t0 < SITE_WAIT + SITE_MORE:   # 12-16：等满了还没结果（网站慢、电脑慢）就再多等一会儿；出了结果、页面不再变才收
                txt = c.js('document.body.innerText') or ''
                if txt != last: last, since = txt, time.time()
                if site_has(key, {'text': txt, 'html': c.js('document.documentElement.outerHTML') or ''}) and time.time() - since >= SITE_STABLE: break
                check_sleep(1)
        out[key] = {'text': c.js('document.body.innerText') or '', 'html': c.js('document.documentElement.outerHTML') or ''}
    except Exception as e: out[key] = e

def new_tab(port):
    t = json.loads(OPENER.open(urllib.request.Request(f'http://127.0.0.1:{port}/json/new?about:blank', method='PUT'), timeout=30).read())
    return CDP(port, ws=t['webSocketDebuggerUrl'])

def site_run(ud, prof, items, out):
    # 在一个无界面 Chrome 里打开几个网站，取页面文字（要点按钮的先点一下）。12-12：每个网站一个标签页，同时跑
    p = c = None; cs = []
    try:
        p, c = headless(ud, prof)
        ts = []
        for j, (key, url, btn) in enumerate(items):
            cj = c if j == 0 else new_tab(c.port)
            if j: cs.append(cj)
            t = CheckThread(target=site_one, args=(cj, key, url, btn, out), daemon=True); t.start(); ts.append(t)
        for t in ts: t.join(200)
    except Exception as e:
        for key, *_ in items: out.setdefault(key, e)
    finally:
        with daily_span('清理网页副本（'+items[0][0][1]+'）'):
            for x in cs: x.close()
            headless_end(p, c, ud)   # 12-12：无界面 Chrome 没起来时也删临时目录

COPY_LABELS = {k: f'复制 Chrome 资料（{k}）' for k in ['探路'] + [name for name, *_ in WRTC_SITES]}

def sites_start(prof):
    # H5/H6：用户平时用的 6 个网站，在顾客那个 Chrome 用户的副本里打开（设置、插件、语言都和原来一样）；三个副本同时跑
    res, ts = {}, []
    def one(i):   # 12-12：三份同时复制（原来一份份复制，探路要等它们）
        try: ud = copy_profile(prof, WRTC_SITES[i][0])
        except Exception as e:
            res[('w', WRTC_SITES[i][0])] = res[('d', DNS_SITES[i][0])] = e; return
        items = [(('w', WRTC_SITES[i][0]),) + WRTC_SITES[i][1:], (('d', DNS_SITES[i][0]),) + DNS_SITES[i][1:]]
        site_run(ud, prof, items, res)
    for i in range(3):
        t = CheckThread(target=one, args=(i,), daemon=True); t.start(); ts.append(t)
    return ts, res

def wrtc_judge(r, okset):
    # 返回 (状态, 看到的公网 IP, 露出的 IP)；状态 None = 网页没打开
    if not isinstance(r, dict) or len(r.get('text') or '') < 300: return None, [], []
    t = cut_doc(r['text'])
    if not re.search(r'webrtc|stun', t, re.I): return None, [], []
    ips = pub_ips(t)
    leak = [x for x in ips if x not in okset]
    return not leak, ips, leak

def dns_judge(key, r):
    # 返回 [(IP, 国家代码, 说明)]；None = 网页没给结果
    if not isinstance(r, dict): return None
    rows = dns_rows(r.get('html') or '')
    if not rows:
        t = cut_doc(r.get('text') or '')
        for line in t.splitlines():
            ips = re.findall(IPV4, line) + re.findall(IPV6, line, re.I)
            if not ips: continue
            cc = 'CN' if re.search(r'中国|China|\bCN\b', line) else ''
            if not cc:
                m = re.search(r'\b(United States|美国)\b', line); cc = 'US' if m else '?'
            rows.append((ips[0], cc, re.sub(r'\s+', ' ', line)[:80]))
    return rows or None

def bare_url(): return f"{SERVER}/probe?k={secrets.token_hex(8)}&p={PROBE.get('host') or 'www.cloudflare.com'}"
@daily_timer('无插件 WebRTC')
def bare_webrtc(url):
    # H8：后台起一个不装插件的 Chrome，打开我们的探路网页（只连海外 STUN），读它拿到的候选地址
    ud = tempfile.mkdtemp(prefix='psc_bare_'); p = c = None
    try:
        p, c = headless(ud, None, ['--disable-extensions'])
        c.call('Page.navigate', url=url)
        for _ in range(30):
            check_sleep(1.5)
            r = c.js('window.R||null')
            if r: return r
        return None
    finally:
        if p: headless_end(p, c, ud)
        else: rm_tmp(ud)

OWN_RULES = ('Domain', 'DomainSuffix', 'DomainKeyword', 'DomainRegex', 'IPCIDR', 'IPCIDR6', 'IPSuffix', 'ProcessName', 'ProcessPath')
def own_direct(c, h):
    # 12-12 用户定：命中用户自己一条条写的直连规则（DOMAIN、IP-CIDR 这种，不是 GEOSITE/GEOIP/规则集/MATCH）的海外直连，
    # 是用户自己确认过的，只列灰色信息。但 Claude/Anthropic/Google 的域名不管什么规则，直连一律算红
    if re.search(r'claude|anthropic|google|gstatic|googleapis', h or '', re.I): return False
    if (c['chains'][0] if c['chains'] else '') != 'DIRECT': return False
    if c.get('rule') in OWN_RULES: return True
    # 12-12 用户定：命中国内名单（规则集 / GEOSITE / GEOIP 里的 cn）的直连 = 国内公司的网站，只是服务器在海外（比如 click.dji.com 在亚马逊 CDN），也只列灰色
    pl = str(c.get('rulePayload') or '').lower()
    return c.get('rule') in ('RuleSet', 'GeoSite', 'GeoIP') and 'cn' in pl and '!cn' not in pl

def conn_start(c):
    # Clash 连接的开始时间（ISO 带时区，小数位可能超过 6 位）→ 时间戳；读不到当作很早（不算新连接）
    try:
        t = re.sub(r'(\.\d{6})\d+', r'\1', str(c.get('start') or '')).replace('Z', '+00:00')
        import datetime as _dt
        return _dt.datetime.fromisoformat(t).timestamp()
    except Exception: return 0

def local_watch(o, tick):
    # 可选的「Claude 实测」（12-16 用户定加回来，网页版、桌面版、命令行版一起看）：点的这一刻先重跑规则模拟 + cloudflare 探路，过了才看 90 秒。
    # 软件自己不连、不打开 Claude，只读 Clash 的连接列表；Claude 由用户自己打开
    tick('第 1 步：先探路，确认线路没问题（约 20 秒）。你什么都不用做，先别打开 Claude，等这里提示……')
    try: get('/configs')
    except Exception: o.head('第 1 步：先探路'); o.say(False, 'Claude 实测没开始', 'Clash 控制接口连不上', code='LOCAL-NOT-STARTED'); return
    MODE[0] = 'clash'; VPROXY[0] = None
    host = gate_static(o, 'claude.exe', 'Claude 实测', 'curl.exe')
    tr = ''
    for _ in range(3 if host else 0):
        tr = curl(f'https://{host}/cdn-cgi/trace')
        if 'loc=' in tr: break
    pip = judge_trace(o, tr, '', host) if host else None
    home = home_load()
    if pip and home and pip != home['ip']: o.say(False, '出口 IP 和记下的住宅 IP 一样', f"这次 {pip}，记下的是 {home['ip']}", code='EXIT-HOME-IP'); pip = None
    if not pip: o.say(False, 'Claude 实测没开始', '规则模拟或探路没通过，这次不看，也别打开 Claude。先点「重新体检」看原因', code='LOCAL-NOT-STARTED'); return
    o.head('第 2 步：你打开 Claude 发一条消息，软件看 90 秒'); gstep('看 90 秒')
    try: hn = node_of(route_of('claude.ai', 'claude.exe')['chain'])
    except Exception: hn = None
    hn = hn or (home or {}).get('node')
    seen, bad, mine, cl, t0, end, errs, reads = set(), {}, {}, {}, time.time() - 2, time.time() + LOCAL_SECONDS, 0, 0
    while time.time() < end:
        try:
            for c in get('/connections').get('connections') or []:
                m = c['metadata']
                if m.get('type') == 'Inner': continue   # Clash 自己的内部连接（连跳板服务器、测速）
                h = m.get('host') or ''; ip = m.get('remoteDestination') or m.get('destinationIP') or ''
                ch = c['chains'][0] if c['chains'] else ''; pr = str(m.get('process') or '').lower(); rl = f"{c.get('rule')},{c.get('rulePayload')}" if c.get('rule') else '没命中规则'
                seen.add(c['id'])
                dom = any(h == d or h.endswith('.' + d) for d in CLAUDE5)   # 去 Claude 域名的连接先命中域名规则，Clash 常常不再查程序名（显示为空）→ 按域名认，不能漏
                if dom or pr == 'claude.exe': cl[c['id']] = (h or ip, ch, rl, conn_start(c) >= t0, pr)
                if (ch == 'DIRECT' or not c.get('rule')) and overseas(ip, h): (mine if own_direct(c, h) else bad)[c['id']] = (m.get('process') or '?', h or ip, ip, rl)
            reads += 1
        except Exception: errs += 1
        nn = sum(1 for v in cl.values() if v[3])
        tick(f'👉 第 2 步：现在请打开 Claude（网页版用 Chrome 开，桌面版、命令行版也行），随便发一条消息。还剩 {max(0, int(end - time.time()))} 秒（新看到 {nn} 条 Claude 的连接）')
        check_sleep(1)
    tick('看完了，正在出结果……'); gstep('出结果')
    new = [v for v in cl.values() if v[3]]; use = new or list(cl.values())
    off = sorted({f'{h}（走 {ch or "?"}，{rl}）' for h, ch, rl, _, _ in cl.values() if not ch.startswith('REJECT') and (ch in ('DIRECT', '') or (hn and ch != hn))})   # REJECT = 拦掉了，没漏
    what = f'看到 {len(new)} 条新连接' if new else f'90 秒里没有新建连接，正在用的 {len(use)} 条'
    if not reads: o.say(None, 'Claude 实测没看到 Claude 的连接', '读不到 Clash 的连接列表，再试一次', code='LOCAL-NOT-SEEN'); return
    def detail(msg):
        rows = ((h, ch or '未知', rl, '新建' if fresh else '已有') for h,ch,rl,fresh,_ in cl.values())
        return evidence(msg, '查看本次连接', ['目标', '出口', '规则', '连接'], rows, '来自观察期内的 Clash 连接记录。这里只查看已有数据。')
    if off: o.say(False, 'Claude 的连接都走住宅', detail(f'有 {len(off)} 个地方没走住宅节点：' + '；'.join(off[:8])), code='LOCAL-ROUTE')
    elif not cl: o.say(None, 'Claude 实测没看到 Claude 的连接', '可能没打开 Claude 或没发消息，可以再点一次', code='LOCAL-NOT-SEEN')
    else: o.say(True, 'Claude 的连接都走住宅', detail(f'{what}，都走 {hn or "出口"}'), code='LOCAL-ROUTE')
    if bad: o.say(False, '90 秒内没有去海外的直连', f'有 {len(bad)} 条去海外的直连：' + '；'.join(f'{p} → {h}（{ip}，{rl}）' for p, h, ip, rl in list(bad.values())[:10]), code='LOCAL-DIRECT')
    else: o.say(True, '90 秒内没有去海外的直连', f'整台电脑看到 {len(seen)} 条连接，去海外的都走了代理', code='LOCAL-DIRECT')
    if errs: rep(o, 'Claude 实测', f'读连接列表 {reads} 次，失败 {errs} 次')
    if mine: o.info('你自己写的直连规则或国内名单放行的直连（不算问题）', f'{len(mine)} 条：' + '；'.join(sorted({f'{h}（规则 {rl}）' for p, h, ip, rl in mine.values()})[:10]) + '。和 Claude 无关；如果是你没加过的规则，告诉帮你配置的人')
LOCAL_SECONDS = 90

def set_home(o, tick):
    # 1-0：设定住宅 IP。先模拟规则、cloudflare 探路拿到 Claude 线路的出口，再跑 8 网站完整检查，合格才记下
    if not net_precheck(o): return
    if getattr(o, 'net_uncertain', False) or o.fails:
        o.stopped = '海外预检未通过，未改动已记下的住宅 IP'
        o.info('没记下住宅 IP', o.stopped)
        return
    try: cfg = get('/configs')
    except Exception: o.say(False, '没设定', 'Clash 控制接口连不上：打开 Clash Verge 再点一次', code='HOME-NOT-SET'); return
    MODE[0] = 'clash'; VPROXY[0] = None
    if not ip_check: o.say(False, '查 IP 模块没找到', '软件不完整，重新下载一次', code='SYS-MODULE-MISSING'); return
    gstep('规则和探路'); tick('正在按规则一条条模拟 Claude 走哪条路，再用 cloudflare 探路找出口（不碰 Claude）……')
    host = gate_static(o, 'curl.exe', '设定住宅 IP')
    tr = ''
    if host: tick(f'正在通过 {host} 探路，看出口在哪（不碰 Claude）……')
    for _ in range(3 if host else 0):
        tr = curl(f'https://{host}/cdn-cgi/trace')
        if 'loc=' in tr: break
    ip = judge_trace(o, tr, '', host) if host else None
    if not ip: o.say(False, '没设定住宅 IP', '探路没通过，没往下查', code='HOME-NOT-SET'); return
    node = node_of(route_of('claude.ai', 'chrome.exe')['chain'])
    o.head('完整质量检查（8 个网站）'); gstep('查 8 个网站')
    tick(f'正在查 {ip} 的质量（8 个网站），常见 15～40 秒，网慢时最长约 2 分钟……')
    lv = ip_live(tick, f'正在查 {ip} 的质量：', time.time() - 0.5, o)
    way_apply()
    try: r = ip_check.check_ip(ip, proxy=clash_proxy())
    finally: lv.set()
    checkpoint()
    IP_LAST['setip'] = [r]; gstep('出结果')
    v = r.get('verdict')
    o.say({'PASS': True, 'FAIL': False}.get(v), r.get('head') or '没有结论', f"出口 IP {ip}，用时 {r.get('seconds', '?')} 秒", code='IPQ-VERDICT')
    ip_items(o, r)
    ip_links(o, [r])
    o.head('结果')
    if v == 'PASS':
        old = home_load()
        h = {'ip': ip, 'date': time.strftime('%Y-%m-%d'), 'node': node, 'loc': getattr(o, 'loc', '')}
        # 停止和记下住宅 IP 互斥。写入开始后，这一轮已进入不可撤销的收尾。
        job = current_job()
        if job:
            with job.lock:
                checkpoint()
                job.committed = True
        home_save(h)
        o.say(True, f'已记下住宅 IP：{ip}', f"节点「{node}」，{h['date']}" + (f"（原来记的是 {old['ip']}）" if old and old.get('ip') != ip else '') + '。以后「每天检查」都拿它比对', code='HOME-SAVED')
        ip_card(o, r, {'ok': True, 'node': node, 'old': old.get('ip') if old and old.get('ip') != ip else ''})
    else:
        o.say(False, '没记下住宅 IP', ('这个 IP 没通过完整检查（看上面红色项）' if v == 'FAIL' else '这次没查出结论，等一下再点一次') + '。不合格的 IP 不能用来上 Claude，告诉帮你配置的人', code='HOME-SAVED')
        ip_card(o, r, {'ok': False})
    tc_flush(o); way_report(o)

def sites_live(o, sb):
    ev = threading.Event()
    if not sb: return ev
    ts, res = sb
    okset = {x for x in ((home_load() or {}).get('ip'), PROBE.get('eip')) if x}
    done = set()
    def loop():
        while not ev.wait(1) and len(done) < len(WRTC_SITES) + len(DNS_SITES):
            checkpoint()
            for key, url, _ in WRTC_SITES:
                k = ('w', key)
                if k in res and k not in done:
                    done.add(k)
                    try:
                        st, ips, leak = wrtc_judge(res.get(k), okset)
                        if st is not None: o.emit('prov', f'{key}：WebRTC 没露出住宅 IP 以外的公网 IP', 'ok' if st else 'bad')
                    except Exception: pass
            for key, url, _ in DNS_SITES:
                k = ('d', key)
                if k in res and k not in done:
                    done.add(k)
                    try:
                        rows = dns_judge(key, res.get(k))
                        if rows: o.emit('prov', f'{key}：DNS 服务器没有在国内', 'bad' if any(x[1] == 'CN' for x in rows) else 'ok')
                    except Exception: pass
    CheckThread(target=loop, daemon=True).start()
    return ev

def site_w(o, key, url, res, okset):
    cnip = lambda x: geoip_has('CN', x) is True
    st, ips, leak = wrtc_judge(res.get(('w', key)), okset)
    if st is None: o.say(None, f'{key} 的 WebRTC 测试这次没打开', f'可以自己在 Chrome 里打开 {url} 看', code='SITE-WEBRTC-UNKNOWN'); site_why(o, 'WebRTC', key, res.get(('w', key)))
    else:
        msg = ((('看到 ' + '、'.join(ips) + '（住宅出口）') if ips else '什么都没露（插件把 WebRTC 挡住了）') if st else
              f"露出了 {'、'.join(leak)}" + ('（国内 IP）' if any(cnip(x) for x in leak) else '') + '。网站能看到这些 IP：检查 WebRTC Network Limiter 是不是选了最后一项')
        seen = [(x, '不在已知出口中' if x in leak else '与已知出口一致') for x in ips]
        detail = evidence(msg, '查看 WebRTC 对照', ['网站识别的公网 IP', '核对结果'], seen or [('未识别到公网 IP', '无地址可比对')],
                          'Chrome 实测 · ' + key + '。对照地址为本次探路出口及已记录的住宅出口。')
        o.say(st, f'{key}：WebRTC 没露出住宅 IP 以外的公网 IP', detail, code='SITE-WEBRTC')
    return st, leak
def site_d(o, key, url, res):
    rows = dns_judge(key, res.get(('d', key)))
    if not rows: o.say(None, f'{key} 的 DNS 测试这次没查到', f'可以自己在 Chrome 里打开 {url} 看', code='SITE-DNS-UNKNOWN'); site_why(o, 'DNS', key, res.get(('d', key))); return rows
    cn = [x for x in rows if x[1] == 'CN']
    msg = f"{len(rows)} 个，在 " + '、'.join(sorted(set(x[1] for x in rows))) + (f'；在中国的：{cn[0][2][:50]}。DNS 漏回国内了，告诉帮你配置的人' if cn else '')
    source = 'Chrome 实测 · ' + key + (' 快速测试' if key == 'net.coffee' else '')
    o.say(not cn, f'{key}：DNS 服务器没有在国内', dns_evidence(msg, rows, source), code='SITE-DNS')
    return rows
def h8_report(o, h8, okset):
    o.head('H8 无插件浏览器裸测 WebRTC（证明网络这一层封住了）')
    cnip = lambda x: geoip_has('CN', x) is True
    r = h8.get('r')
    if not r: o.say(None, '无插件浏览器 WebRTC 这次没测成', str(h8.get('e') or '探路网页没给结果')[:80], code='BROWSER-BARE-WEBRTC-UNKNOWN')
    else:
        ips = srflx(r.get('cands'))
        bad = [x for x in ips if x not in okset]
        o.say(not bad, '无插件浏览器 WebRTC 只露出住宅 IP 或什么都不露',
              (f"露出了 {'、'.join(bad)}" + ('（国内 IP！）' if any(cnip(x) for x in bad) else '') + '：不装插件的程序（比如 Claude 桌面版）用 WebRTC 时会露出这个 IP，告诉帮你配置的人') if bad else
              (('只露出 ' + '、'.join(ips) + '（住宅出口）') if ips else '什么都没露（海外 UDP 被规则拦掉了）') + '：网络这一层封住了，不靠插件也安全', code='BROWSER-BARE-WEBRTC')
    # 12-12 用户定：在查 WebRTC 的地方写明我们是怎么保证「整台电脑都不漏」的（不只是装了插件的浏览器）
    # 能走到这里，说明网络检查里会漏 IP 的红色项一项都没有（有的话浏览器检查根本不开始），所以①②③ 都是这次实测通过的
    h8ok = bool(r) and not bad if r else None
    WHOLE = ('电脑上任何程序（包括 Claude 桌面版）用 WebRTC 连海外，都要过这几关：'
             '① 虚拟网卡接管整台电脑的流量 ✓；'
             '② 规则不让去海外的 UDP 直连 ✓；'
             '③ Clash 断了也不会用国内 IP 连出去（断网开关）✓；'
             '④ 不装插件的浏览器实测，海外 STUN 只看到住宅 IP ' + ('✓' if h8ok else '✗' if h8ok is False else '（这次没测成）') + '。'
             '浏览器里还要装 WebRTC 插件（H4）：它挡住网页借国内服务器（比如 B 站）的 STUN 问出你的国内 IP，这一种网络层分不出来。')
    if h8ok: o.say(True, '去海外的 WebRTC，整台电脑都不会漏', WHOLE, code='BROWSER-PC-WEBRTC')
    else: o.info('去海外的 WebRTC 要过这几关', WHOLE)
def okset_now(): return {x for x in ((home_load() or {}).get('ip'), PROBE.get('eip')) if x}
@daily_timer('等网站及裸测结果')
def sites_report(o, sb, h8, t8):
    okset = okset_now()
    o.head('H5/H6 你平时用的 6 个网站（在你这个 Chrome 用户的副本里打开，插件和设置都一样）')
    wres, dres = {}, {}
    if sb:
        ts, res = sb
        end = time.time() + 200
        with daily_span('等待网页检测线程退出'):
            for t in ts: t.join(max(1, end - time.time()))
        for key, url, _ in WRTC_SITES: wres[key] = site_w(o, key, url, res, okset)
        for key, url, _ in DNS_SITES: dres[key] = site_d(o, key, url, res)
    else: o.info('6 个网站没测', '只在 Clash 模式、选了 Chrome 用户时测')
    with daily_span('等待无插件浏览器结果'): t8.join(60)
    h8_report(o, h8, okset)
    H7D.update(w=wres, d=dres); h7_report(o)
H7_H, H7D = 'H7 第一阶段对比（网站结果 vs 我们自己的测试）', {'w': {}, 'd': {}}
def h7_report(o):
    # 单独重查以后也会重写这一段（Api.recheck_one）；有一边没结果就写「没法比」，不写「一致」
    o.head(H7_H)
    pw, pd = PROBE.get('wrtc'), PROBE.get('dns')
    say = lambda t, none, same: o.info(t, '没法比（有一边没结果）' if none else '一致' if same else '不一致：请点「请人帮我看」把报告发给我们')
    ours = '没测' if not pw else '没露' if pw[0] else '露出 ' + '、'.join(pw[2])
    for key, (st, leak) in H7D['w'].items():
        site = '没打开' if st is None else '没露' if st else '露出 ' + '、'.join(leak)
        say(f'WebRTC｜{key}：{site}；我们的探路网页：{ours}', st is None or not pw, pw and st == bool(pw[0]))
    od = '没查到' if not pd else ('有国内' if any(x[1] == 'CN' for x in pd) else '没有国内')
    for key, rows in H7D['d'].items():
        site = '没查到' if not rows else ('有国内' if any(x[1] == 'CN' for x in rows) else '没有国内')
        say(f'DNS｜{key}：{site}；我们的探路网页：{od}', not rows or not pd, site == od)

# ---------------- 电脑安全检查 / 断网开关（管理员） ----------------
KNOWN_CERTS = [(r'Array ?Networks', '学校/公司 VPN（Array Networks）'), (r'EagleCloud', '亿格云（公司办公网软件）'), (r'Ruijie', '锐捷（校园网/公司网认证软件）'), (r'XunYou', '迅游加速器'), (r'AddTrust', '老的正规根证书（已停用）'),
    (r'NetEase|UURoot|\bUU\b', '网易 UU 加速器'), (r'Lenovo', '联想'), (r'Sangfor', '深信服 VPN'), (r'Alibaba|Alipay|AliPay', '阿里/支付宝'),
    (r'Tencent', '腾讯'), (r'Huorong', '火绒'), (r'Qihoo|360', '360'), (r'Kingsoft|WPS', '金山/WPS'), (r'China Financial|CFCA', '中国金融认证中心'),
    (r'Hewlett|HP Inc', '惠普'), (r'Dell', '戴尔'), (r'ASUSTeK|ASUS', '华硕'), (r'Huawei', '华为'), (r'Xiaomi', '小米'), (r'Thawte|Verisign|Symantec', '老的正规根证书')]
KNOWN_DRIVERS = [(r'NVIDIA', 'NVIDIA 显卡'), (r'Advanced Micro|AMD', 'AMD'), (r'Intel', 'Intel'), (r'Realtek', 'Realtek 声卡/网卡'),
    (r'Lenovo', '联想'), (r'ALIBABA', '阿里/支付宝安全组件'), (r'微通新成|Microdone', '网银密码控件（微通新成 PassGuard）'), (r'Huorong|火绒', '火绒'), (r'Tencent', '腾讯'), (r'NetEase|Hangzhou NetEase', '网易'),
    (r'Qihoo|360', '360'), (r'Kingsoft', '金山'), (r'Dell', '戴尔'), (r'Hewlett|HP Inc', '惠普'), (r'ASUSTeK', '华硕'), (r'Huawei', '华为'),
    (r'Xiaomi', '小米'), (r'MediaTek', '联发科网卡'), (r'Qualcomm', '高通网卡'), (r'Broadcom', '博通'), (r'Rivet|Killer', 'Killer 网卡'),
    (r'Logitech', '罗技'), (r'Razer', '雷蛇'), (r'A-Volute|Nahimic', 'Nahimic 音效'), (r'Synaptics', '触控板'), (r'ELAN', '触控板'),
    (r'WireGuard', 'Clash 虚拟网卡（Wintun）'), (r'VMware', 'VMware'), (r'Oracle', 'VirtualBox'), (r'Sangfor', '深信服 VPN'), (r'Array Networks', 'Array VPN'), (r'Shanghai Yiyu|ldplayer', '雷电模拟器'), (r'EagleCloud', '亿格云'), (r'Ruijie', '锐捷'),
    (r'Kingston|HyperX', '金士顿/HyperX'), (r'Corsair', '海盗船'), (r'Samsung', '三星'), (r'Western Digital|SanDisk', '西数/闪迪')]

def ms_root_list():
    # Windows 自己缓存的「微软认可根证书清单」（自动更新根证书用），里面是各证书的 SHA1 指纹
    try:
        k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'SOFTWARE\Microsoft\SystemCertificates\AuthRoot\AutoUpdate')
        return winreg.QueryValueEx(k, 'EncodedCtl')[0]
    except Exception: return b''

GD_PS = r'''
$gdo = Join-Path $PSScriptRoot 'gd.txt'
$gl = @(Get-ChildItem 'C:\ProgramData\clash-verge-service\users\*\logs\service_*.log' -EA SilentlyContinue | Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-30) })
"FILES|$($gl.Count)" | Out-File -FilePath $gdo -Encoding utf8
if ($gl.Count) { $gl | Select-String -SimpleMatch 'GLOBAL[DIRECT]' -EA SilentlyContinue | Select-Object -Last 300 | ForEach-Object { 'L|' + $_.Line } | Out-File -FilePath $gdo -Encoding utf8 -Append -Width 2000 }
'''

DEEP_N = {'1': '网站证书', '2': '根证书', '3': '驱动', '4': '登录组件', '5': '启动位置', '6': '临时文件夹', '7': '杀毒记录'}
DEEP = {'body': '', 'gd': []}   # 上次的原文：只重查一节时，别的节用上次的
DEEP_U = {'PC-HTTPS-CERT': '1', 'PC-ROOT-CERT': '2', 'PC-DRIVER': '3', 'PC-WINLOGON-DLL': '4'}
def deep_script(only=''):
    # 原脚本不改，做一份临时的：每一节开头加一行写进度；only 给了节号就只留那一节。认不出脚本的样子就原样用
    src = script('电脑干净检查_只读.ps1')
    try:
        t = open(src, encoding='utf-8-sig').read(); ps = re.split(r'(?m)^(?=# [1-7]\. )', t)
        if len(ps) != 8: return src, False
        i = ps[7].index('$r | Out-File'); tail = ps[7][i:]; ps[7] = ps[7][:i]
        body = ps[0] + ''.join((f"if ($psc_prog) {{ '{DEEP_N[p[2]]}' | Out-File -FilePath $psc_prog -Encoding utf8 -Append }}\n" + p) for p in ps[1:] if not only or p[2] == only) + tail
        d = os.path.join(tempfile.gettempdir(), 'ProxySelfCheck', secrets.token_hex(6)); os.makedirs(d, exist_ok=True)
        f = os.path.join(d, 'deep.ps1'); open(f, 'w', encoding='utf-8-sig').write(body); return f, True
    except Exception: return src, False
def deep_one(o, n):
    # 只重查一节（也要点一次「是」）：新的那一节换进上次的原文里，再按整份重新判断
    f, cut = deep_script(n)
    if not cut or not DEEP['body']: raise RuntimeError('这台电脑上不能只查这一节，点「再查一次」')
    dt = os.path.join(desktop(), '电脑干净检查.txt')
    txt, _ = run_elevated(f, timeout=300)
    if txt is None: raise RuntimeError('Windows 的确认框没有点「是」')
    new = open(dt, encoding='utf-8-sig', errors='replace').read() if os.path.exists(dt) else ''
    try: os.remove(dt)
    except Exception: pass
    cutn = lambda b: next((x for x in re.split(r'(?m)^(?=== \d\.)', b) if x.startswith(f'== {n}.')), '')
    a, b = cutn(DEEP['body']), cutn(new)
    if not a or not b: raise RuntimeError('没读到这一节的结果')
    DEEP['body'] = DEEP['body'].replace(a, b if b.endswith('\n') else b + '\n')
    o.head('电脑安全检查（木马、假证书）')
    for c in DEEP['gd']: getattr(o, c[0])(*c[1:])
    deep_judge(o, DEEP['body'])
def deep_check(o):
    o.head('电脑安全检查（木马、假证书）')
    dt = os.path.join(desktop(), '电脑干净检查.txt')
    f, _ = deep_script()
    txt, code = run_elevated(f, extra_after=GD_PS, timeout=600, steps=('网站证书', 'Clash 日志'))
    gstep('出结果')
    if txt is None: o.skipped = True; o.say(None, '电脑安全检查没做成', 'Windows 的确认框没有点「是」（可能点了「否」，也可能弹窗藏在任务栏里没看到、等太久自己关了）。再点一次这张卡片，留意屏幕上或任务栏里闪烁的盾牌图标，点它再点「是」。', code='PC-SCAN-SKIPPED'); return
    body = open(dt, encoding='utf-8-sig', errors='replace').read() if os.path.exists(dt) else txt
    try: os.remove(dt)   # 内容已收进报告，免得桌面多一个文件
    except Exception: pass
    g = Rec()
    try:
        gl = open(os.path.join(LAST_ELEV[0], 'gd.txt'), encoding='utf-8-sig', errors='replace').read().splitlines()
        gl = [l.lstrip(chr(0xfeff)) for l in gl]
        nf = int(next((l[6:] for l in gl if l.startswith('FILES|')), '0') or 0)
        hits = sorted(gd_parse(l[2:]) for l in gl if l.startswith('L|'))
        gd_report(g, nf, hits, 'Clash 服务日志：')
        if not nf: g.info('Clash 服务日志', '这台电脑没有（最近 30 天）')
    except Exception as e: g.info('Clash 服务日志', '没读到：' + repr(e)[:120])
    for c in g.calls: getattr(o, c[0])(*c[1:])
    DEEP.update(body=body, gd=g.calls); deep_judge(o, body)
def deep_judge(o, body):
    sec, cur = {}, None
    for line in body.splitlines():
        m = re.match(r'== (\d)\.', line.strip())
        if m: cur = m.group(1); sec[cur] = []; continue
        if cur and line.strip(): sec[cur].append(line.strip())
    KNOWN = {'uunetfilter': '网易 UU 加速器的驱动，正常'}   # 名字撞上木马特征词、但其实是正常软件的
    alarm = [l for v in sec.values() for l in v if l.startswith('!!!')]
    known = [(l, d) for l in alarm for k, d in KNOWN.items() if k in l.lower()]
    alarm = [l for l in alarm if not any(l == x for x, _ in known)]
    o.say(not alarm, '没发现已知木马特征', '；'.join(alarm)[:300], code='PC-TROJAN')
    for l, d in known: o.info('认得的正常软件', d)
    iss = [l.split('颁发者:')[1].strip() for l in sec.get('1', []) if '颁发者:' in l]
    okiss = r"Google Trust Services|\bW[ER]\d\b|Let's Encrypt|SSL\.com|DigiCert|Sectigo|GlobalSign|Cloudflare"
    o.say((all(re.search(okiss, i) for i in iss)) if iss else None, 'HTTPS 证书是正规机构签的（没被中间人）', evidence('；'.join(iss)[:200] or '没连上', '查看证书颁发者', ['颁发者', '符合内置名单'], ((i,'是' if re.search(okiss,i) else '否') for i in iss), '可在浏览器的网站信息中查看对应证书的颁发者。'), code='PC-HTTPS-CERT')
    # 根证书：同一张在「本机」「当前用户」各一份，按指纹去重；认得的正规软件显示成灰色「信息」
    certs = {}
    for l in sec.get('2', []):
        if l.startswith('!!!') or ' | ' not in l: continue
        subj = re.sub(r'^\[\w+\]\s*', '', l.split(' | ')[0]); tp = l.rsplit('指纹', 1)[-1].strip()
        certs[tp or subj] = subj
    kc, uc = [], []
    ms = ms_root_list()
    nms = 0
    for tp, subj in list(certs.items()):
        if ms and len(tp) == 40 and bytes.fromhex(tp) in ms: nms += 1; continue
        cn = (re.search(r'CN=([^,]+)', subj) or re.search(r'(.+)', subj)).group(1).strip()
        if cn.lower() == os.environ.get('COMPUTERNAME', '').lower(): kc.append('这台电脑自己生成的（远程桌面等用）'); continue
        name = next((n for k, n in KNOWN_CERTS if re.search(k, subj, re.I)), None)
        (kc if name else uc).append(name or (re.search(r'CN=([^,]+)', subj) or re.search(r'(.+)', subj)).group(1))
    if nms: o.info(f'Windows 自带的根证书 {nms} 个（在微软认可清单里，正常）', '')
    if not uc: o.say(True, '没有可疑的根证书', f'认得的 {len(kc)} 个都正常' if kc else '', code='PC-ROOT-CERT')   # 12-14：有认得的正常证书时也写一行绿（原来不写，色块会少一块）
    if kc: o.info(f'认得的软件装的根证书 {len(kc)} 个（正常）', '、'.join(sorted(set(kc))))
    if uc: o.say(None, f'有 {len(uc)} 个不认识的根证书', '已写进报告，帮你配置的人会看：' + '、'.join(uc), code='PC-ROOT-CERT')
    # 驱动：签名有效且是认得的厂商 → 灰色「信息」
    kd, ud = [], []
    for l in sec.get('3', []):
        if ' | ' not in l or l.startswith('!!!'): continue
        f = l.split(' | '); signer = f[-1]; valid = '状态 Valid' in l
        org = (re.search(r'O="?([^",]+)', signer) or re.search(r'CN="?([^",]+)', signer))
        org = org.group(1).strip() if org else signer
        name = next((n for k, n in KNOWN_DRIVERS if re.search(k, signer, re.I)), None)
        (kd if (valid and name) else ud).append(name or f'{f[0]}（{org}）')
    if kd: o.info(f'认得的厂商驱动 {len(kd)} 个（正常）', '、'.join(sorted(set(kd))))
    if ud: o.say(None, f'有 {len(ud)} 个不认识的驱动', '已写进报告，帮你配置的人会看：' + '、'.join(ud), code='PC-DRIVER')
    if not ud: o.say(True, '没有可疑驱动', f'认得的 {len(kd)} 个都正常' if kd else '', code='PC-DRIVER')   # 12-14：同上
    n4 = [l for l in sec.get('4', []) if l.startswith('!!!') or '读不了' in l]
    o.say(False if any(l.startswith('!!!') for l in n4) else (None if n4 else True), 'winlogon 里没有没签名的 DLL', '；'.join(n4)[:200], code='PC-WINLOGON-DLL')
    o.info('详细结果', '已收进报告，导出后发给帮你配置的人看')
    # 详细原文第 2 节：去掉微软认可清单里的（上面已算作正常），标题改成和结论一致
    out, cur2, dropped = [], False, 0
    for line in body.splitlines():
        s = line.strip()
        if re.match(r'== \d\.', s):
            cur2 = s.startswith('== 2.')
            if cur2: line = '== 2. Windows 自带清单以外的根证书（微软认可的已省略；认得的软件见上面结论）=='
        elif cur2 and ' | ' in s and not s.startswith('!!!'):
            tp = s.rsplit('指纹', 1)[-1].strip()
            if ms and re.fullmatch(r'[0-9A-Fa-f]{40}', tp) and bytes.fromhex(tp) in ms: dropped += 1; continue
        out.append(line)
    if dropped:
        i = next((k for k, l in enumerate(out) if l.strip().startswith('== 2.')), None)
        if i is not None: out.insert(i + 1, f'（另有 {dropped} 条是 Windows 自带的，已省略）')
    o.emit('raw', '\n'.join(out), '')

# 12-14 用户定：断网开关守护检查里看「门铃」在不在（门铃 = 计划任务 local.clash-guard 上的防火墙事件触发，
# 有程序加出站放行规则时约 10 秒内叫醒守护关掉；没有门铃只能等每分钟巡逻）。只读：管理员权限下读任务的触发器。
DB_PS = r'''
$dbo = Join-Path $PSScriptRoot 'db.txt'
$t = Get-ScheduledTask -TaskName 'local.clash-guard' -EA SilentlyContinue
$r = @(); if ($t) { foreach ($x in @($t.Triggers)) { $r += [ordered]@{c = $x.CimClass.CimClassName; en = [bool]$x.Enabled; sub = "$($x.Subscription)"} } }
[ordered]@{found = [bool]$t; trig = $r} | ConvertTo-Json -Depth 4 -Compress | Out-File -FilePath $dbo -Encoding utf8
'''
def doorbell_of(j):
    # 返回 True（有门铃）/ False（没有）/ None（读不到）
    if not isinstance(j, dict) or not j.get('found'): return None
    tr = j.get('trig') or []
    tr = tr if isinstance(tr, list) else [tr]
    return any(isinstance(x, dict) and 'EventTrigger' in str(x.get('c')) and x.get('en') is not False
               and 'firewall' in str(x.get('sub')).lower() and re.search(r'2004|2071|2097', str(x.get('sub'))) for x in tr)

def guard_status(o):
    o.head('断网开关守护检查')
    g = os.path.join(GUARD, 'guard.ps1')
    if not os.path.exists(g):
        v = ps("(Get-NetFirewallProfile | Select -Expand DefaultOutboundAction) -join ','", 20)
        o.say(None, '这台电脑没装断网开关', '防火墙默认出站：' + (v or '查不到'), code='FW-NOT-INSTALLED'); return
    txt, code = run_elevated(g, '-Mode status', extra_after=DB_PS, timeout=120, steps=('断网开关设置', '自动修复任务'))
    if txt is None: o.skipped = True; o.say(None, '断网开关没查成', 'Windows 的确认框没有点「是」（可能点了「否」，也可能弹窗藏在任务栏里没看到、等太久自己关了）。再点一次这张卡片，留意屏幕上或任务栏里闪烁的盾牌图标，点它再点「是」。', code='FW-CHECK-SKIPPED'); return
    try: s = json.loads(txt[txt.index('{'): txt.rindex('}') + 1])
    except Exception: o.say(None, '断网开关守护检查没查成', '看不懂返回结果：' + txt[:300], code='FW-UNREADABLE'); return
    if s.get('offFlag'): o.say(False, '断网开关是关着的', '之前有人手动关了', code='FW-TURNED-OFF'); return
    o.say(all(p.endswith('Out=Block') and 'Enabled=True' in p for p in s.get('profiles', [])), '防火墙三个配置都默认拦出站', evidence('；'.join(s.get('profiles', [])), '查看配置', ['防火墙返回值'], ((p,) for p in s.get('profiles', []))), code='FW-DEFAULT-BLOCK')
    o.say(not s.get('rulesMissing'), '放行 Clash 的规则都在', '缺：' + '、'.join(s['rulesMissing']) if s.get('rulesMissing') else '', code='FW-ALLOW-RULES')
    # 别的程序的出站放行规则：guard 的计数在只有 1 条时会变成 null，这里自己查是谁
    gstep('核对放行规则')
    try:
        kept = json.load(open(os.path.join(GUARD, 'kept-rules.json'), encoding='utf-8-sig'))
    except Exception: kept = []
    try:
        rs = json.loads(ps("@(Get-NetFirewallRule -PolicyStore PersistentStore -Direction Outbound -Enabled True -Action Allow -EA SilentlyContinue | "
                           "? { $_.Name -notlike 'CG-*' } | Select Name,DisplayName) | ConvertTo-Json -Compress", 60) or '[]')
        rs = rs if isinstance(rs, list) else [rs]
        if not rs:   # 12-15：这一句是普通权限跑的，Win10 上读不到 → 改读注册表；都读不到就用守护脚本自己的计数
            reg = fw_reg()
            rs = [{'Name': x['n'], 'DisplayName': x['d']} for x in reg[1]] if reg else None
        stray = [r for r in rs if r['Name'] not in kept] if rs is not None else None
    except Exception: stray = None
    if stray is None:
        n = s.get('otherOutboundAllowEnabled')
        o.say(n == 0, '没有别的程序偷偷放行', '' if n == 0 else '查不清楚，已写进报告', code='FW-STRAY-ALLOW')
    elif not stray:
        o.say(True, '没有别的程序偷偷放行', '', code='FW-STRAY-ALLOW')
    else:
        win = [r for r in stray if r['Name'].startswith('Microsoft.') or r['Name'].startswith('Microsoft-')]
        other = [r for r in stray if r not in win]
        if win: o.info('Windows 自带程序有放行规则（正常）', '、'.join(sorted({r['DisplayName'] for r in win})) +
                      '。断网开关每分钟会自动关掉它；它只连微软，不影响 Google/Claude')
        if other: o.say(False, '有别的程序在放行（可能绕过代理）', '、'.join(sorted({r['DisplayName'] for r in other})), code='FW-STRAY-ALLOW')
    o.say(s.get('task') != 'missing', '自动修复任务在（重启后会自己恢复）', s.get('task', ''), code='FW-REPAIR-TASK')
    if s.get('task') != 'missing':
        try: db = doorbell_of(json.load(open(os.path.join(LAST_ELEV[0], 'db.txt'), encoding='utf-8-sig')))
        except Exception: db = None
        if db is True: o.say(True, '有程序偷偷加放行规则时，约 10 秒内会自动关掉', '', code='FW-FAST-REPAIR')
        elif db is False: o.say(None, '断网开关是旧版：有程序偷偷加放行规则时，关得慢一些', '最慢约 1 分钟才关掉，新版约 10 秒。可以让帮你配置的人升级断网开关', code='FW-FAST-REPAIR')
        else: o.info('偷偷加的放行规则多久会被关掉', '没读到设置，这次没法确认')
    try: old = '= (Get-StrayRules).Count' in open(g, encoding='utf-8-sig', errors='replace').read()
    except Exception: old = False
    if old: o.info('断网开关脚本是旧版（给配置的人看）', '数数有个小毛病，偶尔误报「没在工作」，不影响拦截；可发修复命令 fix-guard-count')
    core = (not s.get('offFlag') and not s.get('rulesMissing') and s.get('task') != 'missing'
            and all(p.endswith('Out=Block') and 'Enabled=True' in p for p in s.get('profiles', [])))
    o.say(core, '断网开关整体在工作', '' if core else '有关键项不对，看上面红色的那行', code='FW-GUARD')

def guard_off(o):
    o.head('关闭断网开关')
    f = os.path.join(GUARD, 'off.ps1')
    if not os.path.exists(f): o.say(None, '关闭断网开关', '这台电脑没装断网开关，不用关', code='FW-NOT-INSTALLED'); return
    txt, code = run_elevated(f, timeout=300)
    if txt is None: o.skipped = True; o.say(None, '断网开关没有关', 'Windows 的确认框没有点「是」，所以什么都没改。', code='FW-OFF-SKIPPED'); return
    o.say(code == '0', '断网开关已关闭，防火墙恢复原样', '' if code == '0' else f'有步骤没成功（代码 {code}），把报告发给帮你配置的人', code='FW-OFF-INCOMPLETE')
    o.emit('raw', txt, '')

# ---------------- 界面：本机 127.0.0.1 小网页服务 + Edge 独立窗口（不用第三方 exe/dll，智能应用控制不拦） ----------------
# ---------------- 封号排查（模块 ban_check.py 由封号排查会话维护，这里只接线） ----------------
try: import ban_check
except Exception:   # 源码运行时模块在 ..\封号排查\
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '封号排查'))
    try: import ban_check
    except Exception: ban_check = None
BAN_LAST = [None]   # 最近一次封号排查的结果（要发给我们时用）

# ---------------- 查 IP 质量（模块 ip_check.py 由查IP会话维护，这里只接线） ----------------
try: import ip_check
except Exception:   # 源码运行时模块在 ..\查IP\
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '查IP'))
    try: import ip_check
    except Exception: ip_check = None
TICK2 = [None]   # 查 IP 那条线的进度提示
# 12-12：8 个网站查到哪了（不改 ip_check.py：只在这边给它的每个网站函数包一层，记下哪个查完了，按 IP 分开记）
IP_PROG, SRC_NAME = {}, {'ip-api': 'ip-api.com', 'ipinfo': 'ipinfo.io', 'scamalytics': 'Scamalytics', 'iping': 'iping', 'coffee': 'net.coffee',
                         'ip2location': 'IP2Location', 'ippure': 'IPPure', 'ipinfocv': 'ipinfo.cv'}
def ip_progress():
    return getattr(current_job(), 'ip_progress', IP_PROG)

def way_log():
    return getattr(current_job(), 'ip_log', ip_check.IPPURE_LOG)

def _ip_partial(key, ip, data):
    # 先点亮接口已返回的格子，其它仍在查。早期数据不作为最终结果保存。
    st = ip_progress().get(ip)
    if st and key not in st['done']:
        st['res'][key] = {'ok': True, 'data': dict(data), 'error': ''}


def _app_ippure(ip, proxy):
    key = getattr(current_job(), 'key', '')
    current = key in ('setip', 'ipme', 'retry:setip', 'retry:ipme')
    exe = CHROME or EDGE
    early = None if key.startswith('retry:') else lambda d: _ip_partial('ippure', ip, d)
    return ip_check.desktop_ippure(ip, proxy, current, exe, (NO_CLAUDE,), early)


def _ip_wrap():
    src = getattr(ip_check, 'SOURCES', None) if ip_check else None
    if not isinstance(src, dict) or getattr(ip_check, '_psc_wrapped', False): return
    src['ippure'] = _app_ippure
    ip_check.log_way = lambda row: way_log().append(row)
    ip_check.ThreadPoolExecutor = CheckPool
    ip_check.checkpoint, ip_check.pause, ip_check.capture = checkpoint, check_sleep, check_capture
    def w(k, f):
        def g(ip, *a, **kw):
            checkpoint()
            st = ip_progress().get(ip)
            if not st or len(st['done']) >= len(st['all']) or time.time() - st['t'] > 300:   # 同一个 IP 再查一次（上次已查完）就重新记
                st = ip_progress()[ip] = {'t': time.time(), 'done': set(), 'all': list(src), 'res': {}, 'ip': ip, 'err': {}, 'tries': {}}
            st.setdefault('err', {}); st.setdefault('tries', {})
            st['tries'][k] = st['tries'].get(k, 0) + 1
            try:
                if k in ('ip2location','ipinfocv'): kw['early'] = lambda d: _ip_partial(k, ip, d)
                v = f(ip, *a, **kw); st['res'][k] = {'ok': True, 'data': v, 'error': ''}; st['err'].pop(k, None); st['done'].add(k); return v   # 和 ip_check._try 的格式一样，judge 才认
            except Exception as e:
                st['err'][k] = re.sub(r'^(_Quota|RuntimeError): ', '', f'{type(e).__name__}: {e}')
                # 12-13：第一次失败 ip_check 会隔 3 秒再试一次（coffee / ipinfocv 自己里面已经重试过），这时还算「在查」，不提前显示没查到
                if k in ('coffee', 'ipinfocv', 'ip2location', 'ippure') or ip_check.no_retry(e) or st['tries'][k] >= 2:
                    st['res'].pop(k, None)
                    st['done'].add(k)
                raise
        g._orig = f
        return g
    for k in list(src): src[k] = w(k, src[k])
    ip_check._psc_wrapped = True
try: _ip_wrap()
except Exception: pass

# 12-16 用户定：有的电脑上 IPPure 拒绝后台浏览器（数据接口回 403），但用户自己的 Chrome 打得开 →
# 用用户自己的 Chrome 正常开一个窗口，读窗口里显示的字（Windows 的辅助功能接口，和读屏软件一样），读完只关这一个窗口。
# 不改浏览器的任何标识，不动用户别的窗口和标签页。
UIA_PS = r'''
param([long]$h,[int]$sec=40)
[Console]::OutputEncoding=New-Object Text.UTF8Encoding $false
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
$A=[Windows.Automation.AutomationElement]; $scope=[Windows.Automation.TreeScope]::Descendants
$c=New-Object Windows.Automation.PropertyCondition($A::ControlTypeProperty,[Windows.Automation.ControlType]::Document)
$q=New-Object Windows.Automation.CacheRequest; $q.Add($A::NameProperty)
$t0=Get-Date
while(((Get-Date)-$t0).TotalSeconds -lt $sec){
  try{ $n=@(); $w=$A::FromHandle([IntPtr]$h); $doc=$w.FindFirst($scope,$c)
    if($doc){ $q.Push(); try{ $all=$doc.FindAll($scope,[Windows.Automation.Condition]::TrueCondition) }finally{ $q.Pop() }
      foreach($e in $all){ $s=$e.Cached.Name; if($s){ $n+=$s } } }
    [Console]::Out.WriteLine((ConvertTo-Json -Compress -InputObject @($n))); [Console]::Out.Flush()
  }catch{ [Console]::Out.WriteLine('[]'); [Console]::Out.Flush() }
  Start-Sleep -Milliseconds 800 }
'''
REAL_LK = threading.Lock()   # 几个 IP 一起查时，一次只开一个窗口
def win_title(h):
    b = ctypes.create_unicode_buffer(300); ctypes.windll.user32.GetWindowTextW(ctypes.c_void_p(h), b, 300); return b.value
REAL_WAIT = (9, 16)   # 12-16 实测：网页还没出结果时就去读，Chrome 给的内容会一直停在那一刻、再读也不变 → 先等网页出结果再读；第一次没读到就重开一个窗口，多等一会儿
WAY_F = os.path.join(os.environ.get('LOCALAPPDATA', tempfile.gettempdir()), 'ProxySelfCheck', 'ippure_way.json')
def way_load():
    # 12-16：上次是怎么读到 IPPure 的（7 天内有效）。后台被拒绝过的电脑直接用 Chrome 窗口，等 9 秒不够的电脑直接等 16 秒：
    # 少白等一轮，也少开一次网页（它按出口 IP 每天限次数）
    w = _rj(WAY_F, {}); return w if isinstance(w, dict) and time.time() - w.get('ts', 0) < 7 * 86400 else {}
def way_save(wait):
    try: os.makedirs(os.path.dirname(WAY_F), exist_ok=True); json.dump({'ts': time.time(), 'wait': wait}, open(WAY_F, 'w', encoding='utf-8'))
    except Exception: pass
def way_apply():
    if ip_check and way_load().get('wait'): ip_check._REAL_FIRST.add('ippure')
def way_report(o):
    if not ip_check or not hasattr(ip_check, 'IPPURE_LOG') or not way_log(): return
    L = way_log()[:]; way_log().clear()
    rep(o, 'IPPure 怎么查的', ' → '.join(f'{a} {b} 秒（{c}）' for a, b, c in L))
def real_page(url, ready, timeout=40, mark='ippure'):
    if not CHROME: raise RuntimeError('网站拒绝了后台查询，这台电脑又没有 Chrome')
    with REAL_LK:
        prof = CUR_PROF[0] or chrome_profiles()[1]
        try: prof = open(os.path.join(os.path.dirname(HOME_F), 'prof.txt'), encoding='utf-8').read().strip() or prof
        except Exception: pass
        if prof and not os.path.isdir(os.path.join(UD, prof)): prof = chrome_profiles()[1]
        best, tc = '', TestChrome(prof); TC_USED[0] = True
        try:
            w0 = way_load().get('wait')
            for wait in ((w0, 20) if w0 and w0 > REAL_WAIT[0] else REAL_WAIT):
                checkpoint()
                t1 = time.time(); h, lv = real_once(url, ready, tc, wait, mark)
                way_log().append((f'Chrome 窗口（等 {wait} 秒再读）', round(time.time() - t1, 1), '读到了' if lv >= 2 else '只读到一部分' if lv else '没读到'))
                if lv >= 2:
                    way_save(wait if 'ippure' in ip_check._REAL_FIRST else 0); return h
                if lv: best = h
        finally:
            try: TC_LEFT.extend(with_job(None, lambda: tc.end()))
            except Exception as e: TC_LEFT.append(('测试用的 Chrome 没确认收拾干净', repr(e)[:150]))
        if best: return best
        raise RuntimeError('Chrome 窗口已打开，没读到该 IP 的完整结果')
def real_once(url, ready, tc, wait, mark):
    # 开一个窗口，等 wait 秒再读一次，读完只关这一个窗口
    checkpoint()
    f = ''; hw = tc.open([url], mark, 20)
    if not hw: raise RuntimeError('用你的 Chrome 打开了网页，但没认出那个窗口')
    try:
        check_sleep(wait)
        fd, f = tempfile.mkstemp(suffix='.ps1', prefix='psc_uia_'); os.write(fd, b'\xef\xbb\xbf' + UIA_PS.encode('utf-8')); os.close(fd)
        out = run(['powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', f, '-h', str(hw), '-sec', '1'], 25).splitlines()
        # 读屏一次可能输出多帧，末帧为空时仍保留同一窗口中匹配目标 IP 的有效帧。
        best = ('', 0)
        for frame in out:
            try: names = json.loads(frame)
            except (ValueError, TypeError): continue
            if not isinstance(names, list): continue
            h = '|'.join(str(x).replace('<', '&lt;') for x in names if x)
            if re.search('quota is exhausted|今日查询次数已用完', h, re.I):
                ip_check._QUOTA_AT['ippure'] = time.time()
                raise ip_check._Quota(ip_check.QUOTA_MSG)
            level = ready(h)
            if level > best[1]: best = (h, level)
        return best
    finally:
        with_job(None, tc.close, hw)
        if f:
            try: os.remove(f)
            except Exception: pass
if ip_check: ip_check.REAL_PAGE = real_page
def human_url(u):
    # 12-13：ip-api 的免费接口只有 http，Chrome 会自动改成 https 打开，就报「SSL unavailable」；改开它官网的查询页（https、同一个 IP、给人看的）
    m = re.match(r'^https?://ip-api\.com/json/([^/?#]+)', str(u))
    return f'https://ip-api.com/#{m.group(1)}' if m else u

def why_fail(e):
    # 12-13：网站没查到的原因，换成大白话
    e = str(e or '')
    if not e: return ''
    if '官方接口' in e or 'IPPure 网页' in e or 'IPinfo.CV 网页' in e:
        return re.sub('^RuntimeError: ', '', e)[:100]
    if '免费次数用完' in e: return 'IPPure 提示今天的查询次数已用完'
    if '没读到' in e: return 'Chrome 已打开，没读到该 IP 的完整结果'
    if 'ip2location fields missing' in e: return 'IP2Location 网页没有返回可识别的查询字段'
    if 'EOF' in e or 'reset' in e.lower() or 'aborted' in e.lower(): return '连接被断开，可以稍后重查'
    if 'timed out' in e.lower() or 'timeout' in e.lower(): return '查询超时，可以稍后重查'
    m = re.search(r'HTTP Error (\d+)', e)
    if m: return {'403': '网站拒绝了这次查询（403）', '429': '查得太频繁被网站限流（429）', '502': '网站或线路临时出错（502）', '503': '网站暂时不可用（503）'}.get(m.group(1), f'网站返回错误 {m.group(1)}')
    if '无界面浏览器' in e or '浏览器' in e: return '后台浏览器没能读取网页'
    if 'getaddrinfo' in e or 'Name or service' in e: return '域名解析失败'
    return ('没拿到结果：' + e[:60]) if re.search('[\u4e00-\u9fff]', e) else '网站返回的内容看不懂（可能临时出错或改版了），过一会儿再查'   # 12-15：不把英文报错直接给顾客看

LIVE_URLS = set()   # 查的过程中各网站的原网页（只收 ip_check 自己给的网址）

def ip_proof(r):
    return {k: v['data']['proof'] for k, v in (r.get('sources') or {}).items()
            if k in ('ip2location','ippure','ipinfocv') and v.get('ok') and (v.get('data') or {}).get('proof')}

def ip_mx(ip, res):
    # 12-13：用已经查完的几个网站先算一遍多源对照（ip_check.judge 原样用，没查完的网站当没结果）
    try:
        r = ip_check.judge(ip, dict(res))
        its = [x for x in r.get('items') or [] if isinstance(x, dict)]
        urls = {str(x['site']):str(x['url']) for x in its if x.get('site') and x.get('url')}
        # 实时查询首页仍保留在手动链接中。色块和结论卡都应打开本 IP 的快照。
        urls.update({c['name']:c['url'] for c in r.get('checked',[]) if c.get('name') and c.get('url')})
        return {'matrix': [x for x in r.get('matrix') or [] if isinstance(x, dict)], 'items': ip_its(its),
                'proof': ip_proof(r), 'urls': urls}
    except Exception: return None

def ip_live(tick, head, t0, o=None, only=None):
    # 后台每秒更新一次提示：哪几个网站查完了，哪几个还在查；返回停止用的 Event
    # 12-13：给了 o 时，每多查完一个网站就发一行 mxlive（各网站怎么说的半成品），结果页的小卡片边查边变色
    ev = threading.Event(); seen = [-1]
    st_err = [None]
    def live(ip, res, dn, al):
        m = ip_mx(ip, res) if ip_check else None
        if m is None: return
        m.update({'ip': ip, 'done': [SRC_NAME.get(k, k) for k in dn], 'donek': list(dn), 'all': len(al),
                  'errs': {k: why_fail(v) for k, v in (st_err[0] or {}).items() if k in dn}})
        LIVE_URLS.update(u for u in list(m['urls'].values()) + [x.get('url') for x in m['items']] if u)
        o.emit('mxlive', json.dumps(m, ensure_ascii=False, default=str), '')
    if o is not None:
        try: live(only or '', {}, [], list(getattr(ip_check, 'SOURCES', {}) or []))   # 一开始就把各格画出来（灰色）
        except Exception: pass
    def loop():
        tick_at = 0
        while not ev.wait(.25):
            checkpoint()
            cur = [v for v in list(ip_progress().values()) if v['t'] >= t0 and (only is None or v.get('ip') == only)]   # 几个 IP 同时查时只看自己这个
            if not cur: continue
            st = max(cur, key=lambda v: v['t']); al = st['all']; dn = [k for k in al if k in st['done']]; left = [k for k in al if k not in st['done']]
            progress = (len(dn), len(st['res']))
            if progress == seen[0] and time.monotonic() < tick_at: continue
            tick_at = time.monotonic() + 1
            if o is not None and progress != seen[0]:
                seen[0] = progress; st_err[0] = dict(st.get('err') or {})
                try: live(st.get('ip', ''), dict(st.get('res', {})), dn, al)
                except Exception: pass
            tick(f"{head}已查完 {len(dn)}/{len(al)} 个网站" + (f"（{'、'.join(SRC_NAME.get(k, k) for k in dn)}）" if dn else '') + (f"；还在查：{'、'.join(SRC_NAME.get(k, k) for k in left)}" if left else '；正在汇总结果……'))
    CheckThread(target=loop, daemon=True).start()
    return ev
IP_LAST = {}   # 'ipme' / 'ipq' → 最近一次结果（列表），给「请人帮我看」和「在浏览器打开」用

def clash_proxy():
    try:
        port = get('/configs').get('mixed-port')
        if port: return f'http://127.0.0.1:{port}'
    except Exception: pass
    v = find_v2rayn()
    if v and v.get('port'): return f"http://127.0.0.1:{v['port']}"
    return None   # 读不到端口就用系统代理

def ip_ev(o, ev):
    for e in ev or []:
        if isinstance(e, dict): o.emit('ev', f"{e.get('site', '')}　{e.get('text', '')}", e.get('url', '') or '')

def ip_urls(r):
    # 结果里出现过的所有链接（手动看的网站 + 每条依据），只有这些允许从界面点开
    us = [l.get('url') if isinstance(l, dict) else l for l in r.get('manual_links') or []]
    us += [c.get('url') for c in r.get('checked') or []] + [x.get('url') for x in r.get('items') or [] if isinstance(x, dict)] + [e.get('url') for e in r.get('head_evidence') or [] if isinstance(e, dict)]
    for key in ('fails', 'warns', 'goods', 'infos'):
        for x in r.get(key) or []: us += [e.get('url') for e in x.get('evidence') or [] if isinstance(e, dict)]
    return [u for u in us if u]

# 查 IP 的逐项结果由 ip_check.py 给，按网站 / 原因换成编号；多源对照按那一格换
IPQ_CODE = {'claude_region': 'IPQ-REGION', 'country_disagree': 'IPQ-COUNTRY-DISAGREE', 'ip_timezone': 'IPQ-TIMEZONE', 'carrier': 'IPQ-CARRIER', 'carrier_own': 'IPQ-CARRIER', 'leased': 'IPQ-CARRIER-LEASED',
            'not_carrier': 'IPQ-CARRIER-MINOR', 'ipinfocv_manual': 'IPQ-SITE-IPINFOCV', 'no_proxy': 'IPQ-NO-PROXY', 'exit_mismatch': 'IPQ-EXIT-MISMATCH', 'sources_checked': 'IPQ-OTHER'}
IPQ_SITE = {'ip-api': 'IPQ-SITE-IPAPI', 'ipinfo': 'IPQ-SITE-IPINFO', 'scamalytics': 'IPQ-SITE-SCAMALYTICS', 'iping': 'IPQ-SITE-IPING', 'coffee': 'IPQ-SITE-COFFEE',
            'ip2location': 'IPQ-SITE-IP2LOCATION', 'ippure': 'IPQ-SITE-IPPURE', 'ipinfocv': 'IPQ-SITE-IPINFOCV'}
IPQ_DIM = {'住宅还是机房': 'IPQ-DATACENTER', '原生还是广播': 'IPQ-NOT-NATIVE', '代理 / VPN': 'IPQ-PROXY', '纯净度 / 欺诈分': 'IPQ-FRAUD', '人机流量（机器占比 %）': 'IPQ-BOT', '国家': 'IPQ-COUNTRY', '时区': 'IPQ-TIMEZONE', '实际使用公司': 'IPQ-COMPANY'}
def ipq_code(x):
    c = str(x.get('code') or '')
    return IPQ_CODE.get(c) or IPQ_SITE.get(x.get('src') or c.split('.')[0], 'IPQ-OTHER')
BAN_CODE = {'A': ['BAN-RESULT', 'BAN-GLOBAL-DIRECT'], 'B': ['BAN-RESULT', 'BAN-NO-RULE'], 'C': ['BAN-RESULT', 'BAN-CHINA-RULE'], 'uncovered': ['BAN-RESULT', 'BAN-LOG-UNCOVERED'], 'none-skip': ['BAN-RESULT', 'BAN-NO-ADMIN']}

def ip_checked(o, r, suffix=''):
    # 逐个列出查了哪些网站、各自查到什么（顾客嫌看起来只查了两个网站）
    ck = r.get('checked') or []
    if not ck: return
    o.head('查了哪些网站' + suffix)
    for c in ck:
        if c.get('ok'): o.info(c.get('name', ''), c.get('result', ''))
        else: o.say(None, f"{c.get('name', '')}（没查到）", c.get('result', ''), code='IPQ-SITE-MISSING')
        if c.get('url'): o.emit('ev', '原始数据', c['url'])
    done = {c.get('name') for c in ck}
    rest = [l.get('name') for l in r.get('manual_links') or [] if isinstance(l, dict) and l.get('name') not in done]
    if rest: o.info('、'.join(rest), '要在浏览器里看，下面有链接')

def ip_times(o, r):
    # 12-15：每个网站用了几秒、没查到的是什么原因，写进报告（界面不显示），真机查不到时能直接看出是不是超时
    who = f"（{r.get('ip') or r.get('exit_ip') or ''}）"
    T = [(k, v.get('sec'), v.get('tries') or 1) for k, v in (r.get('sources') or {}).items() if isinstance(v, dict) and v.get('sec') is not None]
    if T: rep(o, f'各网站用时{who}', '、'.join(f'{SRC_NAME.get(k, k)} {s} 秒' + (f'（试了 {n} 次）' if n > 1 else '') for k, s, n in sorted(T, key=lambda t: -t[1])))
    for x in r.get('failed_detail') or []:
        if isinstance(x, dict):
            tries = ((r.get('sources') or {}).get(x.get('key')) or {}).get('tries') or 1
            rep(o, f"没查到的原因{who}", f"{x.get('site') or x.get('key')}：{str(x.get('error') or '')[:300]}（用了 {x.get('seconds')} 秒，查询 {tries} 轮）")

def ip_items(o, r, suffix=''):
    # 2.0：每一项都显示 值 + 判据 + 网址，方便顾客自己去原网站核对
    its = [x for x in r.get('items') or [] if isinstance(x, dict)]
    if its:
        o.head('逐项结果（每项都能点开原网站核对）' + suffix)
        for x in its:
            kind = {'fail': False, 'warn': None, 'ok': True}.get(x.get('status'), 'info')
            name = f"{x.get('site', '')}｜{x.get('label', '')}：{x.get('value', '')}"
            det = '判据：' + str(x.get('rule') or '—')
            if kind == 'info': o.info(name, det)
            else: o.say(kind, name, det, code=ipq_code(x))
            if x.get('url'): o.emit('ev', f"{x.get('site', '')}　原始网页", x['url'])
    mx = [x for x in r.get('matrix') or [] if isinstance(x, dict)]
    if mx:
        o.head('多源对照（各网站说法放一起看）' + suffix)
        for x in mx:
            kind = {'fail': False, 'warn': None, 'ok': True}.get(x.get('status'), 'info')
            vals = '；'.join(f'{k}：{v}' for k, v in (x.get('values') or {}).items())
            det = vals + (f"　判据：{x.get('rule')}" if x.get('rule') else '')
            if kind == 'info': o.info(str(x.get('dim', '')), det)
            else: o.say(kind, str(x.get('dim', '')), det, code=IPQ_DIM.get(str(x.get('dim', '')), 'IPQ-OTHER'))
    if not its:   # 老版模块
        for key, ok in (('fails', False), ('warns', None), ('goods', True)):
            for x in r.get(key) or []: o.say(ok, x.get('msg', ''), '', code=ipq_code(x)); ip_ev(o, x.get('evidence'))
    ip_times(o, r)
    if r.get('sources_failed'): o.say(None, '部分网站没查到，结论可能不全', '、'.join(r['sources_failed']) + '。可以点下面的链接在浏览器里看', code='IPQ-SITE-MISSING')

def ip_its(its):
    # 12-13：结论卡下钻用：每个网站查到的每一项（值、判据、原网页）
    return [{k: str(x.get(k) or '') for k in ('site', 'label', 'value', 'status', 'rule', 'url')} for x in its if isinstance(x, dict)]

def ip_locb(r):
    # 12-13 用户要：定位的依据列出来——每个网站说的国家/城市/时区，哪些被采用
    S, loc = r.get('sources') or {}, r.get('location') or {}
    def D(k):
        v = S.get(k)
        return v['data'] if isinstance(v, dict) and v.get('ok') and isinstance(v.get('data'), dict) else None
    cc, tz, city = loc.get('country') or '', loc.get('timezone') or '', loc.get('city') or ''
    spec = [('ip-api', 'ip-api', 'countryCode', lambda d: ', '.join(x for x in [d.get('city'), d.get('regionName')] if x)),
            ('ipinfo', 'ipinfo', 'country', lambda d: d.get('city')), ('ip2location', 'IP2Location', 'country', lambda d: d.get('city')),
            ('ipinfocv', 'IPinfo.CV', 'country', lambda d: None), ('scamalytics', 'Scamalytics', 'country', lambda d: None),
            ('coffee', 'ip.net.coffee', None, lambda d: d.get('location'))]
    rows = []
    for k, n, ck, cf in spec:
        if k not in S: continue
        d = D(k)
        if d is None:
            rows.append({'site': n, 'none': why_fail((S.get(k) or {}).get('error')) if isinstance(S.get(k), dict) else '没查到'}); continue
        c, t, ci = (d.get(ck) if ck else None), (d.get('timezone') if k != 'coffee' else None), cf(d)
        rows.append({'site': n, 'country': c or '', 'city': ci or '', 'tz': t or '',
                     'cok': bool(c) and c == cc, 'tok': bool(t) and t == tz, 'used': bool(ci) and ci == city})
    return {'rows': rows, 'final': loc.get('final') or '',
            'rule': '国家、时区：各网站投票，多数为准，平票以 ipinfo 为准；城市：按 ipinfo → ip-api → IP2Location 的顺序，取第一个时区和结论一致的网站；ip.net.coffee 的位置只显示，不参与投票'} if rows else None

def ip_card(o, r, saved=None):
    # 12-12：给结果页画「结论卡 + 多源对照」用的数据（一行 card，不进报告文字；文字版照旧在下面各组里）
    loc = r.get('location') or {}
    c = {'ip': r.get('ip') or r.get('exit_ip') or '', 'verdict': r.get('verdict'), 'head': r.get('head') or '',
         'where': loc.get('final') or loc.get('city') or loc.get('country') or '', 'seconds': r.get('seconds'),
         'matrix': [x for x in r.get('matrix') or [] if isinstance(x, dict)],
         'warns': [str(x.get('msg', '')) for x in r.get('warns') or [] if isinstance(x, dict)][:6],
         'fails': [str(x.get('msg', '')) for x in r.get('fails') or [] if isinstance(x, dict)][:6],
         'proof': ip_proof(r),
         'partial': {k: v['data']['partial'] for k, v in (r.get('sources') or {}).items()
                     if v.get('ok') and (v.get('data') or {}).get('partial')},
         'checked': [[str(x.get('name', '')), bool(x.get('ok')), str(x.get('url') or '')] for x in r.get('checked') or [] if isinstance(x, dict)],
         'more': [[str(l.get('name', '')), str(l.get('url', ''))] for l in r.get('manual_links') or [] if isinstance(l, dict) and l.get('url')][:4],
         'items': ip_its(r.get('items') or []),
         'errs': {k: why_fail(v.get('error')) for k, v in (r.get('sources') or {}).items() if isinstance(v, dict) and not v.get('ok')},
         'urls': {str(x.get('site', '')): str(x['url']) for x in r.get('items') or [] if isinstance(x, dict) and x.get('site') and x.get('url')},   # 12-13：卡里点网站名打开原网站复查
         'locb': ip_locb(r),
         'saved': saved}
    # 站点未返回结果时没有 items，仍保留已登记的该 IP 查询地址。
    for name, _, url in c['checked']:
        if name and url: c['urls'][name] = url
    o.emit('card', json.dumps(c, ensure_ascii=False, default=str), '')

def ip_show(o, r, title=None):
    v = r.get('verdict')
    if title: o.head(title)
    o.say({'PASS': True, 'FAIL': False}.get(v), r.get('head') or '没有结论', f"用时 {r.get('seconds', '?')} 秒", code='IPQ-VERDICT')
    ip_ev(o, r.get('head_evidence'))
    for key, ok in (('fails', False), ('warns', None), ('goods', True)):
        for x in r.get(key) or []: o.say(ok, x.get('msg', ''), '', code=ipq_code(x)); ip_ev(o, x.get('evidence'))
    for x in r.get('infos') or []: x.get('code') != 'sources_checked' and (o.info(x.get('msg', ''), ''), ip_ev(o, x.get('evidence')))
    ip_times(o, r)
    if r.get('sources_failed'): o.say(None, '部分网站没查到，结论可能不全', '、'.join(r['sources_failed']), code='IPQ-SITE-MISSING')
    ip_checked(o, r, '')

def ip_links(o, rs, ips=None):
    seen = []
    for i, r in enumerate(rs):
        for l in r.get('manual_links') or []:
            u = l.get('url') if isinstance(l, dict) else str(l)
            n = l.get('name', u) if isinstance(l, dict) else u
            if ips and len(ips) > 1: n = f'{n}（{ips[i]}）'
            if u and u not in [x[1] for x in seen]: seen.append((n, u))
    if seen:
        o.head('还可以在浏览器里看')
        for n, u in seen: o.emit('link', n, u)

def ip_me(o, quick):
    o.head('结论')
    if not ip_check: o.say(False, '查 IP 模块没找到', '软件不完整，重新下载一次', code='SYS-MODULE-MISSING'); return
    lv = ip_live(TICK2[0], '正在查你现在的出口 IP：', time.time() - 0.5, o) if TICK2[0] else None
    try: r = ip_check.check_my_exit(proxy=clash_proxy())
    finally:
        if lv: lv.set()
    checkpoint()
    IP_LAST['ipme'] = [r]
    v = r.get('verdict')
    if v == 'NO_PROXY':
        o.say(False, r.get('head') or '出口是国内 IP，没走代理', '先打开 Clash Verge，再查一次', code='IPQ-NO-PROXY'); return
    o.say({'PASS': True, 'FAIL': False}.get(v), r.get('head') or '没有结论', (f"出口 IP：{r.get('exit_ip')}　" if r.get('exit_ip') else '') + f"用时 {r.get('seconds', '?')} 秒", code='IPQ-VERDICT')
    ip_ev(o, r.get('head_evidence'))
    ip_card(o, r)
    ip_items(o, r)
    # DNS / WebRTC：用快速体检已有的结果，不重复查
    o.head('DNS 和 WebRTC（用「快速体检」的结果）')
    L = {a: (k, b) for k, a, b in (quick or {}).get('lines', []) if k in ('ok', 'bad', 'note')}
    got = False
    for n, show in (('DNS 都交给了 Clash（198.18 开头的假地址）', 'DNS 没有漏'), ('UDP 去 Google/Claude 没有走直连', 'WebRTC / UDP 没有走直连')):
        if n in L: got = True; o.say({'ok': True, 'bad': False}.get(L[n][0]), show if L[n][0] == 'ok' else n, L[n][1], code={'DNS 都交给了 Clash（198.18 开头的假地址）': 'LEAK-DNS-FAKEIP'}.get(n, 'LEAK-UDP'))
    if not got: o.info('快速体检还没做完' if quick and not quick.get('done') else '还没有快速体检的结果', '做完「快速体检」后，再点一次「查我现在的出口」，这里就会一起显示 DNS 和 WebRTC')
    ip_links(o, [r])
    tc_flush(o); way_report(o)
    o.head('说明'); o.info(r.get('note') or '合格只代表能用，不代表马上能用，还要做配置检查。', '')

def parse_ips(text):
    import ipaddress
    words, ips, badw = [x for x in re.split(r'[\s,，;；、]+', text or '') if x], [], []
    for x in words:
        try:
            a = ipaddress.ip_address(x)
            if a.is_private or a.is_loopback or a.is_reserved or a.is_multicast or a.is_unspecified: badw.append(x + '（内网/保留地址）')
            elif str(a) not in ips: ips.append(str(a))
        except ValueError: badw.append(x)
    return ips[:10], badw

def ip_query(o, text):
    if not net_precheck(o): return
    ips, badw = parse_ips(text)
    o.head('结论')
    if not ip_check: o.say(False, '查 IP 模块没找到', '软件不完整，重新下载一次', code='SYS-MODULE-MISSING'); return
    if badw: o.say(None, '这些不是能查的 IP，跳过了', '、'.join(badw[:10]) + '。IP 的样子像 8.8.8.8', code='IPQ-BAD-INPUT')
    if not ips:
        if not badw: o.say(None, '没填 IP', '在弹框里填一个或几个 IP', code='IPQ-BAD-INPUT')
        return
    way_apply(); px, rs = clash_proxy(), []
    if len(ips) > 1: o.emit('ipplan', json.dumps({'ips': ips}), '')   # 12-13 用户定：几个 IP 一起查时界面顶上一排 IP 标签
    # 12-13 用户定：几个 IP 同时查（最多 3 个一起，多的排队），查完一个就先出它的结论卡
    got, lk, t0 = {}, threading.Lock(), time.time()
    def prog():
        if not TICK2[0]: return
        parts = []
        for ip in ips:
            st = ip_progress().get(ip)
            if ip in got: parts.append(f'{ip} 查完')
            elif st and st['t'] >= t0 - 1: parts.append(f"{ip} 已查完 {len(st['done'])}/{len(st['all'])}")
            else: parts.append(f'{ip} 排队')
        TICK2[0]((f'同时查 {len(ips)} 个 IP：' if len(ips) > 1 else '正在查 ') + '；'.join(parts))
    def one(ip):
        lv = ip_live(lambda t: prog(), f'{ip}：', time.time() - 0.5, o, ip) if TICK2[0] else None
        try: r = ip_check.check_ip(ip, proxy=px)
        except Exception as e:
            r = {'ip': ip, 'verdict': 'ERROR', 'head': '这个 IP 没查成：' + repr(e)[:120], 'items': [], 'fails': [], 'warns': [], 'goods': [], 'infos': [], 'seconds': 0}
        finally:
            if lv: lv.set()
        with lk:
            checkpoint()
            got[ip] = r; IP_LAST['ipq'] = [got[x] for x in ips if x in got]
            ip_card(o, r)
        prog()
    if len(ips) == 1:
        if TICK2[0]: TICK2[0](f'正在查 {ips[0]}，一般约 20 秒，网慢时 1 分多钟（要查 8 个网站）……')
        one(ips[0])
    else:
        prog()
        with CheckPool(max_workers=min(3, len(ips))) as ex: list(ex.map(one, ips))
    rs = [got[ip] for ip in ips]
    tc_flush(o); way_report(o)
    IP_LAST['ipq'] = rs
    for ip, r in zip(ips, rs):
        o.say({'PASS': True, 'FAIL': False}.get(r.get('verdict')), f"{ip}：{r.get('head') or '没有结论'}", f"用时 {r.get('seconds', '?')} 秒", code='IPQ-VERDICT')
        ip_ev(o, r.get('head_evidence'))
    for ip, r in zip(ips, rs):
        ip_items(o, r, f'（{ip}）' if len(rs) > 1 else '')
    ip_links(o, rs, ips)
    o.head('说明'); o.info((rs[0].get('note') if rs else '') or '合格只代表能用，不代表马上能用，还要做配置检查。', '')

def ban_scan(o, ban_text, extra):
    o.head('结论')
    if not ban_check: o.say(False, '封号排查模块没找到', '软件不完整，重新下载一次', code='SYS-MODULE-MISSING'); return
    try: get('/configs'); clash = True
    except Exception: clash = False
    if not clash and find_v2rayn():
        o.say(None, 'v2rayN 没开日志，查不了封号原因', '封号排查要读代理软件的连接日志，v2rayN 默认不记。可以把出事前后的情况发给帮你配置的人，或者点「请人帮我看」', code='BAN-NO-V2RAYN-LOG'); return
    # 12-15：读完日志后还要分析一阵，这时没人更新状态，用时会停住不动 → 分析时每 2 秒报一次
    t0, ph = time.time(), {'on': False, 'end': False}
    def elev(*a, **k):
        try: return run_elevated(*a, **{**k, 'steps': ('读代理日志', '')})
        finally: ph['on'] = True; gstep('分析日志')
    def beat():
        while not ph['end']:
            check_sleep(2)
            if ph['on'] and not ph['end'] and TICK[0]:
                s = int(time.time() - t0); TICK[0]('日志读完了，正在分析：已用 ' + (f'{s // 60} 分 {s % 60} 秒' if s >= 60 else f'{s} 秒') + '，请稍等……')
    CheckThread(target=beat, daemon=True).start()
    try: r = ban_check.run(elev, ban_text, extra=extra, last_dir=lambda: LAST_ELEV[0])
    finally: ph['end'] = True; gstep('出结果')
    v = r.get('verdict')
    if v == 'none' and not r.get('admin'):   # 12-15：最关键的那份日志没读到，不能给绿色
        r['head'] = '没查全：Clash 服务日志没读到，还不能下结论。\n读到的日志里没发现直连记录。没点 Windows 的「是」时会这样，请再查一次并点「是」。'
    BAN_LAST[0] = r
    hl = (r.get('head') or '').split('\n')
    o.say(True if v == 'none' and r.get('admin') else None if v in ('none', 'uncovered') else False, hl[0], '\n'.join(x for x in hl[1:] + ['' if r.get('admin') or v == 'none' else '没点「是」，Clash 服务日志没读到，结论可能不全'] if x), code=BAN_CODE.get('none-skip' if v == 'none' and not r.get('admin') else v, 'BAN-RESULT'))
    # 报告按【】分节，每节一个可折叠的块
    cur, buf = None, []
    def flush():
        if cur and any(x.strip() for x in buf): o.head(cur); o.emit('raw', '\n'.join(buf).strip('\n'), '')
    for line in r.get('report', '').splitlines()[1:]:
        m = re.match(r'【([^】]+)】(.*)', line)
        if m:
            flush(); cur, buf = m.group(1), ([m.group(2).strip()] if m.group(2).strip() else [])
        else:
            if cur is None: cur = '说明'
            buf.append(line)
    flush()

ORDER = ['setip', 'quick', 'browser', 'local', 'deep', 'guard', 'off']
VERDICT = ('quick', 'browser', 'local', 'deep', 'guard')   # 首页结论只看这几项
TITLE = {'setip': '设定住宅 IP', 'local': 'Claude 实测（可选）', 'ipme': '查我现在的出口', 'ipq': '输入 IP 查', 'quick': '每天检查（网络）', 'browser': '每天检查（Chrome）', 'deep': '电脑安全检查', 'guard': '断网开关守护检查', 'off': '关闭断网开关', 'ban': '封号排查'}
TAGW = {'ok': '通过', 'bad': '失败', 'note': '注意', 'info': '信息'}

# ---------------- 使用情况上报（顾客同意后才发；不发密码） ----------------
SERVER = os.environ.get('PSC_SERVER') or 'https://proxy-self-check.psc-v3y0aj.workers.dev'   # PSC_SERVER 只在本机测试时用
DATA = os.path.join(os.environ.get('LOCALAPPDATA', tempfile.gettempdir()), 'ProxySelfCheck')
SET_F, Q_F = os.path.join(DATA, 'settings.json'), os.path.join(DATA, 'queue.json')
def _rj(f, d):
    try:
        with open(f, encoding='utf-8') as stream: return json.load(stream)
    except Exception: return d
def _wj(f, v):
    try:
        os.makedirs(DATA,exist_ok=True)
        with open(f,'w',encoding='utf-8') as stream: json.dump(v,stream,ensure_ascii=False)
    except Exception: pass
def machine_id():
    try:
        import winreg
        k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'SOFTWARE\Microsoft\Cryptography', 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
        return str(winreg.QueryValueEx(k, 'MachineGuid')[0]).strip().lower()
    except Exception: return ''
class Tele:
    def __init__(self):
        self.s = _rj(SET_F, {})
        ch = False
        mid = machine_id()
        if mid:                              # 用机器 ID 算编号：同一台电脑永远一样（只发哈希，不发原值）
            h = hashlib.sha256(('psc:' + mid).encode()).digest()
            did = h[:8].hex(); cid = ''.join('ABCDEFGHJKLMNPQRSTUVWXYZ23456789'[b % 32] for b in h[8:14])
            if self.s.get('did') != did or self.s.get('cid') != cid: self.s['did'], self.s['cid'] = did, cid; ch = True
        else:
            if not self.s.get('did'): self.s['did'] = secrets.token_hex(8); ch = True
            if not self.s.get('cid'):
                self.s['cid'] = ''.join(secrets.choice('ABCDEFGHJKLMNPQRSTUVWXYZ23456789') for _ in range(6)); ch = True
        if self.s.get('consent') is None: self.s['consent'] = True; ch = True   # 默认开，可在窗口下方关掉
        if ch: _wj(SET_F, self.s)
        self.q = _rj(Q_F, [])[-2000:]
        self.lk = threading.Lock()
        threading.Thread(target=self.loop, daemon=True).start()
    def on(self): return self.s.get('consent') is True
    def track(self, kind, name, detail=''):
        if not self.on(): return
        with self.lk:
            self.q.append({'ts': int(time.time() * 1000), 'kind': kind, 'name': name, 'detail': detail if isinstance(detail, str) else json.dumps(detail, ensure_ascii=False)})
            self.q = self.q[-2000:]; _wj(Q_F, self.q)
    def body(self, obj):
        return json.dumps(dict(obj, cid=self.s.get('cid', ''), did=self.s['did'], ver=VERSION), ensure_ascii=False).encode('utf-8')
    def post(self, path, obj, timeout=20):
        data = self.body(obj); hdr = {'Content-Type': 'application/json', 'User-Agent': 'ProxySelfCheck'}
        cb = getattr(self, 'prog', None) if path in ('/report', '/reports') else None   # 后台发使用情况（/e）不算进去
        if cb:   # 12-14 用户要：发送时显示已发 / 总大小和网速 → 分块上传，每发出一块回报一次字节数
            def chunks(d=data):
                for i in range(0, len(d), 16384):
                    yield d[i:i + 16384]; cb(min(16384, len(d) - i))
            hdr['Content-Length'] = str(len(data)); data = chunks()
        req = urllib.request.Request(SERVER + path, data=data, headers=hdr)
        with urllib.request.urlopen(req, timeout=timeout) as r: return json.loads(r.read() or b'{}')
    def flush(self):
        with self.lk: batch = self.q[:200]
        if not batch or not self.on(): return
        try: self.post('/e', {'events': batch})
        except Exception: return          # 网不通就留着，下次再发
        with self.lk: self.q = self.q[len(batch):]; _wj(Q_F, self.q)
    def loop(self):
        while True:
            time.sleep(15); self.flush()
TELE = Tele()

TIMING_F = os.path.join(os.environ.get('LOCALAPPDATA', tempfile.gettempdir()), 'ProxySelfCheck', 'timing.json')
def est_secs(key, default):
    # 12-14：进度条预估按本机最近 5 次实际用时（中位数）；没有记录用默认值
    try:
        T = [x for x in _rj(TIMING_F,[]) if x.get('key') == key and x.get('secs')]
        xs = [float(x['secs']) for x in ([x for x in T if x.get('r') == 'pass'] or [x for x in T if x.get('r') == 'fail'])][-5:]; new = xs[-1] if xs else 0; xs.sort()   # 12-15：一直有红色的电脑没有「通过」记录，就用有红但查完的那几次   # 12-14：先取最近 5 次再排序（原来排序后取了最长的 5 次）
        if xs: return max(20, min(900, max(new, xs[len(xs) // 2])))   # 12-16：最近一次比平时慢就按最近一次说（宁可说长一点）   # 12-16：上限 240 → 900，慢电脑 Chrome 那段真要 350 秒
    except Exception: pass
    return default
def day_len():
    # 体检大概多久：这台电脑做过就按它平时的用时说（12-16：慢的电脑 2～4 分钟根本不够）
    # 同一台电脑也会差很多（有台慢电脑 5 分半到近 10 分钟）→ 按最近 3 次最快、最慢的写成一个范围
    R = []
    for k in ('quick', 'browser'):
        try: T = [x for x in _rj(TIMING_F,[]) if x.get('key') == k and x.get('secs')]
        except Exception: T = []
        xs = [float(x['secs']) for x in ([x for x in T if x.get('r') == 'pass'] or [x for x in T if x.get('r') == 'fail'])][-3:]
        if not xs: return '一般 2～4 分钟，慢的电脑可能要 10 分钟'
        R.append((min(xs), max(xs)))
    lo, hi = (max(1, round((R[0][i] + R[1][i]) / 60)) for i in (0, 1))
    return f'这台电脑平时要 {lo}～{hi} 分钟' if hi > lo else f'这台电脑平时要 {hi} 分钟左右'
# 入口计时按真实经过时间计算，包括等管理员确认和停止后的收尾。
# 并行检查各自计时。整轮每天检查单独取起止时间，重查不改写首次用时。
TIME_LOCK = threading.Lock()
TIMED_KEYS = ORDER + ['ban','ipme','ipq']
TIME_NAMES = {**TITLE,'daily':'每天检查','ipq':'输入 IP 查','ipme':'查当前出口 IP','deep':'电脑安全检查（木马等）'}

def elapsed_since(start):
    return round(max(0, time.monotonic() - start), 3)

def duration_text(seconds):
    if seconds < .1: return '不足 0.1 秒'
    minutes, tenths = divmod(int(seconds*10+.5),600)
    hours, minutes = divmod(minutes,60)
    return ((f'{hours} 小时 ' if hours else '') + (f'{minutes} 分 ' if hours or minutes else '') + f'{tenths/10:g} 秒')

def duration_state(r):
    if r.get('cancelled'): return '已停止'
    if r.get('skipped') or r.get('blocked') or r.get('stopped'): return '未完成'
    return ''

def add_retry(r,label,started,state=''):
    row=dict(kind='retry',label=label,secs=elapsed_since(started),time=time.strftime('%H:%M:%S'),state=state)
    r['retries']=(r.get('retries',[])+[row])[-20:]
    return row['secs']

def duration_rows(key,r):
    if not r.get('done'): return []
    def row(name,secs,kind='main',state=''):
        return dict(kind=kind,label=name,secs=secs,time=r.get('time',''),state=state)
    rows=[]
    if key=='quick' and r.get('daily_secs') is not None:
        rows.append(row('每天检查',r['daily_secs'],state=r.get('daily_state',duration_state(r))))
        if r.get('secs') is not None: rows.append(row('网络',r['secs'],'part'))
        if r.get('daily_browser') is not None: rows.append(row('Chrome',r['daily_browser'],'part'))
    elif r.get('secs') is not None and not (key=='browser' and r.get('daily_part')):
        rows.append(row(TIME_NAMES[key],r['secs'],state=duration_state(r)))
    return rows+list(r.get('retries') or [])

def duration_lines(rows):
    out=[]
    for x in rows:
        value=duration_text(x['secs'])
        if x['kind']=='part':
            if out: out[-1]+=f" · {x['label']} {value}"
            continue
        state='（'+x['state']+'）' if x.get('state') else ''
        name=('重查 '+x['label']) if x['kind']=='retry' else x['label']
        out.append(f"  {name} · {x['time']} · 用时 {value}{state}")
    return out

def report_costs(costs):
    # 仅使用这轮内存里的计时。名称来自内置检查和网站清单，不接受动态网址、路径或日志。
    names = DAILY_COST_LABELS | {'系统 DNS · '+name for name in DNS_URL}
    names.update(COPY_LABELS.values())
    names.update('清理网页副本（'+name+'）' for name,*_ in WRTC_SITES)
    names.update('DNS '+name for name, *_ in DNS_SITES)
    names.update('WebRTC '+name for name, *_ in WRTC_SITES)
    return [[name, start, secs] for name, start, secs in costs if name in names]

def cost_lines(costs):
    if not costs: return []
    return ['■ 每天检查分项用时', '  从本轮开始计时。多项同时进行，用时不能相加。总项包含共享等待和自身处理，未细分时间仅代表计时空档。'] + [
        f'  {name} · 开始 +{start:.3f} 秒 · 用时 {secs:.3f} 秒' for name, start, secs in costs]

def timing_save(key, r):
    try:
        res = ('cancelled' if r.get('cancelled') else 'skip' if r.get('skipped') else 'blocked' if r.get('blocked') else
               'stop' if r.get('stopped') else 'fail' if r.get('fails') else 'pass')
        item={'ts':int(time.time()), 'key':key, 'secs':r.get('secs'), 'r':res, 'steps':r.get('steps',[])[:40]}
        if key == 'daily' and r.get('costs'): item['costs'] = r['costs']
        with TIME_LOCK:
            history=_rj(TIMING_F,[])
            _atomic_json(TIMING_F,((history if isinstance(history,list) else [])+[item])[-20:])
    except (OSError,TypeError,ValueError): pass

# 12-14 用户要：不点「导出报告」也在本机留每一次的报告（每项检查做完自动存一份，留最近 50 份）
REP_DIR = None   # 测试时可直接指定；平时用 rep_dir()
REP_OLD = os.path.join(os.environ.get('LOCALAPPDATA', tempfile.gettempdir()), 'ProxySelfCheck', 'reports')   # 12-14 早期版本存在这里（隐藏），启动时搬到新位置
REP_RE = re.compile(r'^\d{8}_\d{6}_(?:zpsc\d{6}_)?[a-z]+\.txt$')   # 只认、只删软件自己起名的报告文件（用户选的文件夹里可能有别的文件）
def docs_dir():
    try:
        buf = ctypes.create_unicode_buffer(260)
        if ctypes.windll.shell32.SHGetFolderPathW(None, 5, None, 0, buf) == 0 and buf.value: return buf.value   # 5 = 「文档」（含被 OneDrive 挪走的情况）
    except Exception: pass
    return os.path.join(os.path.expanduser('~'), 'Documents')
def now_iso(): return time.strftime('%Y-%m-%dT%H:%M:%S') + tz_now()[3:]
def tz_now():
    z = time.strftime('%z'); return f'UTC{z[:3]}:{z[3:5]}' if re.match(r'[+-]\d{4}$', z) else 'UTC+00:00'
def rep_dir():
    # 12-14 用户定：报告默认存「文档\代理自检报告」（好找、换新版不丢），可在首页底部「更改」
    if REP_DIR: return REP_DIR
    d = str(TELE.s.get('rep_dir') or '').strip()
    return d if d and os.path.isabs(d) else os.path.join(docs_dir(), '代理自检报告')
def rep_migrate():
    try:
        fs = [f for f in os.listdir(REP_OLD) if REP_RE.match(f)] if os.path.isdir(REP_OLD) else []
        if not fs: return
        d = rep_dir(); os.makedirs(d, exist_ok=True)
        for f in fs:
            if not os.path.exists(os.path.join(d, f)): shutil.move(os.path.join(REP_OLD, f), os.path.join(d, f))
        if not os.listdir(REP_OLD): os.rmdir(REP_OLD)
    except Exception: pass
def report_autosave(api, key):
    if key in ('quick', 'browser') and getattr(api, 'dbusy', False): return   # 每天检查：两半都做完后由 run_daily 存一份完整的
    try:
        d = rep_dir(); os.makedirs(d, exist_ok=True); txt = api.report_text()
        # 同一秒重复检查也保留各自的报告，绝不覆盖前一份。
        stamp=time.strftime('%Y%m%d_%H%M%S')
        for suffix in ('_',f'_zpsc{(time.time_ns()//1000)%1000000:06d}_'):
            try:
                with open(os.path.join(d,stamp+suffix+key+'.txt'),'x',encoding='utf-8-sig') as stream: stream.write(txt)
                break
            except FileExistsError: continue
        fs = sorted(f for f in os.listdir(d) if REP_RE.match(f))
        for f in fs[:-50]: os.remove(os.path.join(d, f))
        view_save(api, txt)
    except Exception: pass

# 12-15 用户定：发报告时把界面上显示的检查结果一起发，帮忙的人看到的和顾客一模一样。本机只留最近一份，给「用上次的检查」时带上
VIEW_MAX = 300 * 1024
def view_file(): return os.path.join(os.path.dirname(TIMING_F), 'last_view.json')
def rep_hash(txt): return hashlib.sha256((txt.split('\n', 1)[1] if '\n' in txt else txt).strip().encode('utf-8')).hexdigest()   # 第一行有生成时间，不算
def view_save(api, txt):
    try: _wj(view_file(), {'h': rep_hash(txt), 'view': api.view_json()})
    except Exception: pass
def view_old(txt):
    # 这份旧报告对得上本机存的那份界面数据才用
    j = _rj(view_file(), {})
    return j.get('view') or '' if isinstance(j, dict) and j.get('h') == rep_hash(txt) else ''
def with_view(item, vj): return dict(item, view=vj) if vj else item
def mask_all(x):
    if isinstance(x, str): return mask(x)
    if isinstance(x, list): return [mask_all(i) for i in x]
    if isinstance(x, dict): return {k: mask_all(v) for k, v in x.items()}
    return x
def view_text(vj):
    # 给顾客发之前看的文字版
    try: v = json.loads(vj)
    except Exception: return ''
    T = {'ok': '✓', 'bad': '✗', 'note': '!', 'info': '·'}; L = []
    for s in v.get('sections') or []:
        L.append(f"■ {s['title']}（{s['time']}）")
        L.extend(duration_lines(s.get('times') or []))
        if s.get('costs'): L.extend(cost_lines(s['costs']))
        for kind, a, b in (l[:3] for l in s['lines']):
            if kind in ('card', 'route', 'routex', 'ipplan'):   # 画图用的数据写成人能看懂的话
                try: c = json.loads(a)
                except Exception: continue
                if kind == 'route': L.append('  路线：你的电脑 → ' + ' → '.join(str(h[1]) for h in c.get('hops') or []))
                elif kind == 'routex': L.append(f"  出口：{c.get('ip', '')} {c.get('loc', '')}")
                elif kind == 'card':
                    L.append(f"  查 IP 结论：{c.get('ip', '')}，{c.get('head', '')}，{c.get('where', '')}")
                    L += [f"    {m.get('dim', '')}：" + '；'.join(f'{k} {x}' for k, x in (m.get('values') or {}).items()) for m in c.get('matrix') or []]
                continue
            L.append(f'【{a}】' if kind == 'head' else f"  {T.get(kind, '')} {a}" + (f'：{b}' if b else ''))
        L.append('')
    return '\n'.join(L)

def last_daily_text():
    # 12-14：重新打开软件时首页能看到上次每天检查的结论（读最近一份自动存的 daily 报告第 2 行）
    try:
        d = rep_dir(); fs = sorted((f for f in os.listdir(d) if REP_RE.match(f) and f.endswith(('_daily.txt', '_recheck.txt'))), reverse=True)   # 12-16：体检后单独重查过的，按重查完的结论说
        for n in fs:
            m = re.match(r'\d{4}(\d\d)(\d\d)_(\d\d)(\d\d)', n)
            with open(os.path.join(d, n), encoding='utf-8-sig') as f: f.readline(); line = f.readline().strip()
            res = line.replace('结论：', '').split('。')[0]
            if res.startswith(('点「开始体检」', '第一次用')): continue   # 没体检、只重查了电脑安全检查的，不算体检结论
            return f'上次检查：{int(m.group(1))}月{int(m.group(2))}日 {m.group(3)}:{m.group(4)}，{res}。' if res else ''
        return ''
    except Exception: return ''
def hist_reports(cur=''):
    # 本机存的历史报告，新的在前：[(时间, 全文)]；和这一次一模一样的那份（刚做完自动存的）不重复发
    out = []
    try:
        d = rep_dir()
        for f in sorted((f for f in os.listdir(d) if REP_RE.match(f)), reverse=True):
            try:
                with open(os.path.join(d,f),encoding='utf-8-sig') as stream: txt=stream.read()
            except Exception: continue
            m = re.match(r'(\d{4})(\d\d)(\d\d)_(\d\d)(\d\d)', f)
            when = f'{int(m.group(2))}月{int(m.group(3))}日 {m.group(4)}:{m.group(5)}' if m else f
            body = txt.split('\n', 1)[1] if '\n' in txt else txt   # 第一行有生成时间，比内容时去掉
            if cur and body == (cur.split('\n', 1)[1] if '\n' in cur else cur): continue
            out.append((when, txt))
    except Exception: pass
    return out

# ---------------- 分步进度条（12-16 用户定：每天检查以外的 6 项也一关一关地走） ----------------
WAIT_S = '等你点「是」'
GPLAN = {   # 每一步的名字和大约几秒（有本机记录就用记录）
    'setip': [('联网', 3), ('规则和探路', 4), ('查 8 个网站', 25), ('出结果', 1)],
    'guard': [(WAIT_S, 0), ('断网开关设置', 8), ('自动修复任务', 2), ('核对放行规则', 6)],
    'deep': [(WAIT_S, 0), ('网站证书', 4), ('根证书', 4), ('驱动', 15), ('登录组件', 5), ('启动位置', 6), ('临时文件夹', 3), ('杀毒记录', 4), ('Clash 日志', 8), ('出结果', 3)],
    'ban': [(WAIT_S, 0), ('读代理日志', 30), ('分析日志', 30), ('出结果', 1)],
    'local': [('先探路', 20), ('看 90 秒', 90), ('出结果', 2)],
}
STEP_F = os.path.join(os.environ.get('LOCALAPPDATA', tempfile.gettempdir()), 'ProxySelfCheck', 'steps.json')
GP = {}   # 正在做的那一项：key、names、est、t（每一步开始的时间）、max（进度不往回退）
def gbegin(key):
    GP.clear()
    if key not in GPLAN: return
    old = _rj(STEP_F, {}); old = old.get(key) if isinstance(old, dict) else {}; old = old if isinstance(old, dict) and old.get('_v') == VERSION else {}   # 12-16：换了版本，快慢可能变了，旧用时不算数
    GP.update(key=key, names=[n for n, _ in GPLAN[key]], est=[float(old.get(n) or d) if d else 0 for n, d in GPLAN[key]], t=[time.time()], max=0, sub='')
def gsub(l):
    # 脚本写的「#做了几个/一共几个/百分之几」
    m = re.match(r'#(\d+)/(\d+)/(\d+)', l)
    if not m: return ''
    t = f'已读 {m[1]}/{m[2]} 个日志文件'
    if GP: GP['sub'], GP['fr'] = t.replace('日志文件', '文件'), min(int(m[3]), 99) / 100
    return t
def creep(e, est):
    # 用时 / 估计 → 走到百分之几：前 80% 照估计走，超时后越走越慢但一直在动
    x = e / max(est, 0.5)
    return x if x < 0.8 else 0.8 + 0.19 * (1 - 2.718 ** (0.8 - x))
def gstep(name):
    # 走到这一步；只往前走，跳过的步算做完
    if not GP or name not in GP['names']: return
    i = GP['names'].index(name)
    while len(GP['t']) <= i: GP['t'].append(time.time()); GP['sub'] = ''; GP.pop('fr', None)
def gend(ok):
    if GP and ok and len(GP['t']) == len(GP['names']):
        ts = GP['t'] + [time.time()]; d = _rj(STEP_F, {}); d = d if isinstance(d, dict) else {}; k = d.get(GP['key'])
        if not isinstance(k, dict) or k.get('_v') != VERSION: k = d[GP['key']] = {'_v': VERSION}
        for i, n in enumerate(GP['names']):
            if n != WAIT_S: k[n] = round(0.5 * (k.get(n) or ts[i + 1] - ts[i]) + 0.5 * (ts[i + 1] - ts[i]), 1)
        _wj(STEP_F, d)
    GP.clear()
def gview(progress=None):
    if progress is None: progress = IP_PROG
    g = dict(GP)
    if not g: return None
    n, i, now = g['names'], len(g['t']) - 1, time.time(); w = n[i] == WAIT_S; w0 = 1 if n[0] == WAIT_S else 0
    e, est = now - g['t'][i], g['est']; own = max(est[i], 0.5); frac, sb = max(creep(e, own), 0) if not g.get('fr') else g['fr'], g.get('sub') or ''
    if n[i] == '查 8 个网站':   # 真的查完几个就走几格
        st = max((v for v in list(progress.values()) if v['t'] >= g['t'][i] - 1), key=lambda v: v['t'], default=None)
        if st: sb = f"{len(st['done'])}/{len(st['all'])}"; frac = max(len(st['done']) / max(1, len(st['all'])) * 0.95, min(frac, 0.5))
    tot = sum(est) or 1
    pct = 0 if w else max(g.get('max', 0), min(97, int((sum(est[:i]) + frac * est[i]) * 100 / tot)))
    if GP: GP['max'] = pct
    left = max(own - e, 0); late = not w and e > own + 5
    if g.get('fr') and g['fr'] >= 0.05 and e >= 2: left, late = e * (1 - g['fr']) / g['fr'], False   # 知道真实进度（已读几个文件）就按它算还要多久
    return {'key': g['key'], 'steps': [[x, 'ok' if j < i else 'run' if j == i else 'wait'] for j, x in enumerate(n) if x != WAIT_S], 'wait': w, 'k': max(0, i - w0), 'n': len(n) - w0, 'pct': pct, 'sub': sb,
            'el': 0 if w else int(now - g['t'][w0 if len(g['t']) > w0 else 0]), 'eta': -1 if late else int(sum(est[i + 1:]) + left)}
def ip_view(key, t0, text, progress=None):
    if progress is None: progress = IP_PROG
    # 查 IP：每个 IP 一条，查完几个网站走几格
    ips = parse_ips(text)[0] if key == 'ipq' else ['']
    out, now = [], time.time()
    for ip in ips:
        st = progress.get(ip) if ip else max((v for v in list(progress.values()) if v['t'] >= t0), key=lambda v: v['t'], default=None)
        if st and st['t'] < t0 - 1: st = None
        out.append({'ip': ip or (st or {}).get('ip', ''), 'k': len(st['done']) if st else 0, 'n': len(st['all']) if st else 8, 'st': 'wait' if not st else 'ok' if len(st['done']) >= len(st['all']) else 'run',
                    'left': [SRC_NAME.get(k, k) for k in st['all'] if k not in st['done']] if st else []})
    el = int(now - t0); own = est_secs(key, 40)
    return {'key': key, 'ips': out, 'el': el, 'eta': int(own - el) if own - el > 5 else -1 if el > own + 5 else 0}
# ---------------- 单独重查（12-16 用户定：「能单独重查的地方都要能单独选重查，不要老是全部都得重查」） ----------------
# 一组 = 必须一起重查的几格（互相牵连的放一组，不会一格变绿、旁边还是旧结果）。
# 组号: (在哪份结果里, 包含哪些小标题, 给用户看的名字, 大约几秒, 会不会弹 Chrome 窗口)
PRE_H, RUN_H, PRG_H, GEO_H = '先探路（快速体检，不碰 Claude）', 'Claude 的路线（用走同一条路的网站代测，不打开 Claude）', 'Claude 程序（用改名的替身测，不动真的 Claude）', 'G 出口 IP 和地区'
UNITS = {
    'net': ('quick', ('联网预检',), '能不能上网', 10, False),
    'a': ('quick', ('A 先决条件（有一项不过就停）', '别的代理 / VPN'), 'Clash 基本设置', 10, False),
    'guard': ('quick', ('断网开关（简单看）',), '断网开关', 15, False),
    'auto': ('quick', ('B 开机自启',), '开机自启', 5, False),
    'route': ('quick', ('规则', 'C 规则（模拟 Claude 走哪）', '规则更新', 'D 出口组', PRE_H, RUN_H, PRG_H, GEO_H), '规则、出口组，和跟着它变的路线、出口 IP', 30, False),
    'v6': ('quick', ('B IPv6',), 'IPv6', 10, False),
    'dns': ('quick', ('E DNS 和 UDP',), 'DNS 和 UDP', 5, False),
    'app': ('quick', ('Claude Code', '先探路（Claude Code，不碰 Claude）', 'Claude 桌面版'), 'Claude 程序的设置和现有连接', 10, False),
    'out': ('quick', ('出口 IP', '能不能打开 Google'), '出口和 Google', 10, False),
    'exit': ('quick', (PRE_H, RUN_H, PRG_H, GEO_H), '探路、Claude 路线、出口 IP 和地区', 25, False),
    'cset': ('quick', ('浏览器（Chrome）',), 'Chrome 设置', 5, False),
    'other': ('quick', ('其它浏览器',), '其它浏览器', 5, False),
    'loc': ('quick', ('定位',), '定位', 5, False),
    'probe': ('browser', ('浏览器实测（Chrome）', '先探路（浏览器，不碰 Claude）', '浏览器实测（探路通过后打开 Google，不打开 Claude）'), 'Chrome 探路和实测', 60, True),
    'p:PC-HTTPS-CERT': ('deep', (), '网站证书', 15, False), 'p:PC-ROOT-CERT': ('deep', (), '根证书', 10, False),
    'p:PC-DRIVER': ('deep', (), '驱动', 30, False), 'p:PC-WINLOGON-DLL': ('deep', (), '登录组件', 15, False),   # 各要点一次「是」
    'bare': ('browser', ('H8 无插件浏览器裸测 WebRTC（证明网络这一层封住了）',), '无插件裸测 WebRTC', 20, False),
}
H6, HD3 = 'H5/H6 你平时用的 6 个网站（在你这个 Chrome 用户的副本里打开，插件和设置都一样）', 'DNS 泄露测试网站'
for _k in DNS_URL: UNITS['q:' + _k] = ('quick', (HD3,), f'{_k.split()[0]} 的 DNS（网络检查）', 30, False)          # 后台查的 3 个 DNS 网站，一个一组
for _k, _, _ in WRTC_SITES: UNITS['w:' + _k] = ('browser', (H6,), f'{_k} 的 WebRTC（Chrome 实测）', 30, False)   # Chrome 副本里查的 6 个网站，一个一组
for _k, _, _ in DNS_SITES: UNITS['d:' + _k] = ('browser', (H6,), f'{_k} 的 DNS（Chrome 实测）', 30, False)
HEAD_U = {}
for _u, _v in UNITS.items():
    if ':' not in _u:
        for _h in _v[1]: HEAD_U[(_v[0], _h)] = 'exit' if _h in (PRE_H, RUN_H, PRG_H, GEO_H) else _u
def unit_of(key, head, title):
    t = str(title)
    if key == 'quick' and head == HD3: return next(('q:' + k for k in DNS_URL if t.startswith(k)), '')
    if key == 'browser' and head == H6:
        for k, _, _ in WRTC_SITES:
            if t.startswith(k): return ('w:' if 'WebRTC' in t else 'd:') + k
    return HEAD_U.get((key, head), '')
def missed(a): return any(w in str(a) for w in ('没查到', '没测成', '没打开'))   # 12-16：首页、详情、按钮数的是同一批（界面里的 MISS 也是这三个词）
def deep_unit(a): return next(('p:' + c for c in codes(a) if c in DEEP_U), '')
def unit_run(o, u, api):
    """重查一组，结果写进 o。仍然不碰 Claude：要探路的照样先过规则模拟和探路"""
    if u.startswith('p:'): deep_one(o, DEEP_U[u[2:]]); return
    if u.startswith('q:'): k = u[2:]; dns_sites(o, dns_sites_start(k), k, 95); return   # 后台取网页最多 90 秒，等它做完
    prof = CUR_PROF[0]
    if u[:2] in ('w:', 'd:'):
        kind, k = u[0], u[2:]; res = {}
        _, url, btn = next(x for x in (WRTC_SITES if kind == 'w' else DNS_SITES) if x[0] == k)
        site_run(copy_profile(prof or 'Default'), prof or 'Default', [((kind, k), url, btn)], res)
        o.head(H6); o.h7 = (kind, k, site_w(o, k, url, res, okset_now()) if kind == 'w' else site_d(o, k, url, res)); return
    if u == 'bare':
        h = {}
        try: h['r'] = bare_webrtc(bare_url())
        except Exception as e: h['e'] = e
        h8_report(o, h, okset_now()); return
    if u == 'probe':
        PROBE_ONLY[0] = True
        try: browser_multi(o, [prof], [next((n for d, n in api.profs if d == prof), '默认')], api.ls, api.tick, [])
        finally: PROBE_ONLY[0] = False
        return
    if u == 'net': net_precheck(o); return
    if u == 'guard': j = bg(lock_history); guard_now(o); lock_late(o, j); return
    simple = {'auto': autostart_check, 'cset': chrome_daily, 'other': other_browsers, 'loc': location_check}
    if u in simple: simple[u](o); return
    if u == 'out': net_part(o, False); return
    if u == 'app': claude_code(o, True); claude_desktop(o, True); desk_lang(o); return
    cfg, home = get('/configs'), home_load()
    if u == 'a':
        if not a_checks(o, cfg, bg(other_proxies, cfg)): o.stopped = 'A 段先决条件有红色'
        return
    if u == 'v6': v6_part(o, cfg, fut(curl_direct, 'https://api64.ipify.org'), bg(v6_check)); return
    if u == 'dns': dns_part(o, cfg); return
    if u == 'route': EXIT = rules_part(o, cfg, home)
    else:
        rs = get('/rules')['rules']; EXIT = rs[-2]['proxy'] if len(rs) >= 2 and rs[-2]['type'] == 'Match' else None
    pip = claude_last(o, EXIT, home); o.pip = pip
    if not o.stopped: g_checks(o, pip, home)
def segs(lines):
    out = [['', []]]
    for x in lines:
        if x[0] == 'head': out.append([x[1], [x]])
        else: out[-1][1].append(x)
    return out
def unit_merge(lines, new, u):
    """用 new 换掉 lines 里这一组的旧结果，其他组一个字不动"""
    key, heads = UNITS[u][0], UNITS[u][1]
    if key == 'deep': return new + [x for x in lines if x[0] == 'rep']   # 已经按整份重新判断过了
    if ':' in u:   # 一个网站一行：只换这一行
        one = [x for x in new if x[0] != 'head']; out, head, put = [], '', False
        for x in lines:
            if x[0] == 'head': head = x[1]
            elif x[0] != 'rep' and unit_of(key, head, x[1]) == u:
                if not put: out += one; put = True
                continue
            out.append(x)
        return out if put else None
    bag, order = {}, []
    for h, ls in segs(new):
        if not ls: continue
        if h not in bag: bag[h] = []; order.append(h); bag[h] += ls
        else: bag[h] += ls[1:]
    out, at, used = [], None, set()
    for h, ls in segs(lines):
        if h in heads or (h and h in bag):
            keep = [x for x in ls if x[0] == 'rep']
            if h in bag and h not in used: out += bag[h]; used.add(h)
            out += keep
            at = len(out)
        else: out += ls
    rest = [x for h in order if h not in used for x in bag[h]]
    if at is None: return None
    return out[:at] + rest + out[at:]

RF_T = '（重查没测成，这是旧结果）'
def rf_show(t): t = str(t); return '重查没做成，先不算通过。上次的结果：' + t.replace(RF_T, '') if RF_T in t else t   # 先说没做成，再说旧结果；界面里的 rfT 一样
def rf_lines(key, r):
    # 12-16 备用电脑测出来的：重查没做成（没点「是」、出错）时旧结果还是绿的，会被当成这次通过 → 这一组的绿色改成黄色，写明是几点的旧结果
    rf = r.get('rf') or {}
    if not rf: return r['lines']
    out, head = [], ''
    for x in r['lines']:
        if x[0] == 'head': head = x[1]
        elif x[0] in ('ok', 'bad', 'note'):
            u = deep_unit(x[1]) if key == 'deep' else unit_of(key, head, x[1])
            f = rf.get(u) or next((v for k, v in rf.items() if ':' not in k and head in UNITS[k][1]), None)
            if f: x = ('note' if x[0] == 'ok' else x[0], titled(str(disp(x[0], x[1])) + RF_T, codes(x[1])), f"{f['at']} 重查没做成：{f['why']}。现在显示的是 {f['old']} 的结果，点「重查」再来一次" + (f'。旧结果：{x[2]}' if x[2] else ''))
        out.append(x)
    return out
def cut(t, n): t = str(t); return t if len(t) <= n else t[:n] + '……'
REP_KEEP = ('没查到的原因', '重查 ', '管理员确认', '探路网页', '各网站用时', 'IPPure 怎么查的', '断网开关断过的记录', '临时资料目录')   # 整段都通过时，报告里也要留着的细节
def uac_rep(r):
    while UAC_LOG: r['lines'].append(('rep', '管理员确认', UAC_LOG.pop(0)))
def re_secs(u, secs=None):
    # 每一组单独重查平时要几秒（本机记录）
    d = _rj(STEP_F, {}); d = d if isinstance(d, dict) else {}; k = d.get('re'); k = k if isinstance(k, dict) else {}
    if secs is None: return float(k.get(u) or UNITS[u][3])
    k[u] = round((k.get(u) or secs) * 0.5 + secs * 0.5, 1); d['re'] = k; _wj(STEP_F, d)
# 本地复核入口只从已知项目和固定网址生成，不扫描日志、原始网页或用户输入中的链接。
REVIEW_SITES = {**{'q:'+k:u for k,u in DNS_URL.items()},
                **{'d:'+k:u for k,u,_ in DNS_SITES}, **{'w:'+k:u for k,u,_ in WRTC_SITES}}
REVIEW_LINKS = {
    'NET-PROXY-PARTIAL':trace_url('www.cloudflare.com'), 'NET-PROXY-UNKNOWN':trace_url('www.cloudflare.com'),
    'NET-PROXY':trace_url('www.cloudflare.com'), 'LEAK-IPV6-LOCAL':'https://api64.ipify.org',
    'EXIT-OVERSEAS':'https://ipinfo.io/json', 'EXIT-UNKNOWN':'https://ipinfo.io/json',
    'BROWSER-EXIT':'https://ipinfo.io/json', 'EXIT-HOME-IP':'https://ipinfo.io/json',
    'PC-TIMEZONE':'https://ip-api.com/', 'PC-TIMEZONE-UNKNOWN':'https://ip-api.com/',
    'PC-REGION':'https://ip-api.com/', 'PC-REGION-UNKNOWN':'https://ip-api.com/',
    'SITE-GOOGLE':'https://www.google.com/', 'BROWSER-GOOGLE-OPEN':'https://www.google.com/',
    'BROWSER-PROBE-DNS':REVIEW_SITES['d:net.coffee'], 'BROWSER-PROBE-DNS-UNKNOWN':REVIEW_SITES['d:net.coffee'],
    'BROWSER-WEBRTC':REVIEW_SITES['w:BrowserLeaks'], 'BROWSER-BARE-WEBRTC':REVIEW_SITES['w:BrowserLeaks'],
    'BROWSER-BARE-WEBRTC-UNKNOWN':REVIEW_SITES['w:BrowserLeaks'],
    'CHROME-WEBRTC':f'https://chromewebstore.google.com/detail/{WRTC_ID}',
}
REVIEW_URLS = frozenset(REVIEW_SITES.values()) | set(REVIEW_LINKS.values()) | {trace_url(h) for h in PROBE_HOSTS} | {'https://myip.ipip.net'}
REVIEW_GUIDES = {
    'CLASH-TUN':'在 Clash Verge 设置中查看虚拟网卡（TUN）开关。',
    'CLASH-AUTO-ROUTE':'在 Clash Verge 的 TUN 设置中核对自动路由（auto-route）。',
    'CLASH-STRICT-ROUTE':'在 Clash Verge 的 TUN 设置中核对严格路由（strict-route）。',
    'CLASH-SERVICE':'在 Clash Verge 设置中查看服务模式的运行状态。',
    'CLASH-SYSPROXY':'在 Windows 设置 → 网络和 Internet → 代理中查看当前系统代理。',
    'CLASH-MODE':'在 Clash Verge 代理页核对当前模式。',
    'CLASH-AUTOSTART':'同时核对 Clash Verge 的开机自启和 Windows 任务管理器中的启动项。',
    'NET-OTHER-PROXY':'在任务管理器的详细信息页核对正在运行的代理进程。',
    'NET-SYSPROXY-TAKEN':'在 Windows 设置 → 网络和 Internet → 代理中对照地址、端口和脚本设置。',
    'FW-TURNED-OFF':'此项查看是否有手动关闭标记。请结合当前防火墙出站策略和放行规则判断。',
    'FW-FAST-REPAIR':'打开任务计划程序，核对守护任务的触发器。此条检查触发设置，不执行断网演练。',
    'DESK-ROUTE':'这是按当前 TUN 状态推断的结果。已有连接可在 Clash 连接页按进程筛选。',
    'LOCAL-DIRECT':'可在 Clash 连接页按 DIRECT 筛选，核对目标和命中规则。连接列表会随时间变化。',
    'CLAUDE-UDP':'只检查代测站点的 UDP 连接。可在 Clash 连接页按 UDP 和代测域名筛选。',
    'BROWSER-PC-WEBRTC':'可对照本次三家 WebRTC 网站的记录、无插件实测及 UDP 规则。单个网页只反映打开它的浏览器。',
    'CHROME-CHANGED':'本项只比较所选用户的设置快照。要复核实际出口，请看第六段的探路和网站测试。',
    'EXIT-HOME-IP':'对照上方的探路结果和首页记下的住宅 IP。IPinfo 显示默认浏览器此刻的出口。',
    'NET-OTHER-TUN':'按 Win+R 输入 ncpa.cpl 查看网络连接和正在使用的虚拟网卡。',
    'NET-TAILSCALE-DNS':'在 PowerShell 运行 Get-DnsClientServerAddress 查看各网卡的 DNS 地址。',
    'NET-IPV6-DIRECT':'本次使用仅限 IPv6 的请求测试连通性。普通浏览器可能改走 IPv4 或代理，请用本项的重查复核。',
    'LEAK-IPV6-LOCAL':'ipify 显示当前浏览器使用的地址。即使显示 IPv4，也不能单独证明 IPv6 已关闭。',
    'DNS-CONFIG':'在 Clash 运行配置的 dns 部分核对 enhanced-mode、ipv6 和 nameserver。解析器地址用于 DNS 请求，不是检测网页。',
    'NODE-HOME':'在 Clash Verge 代理页展开出口组，核对当前选中的节点和已保存的住宅节点。',
    'NODE-GLOBAL-GROUP':'查看 Clash 的 GLOBAL 组当前选项，不用切换模式。',
    'NODE-REMEMBER':'在运行配置里查看 profile.store-selected 和节点组顺序。不要切换节点。',
    'FW-ALLOW-RULES':'在 Windows 高级安全防火墙 → 出站规则中查找 CG- 开头的规则并查看启用状态。',
    'FW-DEFAULT-BLOCK':'打开高级安全防火墙属性，核对域、专用、公用三个配置的出站策略。',
    'FW-STRAY-ALLOW':'在 Windows 高级安全防火墙的出站规则里查看已启用的允许规则，留意系统程序和已保留的例外。',
    'FW-GUARD':'结合上方出站策略、规则和开关状态核对当前保护。历史提醒另列。',
    'FW-REPAIR-TASK':'在任务计划程序的任务计划程序库里核对守护任务和上次运行结果。',
    'FW-LOCK-HISTORY':'只复核日志覆盖的时段。历史提醒与当前开关状态分别判断。',
    'PC-TIMEZONE':'在 Windows 设置 → 时间和语言 → 日期和时间核对时区与 UTC 偏移，网页查询使用浏览器当前出口。',
    'PC-REGION':'在 Windows 设置 → 时间和语言 → 区域核对地区，网页查询使用浏览器当前出口。',
    'PC-LOCATION':'在 Windows 隐私设置的位置页面核对定位服务和应用权限。',
    'CHROME-LOCATION':'打开 Chrome 设置 → 隐私和安全 → 网站设置 → 位置信息，查看默认权限和例外。',
    'CHROME-SECURE-DNS':'打开 Chrome 设置 → 隐私和安全 → 安全，核对安全 DNS 状态。',
    'CHROME-LANG':'在所选 Chrome 用户的设置 → 语言中核对首选语言和顺序。',
    'BROWSER-LANG':'这是实测网页读到的语言列表，可与 Chrome 设置中的语言顺序对照。',
    'CHROME-PROXY-PLUGIN':'打开 Chrome → 扩展程序 → 管理扩展程序，核对扩展的启用状态和代理权限。',
    'CHROME-WEBRTC':'在 Chrome 的扩展程序中查看 WebRTC Network Limiter 的选项。商店页只用于核对扩展身份。',
    'BROWSER-BARE-WEBRTC':'本项单独使用无插件环境。浏览器中打开 BrowserLeaks 可能受现有扩展影响。',
    'BROWSER-BARE-WEBRTC-UNKNOWN':'本次没有取得无插件环境实测结果。普通浏览器网页只能作对照。',
    'PC-ROOT-CERT':'可在 Windows 证书管理器的受信任根证书颁发机构中按名称核对证书。',
    'PC-DRIVER':'可在设备管理器里查看对应驱动程序的提供商和数字签名。',
    'PC-WINLOGON-DLL':'在 Windows 文件属性里核对相关登录组件的来源和数字签名。',
}
def review_item(kind, a, b, u='', at=''):
    item = [kind, mask(str(disp(kind, a))), mask(str(b)), u, at]
    info = dict(getattr(b, 'review', {}))
    tags = codes(a)
    link = info.get('url') or REVIEW_SITES.get(u) or next((REVIEW_LINKS[k] for k in tags if k in REVIEW_LINKS), '')
    if a == '国内网站看到的是本地 IP（正常）': link = 'https://myip.ipip.net'
    if link in REVIEW_URLS: info['url'] = link
    else: info.pop('url', None)
    if not info.get('hint'):
        guide = next((REVIEW_GUIDES[k] for k in tags if k in REVIEW_GUIDES), '')
        if guide: info['hint'] = guide
    if info: item.append(info)
    return item

def section_line(key, kind, a, b, seen):
    if key in ('deep','guard','local','ipme','setip') and kind in ('ok','bad','note','info'):
        unit = deep_unit(a) if key == 'deep' else ''
        row = review_item(kind, a, b, unit, seen.get(unit, ''))
        if unit or len(row) > 5: return row
    return [kind, mask(str(disp(kind, a))), mask(str(b))]

def chrome_measurement(q, b):
    """只看本轮实测。done 表示任务结束，被拦住或没有收到结果时也可能为真。"""
    if not b or (b.get('ts', 0) < q.get('ts', 0)):
        return '未执行'
    if b.get('fails') or any(k == 'bad' for k, _, _ in b.get('lines', ())):
        return '有问题'
    if b.get('skipped') or any('BROWSER-SKIPPED' in codes(a) or 'BROWSER-NOT-DONE' in codes(a)
                               for _, a, _ in b.get('lines', ())):
        return '未执行'
    if not b.get('done'): return '进行中'
    if any(b.get(k) for k in ('stopped','blocked','cancelled','missing','rf')):
        return '未完成'
    passed = {str(a) for k, a, _ in b.get('lines', ()) if k == 'ok'}
    # Clash 看实测连接，v2rayN 看浏览器回执。旧快照和 Edge 结果均不能代替 Chrome。
    if not any(t.startswith('Chrome 探路通过：') for t in passed): return '未完成'
    if not passed.intersection(('打开 Google 时 0 条直连', 'Chrome 打得开 Google')): return '未完成'
    return '通过'

def network_leak_status(q, include_route=True):
    # 先保留已发现的风险，再核对本轮的必要证据。超时项的标题和通过时不同，不能只统计出现过的绿标题。
    required = {'LEAK-IPV6-LOCAL','NET-IPV6-DIRECT','NET-IPV6','LEAK-UDP'}
    if not any('V2RAYN-TUN' in codes(a) for _, a, _ in q['lines']):
        required.update(('CLASH-IPV6','LEAK-DNS-FAKEIP','DNS-CONFIG'))
        if include_route: required.add('CLAUDE-UDP')
    relevant = required | {'SITE-DNS','LEAK-LIVE-DIRECT'}
    if any(k == 'bad' and relevant.intersection(codes(a)) for k, a, _ in q['lines']): return False
    passed = {code for k, a, _ in q['lines'] if k == 'ok' for code in codes(a)}
    sites = {str(a) for k, a, _ in q['lines'] if k == 'ok' and 'SITE-DNS' in codes(a)}
    stale = any(u in ('v6','dns') or u.startswith('q:') or (include_route and u in ('exit','route'))
                for u in q.get('rf') or {})
    if (not q.get('done') or (include_route and q.get('stopped')) or q.get('blocked') or q.get('skipped') or stale
            or not required.issubset(passed)
            or not all(k+'：DNS 服务器没有在国内' in sites for k in DNS_URL)):
        return None
    return True

def leak_chip(q, b, measured):
    status = network_leak_status(q)
    relevant = {'SITE-DNS','SITE-WEBRTC','BROWSER-PROBE-DNS','BROWSER-WEBRTC',
                'BROWSER-BARE-WEBRTC','BROWSER-DIRECT','BROWSER-OVERSEAS-DIRECT'}
    if status is False or (measured == '有问题' and any(k == 'bad' and relevant.intersection(codes(a))
                                                   for k, a, _ in b.get('lines', ()))):
        return False, '防漏检查有异常'
    if status is None or measured != '通过':
        return None, '防漏检查未完成'
    return True, '没有漏到国内'

class Api:
    def __init__(self):
        self.res, self.busy, self.status, self.ver = {}, None, '', 0
        self.busy2, self.status2 = None, ''   # 查 IP 单独一条线
        self.profs, self.last, self.ls = chrome_profiles()
        self.profs = [(d, 'Chrome · ' + n) for d, n in self.profs] + (edge_profiles() if EDGE else [])
        try:   # 顾客在首页选过的 Chrome 用户优先（存在 prof.txt），没选过就用 Chrome 上次打开的
            p = open(os.path.join(os.path.dirname(HOME_F), 'prof.txt'), encoding='utf-8').read().strip()
            if p and any(d == p for d, _ in self.profs): self.last = p
        except Exception: pass
        self.lock = threading.RLock()
        self.jobs = {}

    def new_job(self, key):
        job = CheckJob(key)
        self.jobs[job.id] = job
        self.ver += 1
        return job

    def stop(self, ident):
        # 旧页面发来的点击不能停止随后启动的新检查。
        with self.lock:
            job = self.jobs.get(str(ident))
            if not job: return False
            with job.lock:
                if job.committed: return False
                job.stop.set()
            self.ver += 1
            return True

    def finish_job(self, job):
        if job: self.jobs.pop(job.id, None)
        self.ver += 1

    def cancelled(self, r):
        r.update(cancelled=True, done=True, stopped='用户已停止', skipped=False,
                 fails=[a for kind, a, _ in r['lines'] if kind == 'bad'])
        if r.get('start_mono') is not None: r['secs']=elapsed_since(r['start_mono'])
        elif r.get('ts'): r['secs']=max(0,round(time.time()-r['ts'],3))

    def set_prof(self, p):
        if not any(d == p for d, _ in self.profs) or str(p).startswith('edge:'): return False
        self.last = p
        try: open(os.path.join(os.path.dirname(HOME_F), 'prof.txt'), 'w', encoding='utf-8').write(p)
        except Exception: pass
        self.ver += 1; return True
    def info(self):
        return {'version': VERSION, 'holdWindow': not EDGE, 'chrome': bool(CHROME), 'edge': False, 'browsers': ['chrome'], 'last': self.last, 'home': home_load(),
                'profiles': [{'dir': d, 'name': n} for d, n in self.profs],
                'units': {u: [v[2], round(re_secs(u)), v[4]] for u, v in UNITS.items()},
                'consent': TELE.s.get('consent'), 'cid': TELE.s.get('cid', '')}
    def set_browsers(self, lst):
        v = [x for x in (lst or []) if x in ('chrome', 'edge', 'other')]
        if not v: return False
        TELE.s['browsers'] = v; _wj(SET_F, TELE.s); TELE.track('click', 'browsers_' + '_'.join(v))
        return True
    def settings(self, consent, cid=''):
        TELE.s['consent'] = bool(consent); TELE.s['cid'] = str(cid or '').strip()[:40]; _wj(SET_F, TELE.s)
        if consent: TELE.track('click', 'consent_yes'); TELE.track('open', 'app')
        return True
    def click(self, name):
        TELE.track('click', str(name)[:60]); return True
    def feedback(self, text):
        text = str(text or '').strip()[:5000]
        if not text: return {'ok': False, 'msg': '还没写内容'}
        try: TELE.post('/feedback', {'body': mask(text)}); return {'ok': True}
        except Exception as e: return {'ok': False, 'msg': '网络不通，没发出去。等网好了再试，或者直接微信告诉帮你配置的人。'}
    def view_json(self, only=None):
        # 界面画图用的那份状态（格式和处理台约好的，v=1）；出错或太大就返回空，绝不影响发报告
        try:
            st = self.poll(-1); secs = []
            for s in st['sections']:
                r = self.res.get(s['key']) or {}
                if only and s['key'] not in only: continue
                L = []
                for kind, a, b in (rf_lines(s['key'], r) if r.get('lines') else []):
                    if kind in ('rep', 'mxlive', 'prov'): continue
                    if kind in ('card', 'route', 'routex', 'ipplan'):   # 这几种的内容是一段 JSON：拆开打码再装回去
                        L.append([kind, json.dumps(mask_all(json.loads(a)), ensure_ascii=False), '']); continue
                    L.append([kind, mask(str(disp(kind, a))), mask(str(b))] + ([codes(a)] if kind in ('ok', 'bad', 'note') and codes(a) else []))
                secs.append(dict(s, blocked=s['blocked'] or '', stopped=r.get('stopped') or '', at=r.get('at') or '', lines=L))
                if s['key']=='quick' and r.get('costs'): secs[-1]['costs']=r['costs']
            h = st['home']
            nm = next((n for d, n in self.profs if d == self.last), next((n for d, n in self.profs if not str(d).startswith('edge:')), '')) if not only else ''
            # 首页上显示的 Chrome 用户名和「发送使用情况」开关；只要名字，不带文件夹，名字里有邮箱就去掉
            info = None if only else {'chrome_user': re.sub(r'\S+@\S+', '（邮箱）', re.sub(r'^Chrome · ', '', nm)), 'consent': TELE.s.get('consent') is True}
            v = {'v': 1, 'ver': VERSION, 'made': now_iso(), 'can_local': self.can_local(), 'info': info, 'home': {k: h.get(k, '') for k in ('ip', 'date', 'node', 'loc')} if h and not only else None,
                 'summary': None if only else st['summary'], 'chips': [] if only else st['chips'], 'daily': [] if only else [dict(row, items=[item[:5] for item in row['items']]) for row in st['daily']], 'sections': secs}
            j = json.dumps(dict(mask_all({k: x for k, x in v.items() if k != 'sections'}), sections=secs), ensure_ascii=False)
            return j if len(j.encode('utf-8')) <= VIEW_MAX else ''
        except Exception: return ''
    def post_report(self, item, timeout=40):
        # 带着界面数据发；没发成就去掉它再发一次，报告一定先保住
        try: return TELE.post('/report', item, timeout)
        except Exception:
            if not item.get('view'): raise
            return TELE.post('/report', {k: x for k, x in item.items() if k != 'view'}, timeout)
    def send_report(self):
        if self.no_res(): return {'ok': False, 'msg': '还没有检查结果，先做一次检查。'}
        TELE.track('click', 'send_report')
        try: self.post_report(with_view({'summary': self.summary().get('text', ''), 'body': self.report_text()}, self.view_json())); return {'ok': True}
        except Exception: return {'ok': False, 'msg': '网络不通，没发出去。可以点「导出报告」存到桌面，再用微信发给帮你配置的人。'}
    def help_body(self):
        hip = (home_load() or {}).get('ip')   # 已经记下住宅 IP 就不算没做「设定住宅 IP」
        missing = [TITLE[k] for k in ORDER if k not in ('off', 'deep', 'local') and not (k == 'setip' and hip) and not self.res.get(k, {}).get('done')]   # 12-14 用户定：电脑安全检查不算没做
        missing = one_daily(missing)
        return self.report_text() + ('\n（还没做的：' + '、'.join(missing) + '）' if missing else '')
    def help_preview(self):
        # 发之前先给顾客看：摘要 + 可展开的完整内容（和真正发出去的一模一样）
        if self.no_res():
            # 12-14 用户：「一定要每次打开都体检吗？不能用上一次的吗」→ 这次还没查过，就发本机最近一次存下的报告
            hs = hist_reports('')
            if not hs: return {'ok': False, 'msg': '还没有检查结果。先点「开始体检」做一次每天检查（约 2 分钟）。'}
            when, txt = hs[0]; body = mask(txt)
            concl = next((l.strip() for l in txt.splitlines() if l.strip().startswith('结论')), '')
            return {'ok': True, 'brief': f'用的是上次的检查（{when}），这次打开后还没重新查\n' + (concl or ''), 'text': body, 'size': len(body), 'view': view_text(view_old(txt)), 'hist': len(hs) - 1,
                    'hist_range': (f"{hs[-1][0]} 到 {hs[1][0]}" if len(hs) > 1 else '')}
        body = self.help_body(); sm = self.summary()
        done = [TITLE[k] for k in ORDER + ['ban', 'ipme', 'ipq'] if (self.res.get(k) or {}).get('done')]   # 12-14：封号排查做过也列出来（报告里本来就有）
        done = one_daily(done)
        brief = '结论：' + sm.get('text', '') + '\n包含：' + ('、'.join(done) or '无')
        hs = hist_reports(self.report_text())
        return {'ok': True, 'brief': brief, 'text': body, 'size': len(body), 'view': view_text(self.view_json()), 'hist': len(hs),
                'hist_range': (f"{hs[-1][0]} 到 {hs[0][0]}" if hs else '')}
    def rep_info(self):
        return {'dir': rep_dir()}
    def rep_open(self):
        d = rep_dir()
        try: os.makedirs(d, exist_ok=True); os.startfile(d); return True
        except Exception: return False
    def rep_pick(self):
        # Windows 自带的「选择文件夹」窗口；选好就记住（存在 settings.json，换新版也在）
        psx = ("Add-Type -AssemblyName System.Windows.Forms; $f = New-Object System.Windows.Forms.FolderBrowserDialog; "
               "$f.Description = '选一个文件夹，以后的检查报告存在这里'; $f.SelectedPath = '" + rep_dir().replace("'", "''") + "'; "
               "if ($f.ShowDialog((New-Object System.Windows.Forms.Form -Property @{TopMost=$true})) -eq 'OK') { [Console]::OutputEncoding=[Text.Encoding]::UTF8; $f.SelectedPath }")
        try: out = run(['powershell.exe', '-NoProfile', '-STA', '-Command', psx], 600)
        except Exception: out = ''
        d = (out or '').strip().splitlines()[-1].strip() if (out or '').strip() else ''
        if not d or not os.path.isabs(d): return {'ok': False, 'dir': rep_dir()}
        try: os.makedirs(d, exist_ok=True); open(os.path.join(d, '.psc_test'), 'w').close(); os.remove(os.path.join(d, '.psc_test'))
        except Exception: return {'ok': False, 'dir': rep_dir(), 'msg': '这个文件夹写不进去，换一个'}
        TELE.s['rep_dir'] = d; _wj(SET_F, TELE.s); TELE.track('click', 'rep_pick')
        return {'ok': True, 'dir': d}
    def help_me(self, mode='one'):
        # 「请人帮我看」：顾客在预览里点了「发送」才发；帮忙的人按编号在后台查
        # 12-14 用户定：默认只发这一次；顾客选「全部发」时，本机存的历史报告每份原样单独发一条（服务器每条上限 50 万字）
        TELE.track('click', 'help_me' + ('_all' if mode == 'all' else ''))
        old = None
        if self.no_res():   # 这次还没查过：发最近一次存下的报告（和预览一致）
            hs0 = hist_reports('')
            if not hs0: return {'ok': False, 'msg': '还没有检查结果。先点「开始体检」做一次每天检查（约 2 分钟）。'}
            old = hs0
        # 12-14 用户报：点了「这一次 + 全部历史报告」后没反应（几十份一份份发，全部发完才回话）→ 改成后台发，界面轮询 help_status 显示「第几份 / 共几份」
        if HSEND.get('run'): return {'ok': True, 'started': True, 'n': HSEND.get('n', 1)}
        if old:
            hs = old[1:] if mode == 'all' else []
            body, summ, vj = mask(old[0][1]), f'【请人帮我看】（上次的检查 {old[0][0]}）', view_old(old[0][1])
        else:
            hs = hist_reports(self.report_text()) if mode == 'all' else []
            body, summ, vj = self.help_body(), '【请人帮我看】' + self.summary().get('text', ''), self.view_json()
        items = [with_view({'summary': summ, 'body': body}, vj)] + [{'summary': f'【历史报告 {i + 1}/{len(hs)}】{when}', 'body': mask(txt)[:490000]} for i, (when, txt) in enumerate(hs)]
        # 12-14 用户定：打包发（一个请求带多份，每包不超过 2 MB）；打包失败就退回一份一份发
        sizes = [len(json.dumps(x, ensure_ascii=False).encode('utf-8')) + 1 for x in items]
        packs, cur, cs = [], [], 0
        for k, z in enumerate(sizes):
            if cur and cs + z > 2_000_000: packs.append(cur); cur, cs = [], 0
            cur.append(k); cs += z
        if cur: packs.append(cur)
        total = sum(len(TELE.body({'items': [items[k] for k in pk]})) for pk in packs)
        ends = []; acc = 0
        for z in sizes: acc += z; ends.append(acc)
        HSEND.clear(); HSEND.update(run=True, i=0, n=len(items), res=None, total=total, sent=0)
        base = [0, 0]   # [这一包之前已发完的字节, 之前已发完的份数对应的 ends 偏移]
        def addb(k):
            HSEND['sent'] = HSEND.get('sent', 0) + k
            HSEND['i'] = min(len(items) - 1, sum(1 for e in ends if e <= HSEND['sent'] + base[1] - base[0]))   # 按已发字节算到第几份
        def work():
            TELE.prog = addb; sent = fail = 0; ok0 = False
            try:
                for pk in packs:
                    b0 = HSEND.get('sent', 0); base[0] = b0; base[1] = ends[pk[0] - 1] if pk[0] else 0
                    try:
                        TELE.post('/reports', {'items': [items[k] for k in pk]}, 120)
                        if 0 in pk: ok0 = True
                        sent += sum(1 for k in pk if k); HSEND['sent'] = b0 + len(TELE.body({'items': [items[k] for k in pk]}))
                    except Exception:
                        for k in pk:   # 退回一份一份发
                            try: self.post_report(items[k]); ok0 = ok0 or k == 0; sent += 1 if k else 0
                            except Exception:
                                if k == 0:
                                    HSEND['res'] = {'ok': False, 'msg': '网络不通，没发出去。可以点「导出报告」存到桌面，再用微信发给我们。'}; return
                                fail += 1
                    HSEND['i'] = pk[-1] + 1
                HSEND['sent'] = max(HSEND.get('sent', 0), total)
                HSEND['res'] = {'ok': True, 'cid': TELE.s.get('cid', ''), 'hist_sent': sent, 'hist_fail': fail}
            except Exception as e: HSEND['res'] = {'ok': False, 'msg': f'发送出错：{e}'}
            finally: TELE.prog = None; HSEND['run'] = False
        threading.Thread(target=work, daemon=True).start()
        return {'ok': True, 'started': True, 'n': 1 + len(hs)}
    def no_res(self):
        return not any(self.res.get(k, {}).get('done') for k in TIMED_KEYS) and not IP_LAST
    def help_status(self):
        return {'run': bool(HSEND.get('run')), 'i': HSEND.get('i', 0), 'n': HSEND.get('n', 1), 'res': HSEND.get('res'), 'sent': HSEND.get('sent', 0), 'total': HSEND.get('total', 0)}
    def ip_text(self):
        if not ip_check: return ''
        out = []
        for k in ('ipme', 'ipq'):
            if (self.res.get(k) or {}).get('cancelled'): out.append('\n' + TITLE[k] + '已停止，未查完。\n')
            L = (self.res.get(k) or {}).get('lines') or []   # 12-15：这一段是查 IP 模块自己的文字，编号另写在标题下面
            cl = ''
            for kd, nm in (('bad', '不合格'), ('note', '提醒'), ('ok', '通过')):
                c = list(dict.fromkeys(x for kind, a, b in L if kind == kd for x in codes(a)))
                if c: cl += f"  （{nm}的编号：{'、'.join(c)}）\n"
            for r in IP_LAST.get(k) or []:
                try: out.append('\n\n【查IP】' + TITLE[k] + '\n' + cl + mask(ip_check.to_text(r))); cl = ''
                except Exception: pass
            t = [f'  （细节）{a}：{b}' for kind, a, b in L if kind == 'rep' and str(a).startswith(REP_KEEP)]
            if t and out: out.append('\n' + mask('\n'.join(t)))
        return ''.join(out)
    def ip_parse(self, text):
        ips, badw = parse_ips(str(text or '')[:400])
        return {'ips': ips, 'bad': badw[:10]}
    def open_update(self):
        os.startfile(UPDATE_URL); return True
    def open_url(self, url):
        if not isinstance(url, str): return False
        ok = url in REVIEW_URLS or url in LIVE_URLS or any(url in ip_urls(r) for rs in IP_LAST.values() for r in rs)   # 12-13：查的过程中拿到的原网页也能点开
        if not ok or not url.startswith(('https://', 'http://')): return False
        try: os.startfile(human_url(url))
        except OSError: return False
        return True
    def ban_extra(self):
        # 从最近一次快速体检里带几条旁证给封号排查
        q = self.res.get('quick')
        if not q: return ['（这次打开还没做快速体检，没有当前配置的旁证）']
        want = ('运行模式是「规则」', 'GLOBAL 没有选直连', '现在正在直连', '最后两条是「其余走出口」和「兜底拒绝」', '防火墙默认拦截出站（断网开关在工作）', '断网开关整体在工作',
                '没有别的代理/VPN 软件在运行', '没有别的虚拟网卡在用', '出口 IP 在海外')
        return [f'现在：[{TAGW[k]}] {disp(k, a)}' + (f'：{b}' if b else '') for k, a, b in q['lines'] if k in ('ok', 'bad', 'note') and str(a).startswith(want)]
    def ban_report(self):
        r = BAN_LAST[0]
        ban=self.res.get('ban') or {}
        if not r or not ban.get('done') or ban.get('cancelled'): return {'ok': False, 'text': ''}
        kind = getattr(ban_check, 'KIND', {})
        cnt = '；'.join(f'{k} 类{kind.get(k, "")} {n} 条' for k, n in (r.get('counts') or {}).items() if n)
        brief = (r.get('head') or '') + ('\n\n找到的记录：' + cnt if cnt else '')
        timing=self.duration_summary(('ban',))
        body=mask(r['report']+('\n\n'+timing if timing else ''))
        if ban.get('secs') is not None: brief+='\n本次用时 '+duration_text(ban['secs'])
        return {'ok': True, 'brief': mask(brief), 'text': body, 'size': len(body)}
    def ban_send(self):
        r = BAN_LAST[0]
        preview=self.ban_report()
        if not preview.get('ok'): return {'ok': False, 'msg': '还没做封号排查。'}
        TELE.track('click', 'ban_send')
        try:
            self.post_report(with_view({'summary': '【封号排查】' + r.get('head', ''), 'body': preview['text']}, self.view_json(('ban',))))
            return {'ok': True, 'cid': TELE.s.get('cid', '')}
        except Exception: return {'ok': False, 'msg': '网络不通，没发出去。等网好了再点一次。'}
    def run_daily(self, prof):
        # 每天检查（v4.6）：网络 A–G → Chrome H（探路网页、6 个网站、无插件裸测、实测 90 秒）。出口 IP 只和记下的住宅 IP 比对，不再查质量
        def wait(attr):
            while getattr(self, attr) and not job.phase_done.wait(1):
                with self.lock: self.ver += 1   # 12-14：长步骤没有新结果时也每秒刷新一次，进度条和剩余时间不会卡住
        try:
            job = current_job()
            CUR_PROF[0] = prof or self.last
            for k in ('local', 'browser'): self.res.pop(k, None)
            steps = [('网络检查（①–⑤）', est_secs('quick', 55))] + ([('Chrome 检查（⑥）', est_secs('browser', 90))] if CHROME else [])
            T0 = time.time(); self.pmax = 0
            def step(i):   # 12-15：前面几步按实际用掉的时间算，不按预计，进度条换步时不会往回跳
                used = time.time() - T0 if i else 0
                self.dstep = (i, len(steps), steps[i][0], time.time(), steps[i][1], used, used + sum(x for _, x in steps[i:]))
            step(0)
            if self.start('quick'): wait('busy')
            q = self.res.get('quick') or {}
            if CHROME and not job.stop.is_set():
                step(1)
                if q.get('stopped'):
                    with self.lock:
                        self.res['browser'] = {'lines': [('note', titled('浏览器检查没做', 'BROWSER-SKIPPED'), '网络检查停下了：' + q['stopped'])], 'fails': [], 'time': time.strftime('%H:%M:%S'), 'at': now_iso(), 'done': True, 'blocked': '网络检查停下了', 'skipped': False}
                elif self.start('browser', [CUR_PROF[0]]): wait('busy')
        finally:
            with self.lock:
                if job.stop.is_set():
                    r = self.res.get('browser') or self.res.get('quick')
                    if r: self.cancelled(r)
                    self.status = '已停止体检，未查完的项目不计为通过。'
                q=self.res.get('quick')
                if q:
                    b=self.res.get('browser') or {}
                    q.update(daily_secs=elapsed_since(job.started_mono),daily_browser=b.get('secs'),
                             daily_state=duration_state(q) or duration_state(b))
                    costs = daily_timeline(job, q['daily_secs'])
                    q['costs'] = report_costs(costs)
                    timing_save('daily',dict(secs=q['daily_secs'],costs=costs,cancelled=job.stop.is_set(),
                                stopped=q['daily_state'],fails=q.get('fails') or b.get('fails')))
                self.dbusy = False; self.dstep = None
                self.finish_job(job)
            report_autosave(self, 'daily')
    def dstatus(self):
        d = getattr(self, 'dstep', None)
        if not d or not getattr(self, 'dbusy', False): return ''
        i, n, name, t0, own, before, total = d
        return f'第 {i + 1}/{n} 步：{name}'
    def daily_activity(self):
        job = next((j for j in self.jobs.values() if j.key == 'daily'), None)
        if not job: return None, [], set()
        with job.lock:
            return job, [x[0] for x in job.daily_active.values()], {x[0] for x in job.daily_costs}

    def daily_detail(self):
        """进度说明只取本轮的固定项目名，显示真实运行时间，不重置超时预算。"""
        job, active, done = self.daily_activity()
        if not job: return ''
        elapsed = max(0, int(time.monotonic() - job.started_mono))
        def describe():
            if job.stop.is_set(): return '正在停止并清理临时任务'
            if '清理测试 Chrome' in active: return '正在清理测试 Chrome'
            if '等分段测速结果' in active or '分段测速' in active: return '正在做分段测速'
            sites = [x for x in active if x.startswith(('WebRTC ', 'DNS ', '无插件 WebRTC','系统 DNS · ')) and x != 'DNS 和 UDP']
            if sites:
                first = sites[0].replace('系统 DNS · ', 'DNS ')
                return '正在查 '+first+(f' 等 {len(sites)} 项' if len(sites)>1 else '')
            closing = [x for x in active if x.startswith('清理网页副本')]
            if closing: return closing[0]
            if '等网站及裸测结果' in active: return '正在汇总网站和无插件检测结果'
            if 'Google 连接观察' in active: return '正在观察 Google 的实际连接'
            if 'Chrome 探路' in active: return '正在核对 Chrome 出口与路线'
            if '代理和虚拟网卡' in active and '网卡和 IPv6 绑定' in done: return '正在核对代理和虚拟网卡'
            if active: return '正在查 '+active[0]
            if '清理测试 Chrome' in done: return '正在整理本轮结果'
            return '正在准备下一项'
        return f'已用 {elapsed//60}:{elapsed%60:02d} · {describe()}'

    def dpct(self):
        # 时间用于估计阶段内进度。浏览器后半段为实际检测、汇总、清理分别留出进度。
        d = getattr(self, 'dstep', None)
        if not d or not getattr(self, 'dbusy', False): return None
        i, n, _, t0, own, before, total = d
        elapsed = max(0, time.time()-t0)
        def estimate(seconds, budget):
            # 长步骤依然显示实时用时和正在等的项目，不用定时假跳到完成。
            ratio = seconds/max(1,budget)
            return ratio if ratio <= .8 else 1 - .2/(1+5*(ratio-.8))
        fraction = estimate(elapsed,own)
        if n == 1:
            value = 96*fraction
        elif i == 0:
            # 网络超时后，把超出预算的部分计入总时间，仍为 Chrome 留出空间。
            value = min(63, 100*elapsed/max(1, total-own+max(own,elapsed/.92)))
        else:
            job, active, done = self.daily_activity()
            base = min(64, 100*before/max(1,total))
            web_tests = {'DNS '+n for n,*_ in DNS_SITES} | {'WebRTC '+n for n,*_ in WRTC_SITES} | {'无插件 WebRTC'}
            web_done = len(done & web_tests)
            if '清理测试 Chrome' in active or '清理测试 Chrome' in done:
                value = 99 if '等网站及裸测结果' in done else 97
            elif '等网站及裸测结果' in active or '等网站及裸测结果' in done:
                value = 96 + (1 if '等待网页检测线程退出' in done else 0) + (1 if '等待无插件浏览器结果' in done else 0)
            elif 'Google 连接观察' in active or 'Google 连接观察' in done:
                value = base + (94-base)*(.37 + .34*fraction + .29*min(7,web_done)/7)
            else:
                value = base + (94-base)*.37*estimate(elapsed,own*.38)
        self.pmax = max(getattr(self,'pmax',0),1,min(99,int(value)))
        return self.pmax
    def deta(self):
        # 12-14 用户要：每天检查显示「预计还要多久」；按预计时间倒数，快到了就返回 0（界面写「快好了」），不写「还剩 1 秒」
        d = getattr(self, 'dstep', None)
        if not d or not getattr(self, 'dbusy', False): return None
        i, n, name, t0, own, before, total = d
        # 12-14：这一步超时了，剩余时间停在「后面几步 + 几秒」，不把后面步骤的时间也倒数掉（否则下一步开始时会跳回去）
        if time.time() - t0 > own + 5: return -1   # 12-15：比平时慢，剩余时间说不准，界面写「这一步比平时慢，还在查」，不再停在一个数字上
        rem = total - before - own + max(own - (time.time() - t0), 5)
        return int(rem) if rem >= 8 else 0
    def ip_fail(self):
        r = (IP_LAST.get('ipme') or [None])[0]
        v = (r or {}).get('verdict') if self.res.get('ipme', {}).get('done') else None
        return []   # v4.6：每天检查不再查出口 IP 质量（只比对记下的住宅 IP，在网络检查 G1 里）
    def can_local(self):
        # 这次体检没有任何红、没有中途停下、也没有「没查到」，才出现「Claude 实测（可选）」按钮
        q, b = self.res.get('quick') or {}, self.res.get('browser') or {}
        if getattr(self, 'dbusy', False) or self.busy or b.get('cancelled'): return False
        return bool(q.get('done') and b.get('done') and not q['fails'] and not b['fails'] and not q.get('stopped') and not b.get('blocked') and not q.get('skipped') and not b.get('skipped') and not q.get('missing') and not b.get('missing'))
    def start(self, key, prof=None):
        with self.lock: return self._start(key, prof)

    def _start(self, key, prof):
        started_mono=time.monotonic()
        if any(j.key == 'retry:' + str(key) for j in self.jobs.values()): return False
        if key == 'daily':
            if self.busy or self.busy2 or getattr(self, 'dbusy', False): return False
            self.dbusy = True
            self.new_job('daily').launch(self.run_daily, str(prof)[:80] if prof else None)
            return True
        ip = key in ('ipme', 'ipq')   # 查 IP 不碰 Google/Claude、不弹授权框，可以和别的检查同时做
        daily = current_job() if getattr(self, 'dbusy', False) and not ip else None
        if getattr(self, 'dbusy', False) and not ip:
            if not daily or daily.key != 'daily' or (key != 'quick' and daily.stop.is_set()): return False
        cur = self.busy2 if ip else self.busy
        if cur: return cur == key   # 同一条线上已经有一项在做
        fn = {'quick': quick_check, 'deep': deep_check, 'guard': guard_status, 'off': guard_off}.get(key)
        args = ()
        if key == 'ban':
            BAN_LAST[0]=None
            fn, args = ban_scan, (str(prof or '').strip()[:60], self.ban_extra())
        if key == 'ipme': fn, args = ip_me, (self.res.get('quick'),)
        if key == 'setip': fn, args = set_home, (self.tick,)
        if key == 'local':
            if not self.can_local(): return False
            fn, args = local_watch, (self.tick,)
        if key == 'ipq': fn, args = ip_query, (str(prof or '')[:400],)
        if key == 'browser':
            items = [str(x)[:80] for x in prof] if isinstance(prof, list) else [prof]
            items = [x for x in items if (EDGE if str(x or '').startswith('edge:') else CHROME)][:2]
            if not items: return False
            names = [next((n for d, n in self.profs if d == x), 'Edge' if str(x or '').startswith('edge:') else '默认') for x in items]
            qr = self.res.get('quick') or {}
            fn, args = browser_multi, (items, names, self.ls, self.tick, (leak_list(list(qr.get('fails') or [])) + ([qr['stopped']] if qr.get('stopped') else [])) if qr.get('done') else ['还没做快速体检'])
        job = None if key == 'off' else daily or self.new_job(key)
        if key in ('setip', 'ipme', 'ipq'): IP_LAST.pop(key, None)
        TELE.track('start', key); t0 = time.time()
        if ip:
            n = len([x for x in re.split(r'[\s,，;；、]+', str(prof or '')) if x]) if key == 'ipq' else 1
            self.ipg = (key, t0, str(prof or '')[:400])
            TICK2[0] = self.tick2
            self.busy2, self.status2 = key, f'正在「{TITLE[key]}」，' + (f'{n} 个 IP 大约 {n * 30} 秒（每个要查 8 个网站）……' if n > 1 else '约半分钟（要查 8 个网站）……')
        else:
            gbegin(key); self.busy = key; self.status = f'正在做「{TITLE[key]}」，请稍等，不要关窗口……'
            if key in ('deep', 'guard', 'off', 'ban'): self.status += '马上会弹出 Windows「是否允许更改」，请点「是」；没看到的话，点任务栏里闪烁的盾牌图标。'
            TICK[0] = self.tick
        ub = [x for x in (self.res.get(key) or {}).get('lines', []) if x[0] == 'rep' and x[1].startswith('管理员确认')][-10:]   # 12-16：再查一次时，前几次点「是」的过程也留在报告里
        r = self.res[key] = {'start_mono':started_mono, 'daily_part':bool(daily), 'lines': [], 'fails': [], 'time': time.strftime('%H:%M:%S'), 'at': now_iso(), 'ts': time.time(), 'done': False}
        def emit(kind, a, b):
            with self.lock:
                r['lines'].append((kind, a, b)); self.ver += 1
                if kind == 'head': r.setdefault('heads', []).append([str(a)[:40], time.time()])   # 12-14：记每一步从几秒开始
        def work():
            o = Out(emit)
            try:
                checkpoint()
                fn(o, *args)
            except CheckStopped: pass
            except Exception as e: o.say(False, '程序出错', repr(e)[:300], code='SYS-ERROR')
            with self.lock:
                cancelled = job and job.stop.is_set()
                if job and not cancelled: job.committed = not daily
            if cancelled:
                with job.lock: waiting = bool(job.children)
                if daily and waiting:
                    with daily_span('等后台任务结束'): job.drain()
                else: job.drain()
                with self.lock:
                    self.cancelled(r)
                    timing_save(key,r)
                    if ip: self.busy2, self.status2 = None, '查 IP 已停止。'
                    else:
                        gend(False)
                        self.busy, self.status = None, '检查已停止，结果不完整。'
                    if not daily: self.finish_job(job)
                    else: daily.phase_done.set()
                    self.ver += 1
                report_autosave(self, key)
                return
            with self.lock:
                r['fails'], r['done'], r['skipped'], r['usable'], r['bhint'], r['blocked'], r['stopped'] = o.fails, True, o.skipped, getattr(o, 'usable', None), getattr(o, 'browser_hint', None), o.blocked, o.stopped
                r['missing'] = [a for kind, a, _ in r['lines'] if kind == 'note' and missed(a)]   # 12-12：关键查询没查到 → 结果不完整，不能算全部通过
                if key == 'quick' and (self.res.get('browser') or {}).get('blocked'): self.res.pop('browser')
                q = self.res.get('quick')
                if key in ('quick', 'browser'): self.late_dns()
                if key == 'browser': r['eip'] = PROBE.get('eip'); self.fill_dns()
                if key in GPLAN: r['lines'] += [(k, '管理员确认（前几次）', b) for k, _, b in ub]; uac_rep(r)
                if key == 'quick': r['lines'] = node_renamed(r['lines'])
                if key == 'browser' and q and not o.fails and not o.blocked and any(not str(x or '').startswith('edge:') for x in args[0]):
                    q['lines'] = [('ok', titled('Chrome 和上次实测通过时一样', 'CHROME-CHANGED'), '这次体检刚测过，通过') if kind == 'info' and a in ('Chrome 还没实测过，体检的后半段会自动测', 'Chrome 有变化，体检的后半段会自动重测') else (kind, a, b) for kind, a, b in q['lines']]
                if ip: self.busy2, self.status2 = None, ''
                else:
                    gend(not o.skipped and not o.blocked)
                    self.busy = None
                    self.status = (f'「{TITLE[key]}」没做成，可以再点一次。' if o.skipped else f'「{TITLE[key]}」没做：{o.blocked}' if o.blocked else f'「{TITLE[key]}」做完了，可以点下一张。')
                # 12-14 用户要：每一步用时（本机留最近 20 次、写进报告、随「做完」记录发服务器）
                tend, hs = time.time(), r.get('heads') or []
                r['secs'] = elapsed_since(started_mono)
                r['steps'] = [[n, round((hs[i + 1][1] if i + 1 < len(hs) else tend) - t, 1)] for i, (n, t) in enumerate(hs)]
                if hs and hs[0][1] - t0 >= 1: r['steps'].insert(0, ['准备', round(hs[0][1] - t0, 1)])
                timing_save(key,r)
                self.ver += 1
                if not daily: self.finish_job(job)
                else: daily.phase_done.set()
            report_autosave(self, key)
            TELE.track('done', key, {'steps': r.get('steps', [])[:40], 'r': 'skip' if o.skipped else 'blocked' if o.blocked else ('fail' if o.fails else 'stop' if o.stopped else 'incomplete' if r.get('missing') else 'pass'), 'fails': o.fails[:20], 'notes': [mask(str(a))[:60] for kind, a, _ in r['lines'] if kind == 'note'][:20], 'secs': int(time.time() - t0)})
        if daily: daily.phase_done.clear()
        if job: job.launch(work)
        else: threading.Thread(target=work, daemon=True).start()
        if ip or key in GPLAN:
            def pulse():
                while (self.busy2 if ip else self.busy) == key and not r['done']:
                    time.sleep(1)
                    with self.lock: self.ver += 1
            threading.Thread(target=pulse, daemon=True).start()
        return True
    def choice_ack(self, ident):
        # 本机一次点击仅确认（或恢复）当前这条 D4，其他黄项、红项及锁历史保持原样。
        stale = {'ok':False, 'msg':'检查结果已变化或尚未完成，请在最新的检查结果中再试。'}
        if not isinstance(ident,str) or not ident: return stale
        with self.lock:
            q = self.res.get('quick') or {}
            if (not q.get('done') or q.get('cancelled') or 'route' in (q.get('rf') or {})
                    or 'route' in getattr(self,'rq',[]) or self.busy in ('quick','recheck')):
                return stale
            for j,(kind,a,b) in enumerate(q.get('lines') or []):
                if getattr(b,'review',{}).get('choiceId') != ident: continue
                seen = kind == 'note' and 'NODE-EXTRA-CHOICES' in codes(a)
                if not seen and not (kind=='info' and a==CHOICE_SEEN): return stale
                key = getattr(b,'choice_key','')
                if not key: return stale
                with CHOICE_LOCK:
                    if not _write_choice(key if seen else ''):
                        return {'ok':False,'msg':'本机无法保存这次操作，提醒状态未改变。请检查目录写入权限后重试。'}
                detail = _choice_detail(key,b.choice_summary,b.review,seen)
                def replace(*row): q['lines'][j] = row
                _emit_choice(Out(replace),detail,seen)
                self.recalc('quick')
                self.ver += 1
                break
            else: return stale
        if not getattr(self,'dbusy',False): report_autosave(self,'recheck')
        return {'ok':True}
    def notice_ack(self, ident):
        # 点击凭据只在本机当前结果里有效。不能用旧窗口或一条提示去确认另一批记录。
        stale={'ok':False,'msg':'结果已变化或检查还没完成，请查看最新结果后再确认。'}
        failed={'ok':False,'msg':'本机保存失败，提醒没有改变，请检查目录写入权限。'}
        if not isinstance(ident,str) or not ident: return stale
        with self.lock, CHOICE_LOCK:
            for section in ('quick','deep'):
                r=self.res.get(section) or {}
                lines=r.get('lines') or []
                found = next(((j,n,action) for j,(_,_,detail) in enumerate(lines)
                              for n,action in enumerate(getattr(detail,'review',{}).get('prefixActions',()))
                              if action['id']==ident),None)
                if found:
                    idx,pos,action=found
                    kind,name,b=lines[idx]
                    if (section!='quick' or not r.get('done') or r.get('cancelled') or r.get('skipped')
                            or self.busy in ('quick','recheck') or getattr(self,'dbusy',False)
                            or (self.res.get('browser') or {}).get('cancelled')
                            or 'route' in (r.get('rf') or {}) or 'route' in getattr(self,'rq',[])
                            or not ((kind=='note' and codes(name)==['RULE-PREFIX-NOTICE'])
                                    or (kind=='ok' and name==PREFIX_OK))): return stale
                    entries,rows=b.prefix_source
                    key=entries[pos][0]
                    saved=_prefix_saved()
                    if action['seen']!=(key in saved): return stale
                    if action['seen']: saved.remove(key)
                    else: saved.add(key)
                    if not _prefix_save(saved): return failed
                    def replace(*row): lines[idx]=row
                    _emit_prefix(Out(replace),entries,rows,saved)
                    self.recalc(section)
                    self.ver+=1
                    break
                idx=next((j for j,(_,_,b) in enumerate(lines) if getattr(b,'review',{}).get('noticeId')==ident),None)
                if idx is None: continue
                kind,name,b=lines[idx]
                if (not r.get('done') or r.get('cancelled') or r.get('skipped') or kind not in ('note','info')
                        or self.busy in (section,'recheck') or (section=='quick' and (self.res.get('browser') or {}).get('cancelled'))):
                    return stale
                seen=kind=='note'
                if hasattr(b,'lock_state'):
                    if section!='quick' or 'guard' in (r.get('rf') or {}) or 'guard' in getattr(self,'rq',[]): return stale
                    rows=lock_load()
                    if not rows or b.lock_state!=_lock_state(rows): return stale
                    now=time.time()
                    for x in rows:
                        if bool(x.get('ack')) != seen: x['ack']=now if seen else 0
                    updated=[]
                    _lock_rows(Out(lambda *row:updated.append(row)),rows)
                    if not lock_save(rows): return failed
                    def related(row):
                        k,a,d=row
                        return getattr(d,'lock_history',False) or (k=='rep' and a=='断网开关断过的记录（30 天）')
                    r['lines']=[row for row in lines[:idx] if not related(row)]+updated+[row for row in lines[idx+1:] if not related(row)]
                else:
                    title,code,raw=b.notice_source
                    source,unit,allowed=_NOTICE_SCOPES[raw.notice_scope]
                    if (source!=section or code not in allowed or unit in (r.get('rf') or {})
                            or unit in getattr(self,'rq',[]) or (not unit and r.get('rf'))): return stale
                    path=_notice_path(raw.notice_scope)
                    if not _write_choice(raw.notice_key if seen else '',path): return failed
                    lines[idx]=_notice_row(title,code,raw,seen)
                self.recalc(section)
                self.ver+=1
                break
            else: return stale
        if not getattr(self,'dbusy',False): report_autosave(self,'recheck')
        return {'ok':True}

    def recalc(self, key):
        r = self.res.get(key)
        if r:
            r['fails'] = [a for kind, a, _ in r['lines'] if kind == 'bad']
            r['missing'] = [a for kind, a, _ in r['lines'] if kind == 'note' and missed(a)]
    def fill_dns(self):
        # 12-16：后台查 DNS 的网站这次没查到，但 Chrome 段查同一个网站查到了而且没漏 → 用 Chrome 的结果补上；Chrome 段没查到或有红就不补。要在 lock 里调
        q, b = self.res.get('quick'), self.res.get('browser')
        if not (q and b and q.get('done') and b.get('done')): return
        got, head = {}, ''
        for kind, a, t in b['lines']:
            if kind == 'head': head = a
            elif kind in ('ok', 'bad', 'note') and unit_of('browser', head, a).startswith('d:'): got[unit_of('browser', head, a)[2:]] = (kind, a, t)
        head, out, n = '', [], 0
        for x in q['lines']:
            if x[0] == 'head': head = x[1]
            if x[0] == 'note' and head == HD3 and 'SITE-DNS-UNKNOWN' in codes(x[1]):
                g = got.get(next((k for k, _, _ in DNS_SITES if str(x[1]).startswith(k)), ''))
                if g and g[0] == 'ok':
                    detail = T(f'{g[2]}（后台那次超时了，这是后面用 Chrome 查到的）')
                    detail.review = getattr(g[2], 'review', {})
                    x = ('ok', titled(f'{str(x[1]).split(" 这次")[0]}：DNS 服务器没有在国内', 'SITE-DNS'), detail)
                    n += 1
            out.append(x)
        if n: q['lines'] = out; self.recalc('quick')
    def recheck(self, us, chrome_ok=True):
        # 单独重查：us 是组号列表。能重查返回 {'ok': True}；不能就说明原因
        us = [str(u) for u in (us if isinstance(us, list) else [us]) if str(u) in UNITS][:12]
        q, b = self.res.get('quick') or {}, self.res.get('browser') or {}
        no = lambda t: {'ok': False, 'msg': t}
        previous = (self.res.get('deep') or {},) if any(u.startswith('p:') for u in us) else (q, b)
        if any(r.get('cancelled') for r in previous):
            return no('这轮检查已停止，请先点右上角重新检查')
        if not us: return no('这一项不能单独重查，点右上角「再查一次」')
        if getattr(self, 'dbusy', False) or (self.busy and self.busy != 'recheck'): return no('有一项检查还在做，做完再点')
        if any(u.startswith('p:') for u in us):
            if not (self.res.get('deep') or {}).get('done') or not DEEP['body']: return no('还没做过电脑安全检查，先点「再查一次」')
            return self.re_go(us)
        if not q.get('done'): return no('还没体检过，先点「开始体检」')
        # 上轮过期或缺少后续验证时，只提供入口。由用户确认后走原来的 daily 全流程。
        def offer(text):
            return dict(ok=False, offerDaily=True, msg=text)
        if time.time() - q.get('ts', 0) > 7200:
            return offer('上次体检已超过 2 小时。重新体检会更新全部结果，避免混用新旧数据。')
        if MODE[0] != 'clash': return offer('用 v2rayN 的电脑暂时不能单独重查，可以重新完整体检。')
        if q.get('stopped') and any(u not in ('net', 'a') for u in us):
            return offer('上次体检没查完。重新体检会再查这一项，前面的检查通过后继续验证路线和浏览器。')
        browser = any(UNITS[u][0] == 'browser' for u in us)
        if browser and leak_list(list(q.get('fails') or [])):
            return offer('网络检查还有红色项。重新体检会先复查网络，通过后再查 Chrome。')
        if not chrome_ok and any(UNITS[u][4] for u in us):
            return dict(ok=False, confirmChrome=True)
        if browser:
            if not b.get('done') or b.get('blocked'):   # 上次探路就停下了，6 个网站都没查：只查探路会漏掉后面的，所以接着把 Chrome 这一段查完
                return {'ok': True, 'full': True} if self.start('browser', [CUR_PROF[0] or self.last]) else no('有一项检查还在做，做完再点')
        return self.re_go(us)
    def re_go(self, us):
        with self.lock:
            if self.busy not in (None, 'recheck') or getattr(self,'dbusy',False) or any(j.key == 'recheck' and j.stop.is_set() for j in self.jobs.values()):
                return {'ok': False, 'msg': '请等当前检查收尾后再重查'}
            rq = self.__dict__.setdefault('rq', [])
            rq += [u for u in us if u not in rq]
            if self.busy != 'recheck': self.rqt = {}; self.retry_starts = {}
            self.rqe = {u: re_secs(u) for u in rq}
            if self.busy != 'recheck':
                self.busy = 'recheck'; TICK[0] = self.tick; self.new_job('recheck').launch(self.recheck_work)
            self.status = '正在单独重查：' + '、'.join(UNITS[u][2] for u in rq); self.ver += 1
        for u in us: self.click('recheck_' + u)
        return {'ok': True}
    def recheck_work(self):
        job = current_job()
        try:
            while True:
                with self.lock:
                    if job.stop.is_set() or not self.rq: break
                    batch = [u for u in self.rq if ':' in u and u[0] != 'p'][:3] or self.rq[:1]   # 网站类的一起查，一次最多 3 个（12-16：慢电脑一次开 6 个会互相拖到超时）；别的一组一组来
                ts = [CheckThread(target=self.recheck_one, args=(u,), daemon=True) for u in batch]
                [t.start() for t in ts]
                while any(t.is_alive() for t in ts):
                    time.sleep(0.5)
                    with self.lock: self.ver += 1   # 进度条要走
        finally:
            if job.stop.is_set(): job.drain()
            with self.lock:
                self.busy = None
                self.status = '已停止重查，没查完的项目沿用上次结果。' if job.stop.is_set() else '单独重查做完了。'
                for u in self.rq:
                    r = self.res.get(UNITS[u][0])
                    start=getattr(self,'retry_starts',{}).get(u)
                    if r and start is not None: add_retry(r,UNITS[u][2],start,'已停止')
                    if r: r.setdefault('rf', {})[u] = {'at':time.strftime('%H:%M'), 'old':(r.get('re') or {}).get(u) or r['time'][:5], 'why':'已停止重查'}
                self.rq = []
                self.finish_job(job)
            report_autosave(self, 'recheck')
    def recheck_one(self, u):
        start=self.__dict__.setdefault('retry_starts',{})[u]=time.monotonic()
        key, L, err, t0 = UNITS[u][0], [], '', time.time(); self.rqt[u] = t0; UAC_LOG.clear(); o = Out(lambda k, a, b: L.append((k, a, b)))
        try: unit_run(o, u, self)
        except Exception as e: err = repr(e)[:200]
        with self.lock:
            checkpoint()
            r = self.res.get(key); at = time.strftime('%H:%M')
            new = None if err or not r or not any(x[0] in ('ok', 'bad', 'note') for x in L) else unit_merge(r['lines'], node_renamed(L) if key == 'quick' else L, u)
            if new is not None:
                if key == 'browser':   # 对比那一段跟着新结果重写
                    if getattr(o, 'h7', None): H7D[o.h7[0]][o.h7[1]] = o.h7[2]
                    if H7D['w'] or H7D['d']:
                        h7 = []; h7_report(Out(lambda k2, a2, b2: h7.append((k2, a2, b2))))
                        new = [x for h, ls in segs(new) for x in (h7 + [y for y in ls if y[0] == 'rep'] if h == H7_H else ls)]
                r['lines'] = new; r['last'] = at
                for k2 in [k for k in r.get('rf') or {} if k == u or (u == 'route' and k == 'exit')]: r['rf'].pop(k2)
                for h in {x[1] for x in L if x[0] == 'head'} | set(UNITS[u][1] if ':' not in u else ()): r.setdefault('re', {})[HEAD_U.get((key, h), u)] = at
                r['re'][u] = at
                if any('RULE-PREFIX-UNKNOWN' in codes(a) for k,a,b in new if k == 'note'): r['stopped'] = PREFIX_STOP
                elif u == 'a' or o.stopped: r['stopped'] = o.stopped
                if u == 'probe': r['blocked'] = o.blocked
                # 重查后出口 IP 和查 Chrome 那会儿不一样了：Chrome 段是按旧 IP 查的，不能接着算合格
                b = self.res.get('browser') or {}
                if getattr(o, 'pip', None) and b.get('eip') and o.pip != b['eip'] and not b.get('blocked'):
                    oo = Out(lambda k2, a2, b2: r['lines'].append((k2, a2, b2))); oo.head(GEO_H); oo.say(None, '出口 IP 变了，Chrome 那一段还没查到新结果', f"查 Chrome 时是 {b['eip']}，现在是 {o.pip}。点右上角「再查一次」全部重查", code='BROWSER-EXIT-STALE')
                self.recalc(key); self.fill_dns()
            elif r: r['last'] = at; r.setdefault('rf', {})[u] = {'at': at, 'old': (r.get('re') or {}).get(u) or str(r.get('time') or '')[:5], 'why': '没点 Windows 的「是」' if '没有点「是」' in err else '没读到新结果' if not err or '没读到' in err else '重查时出错了'}
            k = [x[0] for x in L if x[0] in ('ok', 'bad', 'note') and (key != 'deep' or deep_unit(x[1]) == u)]   # 安全检查每次按整份重新判断，只看这一节自己的
            res = '没查成，还是上次的结果' if new is None else '有红色' if 'bad' in k else '还有没过的' if 'note' in k else '通过'
            if r and key == 'deep': uac_rep(r)
            took=add_retry(r,UNITS[u][2],start,'未完成' if new is None else '') if r else elapsed_since(start)
            self.retry_starts.pop(u,None)
            if new is not None: re_secs(u,took)
            if r: r['lines'].append(('rep', f'{at} 单独重查「{UNITS[u][2]}」', f'{res}，用时 {duration_text(took)}' + (f'；出错 {err}' if err else '')))
            self.__dict__.setdefault('rmsg', {})[u] = res
            if u in self.rq: self.rq.remove(u)
            self.status = '正在单独重查：' + '、'.join(UNITS[x][2] for x in self.rq) if self.rq else '单独重查做完了。'
            self.ver += 1
    def rprog(self):
        # 单独重查的进度：每一组一条
        if self.busy != 'recheck': return []
        now, out, T0, E = time.time(), [], getattr(self, 'rqt', {}), getattr(self, 'rqe', {})
        for u in list(getattr(self, 'rq', [])):
            t, est = T0.get(u), E.get(u) or UNITS[u][3]; el = now - t if t else 0; w = bool(t) and self.status.startswith('等你点「是」')
            out.append({'u': u, 'name': UNITS[u][2], 'st': 'wait' if not t else 'uac' if w else 'run', 'el': int(el), 'pct': 0 if not t or w else int(creep(el, est) * 100), 'eta': -1 if el > est + 5 else int(max(est - el, 0))})
        return out
    def late_dns(self):
        # 后台那 3 个 DNS 网站：收结果时还没查完、后来查到了的，换掉「没查到」。要在 lock 里调
        q, bg0 = self.res.get('quick'), DNS_BG[0]
        if not (q and bg0): return
        for k in DNS_URL:
            v = bg0[1].get(k)
            if isinstance(v, list) and v and any(x[0] == 'note' and 'SITE-DNS-UNKNOWN' in codes(x[1]) and str(x[1]).startswith(k) for x in q['lines']):
                L = []; dns_sites(Out(lambda a, b, c: L.append((a, b, c))), ([], bg0[1]), k, 0); n = unit_merge(q['lines'], L, 'q:' + k)
                if n: q['lines'] = n
        self.recalc('quick')
    def retry_site(self, page, ip, k):
        with self.lock: return self._retry_site(page, ip, k)

    def _retry_site(self, page, ip, k):
        # 12-13 用户定：某个网站没查到，点它的色块就单独重查这一个（超时不放宽，还是 45 秒），查完重算结论卡
        page, ip, k = str(page), str(ip), str(k)
        if page not in ('setip', 'ipme', 'ipq') or not ip_check: return False
        src = getattr(ip_check, 'SOURCES', {}) or {}
        rs = IP_LAST.get(page) or []
        idx = next((i for i, x in enumerate(rs) if (x.get('ip') or x.get('exit_ip')) == ip), None)
        res = self.res.get(page)
        if k not in src or idx is None or not res or not res.get('done') or res.get('cancelled'): return False
        rt = self.__dict__.setdefault('rtry', set())
        if (page, ip, k) in rt: return True
        job = next((j for j in self.jobs.values() if j.key == 'retry:' + page), None)
        if job and job.stop.is_set(): return False
        if not job: job = self.new_job('retry:' + page)
        rt.add((page, ip, k))
        started=time.monotonic()
        def card_line(r, retrying):
            got = []
            ip_card(type('C', (), {'emit': staticmethod(lambda kind, a, b: got.append((kind, a, b)))})(), r)
            if got and retrying:
                c = json.loads(got[0][1]); c['retrying'] = retrying; got[0] = ('card', json.dumps(c, ensure_ascii=False, default=str), '')
            return got[0] if got else None
        def put(line):
            with self.lock:
                L = res['lines']
                for i, (kind, a, b) in enumerate(L):
                    if kind == 'card':
                        try: oc = json.loads(a)
                        except Exception: oc = {}
                        if oc.get('ip') == ip:
                            nc = json.loads(line[1]); nc['saved'] = oc.get('saved')   # 「已记为住宅 IP」那条保留原样
                            L[i] = ('card', json.dumps(nc, ensure_ascii=False, default=str), ''); break
                self.ver += 1
        def work():
            ok=False
            try:
                with self.lock:
                    checkpoint()
                    put(card_line(rs[idx], sorted(x for (p2, i2, x) in rt if p2 == page and i2 == ip)))
                f = getattr(src[k], '_orig', src[k])
                one = ip_check.query_source(k, f, ip, clash_proxy())
                checkpoint()
                with self.lock:
                    checkpoint()
                    old = rs[idx]
                    srcs = dict(old.get('sources') or {}); srcs[k] = one
                    j = ip_check.judge(ip, srcs)
                    # judge 只算 8 个网站；check_my_exit 自己加的项（如「http 和 https 出口」不一致）要原样保留，seconds 等也保留
                    codes = {x.get('code') for x in j.get('items') or [] if isinstance(x, dict)}
                    extra = [x for x in old.get('items') or [] if isinstance(x, dict) and x.get('code') == 'exit_mismatch' and x.get('code') not in codes]
                    r2 = {**old, **j}
                    if extra:
                        r2['items'] = list(r2.get('items') or []) + extra
                        r2['items'].sort(key=lambda x: ip_check.ST_ORDER.get(x.get('status'), 9))
                        try: ip_check._compat(r2)
                        except Exception: pass
                    rs[idx] = r2
                    ok = one.get('ok')
                    log = Out(lambda kind, a, b: res['lines'].append((kind, a, b)))
                    result = '查到了' if ok else '还是没查到，' + why_fail(one.get('error'))
                    if ok and (one.get('data') or {}).get('partial'): result = '部分结果，' + one['data']['partial']
                    count = sum(bool(c.get('ok')) for c in r2.get('checked') or [])
                    rep(log, f'重查 {SRC_NAME.get(k, k)}（{ip}）', f"{time.strftime('%H:%M:%S')} {result}。重查后共查到 {count} 家。{r2.get('head') or ''}")
                    if k == 'ippure': way_report(log)
                    for x in r2.get('items') or []:
                        if isinstance(x, dict) and x.get('url'): LIVE_URLS.add(x['url'])
            except CheckStopped: pass
            except Exception as e:
                rep(Out(lambda kind, a, b: res['lines'].append((kind, a, b))), f'重查 {SRC_NAME.get(k, k)}（{ip}）出错', repr(e)[:200])
            finally:
                with self.lock:
                    add_retry(res,SRC_NAME.get(k,k),started,'已停止' if job.stop.is_set() else '' if ok else '未完成')
                    rt.discard((page, ip, k))
                    if job.stop.is_set():
                        self.status = '单站重查已停止，保留上次结果。'
                        res['lines'].append(('rep', '重查 ' + SRC_NAME.get(k,k), '已停止，沿用原结果'))
                    try: put(card_line(rs[idx], sorted(site for p, addr, site in rt if p == page and ip == addr)))
                    except Exception: pass
                    remaining = any(p == page for p, _, _ in rt)
                    if not remaining: self.finish_job(job)
                if not remaining: report_autosave(self, 'recheck')
        job.launch(work)
        return True
    def tick(self, t):
        with self.lock: self.status = t; self.ver += 1
    def tick2(self, t):
        with self.lock: self.status2 = t; self.ver += 1
    def poll(self, ver):
        with self.lock:
            if ver == self.ver: return None
            secs = []
            for k in ORDER + ['ban', 'ipme', 'ipq']:
                r = self.res.get(k)
                if not r: continue
                secs.append({'key': k, 'title': TITLE[k], 'time': r['time'], 'done': r['done'], 'cancelled': bool(r.get('cancelled')), 'skipped': r.get('skipped', False), 'blocked': r.get('blocked', ''), 'stopped': r.get('stopped') or '', 'fails': len(r['fails']), 'secs': r.get('secs'), 'times': duration_rows(k,r), 'last': r.get('last') or '',
                             'lines': [section_line(k, kind, a, b, r.get('re') or {}) for kind, a, b in rf_lines(k, r)]})
            progress = {j.key:j.ip_progress for j in self.jobs.values()}
            jobs = [dict(id=j.id, key=j.key, stopping=j.stop.is_set()) for j in self.jobs.values() if not j.committed]
            return {'ver': self.ver, 'jobs': jobs, 'dlen': day_len(), 'home': home_load(), 'newver': NEWVER[0], 'can_local': self.can_local(), 'rq': list(getattr(self, 'rq', [])), 'rmsg': dict(getattr(self, 'rmsg', {})), 'rprog': self.rprog(), 'prog': gview(progress.get(self.busy)) if self.busy in GPLAN else None, 'prog2': ip_view(*self.ipg, progress.get(self.busy2)) if self.busy2 and getattr(self, 'ipg', None) else None, 'dbusy': getattr(self, 'dbusy', False), 'dstatus': self.dstatus(), 'dactivity': self.daily_detail() if getattr(self,'dbusy',False) else '', 'dpct': self.dpct(), 'deta': self.deta(), 'busy': self.busy, 'status': self.status, 'busy2': self.busy2, 'status2': self.status2, 'sections': secs, 'summary': self.summary(), 'chips': self.chips(), 'daily': self.daily()}
    def chips(self):
        # 快速体检里最要紧的几条，放到最上面，不用往下翻
        q = self.res.get('quick')
        if not q or q.get('cancelled') or (self.res.get('browser') or {}).get('cancelled'): return []
        L = {a: (k, b) for k, a, b in q['lines'] if k in ('ok', 'bad', 'note')}
        st = lambda n: {'ok': True, 'bad': False}.get(L[n][0]) if n in L else None   # 黄色「注意」显示成灰色
        br = self.res.get('browser') or {}
        measured = chrome_measurement(q, br)
        cr = st('Claude 的路线没问题')
        ex = L.get('出口 IP 在海外', ('', ''))[1].split()
        out = [(st('能打开 Google'), 'Google 能打开' if st('能打开 Google') else 'Google 打不开'),
               (cr, 'Claude 路线没问题' if cr else 'Claude 路线不对' if cr is False else 'Claude 路线没查到'),
               (st('出口 IP 在海外'), f'出口 IP：{ex[0]} {ex[1]}' if len(ex) >= 2 else '出口 IP'),
               leak_chip(q, br, measured),
               (st('断网开关整体在工作') if '断网开关整体在工作' in L else st('防火墙默认拦截出站（断网开关在工作）'), '断网开关在工作')]
        if any(n in L for n in ('Chrome 没开「安全 DNS」', '没有能改代理的 Chrome 插件')):
            names = ('Chrome 没开「安全 DNS」', '没有能改代理的 Chrome 插件', '现在去 Google/Claude 的连接没有直连', 'Chrome 和上次实测通过时一样')
            settings = [st(n) for n in names if n in L]
            config_bad = any(k == 'bad' and any(c.startswith('CHROME-') for c in codes(a)) for k, a, _ in q['lines'])
            ready = all(st(n) is True for n in names[:2]) and None not in settings and 'cset' not in (q.get('rf') or {})
            if config_bad or False in settings or measured == '有问题':
                out.append((False, 'Chrome 有问题'))
            elif ready and st(names[-1]) and measured == '通过' and q.get('done') and not q.get('stopped'):
                out.append((True, 'Chrome 没问题'))
            elif measured == '未执行' and ready:
                out.append((None, 'Chrome 设置通过，实测未执行'))
            else:
                out.append((None, 'Chrome 还没测完' if measured == '进行中' else 'Chrome 检查未完成'))
        return [{'ok': s, 'text': t} for s, t in out if s is not None or q['done']]   # 还在做时只显示已出结果的
    DAILY = [  # 首页「每天检查」：6 行（12-12 用户定合并，名称里写全包含哪几段，免得以为少查了）；第 ⑥ 行 Chrome 在 daily() 里和浏览器实测合并
        ('a', 'A 先决条件（TUN、路由、服务、模式）', ('联网预检', 'Clash', 'A 先决条件（有一项不过就停）', '别的代理 / VPN', '停下了')),
        ('guard', 'B 断网开关、开机自启', ('断网开关（简单看）', 'B 开机自启')),
        ('route', 'C 规则、D 出口组和节点', ('规则', 'C 规则（模拟 Claude 走哪）', '规则更新', 'D 出口组')),
        ('leak', 'B IPv6、E DNS 和 UDP', ('B IPv6', 'E DNS 和 UDP', 'DNS 泄露测试网站')),
        ('ip', 'F 探路和现有连接、G 出口 IP 和地区', ('Claude Code', '先探路（Claude Code，不碰 Claude）', 'Claude 桌面版', '出口 IP', '能不能打开 Google', '分段测速（哪一段坏了）', '先探路（快速体检，不碰 Claude）', 'Claude 的路线（用走同一条路的网站代测，不打开 Claude）', 'Claude 程序（用改名的替身测，不动真的 Claude）', 'G 出口 IP 和地区')),
        ('chrome', '浏览器设置和定位、H 浏览器实测', ('浏览器（Chrome）', '其它浏览器', '定位')),
    ]
    OKT = {'a': '都开着，规则模式，没有别的代理', 'guard': '断网开关在工作，开机自启', 'route': '9 条规则对，走记下的住宅节点',
           'leak': '在用网卡 IPv6 关了，DNS、UDP 没漏', 'ip': '探路通过，是记下的住宅 IP', 'chrome': '语言、定位、插件都对'}
    def daily(self):
        q, out, chrome_it = self.res.get('quick'), [], None
        if q:
            items = {k: [] for k, *_ in self.DAILY}; head = ''
            order = [k for k, *_ in self.DAILY if k != 'chrome']; cur = -1   # 首页按 ①→⑤ 一行行显示进度：做到哪行哪行「检查中」，后面的「排队中」
            for kind, a, b in rf_lines('quick', q):
                if kind == 'head':
                    head = a
                    g = next((k for k, _, heads in self.DAILY if a in heads), None)
                    if g in order: cur = max(cur, order.index(g))
                    continue
                if kind not in ('ok', 'bad', 'note', 'info'): continue
                k = next((k for k, _, heads in self.DAILY if head in heads), None)
                if k: u = unit_of('quick', head, a); items[k].append(review_item(kind, a, b, u, (q.get('re') or {}).get(u, '')))
            stopped = q.get('stopped') if q.get('done') else ''
            for k, name, _ in self.DAILY:
                it = items[k]; ks = [i[0] for i in it]
                if k == 'chrome': chrome_it = it
                st = 'bad' if 'bad' in ks else 'note' if 'note' in ks else 'ok' if 'ok' in ks else (('stop' if stopped else 'na') if q['done'] else 'run')
                if not q['done']:   # 还在查：⑥ Chrome 等网络检查做完再显示；①–⑤ 没轮到的排队，正在做的那行转圈
                    pos = order.index(k) if k in order else len(order)
                    if pos > cur: st = 'wait'
                    elif pos == cur: st = 'run'
                if k == 'chrome' and q['done'] and getattr(self, 'dbusy', False): st = 'wait'   # 12-14：网络做完、Chrome 还没开始的空档，⑥ 别闪成绿勾
                text = {'run': '检查中…', 'wait': '排队中', 'na': '没查到', 'stop': '没查：前面停下了'}.get(st) or (self.OKT[k] if st == 'ok' else next((i[1] for i in it if i[0] == st), ''))
                if k == 'chrome' and q['done'] and st in ('ok', 'note') and not (self.res.get('browser') or {}).get('done'):   # 12-15：只看过设置、实测没做，不能算查完（原来结果页会写「能放心用 Claude」）
                    st, text = 'na', '设置看过了，实测还没做'
                if k == 'leak' and q['done'] and st == 'ok' and network_leak_status(q, include_route=False) is None:
                    st, text = 'na', '防漏检查未完成'
                if q.get('cancelled') and (k == 'chrome' or order.index(k) >= cur) and st != 'bad':
                    st, text = 'stop', '已停止，未查完' if it else '未检查'
                out.append({'id': k, 'name': name, 'st': st, 'text': text, 'items': it})
        for key, name, runt in (('browser', '浏览器设置和定位、H 浏览器实测', '正在查 Chrome（探路、6 个网站、实测），慢的电脑要几分钟…'),):
            b = self.res.get(key)
            if self.busy == key:   # 12-12：检查中也能展开看已经查完的项（浏览器设置 + 实测里已出结果的）
                its = [[kind, mask(str(disp(kind, a))), mask(str(bb))] for kind, a, bb in ((b or {}).get('lines') or []) if kind in ('bad', 'note', 'ok')]
                its += [[bb, mask(str(a)), '（后台先查完的，最后会再确认一次）'] for kind, a, bb in ((b or {}).get('lines') or []) if kind == 'prov' and bb in ('ok', 'bad', 'note')]   # 12-14
                if key == 'browser':
                    cr = next((r for r in out if r['id'] == 'chrome'), None)
                    out[:] = [r for r in out if r['id'] != 'chrome']
                    if cr: its = cr['items'] + its
                out.append({'id': key, 'name': name, 'st': 'run', 'text': runt, 'items': its}); continue
            if not (b and b.get('done')): continue
            its, hd = [], ''
            for kind, a, bb in rf_lines(key, b):
                if kind == 'head': hd = a
                elif kind in ('bad', 'note', 'ok'): u = unit_of(key, hd, a); its.append(review_item(kind, a, bb, u, (b.get('re') or {}).get(u, '')))
            st = 'bad' if b['fails'] else 'stop' if b.get('blocked') else 'note' if any(i[0] == 'note' for i in its) else 'ok'
            if key == 'browser':   # ⑥ = 浏览器设置和定位（网络检查里读的）+ H 浏览器实测，并成一行
                cr = next((r for r in out if r['id'] == 'chrome'), None)
                if cr:
                    out.remove(cr); its = cr['items'] + its
                    if cr['st'] == 'bad': st = 'bad'
                    elif cr['st'] == 'note' and st == 'ok': st = 'note'
            if (b.get('cancelled') or b.get('skipped') or b.get('stopped')) and st != 'bad': st = 'stop'
            if st in ('ok','note') and not (b.get('missing') or b.get('rf')) and chrome_measurement(q or {}, b) != '通过':
                out.append({'id': key, 'name': name, 'st': 'na', 'text': 'Chrome 实测未完成', 'items': its})
                continue
            okt = '没漏：WebRTC、DNS、实测都过了'
            out.append({'id': key, 'name': name, 'st': st, 'text': {'bad': '有问题，点开看', 'stop': '已停止，未查完' if b.get('cancelled') else '没做：' + str(b.get('blocked') or b.get('stopped') or '实测未执行'), 'note': '没有红色，有提醒' if key == 'browser' else next((i[1] for i in its if i[0] == 'note'), '有提醒'), 'ok': okt}[st], 'items': its})
        return out
    def summary(self):
        V = [k for k in VERDICT if k in self.res]
        fails = [f for k in V for f in self.res[k]['fails']]
        q, b = self.res.get('quick') or {}, self.res.get('browser') or {}
        if getattr(self, 'dbusy', False) or self.busy in ('quick', 'browser'): return {'kind': 'idle', 'text': f'正在体检，{day_len()}……', 'sub': ''}
        if self.busy == 'recheck': return {'kind': 'idle', 'text': self.status, 'sub': '只重查这几项，别的结果不动。'}
        cancelled = [TITLE[k] for k in V if self.res[k].get('cancelled')]
        if cancelled:
            return {'kind': 'bad' if fails else 'idle', 'text': '、'.join(cancelled) + '已停止' + (f'，已发现 {len(fails)} 项问题' if fails else ''), 'sub':'已查结果保留，没查完的项目不算通过。请重新检查。'}
        if not q:
            if not home_load(): return {'kind': 'idle', 'text': '第一次用：先点左上角的「设定住宅 IP」，再点「开始体检」。', 'sub': '设定住宅 IP 只用做一次（约 1～3 分钟）；以后每天点「开始体检」就行（一般 2～4 分钟，慢的电脑可能要 10 分钟）。'}
            return {'kind': 'idle', 'text': f'点「开始体检」，{day_len()}。', 'sub': last_daily_text()}
        skip = [TITLE[k] for k in V if self.res[k].get('skipped')]
        sk = f'「{"、".join(skip)}」没做成，可以再点一次。' if skip else ''
        if '电脑能上网' in fails:
            return {'kind': 'bad', 'text': '电脑没联网，连上网络后再体检', 'sub': '这次什么都没查（没联网时查了也不准）。连上 Wi-Fi 或网线后，再点「重新体检」。'}
        if fails:
            head = f'有 {len(fails)} 项红色，先别用 Claude'
            if any(f.startswith('现在正在直连') for f in fails): head = '现在正在直连，不要登录 Claude / Google'
            stop = f'（{q["stopped"]}，后面的没查）' if q.get('stopped') else ''
            return {'kind': 'bad', 'text': f'{head}{stop}：{"、".join(disp("bad", f) for f in fails[:5])}{"……" if len(fails) > 5 else ""}',
                    'sub': '先别登录 Google / Claude。照下面红色项后面的说明改，改完再点「重新体检」；看不懂或改不好就点首页右下方的「请人帮我看」。' + sk}
        if q.get('stopped') == PREFIX_STOP: return {'kind': 'idle', 'text': '规则没查全，先别用 Claude', 'sub': PREFIX_STOP + '。核对后请重新完整体检。'}
        if q.get('stopped'): return {'kind': 'bad', 'text': f'体检停下了：{q["stopped"]}，先别用 Claude', 'sub': '没查完的不算通过。照下面的提示处理后，再点「重新体检」。'}
        if not CHROME: return {'kind': 'bad', 'text': '没找到 Chrome：这个软件只支持用 Chrome 上 Claude', 'sub': '装好 Chrome、用 Chrome 登录 Claude 后，再点「重新体检」。'}
        if b.get('blocked') or not b.get('done'): return {'kind': 'idle', 'text': '浏览器（Chrome）检查没做完' + (f'：{b.get("blocked")}' if b.get('blocked') else ''), 'sub': '没查完的不算通过。处理后再点「重新体检」。' + sk}
        if skip: return {'kind': 'idle', 'text': f'「{"、".join(skip)}」还没做完', 'sub': '再点一次那一项。'}
        rf = [UNITS[u][2] for k in V for u in (self.res[k].get('rf') or {})]
        if rf: return {'kind': 'idle', 'text': f'有 {len(rf)} 项重查没做成：{"、".join(rf[:3])}', 'sub': '现在显示的是上次的旧结果，先不算通过。点开那一项，再点一次「重查」' + ('；弹出 Windows 的确认框时要点「是」。' if any(u.startswith('p:') for k in V for u in (self.res[k].get('rf') or {})) else '。')}
        miss = [m for k in V for m in (self.res[k].get('missing') or [])]
        if miss: return {'kind': 'idle', 'text': f'有 {len(miss)} 项没查到，结果不完整，先不算通过', 'sub': '网络可能不稳（刚开机、刚连上网时常见）。点开那一格，按「重查」只查它就行。没查到的：' + '、'.join(miss)}
        if chrome_measurement(q,b) != '通过':
            return {'kind':'idle', 'text':'Chrome 实测未完成，先不算通过', 'sub':'请重新体检，查看这一次的实测结果。'}
        notes = sum(1 for k in V for kind, _, _ in self.res[k]['lines'] if kind == 'note')
        ns = f'当前检查通过，另有 {notes} 项建议，请看详情。' if notes else ''
        # 12-14 用户定：大卡片要简约——「装了新软件要重新体检」放到「每天检查」的问号里，
        # 「电脑安全检查建议做一次」放到那一行的状态里；这里只留结论和黄色提醒
        return {'kind': 'ok', 'text': '全部通过，可以用 Claude' + (f'（另有 {notes} 项黄色提醒）' if notes else ''), 'sub': ns}
    def duration_summary(self, only=None):
        with self.lock:
            lines=[line for key in (only or TIMED_KEYS)
                   for line in duration_lines(duration_rows(key,self.res.get(key) or {}))]
            if not only or 'quick' in only:
                lines.extend(cost_lines((self.res.get('quick') or {}).get('costs')))
        return ('■ 本次检查用时\n'+'\n'.join(lines)+'\n') if lines else ''

    def timing_text(self):
        recent=_rj(TIMING_F,[])
        if not recent or not isinstance(recent,list): return ''
        out=['','■ 最近几次检查的用时（最近 5 条，整轮和分段不累加）']
        states={'pass':'通过','fail':'有红','skip':'没做成','blocked':'没做','stop':'停下了','cancelled':'已停止'}
        for x in recent[-5:]:
            if not isinstance(x,dict) or not isinstance(x.get('secs'),(int,float)): continue
            k=x.get('key')
            label=TIME_NAMES.get(k,k)
            extra=states.get(x.get('r'),'')
            out.append(f"  {time.strftime('%m-%d %H:%M', time.localtime(x.get('ts', 0)))} {label} 共 {duration_text(x['secs'])}"+(f'（{extra}）' if extra else ''))
        return '\n'.join(out)

    def report_text(self):
        sm = self.summary()
        L = [f'代理自检报告 {VERSION}  {time.strftime("%Y-%m-%d %H:%M:%S")}  {tz_now()}  电脑名 {os.environ.get("COMPUTERNAME", "")}',
             '结论：' + sm['text'] + ('。' + sm['sub'] if sm.get('sub') else '')]
        ch = self.chips()
        if ch: L.append('顶部标签：' + '  '.join({True: '✓', False: '✗', None: '?'}[c['ok']] + c['text'] for c in ch))
        times=self.duration_summary()
        if times: L.append(times.rstrip())
        L.append('')
        for k in ORDER + ['ban']:   # 12-14：封号排查的结果也写进报告（原来只有「发给我们看」才发，导出 / 自动存的报告里没有）
            r = self.res.get(k)
            if not r: continue
            L.append(f"■ {TITLE[k]}（{r['time']}）")
            # 12-14 用户：「一份报告要 9 千字，能精简吗」→ 一个小节全通过就压成一行（只列项目名）；有红 / 黄的小节照旧完整写（说明、细节、链接都留）
            if r.get('cancelled'): L.append('本次检查已停止，以下为部分结果。')
            if k == 'setip' and any(kind == 'rep' and str(a).startswith('重查 ') for kind, a, _ in r['lines']):
                L.append('下列明细保留首次检查的记录。单站重查后的结果见本节末尾的重查记录。')
            groups, cur = [], [None, []]
            for kind, a, b in rf_lines(k, r):
                if kind == 'head': cur = [a, []]; groups.append(cur)
                else:
                    if not groups: groups.append(cur)
                    cur[1].append((kind, a, b))
            for head, its in groups:
                full = r.get('cancelled') or any(kd in ('bad', 'note', 'raw') for kd, _, _ in its)
                if head is not None: L.append(f'\n【{head}】' if full or not its else f'【{head}】')
                if full:
                    for kind, a, b in its:
                        if kind == 'raw': L.append(str(a).rstrip())
                        elif kind in ('ev', 'link'): L.append(f'  {a}' + (f'：{b}' if b else ''))
                        elif kind == 'rep': L.append(f'  （细节）{a}' + (f'：{b}' if b else ''))
                        elif kind in TAGW:
                            c = codes(a) if kind in ('bad', 'note') else []   # 编号写在说明最后，给帮忙的人认问题用
                            L.append(f'[{TAGW[kind]}] {rf_show(disp(kind, a))}' + (f'：{b}' if b else '：' if c else '') + (f" 〔{'、'.join(c)}〕" if c else ''))
                    continue
                oks = [str(disp(kd, a)) for kd, a, b in its if kd == 'ok']
                if oks:
                    if head is not None: L[-1] += f'✓ 全部通过：' + '、'.join(oks)
                    else: L.append('✓ 全部通过：' + '、'.join(oks))
                for kind, a, b in its:
                    if kind == 'info': L.append(f'  · {disp(kind, a)}' + (f'：{cut(b, 600 if str(a).startswith("探路网页") else 100)}' if b else ''))
                    elif kind == 'rep' and (str(a).startswith(REP_KEEP) or '单独重查「' in str(a)): L.append(f'  （细节）{a}：{b}')
            okc = list(dict.fromkeys(c for kind, a, b in rf_lines(k, r) if kind == 'ok' for c in codes(a)))
            if okc: L.append(f"  （通过的编号：{'、'.join(okc)}）")
            if r.get('secs') is not None: L.append(f"（用时 {r.get('secs')} 秒）")
            L.append('')
        return mask('\n'.join(L) + self.ip_text() + self.timing_text())
    def export(self):
        TELE.track('start', 'export')
        if not self.res and not IP_LAST: return {'ok': False, 'msg': '还没有结果，先点「开始体检」做一次每天检查。'}
        fn = os.path.join(desktop(), '代理自检报告_' + time.strftime('%m%d_%H%M') + '.txt')
        try:
            open(fn, 'w', encoding='utf-8-sig').write(self.report_text())
            subprocess.Popen(['explorer', '/select,', fn])
            return {'ok': True, 'msg': os.path.basename(fn)}
        except Exception as e: return {'ok': False, 'msg': str(e)}

EDGE = next((e for e in (os.path.expandvars(r'%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe'),
                         os.path.expandvars(r'%ProgramFiles%\Microsoft\Edge\Application\msedge.exe')) if os.path.exists(e)), None)
if os.environ.get('PSC_NO_EDGE'):   # 12-14 测试用：假装这台电脑没装 Edge（窗口改用默认浏览器，后台渲染只用 Chrome）
    EDGE = None
    try: ip_check._BROWSERS[:] = [b for b in ip_check._BROWSERS if 'edge' not in b.lower()]
    except Exception: pass
TOKEN = secrets.token_urlsafe(16)
LAST_SEEN = [time.time()]
BYE = [0.0]
OPEN_PAGES = set()

class WindowWatch:
    """轮询中断只说明页面暂时没发消息。休眠、最小化时先核实窗口是否还在。"""
    def __init__(self):
        self.missing_since = None

    def should_exit(self, api):
        now = time.time()
        closed = BYE[0] and BYE[0] >= LAST_SEEN[0] and now - BYE[0] > 2
        idle = not (api.busy or api.busy2 or getattr(api, 'dbusy', False) or api.jobs)
        stale = now - LAST_SEEN[0] > 30
        if idle and not KEPT and not OPEN_PAGES and (closed or stale) and not find_win():
            if closed: return True
            # 刚唤醒时系统可能还没恢复窗口列表。等页面轮询或窗口出现，避免一次漏查就退出。
            if self.missing_since is None: self.missing_since = time.monotonic()
            return time.monotonic() - self.missing_since >= 15
        self.missing_since = None
        return False

def serve(api):
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def send(self, code, body, ctype='application/json; charset=utf-8'):
            self.send_response(code); self.send_header('Content-Type', ctype); self.send_header('Cache-Control', 'no-store')
            self.end_headers(); self.wfile.write(body)
        def do_GET(self):
            pth = self.path.split('?')[0]
            if pth in ('/', '/index.html'):
                self.send(200, open(os.path.join(HERE, 'ui.html'), 'rb').read(), 'text/html; charset=utf-8')
            elif pth == '/probe' and PROBE['k'] and self.path.endswith('k=' + PROBE['k']):
                self.send(200, PROBE_HTML.replace('__K__', PROBE['k']).replace('__P__', PROBE['host']).encode('utf-8'), 'text/html; charset=utf-8')
            elif pth == '/probe_go' and PROBE['k'] and self.path.endswith('k=' + PROBE['k']):
                self.send(200, json.dumps({'go': PROBE['go']}).encode())
            elif pth == '/test-window': self.send(200, NOTICE_HTML.encode('utf-8'), 'text/html; charset=utf-8')
            elif pth == '/qr.png' and os.path.exists(os.path.join(HERE, 'qr.png')):
                self.send(200, open(os.path.join(HERE, 'qr.png'), 'rb').read(), 'image/png')
            else: self.send(404, b'{}')
        def do_POST(self):
            pk = {'/probe_result': 'res', '/probe_result2': 'res2'}.get(self.path.split('?')[0])
            if pk and PROBE['k'] and self.path.endswith('k=' + PROBE['k']):
                n = int(self.headers.get('Content-Length') or 0)
                try: PROBE[pk] = json.loads(self.rfile.read(min(n, 200000)) or b'{}')
                except Exception: PROBE[pk] = {}
                return self.send(200, b'{}')
            if self.path.split('?')[0] == '/bye' and self.path.endswith('t=' + TOKEN):   # 12-14：窗口关掉时页面发来，后台 2～3 秒内退出（不用再等 30 秒）
                BYE[0] = time.time(); return self.send(200, b'{}')
            if self.headers.get('X-Token') != TOKEN: return self.send(403, b'{}')
            if self.path == '/api/hold' and not EDGE:
                # 默认浏览器切到别的标签页时，不能靠窗口标题识别。用同一条本机连接感知页面关闭。
                OPEN_PAGES.add(self)
                try:
                    self.send_response(200)
                    self.send_header('Content-Type','application/octet-stream')
                    self.send_header('Cache-Control','no-store')
                    self.end_headers()
                    while not select.select([self.connection], [], [], 15)[0]:
                        self.wfile.write(b' ')
                except OSError: pass
                finally: OPEN_PAGES.discard(self)
                return
            m = self.path.strip('/').split('/')[-1]
            if m not in ('info', 'set_prof', 'start', 'stop', 'recheck', 'notice_ack', 'choice_ack', 'poll', 'export', 'settings', 'set_browsers', 'click', 'feedback', 'send_report', 'help_me', 'help_status', 'help_preview', 'ban_report', 'ban_send', 'open_update', 'open_url', 'ip_parse', 'retry_site', 'rep_info', 'rep_open', 'rep_pick'): return self.send(404, b'{}')
            n = int(self.headers.get('Content-Length') or 0)
            args = json.loads(self.rfile.read(n) or b'[]') if n else []
            LAST_SEEN[0] = time.time()
            BYE[0] = 0.0
            try: r = getattr(api, m)(*args)
            except Exception as e: r = {'error': repr(e)}
            self.send(200, json.dumps(r, ensure_ascii=False).encode('utf-8'))
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    PORT[0] = srv.server_address[1]
    return srv.server_address[1]

RUNF = os.path.join(os.environ.get('LOCALAPPDATA', tempfile.gettempdir()), 'ProxySelfCheck', 'run.json')
SINGLE = [None]
def win_size():
    # 窗口大小跟着屏幕走：屏幕够高就开 960x780，左边不用上下滑；小屏幕（比如 1366x768）就按工作区高度缩
    try:
        r = (ctypes.c_long * 4)(); ctypes.windll.user32.SystemParametersInfoW(0x30, 0, ctypes.byref(r), 0)   # SPI_GETWORKAREA
        w, h = r[2] - r[0], r[3] - r[1]
        return f'--window-size={max(860, min(1120, w - 80))},{max(600, min(WIN_H, h - 40))}'   # 12-14 用户定：默认开大一点（原来 960x780）
    except Exception: return '--window-size=900,640'

WIN_V = 2   # 12-14：默认窗口改大了。Edge 会记住上次的窗口大小（不管 --window-size），升级后第一次打开清掉一次旧记录，之后用户自己拖的大小照样记住
WIN_H = 700   # 12-14 用户定：窗口固定一个大小（按最高的「每天检查」结果页放得下定，首页下面会留一点空），每次打开都一样；屏幕太矮才按屏幕缩
MIN_WIN_H = 620

def _short_win(pl, need=MIN_WIN_H):
    # Edge 记下的窗口里有没有太矮的（而且那块屏幕放得下更高的）
    if not isinstance(pl, dict): return False
    if 'bottom' in pl and 'top' in pl:
        h = pl['bottom'] - pl['top']
        room = (pl.get('work_area_bottom') or 0) - (pl.get('work_area_top') or 0)
        return h < need and room >= need + 20
    return any(_short_win(v, need) for v in pl.values())

def reset_win_once(prof):
    try:
        f = os.path.join(prof, 'Default', 'Preferences')
        old = int(TELE.s.get('win_v') or 0) < WIN_V
        if os.path.exists(f):
            d = json.load(open(f, encoding='utf-8'))
            b = d.get('browser') if isinstance(d.get('browser'), dict) else {}
            if b.get('app_window_placement') is not None:   # 12-14 用户定：固定大小，每次都清掉 Edge 记的窗口大小
                b.pop('app_window_placement', None)
                json.dump(d, open(f, 'w', encoding='utf-8'), ensure_ascii=False)
        if old: TELE.s['win_v'] = WIN_V; _wj(SET_F, TELE.s)
    except Exception: pass

HSEND = {}
def one_daily(names):
    # 12-14 用户：「为什么这个要分开提示？」每天检查对用户是一个按钮，「网络」「Chrome」两段合成一项
    out = []
    for n in names:
        n = '每天检查' if n in (TITLE['quick'], TITLE['browser']) else n
        if n not in out: out.append(n)
    return out

# 12-16 用户定：打开软件时在后台看一次有没有新的正式版，有就在首页提示；点了只打开下载页，不自动下载安装。查不到就不提示，不影响体检
UPDATE_URL = 'https://github.com/Draymond-Sreike/proxy-self-check/releases/latest'
NEWVER = ['']
def ver_key(v):
    m = re.fullmatch(r'v?(\d+)\.(\d+)(?:\.(\d+))?', str(v or '').strip())
    return tuple(int(x or 0) for x in m.groups()) if m else None
def check_update():
    for wait in (3, 60):
        time.sleep(wait)
        u = run(['curl.exe', '-s', '-o', 'NUL', '-w', '%{redirect_url}'] + netargs() + ['--max-time', '10', UPDATE_URL], 15)   # 只看它跳到哪个版本，不下载
        m = re.search(r'/releases/tag/(v[\d.]+)$', u); new = ver_key(m.group(1)) if m else None
        if new:
            if new > (ver_key(VERSION) or (0,)): NEWVER[0] = m.group(1)
            return

def single_instance():
    # 已经有一个在跑：窗口还开着（或正在启动）就提示一下；窗口关了但程序还没退，就重新打开它的窗口
    k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    SINGLE[0] = k32.CreateMutexW(None, False, 'Local\\ProxySelfCheck_single')
    if ctypes.get_last_error() != 183: return
    # 12-14 用户报：刚关掉窗口马上双击，旧的还没退完就提示「已经打开了」。先等旧的退出（最多 6 秒）
    for i in range(12):
        time.sleep(0.5)
        w = find_win() if EDGE and i >= 2 else None   # 12-15：窗口还开着就别等满 6 秒，马上拉到前面
        if w: to_front(w); sys.exit(0)
        k32.CloseHandle(SINGLE[0])
        SINGLE[0] = k32.CreateMutexW(None, False, 'Local\\ProxySelfCheck_single')
        if ctypes.get_last_error() != 183: return
    try: j = json.load(open(RUNF, encoding='utf-8'))
    except Exception: j = {}
    # 12-14 用户报：窗口没了（关掉了 / 没弹出来），程序还在，双击只提示「已经打开了」，找不到窗口。
    # 改成看窗口本身：有窗口就把它拉到最前面；等几秒还没有窗口就重新打开
    for _ in range(16 if EDGE else 0):
        w = find_win()
        if w:
            to_front(w); sys.exit(0)
        time.sleep(0.5)
    if j.get('url') and EDGE:
        subprocess.Popen([EDGE, f"--app={j['url']}", f"--user-data-dir={j.get('prof')}", win_size(), '--no-first-run', '--no-default-browser-check', '--disable-sync', '--disable-extensions'])
    elif j.get('url'):   # 没有 Edge：用默认浏览器重新打开页面
        try: os.startfile(j['url'])
        except Exception: pass
    else:
        ctypes.windll.user32.MessageBoxW(None, '「代理自检」已经打开了（刚打开时要等十几秒窗口才出来）。\n请在任务栏里找它，不用再双击。', '代理自检', 0x40)
    sys.exit(0)

def to_front(w):
    # Windows 常常不让别的程序抢到最前面（只在任务栏闪）→ 依次试三种办法，成了就停
    u = ctypes.windll.user32; u.GetForegroundWindow.restype = ctypes.c_void_p
    H = ctypes.c_void_p(w)
    if u.IsIconic(H): u.ShowWindow(H, 9)
    for go in (lambda: u.SetForegroundWindow(H), lambda: u.SwitchToThisWindow(H, True), lambda: (u.ShowWindow(H, 6), u.ShowWindow(H, 9))):
        go(); time.sleep(0.2)
        if u.GetForegroundWindow() == w: return True
    return False

def find_win():
    # 找「代理自检」的 Edge 窗口（标题就是网页标题）
    u = ctypes.windll.user32; found = []
    buf = ctypes.create_unicode_buffer(256); cls = ctypes.create_unicode_buffer(64)
    @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    def cb(h, _):
        if u.IsWindowVisible(h) or u.IsIconic(h):
            u.GetWindowTextW(h, buf, 256); u.GetClassNameW(h, cls, 64)
            if buf.value == '代理自检' and cls.value.startswith('Chrome_WidgetWin'): found.append(h); return False
        return True
    try: u.EnumWindows(cb, 0)
    except Exception: pass
    return found[0] if found else None
def save_run(url, prof):
    try:
        os.makedirs(os.path.dirname(RUNF), exist_ok=True)
        json.dump({'url': url, 'prof': prof, 'seen': LAST_SEEN[0]}, open(RUNF, 'w', encoding='utf-8'))
    except Exception: pass

if __name__ == '__main__':
    single_instance()
    if not os.environ.get('PSC_NO_UPDATE'): threading.Thread(target=check_update, daemon=True).start()
    rep_migrate()
    threading.Thread(target=sweep_tmp, daemon=True).start()
    ui_api = Api()
    TELE.track('open', 'app')
    port = serve(ui_api)
    url = f'http://127.0.0.1:{port}/#{TOKEN}'
    prof = os.path.join(os.environ.get('LOCALAPPDATA', tempfile.gettempdir()), 'ProxySelfCheck', 'edge')
    save_run(url, prof)
    reset_win_once(prof)
    if EDGE:
        subprocess.Popen([EDGE, f'--app={url}', f'--user-data-dir={prof}', win_size(), '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
                          '--no-first-run', '--no-default-browser-check', '--disable-sync', '--disable-extensions'])
    else:
        os.startfile(url)
    watch = WindowWatch()
    n = 0
    while True:
        time.sleep(1); n += 1
        if n % 5 == 0: save_run(url, prof)
        if watch.should_exit(ui_api):
            for d in list(TMP_LEFT): rm_once(d)
            TELE.flush(); break
