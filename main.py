# 代理自检 v2（2026-12-08 Claude 写）。Windows + Clash Verge Rev（Mihomo），带界面，打包成 exe 给顾客用。
# 合并：代理体检.py v1.2、电脑干净检查_只读.ps1、查IP\check-ip.ps1（只调用）、断线自查的分段判定、断网开关 guard status / off。
# 规矩：默认只读；不 DELETE /connections；不切跳板、不选 DIRECT；会改东西的只有「关闭断网开关」，要二次确认；报告里打码凭据。
import hashlib, os, re, sys, json, time, glob, socket, ctypes, tempfile, threading, subprocess, queue, urllib.request, urllib.parse, winreg
import http.server, secrets

VERSION = 'v4.4.4'
NOT_EXIT_IPS = []          # 出口 IP 不能是这些（比如 VPS 的 IP）；不填就只查是不是海外
BROWSER_SECONDS = 90       # 浏览器实测最长秒数；5 个网站都出现后再看 20 秒就提前结束
NOWIN = 0x08000000         # 子进程不弹黑窗口

HERE = getattr(sys, '_MEIPASS', os.path.dirname(os.path.abspath(__file__)))
def script(name):
    p = os.path.join(HERE, '脚本', name)
    if os.path.exists(p): return p
    src = {'check-ip.ps1': r'..\..\查IP\check-ip.ps1', '电脑干净检查_只读.ps1': r'..\..\电脑干净检查_只读.ps1'}[name]
    return os.path.normpath(os.path.join(HERE, src))
GUARD = r'C:\ProgramData\clash-guard'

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
    base, h = api()
    return json.load(OPENER.open(urllib.request.Request(base + path, headers=h), timeout=timeout))
def q(name): return urllib.parse.quote(name)
def delay(proxy, url, ms=5000):
    try: return get(f'/proxies/{q(proxy)}/delay?timeout={ms}&url={q(url)}', ms / 1000 + 3)['delay']
    except Exception: return None

def run(cmd, timeout=60, enc='utf-8'):
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout, creationflags=NOWIN)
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
def run_elevated(ps1, args='', extra_after='', timeout=300):
    """以管理员身份跑一个 ps1，返回 (输出文本, 退出码)；用户点了「否」返回 (None, None)。"""
    # 不用 tempfile.mkdtemp：3.12 起它只给当前权限访问，管理员写进去的结果普通权限读不了
    d = os.path.join(tempfile.gettempdir(), 'ProxySelfCheck', secrets.token_hex(6)); os.makedirs(d, exist_ok=True)
    LAST_ELEV[0] = d
    out, done, wrap = os.path.join(d, 'out.txt'), os.path.join(d, 'done.txt'), os.path.join(d, 'wrap.ps1')
    body = (f"$ErrorActionPreference='Continue'\n"
            f"try {{ & '{ps1}' {args} *>&1 | Out-File -FilePath '{out}' -Encoding utf8 -Width 400 }} catch {{ \"出错: $_\" | Out-File -FilePath '{out}' -Encoding utf8 -Append }}\n"
            f"$code = $LASTEXITCODE\n{extra_after}\n"
            f"\"$code\" | Out-File -FilePath '{done}' -Encoding ascii\n")
    open(wrap, 'w', encoding='utf-8-sig').write(body)
    owner = ctypes.windll.user32.GetForegroundWindow()   # 顾客刚点卡片，前台就是自检窗口；把它当主人，确认框才会弹到最前面
    try: ctypes.windll.user32.AllowSetForegroundWindow(-1)
    except Exception: pass
    if TICK[0]: TICK[0]('等你点「是」：Windows 弹出了「是否允许更改」，请点「是」。没看到弹窗就点任务栏里闪烁的盾牌图标。')
    r = ctypes.windll.shell32.ShellExecuteW(owner, 'runas', 'powershell.exe',
                                            f'-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{wrap}"', None, 0)
    if r <= 32: return None, None
    if TICK[0]: TICK[0]('已经点了「是」，正在检查，请稍等……')
    t0 = time.time(); end = t0 + timeout; ban = os.path.join(d, 'ban.txt')
    while time.time() < end and not os.path.exists(done):
        time.sleep(1)
        if not TICK[0] or int(time.time() - t0) % 2: continue
        sec = int(time.time() - t0); el = f'{sec // 60} 分 {sec % 60} 秒' if sec >= 60 else f'{sec} 秒'
        try: nf = sum(1 for l in open(ban, encoding='utf-8-sig', errors='replace') if l.startswith('F|')) if os.path.exists(ban) else 0
        except Exception: nf = 0
        TICK[0](f'已经点了「是」，正在检查：' + (f'已读 {nf} 个日志文件，' if nf else '') + f'已用 {el}' + ('（封号排查一般要 2~3 分钟）' if 'ban.txt' in extra_after else '') + '，请稍等……')
    time.sleep(0.5)
    txt = open(out, encoding='utf-8-sig', errors='replace').read() if os.path.exists(out) else ''
    code = open(done).read().strip() if os.path.exists(done) else '超时'
    return txt, code

# ---------------- 各项检查：每个函数用 say(结果, 名称, 详情) / head(标题) 输出 ----------------
# 不通过时显示的标题（内部仍用原名查找）；值是 {'bad': 标题, 'note': 标题}，只给一个字符串就两种都用
DISP = {
    'GLOBAL 没有选直连': 'GLOBAL 选的是直连（DIRECT）',
    '运行模式是「规则」': '运行模式不是「规则」',
    '虚拟网卡（TUN）开着': '虚拟网卡（TUN）没开',
    '海外 UDP 拒绝规则位置正确': '海外 UDP 拒绝规则位置不对',
    'DNS 都交给了 Clash（198.18 开头的假地址）': 'DNS 没有全交给 Clash',
    'UDP 去 Google/Claude 没有走直连': {'bad': 'UDP 去 Google/Claude 有直连', 'note': '没开 TUN，别的程序的 UDP 可能直连'},
    '防火墙默认拦截出站（断网开关在工作）': '断网开关没装（防火墙没有默认拦截出站）',
    '桌面版现有连接都走代理': '桌面版有连接没走代理',
    '出口 IP 不是不该出现的那些': '出口 IP 是不该用的 IP',
    '没有暴露本地 IPv6': '暴露了本地 IPv6',
    '能打开 Google': {'bad': '打不开 Google'},
    '能打开 Claude': {'bad': '打不开 Claude'},
    'Claude 的 UDP 没有走直连': 'Claude 的 UDP 有直连',
    '没有别的代理/VPN 软件在运行': '有别的代理/VPN 软件在运行',
    '没有别的虚拟网卡在用': '有别的虚拟网卡在用',
    '系统代理没有被别的软件占用': '系统代理被别的软件占用了',
    'v2rayN 拦掉了 UDP 443（QUIC）': 'v2rayN 没拦 UDP 443（QUIC）',
    'v2rayN 没有让 Google/Claude 直连': 'v2rayN 让 Google/Claude 直连了',
    '现在去 Google/Claude 的连接没有直连': '现在去 Google/Claude 的连接有直连',
    '打开 Google/Claude 时 0 条直连': '打开 Google/Claude 时有直连',
    '没发现已知木马特征': '发现已知木马特征',
    'winlogon 里没有没签名的 DLL': {'bad': 'winlogon 里有没签名的 DLL'},
    '放行 Clash 的规则都在': '放行 Clash 的规则缺了',
    '没有别的程序偷偷放行': '有别的程序偷偷放行',
    '自动修复任务在（重启后会自己恢复）': '自动修复任务不在',
    '断网开关整体在工作': '断网开关没在工作',
    '断网开关已关闭，防火墙恢复原样': '断网开关没关干净',
    '电脑时区和出口 IP 一致': {'note': '电脑时区和出口 IP 不一致'},
    'WebRTC 没有露出真实 IP': {'bad': 'WebRTC 露出了真实 IP'},
}
def disp(kind, a):
    v = DISP.get(a)
    if not v or kind not in ('bad', 'note'): return a
    return v if isinstance(v, str) else v.get(kind, a)

class Out:
    def __init__(self, emit): self.emit, self.fails, self.skipped, self.blocked = emit, [], False, ''
    def say(self, ok, name, detail=''):
        if ok is False: self.fails.append(name)
        self.emit(('ok' if ok is True else 'bad' if ok is False else 'note'), name, detail)
    def head(self, t): self.emit('head', t, '')
    def info(self, name, detail=''): self.emit('info', name, detail)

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
def global_check(o, mode, EXIT):
    # 封号顾客1：GLOBAL 没人选过，停在第一个成员 DIRECT；托盘里点一下「全局」，claude.ai 就用国内 IP 直连了
    gc, gt = leaf('GLOBAL')
    path = ' → '.join(gc)
    direct = gt in DIRECT_T or gc[-1] == 'DIRECT'
    if direct and mode == 'global':
        o.say(False, '现在正在直连（全局模式 + GLOBAL 选了直连）', f'{path}。现在所有网站都用国内真实 IP 出去，不要登录 Claude / Google；先在 Clash Verge 里切回「规则」模式，再告诉帮你配置的人')
    o.say(not direct, 'GLOBAL 没有选直连', path + ('' if not direct else '。切到「全局」模式就会直连，用国内真实 IP 连 Claude，容易封号；不要切全局，并告诉帮你配置的人'))
    if direct: return
    if gt.startswith('Reject') or gc[-1] == 'REJECT':
        o.say(None, 'GLOBAL 选的是「拒绝」', path + '。不会泄露，但切到「全局」模式会完全上不了网，别切全局')
    elif EXIT:
        ec, _ = leaf(EXIT)
        if ec[-1] != gc[-1]:
            o.say(None, 'GLOBAL 和出口用的不是同一个节点', f'GLOBAL：{path}；出口：{" → ".join(ec)}。切到「全局」模式时出口 IP 会变，别切全局')

SVC_USERS = r'C:\ProgramData\clash-verge-service\users'
def gd_parse(line):
    # 一行日志 → (时间, 目标)；只认含 GLOBAL[DIRECT] 的行
    ts = re.search(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2})?', line)
    tg = re.findall(r'(?:-->|\])\s*([^\s\[\]]+?):\d+\s', line)
    return ((ts.group(0).replace('T', ' ') if ts else ''), tg[-1] if tg else line.strip()[:80])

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
    if hits:
        key = [h for h in hits if re.search(r'claude|anthropic|google|youtube|gstatic', h[1])]
        last = '；'.join(f'{t} {d}' for t, d in hits[-5:])
        o.say(None, '日志里有走过直连的记录（GLOBAL[DIRECT]）', f'{where}最近 30 天 {len(hits)} 条' + (f'，其中 Claude/Google 相关 {len(key)} 条' if key else '') + f'。最近几条：{last}。说明以前切过「全局」模式，告诉帮你配置的人')
    elif nf: o.info('日志里没有走过直连的记录', f'{where}查了 {nf} 个日志文件（最近 30 天）')

def quick_check(o):
    o.head('Clash')
    cfg = None
    for i in range(6):
        try: cfg = get('/configs'); break
        except Exception as e:
            err = repr(e)[:200]
            if 'external-controller' in str(e) or isinstance(e, FileNotFoundError):
                v = find_v2rayn()
                if v: return v2rayn_quick(o, v)
                o.say(False, '连不上 Clash 控制接口', '打开 Clash Verge → 设置 → 「外部控制」打开'); return None
            time.sleep(5)
    if not cfg:
        v = find_v2rayn()
        if v: return v2rayn_quick(o, v)
        o.say(False, 'Clash 没在运行', '打开 Clash Verge，等 1 分钟后再点「快速体检」（' + err + '）'); return None
    mode = cfg.get('mode', '').lower()
    o.say(mode == 'rule', '运行模式是「规则」', cfg.get('mode'))
    o.say((cfg.get('tun') or {}).get('enable') is True, '虚拟网卡（TUN）开着', str((cfg.get('tun') or {}).get('enable')))

    MODE[0] = 'clash'; VPROXY[0] = None
    dnsbg = dns_sites_start()   # 三个 DNS 泄露测试网站比较慢，先在后台跑，最后再收结果
    o.head('规则')
    rules = get('/rules')['rules']
    idx = lambda pred: next((i for i, r in enumerate(rules) if pred(r)), -1)
    EXIT = rules[-2]['proxy'] if len(rules) >= 2 and rules[-2]['type'] == 'Match' else None
    geo = idx(lambda r: r['type'] == 'GeoSite' and 'geolocation-!cn' in r['payload'] and r['proxy'] != 'REJECT')
    udp = idx(lambda r: r['type'] == 'AND' and 'udp' in r['payload'].lower() and r['proxy'] == 'REJECT')
    cn = idx(lambda r: r['type'] in ('RuleSet', 'GeoSite', 'GeoIP') and r['proxy'] == 'DIRECT' and 'cn' in r['payload'].lower() and '!cn' not in r['payload'].lower())
    o.say(geo >= 0 and udp == geo + 1 and (cn < 0 or udp < cn), '海外 UDP 拒绝规则位置正确', f'海外名单第 {geo+1} 条，UDP 拒绝第 {udp+1} 条，国内名单第 {cn+1} 条')
    o.say(EXIT not in (None, 'DIRECT', 'REJECT') and rules[-1]['type'] == 'Match' and rules[-1]['proxy'] == 'REJECT',
          '最后两条是「其余走出口」和「兜底拒绝」', str([(r['type'], r['proxy']) for r in rules[-2:]]))

    o.head('策略组')
    global_check(o, mode, EXIT)
    if EXIT:
        ex = get('/proxies/' + q(EXIT))
        o.say('DIRECT' not in ex.get('all', []), f'出口组「{EXIT}」里没有直连', '当前：' + str(ex.get('now')))
        cur, chain = ex.get('now'), [EXIT]
        for _ in range(5):
            if not cur: break
            chain.append(cur); p = get('/proxies/' + q(cur))
            if p.get('type') not in ('Selector', 'URLTest', 'Fallback', 'LoadBalance'): break
            cur = p.get('now')
        o.info('出口链路', ' → '.join(chain))
        for name in ('跳板', '前置机场'):
            try: o.info(f'「{name}」当前选的是', get('/proxies/' + q(name))['now'])
            except Exception: pass

    nf, hits, denied = global_direct_log()
    gd_report(o, nf, hits, '')
    if denied: o.info('Clash 服务日志要管理员权限才能看', '这里没查；点「深度检查」（会弹「是否允许更改」）时会一起查')

    net_part(o)

    o.head('DNS 和 UDP')
    hosts = ['www.google.com', 'accounts.google.com', 'www.youtube.com']   # claude.ai 放到最后，探路通过才发
    def fip(h):
        try: return socket.gethostbyname(h)
        except Exception: return None
    fips = {h: fip(h) for h in hosts}
    o.say(all(ip and ip.startswith('198.18.') for ip in fips.values()), 'DNS 都交给了 Clash（198.18 开头的假地址）', ', '.join(f'{h}={ip}' for h, ip in fips.items()))
    for h, ip in fips.items():
        if not ip or not ip.startswith('198.18.'): continue   # 只往假 IP 发（进 TUN 由 Clash 按规则处理），绝不直接发到真实 IP
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            for _ in range(3): s.sendto(os.urandom(1200), (ip, 443))
            s.close()
        except Exception: pass
    time.sleep(2)
    conns = [c for c in (get('/connections').get('connections') or []) if c['metadata'].get('network') == 'udp' and c['metadata'].get('host') in hosts]
    direct = [c for c in conns if c['chains'][0] == 'DIRECT' or (not c['rule'] and mode == 'rule')]
    if conns: o.say(not direct, 'UDP 去 Google/Claude 没有走直连', f"Google/YouTube {len(conns)} 条，走 {sorted(set(c['chains'][0] for c in conns))}" + (f'；直连 {len(direct)} 条！' if direct else ''))
    else: o.say(True, 'UDP 去 Google/Claude 没有走直连', '都被拒绝规则拦下了')

    chrome_daily(o)
    other_browsers(o)
    location_check(o)
    rules_update(o)
    tun_on = (cfg.get('tun') or {}).get('enable') is True
    claude_code(o, tun_on); claude_desktop(o, tun_on)

    o.head('断网开关（简单看）')
    v = ps("(Get-NetFirewallProfile | Select -Expand DefaultOutboundAction) -join ','", 20)
    fw = 'Allow' not in v and 'Block' in v
    o.say(fw, '防火墙默认拦截出站（断网开关在工作）', (v or '查不到') + ('' if fw else '。没装断网开关时，代理一断，电脑会直接用国内 IP 连网。请帮你配置的人装上（右边「断网开关」那张卡片）'))

    other_proxies(o, cfg)
    segments(o, EXIT)
    dns_sites(o, dnsbg)
    claude_last(o, EXIT)
    return cfg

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
    ts = [threading.Thread(target=run, args=(['curl.exe', '-s'] + netargs() + ['-o', 'NUL', '--max-time', '4', f'https://{tok}-{i}.d.ip.net.coffee/pixel.gif'], 8), daemon=True) for i in range(1, rounds + 1)]
    for t in ts: t.start()
    for t in ts: t.join(10)
    time.sleep(2)
    servers = []
    for _ in range(3):
        try: servers = json.loads(curl(f'https://ip.net.coffee/api/dns/result/{tok}')).get('dns_servers') or []
        except Exception: servers = []
        if servers: break
        time.sleep(2)
    rows = []
    for ip in servers[:20]:
        try: g = json.loads(curl(f'https://ip.net.coffee/api/geoip/{ip}'))
        except Exception: g = {}
        rows.append((ip, (g.get('country_code') or '').upper(), ' '.join(x for x in (g.get('country'), g.get('city'), g.get('isp')) if x)))
    return rows

def dns_sites_start():
    res = {}
    def one(key, fn):
        try: res[key] = fn()
        except Exception as e: res[key] = e
    def rend():   # 两个要跑 JS 的网站用无界面浏览器，按顺序跑（共用一个浏览器临时目录）
        for key, url in (('BrowserLeaks', 'https://browserleaks.com/dns'), ('IPPure', 'https://ippure.com/DNS-Leak-Detect.html')):
            if not ip_check: res[key] = RuntimeError('缺查 IP 模块'); continue
            one(key, lambda: dns_rows(ip_check._render(url, None, budget_ms=30000, timeout=90)))
    ts = [threading.Thread(target=rend, daemon=True), threading.Thread(target=lambda: one('net.coffee 深度测试', dns_coffee), daemon=True)]
    for t in ts: t.start()
    return ts, res

DNS_URL = {'BrowserLeaks': 'https://browserleaks.com/dns', 'IPPure': 'https://ippure.com/DNS-Leak-Detect.html', 'net.coffee 深度测试': 'https://ip.net.coffee/dns/'}
def dns_sites(o, bg):
    ts, res = bg
    o.head('DNS 泄露测试网站')
    end = time.time() + 120
    for t in ts: t.join(max(1, end - time.time()))
    for key in ('BrowserLeaks', 'IPPure', 'net.coffee 深度测试'):
        r = res.get(key)
        name = f'{key}：DNS 服务器没有在国内'
        if r is None or isinstance(r, Exception) or not r:
            o.say(None, f'{key} 这次没查到', '（' + ('超时' if r is None else str(r)[:60] if isinstance(r, Exception) else '网页没给结果') + f'），可以在浏览器里打开 {DNS_URL[key]} 自己看'); continue
        cn = [x for x in r if x[1] == 'CN']
        ccs = sorted(set(x[1] for x in r if x[1]))
        eg = cn[0][2][:50] if cn and cn[0][2].startswith(cn[0][0]) else (cn[0][0] + ' ' + cn[0][2][:40] if cn else '')
        if cn: o.say(False, name, f'有 {len(cn)} 个 DNS 服务器在中国（如 {eg}）：DNS 漏回国内了，告诉帮你配置的人')
        else: o.say(True, name, f'{len(r)} 个 DNS 服务器，都在 {"、".join(ccs) or "海外"}' + (f'（{r[0][2][:50]}）' if r else ''))

# ---------------- 先探路、后实测（v4.4）：体检本身绝不能用国内 IP 碰 Claude ----------------
CLAUDE_HOSTS = ('claude.ai', 'claude.com', 'anthropic.com', 'api.anthropic.com', 'statsig.anthropic.com', 'claudeusercontent.com')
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
def geosite_has(code, host):
    attr = None
    if '@' in code: code, attr = code.split('@', 1)
    f = geo_files('geosite.dat')
    if not f: return None
    b, e = geo_entry(f, code)
    if b is None: return None
    if e is False: return False
    h = host.lower()
    for f1, v in _fields(b, e[0], e[1]):
        if f1 != 2: continue
        typ, val, attrs = 0, '', set()
        for f2, v2 in _fields(b, v[0], v[1]):
            if f2 == 1: typ = v2
            elif f2 == 2: val = b[v2[0]:v2[1]].decode('utf-8', 'replace').lower()
            elif f2 == 3:
                for f3, v3 in _fields(b, v2[0], v2[1]):
                    if f3 == 1: attrs.add(b[v3[0]:v3[1]].decode('utf-8', 'replace'))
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
            if main and any((P.get(m) or {}).get('type') in DIRECTS for m in mem):
                return hops, 'direct', f'策略组「{cur}」里有直连选项，一点错就直连'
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
def clash_sim(host, proc, net='tcp', port=443):
    if 'rules' not in SIMC:
        c = get('/configs')
        SIMC.update(rules=get('/rules')['rules'], P=get('/proxies')['proxies'], mode=str(c.get('mode', '')).lower(), nofind=str(c.get('find-process-mode', '')).lower() == 'off', ip={})
    if host not in SIMC['ip']:
        try: SIMC['ip'][host] = next((a['data'] for a in get(f'/dns/query?name={q(host)}&type=A').get('Answer') or [] if a.get('type') == 1), None)
        except Exception: SIMC['ip'][host] = None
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

def gate_static(o, proc, label, probe_proc=None):
    # 第 1、2 步：模拟 Claude 会走哪条路；再挑一个「五样全同」的探路网站。返回探路网站域名，不合格返回 None
    o.head(f'先探路（{label}，不碰 Claude）')
    SIMC.clear(); RSET.clear()
    pp = probe_proc or proc
    R = {h: route_of(h, proc) for h in CLAUDE_HOSTS}
    for h, r in R.items():
        if r['kind'] == 'direct': o.say(False, 'Claude 会走直连，别用', f"{h}：{r['rule']}；{r['why']}"); return None
        if r['kind'] == 'reject': o.say(False, 'Claude 被规则拦掉了', f"{h}：{r['rule']}"); return None
        if r['kind'] != 'proxy': o.say(None, '没法确认 Claude 走哪条路，所以不做实测', f"{h}：{r['why']}"); return None
    c = R['claude.ai']
    o.say(True, 'Claude 走代理（按规则一条条模拟）', f"claude.ai 命中{c['rule']}；链路 {ct(c['chain'])}")
    other = [h for h, r in R.items() if r['chain'] != c['chain']]
    if other: o.say(None, 'Claude 的几个域名走的链路不一样，没法用一个探路网站代表', '、'.join(f"{h}（{ct(R[h]['chain'])}）" for h in other)); return None
    U = route_of('claude.ai', proc, 'udp')
    if U['kind'] == 'reject': o.say(True, 'Claude 的 UDP 443（QUIC）被拦掉了', U['rule'])
    elif U['kind'] == 'proxy' and U['chain'] == c['chain']: o.say(True, 'Claude 的 UDP 443 和 TCP 走同一个出口', U['rule'])
    elif U['kind'] == 'unknown': o.say(None, '没法确认 Claude 的 UDP 443 走哪', U['why']); return None
    else: o.say(False, 'Claude 的 UDP 443 会走直连或别的出口', f"{U['rule']}；{U['why']}。加一条规则拦掉 UDP 443"); return None
    if pp != proc:
        names = {proc.lower(), pp.lower()}
        rules = SIMC.get('rules') or []
        if any(re.sub(r'[-_]', '', r['type']).lower().startswith('process') and (str(r.get('payload', '')).lower() in names or 'regex' in r['type'].lower() or 'path' in r['type'].lower()) for r in rules):
            o.say(None, '探路程序和 Claude 程序不同，规则里又按程序分流', f'{pp} 和 {proc} 可能走不同的路，没法探路'); return None
    best = None
    for h in PROBE_HOSTS:
        r = route_of(h, pp)
        if r['kind'] != 'proxy': continue
        same_rule = r['idx'] == c['idx']
        if r['chain'] != c['chain']: continue
        if r['ipr'] != c['ipr'] or (r['ipr'] and not same_rule): continue
        if dns_kind(h) != dns_kind('claude.ai'): continue
        if same_rule: best = (h, r); break
        best = best or (h, r)
    if not best: o.say(None, '找不到和 Claude 走同一条路线的探路网站，所以不做实测', '探路网站要和 Claude 走同一条规则或同一条完整链路、同样的 DNS 处理、同一个程序'); return None
    h, r = best
    five = [('规则', '同一条规则' if r['idx'] == c['idx'] else f"探路网站命中{r['rule']}，Claude 命中{c['rule']}"),
            ('链路', ct(r['chain'])), ('协议端口', 'TCP 443'), ('DNS', dns_kind(h)),
            ('程序', pp if pp == proc else f'{pp}（Claude 是 {proc}；规则里没有按这两个程序分流）')]
    same = r['idx'] == c['idx']
    o.say(True, f'探路网站 {h} 和 Claude 走同一条路线' + ('（命中同一条规则）' if same else '（命中的规则不同，但整条链路完全一样）'), '；'.join(f'{a}：{b}' for a, b in five))
    return h

def judge_trace(o, tr, label):
    loc = (re.search(r'^loc=(\w+)', tr or '', re.M) or [None, None])[1]
    ip = (re.search(r'^ip=(\S+)', tr or '', re.M) or [None, None])[1]
    if not loc: o.say(None, f'{label}探路网站没打开', '探路没结果，就不碰 Claude'); return None
    if loc in BADLOC: o.say(False, f'{label}探路发现出口在 {loc}', f'IP {ip}。Claude 会看到同样的地区，别用，先修代理'); return None
    o.say(True, f'{label}探路通过：出口在 {loc}', f'IP {ip}')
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
    if not px and not tun: o.say(False, 'Claude Code 会直连', '没开 TUN，也没设 HTTPS_PROXY。Claude Code 不认系统代理，会用国内 IP 直连。打开 TUN，或设置环境变量 HTTPS_PROXY=http://127.0.0.1:代理端口'); return
    if px and not re.match(r'https?://(127\.0\.0\.1|localhost):\d+', px): o.say(None, 'Claude Code 的代理不是本机代理软件', f'{px}：没法确认它走哪，探路跳过'); return
    node = run(['where', 'node'], 10).splitlines()
    node = next((x.strip() for x in node if x.strip().lower().endswith('.exe')), None)
    if not node: o.info('Claude Code 探路', '电脑上没有 node，没法探路；按上面的设置看' + ('没问题' if tun or px else '')); return
    proc = 'claude.exe' if os.path.exists(native) else 'node.exe'
    if o.fails: o.say(None, 'Claude Code 没探路', '上面有红色项，先修好'); return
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
    try: tr = subprocess.run([node, '-e', JS, h], capture_output=True, timeout=25, env=e2, creationflags=NOWIN).stdout.decode('utf-8', 'replace')
    except Exception: tr = ''
    judge_trace(o, tr, 'Claude Code（node）')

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
            o.say(not bad, '桌面版现有连接都走代理', f'看了 {len(cs)} 条现有连接（只看，没新开）' + (f'；直连 {len(bad)} 条：{"、".join(map(str, bad[:5]))}' if bad else ''))
            return
    if not desk: o.info('Claude 桌面版', '没在运行（不会替你打开），按设置推断')
    else: o.info('Claude 桌面版', '在运行，但现在看不到它的连接，按设置推断')
    if tun: o.say(True, '桌面版会走代理（推断）', 'TUN 开着，所有程序都进代理')
    else: o.say(None, '桌面版只靠系统代理（推断）', '没开 TUN 时，桌面版个别连接可能不走代理。建议打开 TUN')

def net_part(o):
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
        o.say(c not in (None, 'CN', 'HK', 'MO'), '出口 IP 在海外', f"{exit_ip} {c} {j.get('org') or ''}")
        if NOT_EXIT_IPS: o.say(exit_ip not in NOT_EXIT_IPS, '出口 IP 不是不该出现的那些', exit_ip)
    except Exception:
        o.say(False, '出口 IP', '查不到（海外可能还没通，等 1 分钟再试）')
    o.info('国内网站看到的是本地 IP（正常）', curl_direct('https://myip.ipip.net')[:60])
    v6 = curl_direct('https://api64.ipify.org')
    o.say(':' not in v6, '没有暴露本地 IPv6', v6 or '（无返回）')
    v6_check(o)
    if exit_ip: ip_type(o, exit_ip)
    if exit_ip: tz_check(o, exit_ip)

    o.head('能不能打开 Google')
    gc = run(['curl.exe', '-s'] + netargs() + ['-o', 'NUL', '-w', '%{http_code}', '--max-time', '15', 'https://www.google.com/generate_204'], 25)
    o.g_ok = gc == '204'
    o.say(o.g_ok, '能打开 Google', '正常' if o.g_ok else f'打不开（{"超时" if gc in ("", "000") else "返回 " + gc}）')

def claude_last(o, EXIT=None):
    # 快速体检最后一步：前面所有检查（含并行的 DNS 泄露网站）都做完、一条红色都没有，才先探路、再碰 Claude
    GATE['quick'] = False; o.usable = False
    if o.fails:
        o.head('能不能打开 Claude（最后才测）')
        o.say(None, '能打开 Claude', '没测：上面有红色项，先修好再测（检查本身也不能用国内 IP 碰 Claude）'); return
    host = gate_static(o, 'curl.exe', '快速体检')
    tr0 = ''
    for _ in range(3 if host else 0):   # 住宅出口偶尔慢，探路最多试 3 次
        tr0 = curl(f'https://{host}/cdn-cgi/trace')
        if 'loc=' in tr0: break
    pip = judge_trace(o, tr0, '') if host else None
    o.head('能不能打开 Claude（最后才测）')
    if not pip or o.fails:
        o.say(None, '能打开 Claude', '没测：探路没通过，见上面「先探路」'); return
    GATE['quick'] = True
    tr = curl('https://claude.ai/cdn-cgi/trace')
    loc = (re.search(r'^loc=(\w+)', tr, re.M) or [None, None])[1]
    cip = (re.search(r'^ip=(\S+)', tr, re.M) or [None, None])[1]
    c_ok = bool(loc) and loc not in BADLOC
    o.say(c_ok, '能打开 Claude', f'Claude 看到你在 {loc}（IP {cip}）' if loc else '打不开（超时）')
    o.usable = bool(getattr(o, 'g_ok', False) and c_ok)
    if MODE[0] == 'clash':
        try: ip = socket.gethostbyname('claude.ai')
        except Exception: ip = ''
        if ip.startswith('198.18.'):   # 只往假 IP 发（进 TUN 由 Clash 按规则处理）
            try:
                so = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                for _ in range(3): so.sendto(os.urandom(1200), (ip, 443))
                so.close()
            except Exception: pass
            time.sleep(2)
            cs = [c for c in (get('/connections').get('connections') or []) if c['metadata'].get('network') == 'udp' and c['metadata'].get('host') == 'claude.ai']
            d = [c for c in cs if not c['chains'] or c['chains'][0] == 'DIRECT' or not c.get('rule')]
            o.say(not d, 'Claude 的 UDP 没有走直连', (f"{len(cs)} 条，走 {sorted(set(c['chains'][0] for c in cs))}" if cs else '都被拒绝规则拦下了') + (f'；直连 {len(d)} 条！' if d else ''))
        if EXIT:
            r = [delay(EXIT, 'https://claude.ai/favicon.ico') for _ in range(5)]
            o.info('Claude（经出口）测速', ' '.join('断' if v is None else f'{v}ms' for v in r))

def tz_check(o, ip):
    # 电脑时区 和 出口 IP 所在时区比一下（用当前 UTC 偏移比，避开 Windows 时区名）
    name = '电脑时区和出口 IP 一致'
    try:
        d = json.loads(curl(f'http://ip-api.com/json/{ip}?fields=status,timezone,offset'))
        ipoff, iptz = d.get('offset'), d.get('timezone') or ''
        if d.get('status') != 'success' or ipoff is None: raise ValueError
    except Exception:
        o.say(None, '电脑时区（没查到 IP 的时区）', '查不到出口 IP 的时区，等一下再体检一次'); return
    lt = time.localtime()
    sysoff = lt.tm_gmtoff if lt.tm_gmtoff is not None else -(time.altzone if lt.tm_isdst else time.timezone)
    f = lambda sec: f"UTC{'+' if sec >= 0 else '-'}{abs(int(sec)) // 3600}" + (f":{abs(int(sec)) // 60 % 60:02d}" if abs(int(sec)) // 60 % 60 else '')
    if int(sysoff) == int(ipoff): o.say(True, name, f'电脑 {f(sysoff)}，IP 在 {iptz}（{f(ipoff)}）')
    else: o.say(None, name, f'不一致：电脑是 {f(sysoff)}，IP 在 {iptz}（{f(ipoff)}）。建议把电脑时区改成 {iptz} 对应的时区（Windows 设置 → 时间和语言 → 日期和时间）')

def ip_type(o, ip):
    txt = run(['powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', script('check-ip.ps1'), ip], 60)
    if not txt: o.say(None, '出口 IP 类型', '查不到'); return
    for line in txt.splitlines():
        s = line.strip()
        if s.startswith('ip-api :') or s.startswith('ISP') or s.startswith('AS'): pass
        if not s.startswith('- '): continue
        s = s[2:]
        if s.startswith('GOOD'): o.say(True, '出口 IP 是宽带运营商自己的 IP', s.split('(')[-1].rstrip(')'))
        elif 'hosting' in s: o.say(False, '出口 IP 被数据库标成机房 IP', '容易被 Google/Claude 风控')
        elif 'proxy/VPN' in s: o.say(False, '出口 IP 被数据库标成代理/VPN', '')
        elif 'leased' in s: o.info('出口 IP 来源（给配置的人看）', '运营商的 IP 段，由代理商转租：' + s.split(':', 1)[-1].strip())
        elif 'not a known US carrier' in s: o.info('出口 IP 来源（给配置的人看）', '不是美国常见宽带运营商')
        elif 'mobile' in s: o.info('出口 IP 来源（给配置的人看）', '手机网络')
        elif 'business' in s: o.info('出口 IP 来源（给配置的人看）', '企业专线')
    m = re.search(r'AS\s*:\s*(.+)', txt)
    if m: o.info('出口 IP 所属网络', m.group(1).strip())

def other_proxies(o, cfg, mine=None):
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
    o.say(not names, '没有别的代理/VPN 软件在运行', '、'.join(sorted(names)) if names else '')
    try:
        ad = json.loads(ps("Get-NetAdapter | ? Status -eq 'Up' | Select Name,InterfaceDescription | ConvertTo-Json", 30) or '[]')
        ad = ad if isinstance(ad, list) else [ad]
        vpn = [f"{a['Name']}（{a['InterfaceDescription']}）" for a in ad if a['Name'] != 'Mihomo' and 'Meta Tunnel' not in a['InterfaceDescription']
               and re.search(r'TAP|WireGuard|Wintun|VPN|Tunnel|TUN\b|Tailscale|ZeroTier', a['InterfaceDescription'], re.I)]
        o.say(not vpn, '没有别的虚拟网卡在用', '、'.join(vpn))
    except Exception: o.say(None, '虚拟网卡', '查不到')
    try:
        k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\Internet Settings')
        def rv(n):
            try: return winreg.QueryValueEx(k, n)[0]
            except OSError: return None
        en, srv, pac = rv('ProxyEnable'), rv('ProxyServer') or '', rv('AutoConfigURL') or ''
        port = str((cfg or {}).get('mixed-port') or '')
        bad = (en and port and not srv.endswith(':' + port)) or (pac and port not in pac)
        o.say(None if bad else True, '系统代理没有被别的软件占用', f'开关={en} 地址={srv or "无"} PAC={pac or "无"}（本机{"代理软件" if mine else " Clash"}端口 {port}）')
    except Exception: pass

def segments(o, EXIT):
    o.head('分段测速（哪一段坏了）')
    G204 = 'https://www.gstatic.com/generate_204'
    T = {'国内': ('DIRECT', 'https://www.aliyun.com/'), '国外对照1': ('DIRECT', 'https://www.debian.org/'),
         '国外对照2': ('DIRECT', 'https://www.cam.ac.uk/')}
    try: get('/proxies/' + q('跳板')); T['跳板'] = ('跳板', G204)
    except Exception: pass
    if EXIT: T['出口'] = (EXIT, G204); pass   # Claude 那一段放到快速体检最后（探路通过才测）
    gw = None
    out = run(['route', 'print', '-4', '0.0.0.0'], 10, 'gbk')
    gws = [l.split()[2] for l in out.splitlines() if l.strip().startswith('0.0.0.0') and len(l.split()) >= 5]
    gws = [g for g in gws if g[0].isdigit() and not g.startswith('198.18.')]
    gw = gws[0] if gws else None
    rounds = []
    for _ in range(5):
        r = {}
        th = [threading.Thread(target=lambda k=k, v=v: r.__setitem__(k, delay(*v))) for k, v in T.items()]
        [t.start() for t in th]; [t.join() for t in th]
        p = run(['ping', '-n', '1', '-w', '1000', gw], 5, 'gbk') if gw else ''
        m = re.search(r'[=<](\d+)ms', p)
        r['Wi-Fi/网线'] = int(m.group(1)) if m and 'TTL' in p.upper() else None
        rounds.append(r); time.sleep(1)
    show = lambda v: '断' if v is None else f'{v}ms'
    for k in ['Wi-Fi/网线'] + list(T):
        o.info(k, ' '.join(show(r.get(k)) for r in rounds))
    bad = lambda k: k in rounds[0] and sum(r.get(k) is None for r in rounds) >= 3
    if bad('Wi-Fi/网线') or bad('国内'): v, ok = '连国内都在断 → 是 Wi-Fi 或宽带的问题，跟代理无关。重连 Wi-Fi、重启路由器或换手机热点试试。', None
    elif bad('国外对照1') and bad('国外对照2') and (bad('跳板') or bad('出口')): v, ok = '国外对照网站也在断 → 是宽带出国线路在堵，不是代理的问题。等一会儿或换手机热点。', None
    elif bad('跳板'): v, ok = '只有跳板这段在断 → 跳板（VPS 或机场节点）有问题，告诉帮你配置的人。', None
    elif bad('出口'): v, ok = '跳板是好的，出口那段在断 → 住宅 IP 那边的问题，告诉帮你配置的人。', None
    elif bad('Claude'): v, ok = '线路都好，只有 Claude 连不上 → 可能是 Claude 自己的问题，等一会儿再试。', None
    else:
        few = [k for k in ['Wi-Fi/网线'] + list(T) if 0 < sum(r.get(k) is None for r in rounds) < 3]
        v, ok = '各段都正常。' + (f'（{"、".join(few)} 偶尔断 1、2 次，5 次里断 3 次以上才算有问题）' if few else ''), True
    o.say(ok, '分段结论', v + ('（只影响网速，不会泄露）' if ok is None else ''))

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
    if not L: o.info(f'{name} 语言', '读不到，跟着 Windows 系统语言'); return
    zh = [x for x in L if x.lower().startswith('zh')]
    how = f'在 {name} 设置 → 语言，把 English (United States) 移到最上面，删掉中文'
    if L[0].lower().startswith('zh'): o.say(None, f'{name} 语言是中文', f'现在是 {",".join(L)}，网站能看到你优先用中文。建议{how}')
    elif zh: o.say(None, f'{name} 语言里还有中文', f'现在是 {",".join(L)}，列表里还有中文，网站也能看到。建议在 {name} 设置 → 语言里删掉中文')
    else: o.say(True, f'{name} 语言是英文', ','.join(L))

def chrome_settings(o, prof, ls):
    doh = (ls.get('dns_over_https') or {}).get('mode', '')
    try:
        pref = json.load(open(os.path.join(UD, prof, 'Preferences'), encoding='utf-8'))
        doh = ((pref.get('dns_over_https') or {}).get('mode')) or doh
    except Exception: pref = {}
    lang_check(o, BR['name'], ls, pref)
    o.say(doh != 'secure', f"{BR['name']} 没开「安全 DNS」", doh or '默认（关）')
    bad = []
    for mf in glob.glob(os.path.join(UD, prof, 'Extensions', '*', '*', 'manifest.json')):
        try:
            m = json.load(open(mf, encoding='utf-8-sig'))
            perms = [str(p) for p in (m.get('permissions') or []) + (m.get('optional_permissions') or [])]
            if 'proxy' in perms:
                n = m.get('name', '')
                bad.append(n if not n.startswith('__MSG') else os.path.basename(os.path.dirname(os.path.dirname(mf))))
        except Exception: pass
    o.say(None if bad else True, f"没有能改代理的 {BR['name']} 插件", '、'.join(sorted(set(bad))) + ('（如果是 SwitchyOmega/VPN 插件，请关掉）' if bad else ''))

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
        if doh == 'secure': o.say(False, f'{name} 开了「安全 DNS」', '会绕开 Clash 的 DNS，请在这个浏览器的设置里关掉')
        vg = [v for v in vpn if 'global' in v.lower()]
        if vg: o.say(None, f'{name} 的设置文件里记着自带 VPN 开着', f'界面上可能显示关着（设置文件不一定准）。请在 {name} 设置里看一眼' + ('「使用 Microsoft Edge 安全网络」' if name == 'Edge' else '「VPN」') + '，开着就关掉。' + ('要用 Edge 上 Claude，先做一次「浏览器实测」选 Edge，以实测结果为准。' if name == 'Edge' else '') + '（' + '、'.join(vg[:2]) + '）')
        elif vpn: o.say(None, f'{name} 可能开着自带的 VPN / 代理', '、'.join(vpn[:3]) + '。自带 VPN 会绕开 Clash，用它打开 Claude/Google 前请关掉（Edge 叫「安全网络」，Opera 叫「VPN」）')
        if ext: o.say(None, f'{name} 有能改代理的插件', '、'.join(ext) + '（如果是 SwitchyOmega/VPN 插件，请关掉）')
        if doh != 'secure' and not vpn and not ext: o.say(True, f'{name} 没发现自带 VPN、安全 DNS、代理插件', '')
        if name == 'Edge': lang_check(o, name, ls, pref)
        if name != 'Edge': o.info(f'{name}：目前只能实测 Chrome 和 Edge', f'如果你用 {name} 上 Claude，请点「请人帮我看」联系我们，配合测试后会更新软件')
    if not found: o.info('除了 Chrome，没找到别的常见浏览器', '')

def location_check(o):
    o.head('定位')
    base = r'SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location'
    def rv(hk, sub=''):
        try: return winreg.QueryValueEx(winreg.OpenKey(hk, base + sub), 'Value')[0]
        except OSError: return None
    sysv, userv = rv(winreg.HKEY_LOCAL_MACHINE), rv(winreg.HKEY_CURRENT_USER)
    if sysv == 'Deny': o.say(True, 'Windows 定位服务关着', '')
    elif userv == 'Deny': o.say(True, 'Windows 定位：不允许应用访问位置', '')
    else: o.say(None, 'Windows 定位服务开着', '建议关掉：Windows 设置 → 隐私和安全性 → 位置 → 关闭「定位服务」')
    lst = [('Chrome', UD, False)] + [(n, os.path.expandvars(u), s1) for n, u, s1 in BROWSERS]
    for name, ud, single in lst:
        if not os.path.isdir(ud): continue
        if {'Chrome': 'chrome', 'Edge': 'edge'}.get(name, 'other') not in sel_browsers(): continue
        ls, pref, pdir = browser_prefs(ud, single)
        if not pref: continue
        dflt, site = geo_setting(pref)
        if site == 1: o.say(False, f'{name} 允许 claude.ai 读取位置', f'在 {name} 打开 claude.ai，点地址栏左边的图标 → 位置 → 改成「阻止」')
        elif dflt == 1: o.say(None, f'{name} 默认允许网站读取位置', f'{name} 设置 → 隐私和安全 → 网站设置 → 位置 → 改成「不允许网站查看你的位置」')
        else: o.say(True, f'{name} 没有允许 claude.ai 读取位置', '默认：' + {2: '阻止'}.get(dflt, '询问'))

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
        if old: o.say(None, '规则集很久没更新了', '、'.join(old) + '。Clash Verge → 规则 → 点右上角「更新全部」，或检查网络')
        else: o.say(True, '规则集最近更新过', f'{len(prov)} 个规则集，都在 14 天内')
    # 我们加的规则（Claude/Google 走出口、UDP 拒绝、兜底拒绝）要放在「扩展配置/脚本」里，订阅更新才不会冲掉
    c = verge_current()
    if not c: o.info('读不到 Clash Verge 的配置列表', ''); return
    if c['type'] != 'remote':
        o.say(True, '当前配置是本地配置，不会被订阅更新覆盖', ''); return
    mine = ''
    for k in ('merge', 'script'):
        f = os.path.join(VERGE, 'profiles', f"{c[k]}.{'yaml' if k == 'merge' else 'js'}") if c.get(k) else None
        if f and os.path.exists(f):
            try: mine += open(f, encoding='utf-8').read()
            except Exception: pass
    for f in ('Merge.yaml', 'Script.js'):   # 全局扩展配置/脚本
        try: mine += open(os.path.join(VERGE, 'profiles', f), encoding='utf-8').read()
        except Exception: pass
    if 'claude.ai' in mine: o.say(True, '我们加的规则在「扩展配置」里，订阅更新不会冲掉', '')
    else: o.say(None, '没在「扩展配置/扩展脚本」里找到我们加的规则', '规则可能写在订阅文件里，更新订阅后会被冲掉。下次更新订阅后，请再做一次「快速体检」看规则还在不在')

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
    if tun: o.say(True, 'v2rayN 开了 TUN（虚拟网卡）', '所有程序都按规则走')
    else: o.say(None, 'v2rayN 没开 TUN，只靠系统代理', '不认系统代理的程序和 WebRTC 可能直连。建议在 v2rayN 主界面下方打开「启用 Tun」')
    if not tun and sp is not None and sp != 1:
        o.say(False, 'v2rayN 没设置系统代理', f'系统代理选项是 {sp}（不是「自动配置系统代理」），TUN 也没开，浏览器不会走代理。v2rayN 主界面下方「系统代理」选「自动配置系统代理」')
    ibs = [ib for ib in cfg.get('inbounds') or [] if (ib.get('protocol') or ib.get('type')) in ('mixed', 'socks', 'http')]
    for ib in ibs:
        lis = str(ib.get('listen', '127.0.0.1'))
        o.say(lis in ('127.0.0.1', '::1', 'localhost'), f"v2rayN 入站只给本机用（端口 {ib.get('port') or ib.get('listen_port')}）",
              '' if lis in ('127.0.0.1', '::1', 'localhost') else f'监听在 {lis}：同一个 Wi-Fi 里别人也能用你的代理。v2rayN 设置里关掉「允许来自局域网的连接」')
    if not v['port']: o.say(None, 'v2rayN 入站端口', '没读到端口，下面的上网测试走系统网络')
    o.head('v2rayN 规则')
    if not cfg: o.say(None, 'v2rayN 规则', f"没读到 {v['dir']}\\binConfigs\\config.json，规则查不了");
    elif sing:
        fin = (cfg.get('route') or {}).get('final') or ((cfg.get('outbounds') or [{}])[0].get('tag'))
        o.say(v2_is_proxy(cfg, fin), 'v2rayN 其余流量走代理', f'route.final = {fin}')
        if (cfg.get('experimental') or {}).get('clash_api'): o.info('v2rayN（sing-box）开了 clash_api', '')
    else:
        rules = (cfg.get('routing') or {}).get('rules') or []
        fin = v2_route(cfg)
        o.say(v2_is_proxy(cfg, fin), 'v2rayN 其余流量走代理', f'最后兜底的出口是「{fin}」' + ('' if v2_is_proxy(cfg, fin) else '：没命中规则的网站会直连，请把路由改成「全局」或「绕过大陆」'))
        udp = any(r.get('outboundTag') in ('block',) and 'udp' in str(r.get('network', '')) and '443' in str(r.get('port', '')) for r in rules)
        o.say(True if udp else None, 'v2rayN 拦掉了 UDP 443（QUIC）', '' if udp else '没拦：浏览器的 QUIC 可能不走代理。v2rayN 路由里加一条「UDP 443 → block」')
        bad = []
        for r in rules:
            if v2_is_proxy(cfg, r.get('outboundTag')) or r.get('outboundTag') in ('block',): continue
            for d0 in (r.get('domain') or []):
                if re.search(r'google|claude|anthropic|youtube|gstatic', str(d0), re.I): bad.append(str(d0))
        o.say(not bad, 'v2rayN 没有让 Google/Claude 直连', '、'.join(bad[:5]))
        cn = [str(x) for r in rules if r.get('outboundTag') == 'direct' for x in (r.get('domain') or []) + (r.get('ip') or []) if re.search(r'(geosite|geoip):cn\b', str(x))]
        if cn: o.info('有「国内网站直连」规则', '、'.join(sorted(set(cn))) + '。海外网站一般不受影响；如果 Claude 被判在中国，看封号排查')
        dns = cfg.get('dns') or {}
        if dns:
            dtag = dns.get('tag') or 'dns-module'
            dout = v2_route(cfg, dtag)
            o.say(v2_is_proxy(cfg, dout), 'v2rayN 远程 DNS 走代理', f'DNS 查询从「{dout}」出去' + ('' if v2_is_proxy(cfg, dout) else '：DNS 会从国内网络发出，能看出你访问了什么'))
    net_part(o)
    o.head('DNS 和 UDP')
    o.say(True if tun else None, 'UDP 去 Google/Claude 没有走直连', 'TUN 开着，UDP 按规则走' if tun else '没开 TUN：浏览器走系统代理时不用 UDP，问题不大；别的程序的 UDP 会直连')
    chrome_daily(o)
    other_browsers(o)
    location_check(o)
    claude_code(o, bool(tun)); claude_desktop(o, bool(tun))
    o.head('断网开关（简单看）')
    o.say(None, 'v2rayN 没有断网开关', 'v2rayN 一关或断线，电脑会直接用国内网络。用 Claude 时别关 v2rayN，断线了先别刷新网页')
    other_proxies(o, {'mixed-port': v['port']}, mine={'v2rayn', 'xray', 'sing-box', 'mihomo', 'v2ray'})
    dns_sites(o, dnsbg)
    claude_last(o)
    return {'v2rayn': True}

PROBE = {'k': '', 'res': None, 'go': None, 'res2': None, 'host': ''}
PORT = [0]
PROBE_HTML = """<!doctype html><meta charset=utf-8><title>代理自检 · 浏览器探路</title>
<body style="font:16px system-ui;padding:40px;color:#333"><h2>代理自检正在探路……</h2><p id=s>先打开一个无关的网站看出口，没问题才会碰 Claude。测完这个窗口会自动关掉，不用管它。</p>
<script>
(async()=>{const K='__K__',P='__P__',S=document.getElementById('s'),R={langs:navigator.languages};
try{R.trace=await (await fetch('https://'+P+'/cdn-cgi/trace',{cache:'no-store'})).text()}catch(e){R.trace_err=String(e)}
R.cands=[];try{const pc=new RTCPeerConnection({iceServers:[{urls:'stun:stun.l.google.com:19302'},{urls:'stun:stun.cloudflare.com:3478'}]});
pc.createDataChannel('x');pc.onicecandidate=e=>{if(e.candidate)R.cands.push(e.candidate.candidate)};
await pc.setLocalDescription(await pc.createOffer());await new Promise(r=>setTimeout(r,6000));pc.close()}catch(e){R.webrtc_err=String(e)}
await fetch('/probe_result?k='+K,{method:'POST',body:JSON.stringify(R)});
let go=null;for(let i=0;i<60&&go===null;i++){await new Promise(r=>setTimeout(r,500));try{go=(await (await fetch('/probe_go?k='+K,{cache:'no-store'})).json()).go}catch(e){}}
if(go!==true){S.textContent='探路测完了。';return}
const Q={};try{Q.trace=await (await fetch('https://claude.ai/cdn-cgi/trace',{cache:'no-store'})).text()}catch(e){Q.trace_err=String(e)}
try{await fetch('https://www.google.com/generate_204',{mode:'no-cors',cache:'no-store'});Q.google=true}catch(e){Q.google=false}
await fetch('/probe_result2?k='+K,{method:'POST',body:JSON.stringify(Q)});S.textContent='测完了。'})();
</script>"""

def browser_probe(o, prof, tick, then_claude):
    # 让顾客自己的 Chrome（同一个用户资料）先开探路网站：出口在哪、WebRTC 露没露真实 IP；都过了才碰 Claude
    if o.fails: o.blocked = '快速体检有红色项，先修好' if '还没做快速体检' not in o.fails else '先做一次快速体检'; o.say(None, '浏览器实测没做', ('先做一次「快速体检」，没有红色项再测' if '还没做快速体检' in o.fails else '快速体检有红色项，先修好再测') + '（检查本身也不能用国内 IP 碰 Claude）'); return False
    if prof:
        ex = proxy_exts(os.path.join(UD, prof))
        if ex: o.blocked = f"{BR['name']} 有能改代理的插件"; o.say(None, f"{BR['name']} 有能改代理的插件，没法确认 Claude 和探路网站走同一条路", '、'.join(ex[:5]) + '。先停用这些插件再测'); return False
    host = gate_static(o, BR['proc'], '浏览器')
    if not host: o.blocked = '探路没通过'; return False
    real = curl_direct('https://api.ipify.org').strip()
    PROBE.update(k=secrets.token_hex(8), res=None, go=None, res2=None, host=host)
    before = chrome_windows()
    try: subprocess.Popen([CHROME] + ([f'--profile-directory={prof}'] if prof else []) + ['--new-window', f"http://127.0.0.1:{PORT[0]}/probe?k={PROBE['k']}"])
    except Exception as e: o.say(False, '浏览器实测', f"{BR['name']} 打不开：{e!r}"[:200]); return False
    def wait(key, sec, msg):
        end = time.time() + sec
        while time.time() < end and PROBE[key] is None:
            tick(f'{msg}，还剩 {int(end - time.time())} 秒'); time.sleep(1)
        return PROBE[key]
    def close():
        for hw in [x for x in chrome_windows() if x not in before]: ctypes.windll.user32.PostMessageW(ctypes.c_void_p(hw), 0x0010, 0, 0)
    r = wait('res', 40, f"浏览器探路中：{BR['name']} 正在打开探路网站")
    if r is None: PROBE['go'] = False; close(); o.blocked = '探路网页没打开'; o.say(None, '浏览器探路', f"40 秒内没收到网页的结果（{BR['name']} 可能没打开新窗口），再测一次"); return False
    eip = judge_trace(o, r.get('trace'), BR['name'] + ' ')
    ok = bool(eip)
    if eip:
        try: pxip = json.loads(curl('https://ipinfo.io/json') or '{}').get('ip')
        except Exception: pxip = None
        if pxip and pxip != eip:
            ok = False; o.say(False, f"{BR['name']} 的出口和代理出口一样", f"{BR['name']} 看到的是 {eip}，代理出口是 {pxip}：{BR['name']} 没走代理，或者它自带的 VPN（Edge 叫「安全网络」）在运行。先别用 {BR['name']} 上 Claude")
        elif pxip: o.say(True, f"{BR['name']} 的出口和代理出口一样", f'都是 {eip}' + ('（说明自带 VPN 没在起作用）' if BR['name'] == 'Edge' else ''))
    ips = sorted(set(m.group(1) for c in r.get('cands') or [] for m in [re.search(r' (\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]{6,}) \d+ typ srflx', c, re.I)] if m))
    leak = [x for x in ips if x != eip and (x == real or not x.startswith(('10.', '192.168.', '172.')))]
    lg = [str(x) for x in (r.get('langs') or [])]
    if lg: o.say(None if any(x.lower().startswith('zh') for x in lg) else True, f"{BR['name']} 实际发给网站的语言" + ('里有中文' if any(x.lower().startswith('zh') for x in lg) else '是英文'), ','.join(lg) + ('：网站能看到中文，建议改成英文（设置 → 语言）' if any(x.lower().startswith('zh') for x in lg) else ''))
    if r.get('webrtc_err'): o.info('WebRTC', '这个浏览器关掉了 WebRTC：' + r['webrtc_err'][:60])
    elif leak: ok = False; o.say(False, 'WebRTC 没有露出真实 IP', f"露出了 {'、'.join(leak)}" + ('（就是你的国内 IP）' if real in leak else '') + f"。网站能看到你的真实 IP。打开 TUN（v2rayN / Clash 里都有），或给 {BR['name']} 装「WebRTC Leak Prevent」插件")
    else: o.say(True, 'WebRTC 没有露出真实 IP', ('看到的是 ' + '、'.join(ips)) if ips else 'STUN 没返回公网地址')
    PROBE['go'] = bool(ok and then_claude)
    if not ok: close(); o.blocked = '探路没通过'; o.say(None, '没有打开 Claude', '探路没通过，所以没做真实测试'); return False
    if not then_claude: time.sleep(1); close(); return True
    q2 = wait('res2', 30, f"探路通过，正在用 {BR['name']} 打开 Claude"); close()
    if q2 is None: o.say(None, '浏览器实测', '30 秒内没收到 Claude 的结果'); return True
    tr = q2.get('trace') or ''
    loc = (re.search(r'^loc=(\w+)', tr, re.M) or [None, None])[1]; cip = (re.search(r'^ip=(\S+)', tr, re.M) or [None, None])[1]
    if not tr: o.say(False, f"{BR['name']} 打得开 Claude", '打不开：' + str(q2.get('trace_err', ''))[:80])
    else: o.say(loc not in BADLOC and cip == eip, f"{BR['name']} 打开 Claude 时，Claude 看到的是代理出口", f'Claude 看到你在 {loc}（IP {cip}）' + ('' if cip == eip else f'；和探路出口 {eip} 不一样！'))
    o.say(bool(q2.get('google')), f"{BR['name']} 打得开 Google", '' if q2.get('google') else '打不开')
    return True

def sel_browsers():
    try: v = TELE.s.get('browsers')
    except Exception: v = None
    if isinstance(v, list) and v: return set(v)
    return {'chrome', 'edge', 'other'}

V6_PS = r"""
$dc = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' -EA SilentlyContinue).DisabledComponents
$ad = @{}; Get-NetAdapter -IncludeHidden -EA SilentlyContinue | ForEach-Object { $ad[$_.Name] = @($_.InterfaceDescription, [string]$_.Status) }
$b = Get-NetAdapterBinding -ComponentID ms_tcpip6 -EA SilentlyContinue | ForEach-Object { @{n=$_.Name; on=[bool]$_.Enabled; d=$ad[$_.Name][0]; st=$ad[$_.Name][1]} }
$g = Get-NetIPAddress -AddressFamily IPv6 -EA SilentlyContinue | Where-Object { $_.IPAddress -match '^[23]' } | ForEach-Object { @{n=$_.InterfaceAlias; ip=$_.IPAddress} }
$r = Get-NetRoute -AddressFamily IPv6 -DestinationPrefix '::/0' -EA SilentlyContinue | ForEach-Object { $_.InterfaceAlias }
@{dc=$dc; b=@($b); g=@($g); r=@($r)} | ConvertTo-Json -Depth 4 -Compress
"""
V6_SKIP = ('meta tunnel', 'mihomo', 'clash', 'wintun', 'loopback')

def v6_check(o):
    # IPv6 关干净没有：① 不走代理直接用 IPv6 地址连 Cloudflare（只连 Cloudflare，不碰 Claude）② 网卡上的 IPv6 开关、公网地址、网关
    t = run(['curl.exe', '-s', '-6', '--noproxy', '*', '--max-time', '8', 'https://[2606:4700:4700::1111]/cdn-cgi/trace'], 15)
    ip6 = (re.search(r'^ip=(\S+)', t, re.M) or [None, None])[1]
    loc = (re.search(r'^loc=(\S+)', t, re.M) or [None, ''])[1]
    if ip6 and ':' in ip6:
        o.say(False, '不走代理时 IPv6 能直接连出去', f'连出去了：网站看到你的 IPv6 地址 {ip6[:12]}…（{loc}）。这是国内运营商给的地址，会绕过代理暴露真实位置。先按下面的步骤关掉 IPv6，再体检')
    else: o.say(True, '不走代理时 IPv6 连不出去', '直接用 IPv6 连 Cloudflare 连不上')
    try: j = json.loads(ps(V6_PS, 40) or '{}')
    except Exception: j = {}
    if not j: o.info('网卡的 IPv6 开关', '读不到'); return
    try: dc = int(j.get('dc') or 0)
    except Exception: dc = 0
    if dc & 0xFF == 0xFF: o.say(True, '正在用的网卡都关了 IPv6', '系统里整体关掉了 IPv6（DisabledComponents）'); return
    skip = lambda n, d: any(x in f'{n} {d}'.lower() for x in V6_SKIP)
    gl, rt = {}, set(x for x in (j.get('r') or []) if x)
    for x in j.get('g') or []: gl.setdefault(x.get('n'), []).append(x.get('ip'))
    on = [x for x in (j.get('b') or []) if x.get('on') and not skip(x.get('n', ''), x.get('d') or '')]
    up = [x for x in on if str(x.get('st')) == 'Up']
    idle = [x for x in on if str(x.get('st')) != 'Up']
    how = ('关法：按 Win+R，输入 ncpa.cpl 回车 → 右键这个网卡 → 属性 → 取消勾选「Internet 协议版本 6 (TCP/IPv6)」→ 确定。'
           '注意：以后插新设备（比如手机 USB 上网、新网卡），Windows 会新建网卡并默认打开 IPv6，记得再体检一次')
    nm = lambda x: f"{x.get('n')}（{x.get('d') or '?'}）"
    if up:
        bad = [x for x in up if gl.get(x.get('n')) or x.get('n') in rt]
        lst = '、'.join(nm(x) + ('：有公网 IPv6 地址' + ('和网关' if x.get('n') in rt else '') if x in bad else '') for x in up)
        o.say(None, '正在用的网卡还开着 IPv6', f'这些正在用的网卡还开着 IPv6：{lst}。{how}')
    else:
        tun = [x for x in (j.get('b') or []) if x.get('on') and skip(x.get('n', ''), x.get('d') or '') and 'loopback' not in f"{x.get('n')} {x.get('d')}".lower()]
        o.say(True, '正在用的网卡都关了 IPv6', (f"（{'、'.join(str(x.get('n')) for x in tun)} 是代理软件的虚拟网卡，它开着 IPv6 不算问题：进它的流量都走代理）" if tun else ''))
    if idle: o.info('没在用的网卡还开着 IPv6', '、'.join(nm(x) for x in idle) + '。现在没连网，不影响；以后用到它们时也建议关掉')

def chrome_daily(o):
    # 每天快速体检顺带查浏览器：不打开 Chrome，只读设置文件 + 看现有连接
    o.head('浏览器（Chrome）')
    if not CHROME: o.info('没找到 Chrome', '这一组只查 Chrome'); return
    if 'chrome' not in sel_browsers(): o.info('你没选 Chrome', '你说平时不用 Chrome 上 Claude，所以没细查。偶尔也用的话，点首页下面「改选浏览器」勾上'); return
    profs, last, ls = chrome_profiles()
    prof = last or 'Default'
    o.info('查的 Chrome 用户', next((n for d, n in profs if d == prof), prof))
    chrome_settings(o, prof, ls)
    hit = lambda h: any(h == x or h.endswith('.' + x) for x in SUF)
    try: conns = [c for c in (get('/connections').get('connections') or []) if hit(c['metadata'].get('host') or '')]
    except Exception: conns = []
    direct = [c for c in conns if (c['chains'][0] if c['chains'] else '') == 'DIRECT' or not c.get('rule')]
    nch = sum(1 for c in conns if 'chrome' in (c['metadata'].get('process') or '').lower())
    if conns: o.say(not direct, '现在去 Google/Claude 的连接没有直连', f'共 {len(conns)} 条（其中 Chrome {nch} 条）' + (f'；直连 {len(direct)} 条！' if direct else ''))
    snap = load_snap().get(prof)
    now = chrome_snapshot(prof)
    if not snap:
        o.say(None, '这个 Chrome 用户还没做过「浏览器实测」', '建议点一次「浏览器实测」（只要做一次，以后 Chrome 有变化才会再提醒）'); o.browser_hint = '还没做过浏览器实测'
    else:
        ch = []
        if snap.get('ver') != now['ver']: ch.append(f'Chrome 从 {snap.get("ver")} 版更新到 {now["ver"]} 版')
        new = [e for e in now['ext'] if e not in snap.get('ext', [])]
        if new: ch.append(f'新装了 {len(new)} 个插件')
        if ch: o.say(None, 'Chrome 有变化，建议再做一次「浏览器实测」', '；'.join(ch)); o.browser_hint = 'Chrome 有变化'
        else: o.say(True, 'Chrome 和上次实测通过时一样', f'版本 {now["ver"]}，插件 {len(now["ext"])} 个')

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
    o.head(f"浏览器实测（{BR['name']}）")
    if not CHROME:
        o.say(False, '浏览器实测', f"没找到 {BR['name']}，实测没做"); return
    try: get('/configs')
    except Exception:
        v = find_v2rayn()
        if not v: o.say(False, '浏览器实测', 'Clash 控制接口连不上，先点「快速体检」看原因'); return
        VPROXY[0] = f"http://127.0.0.1:{v['port']}" if v['port'] else None
        o.info(f"用的 {BR['name']} 用户", pname or '默认'); o.info('代理软件', 'v2rayN（读不到连接列表，改用网页检测）')
        if prof: chrome_settings(o, prof, ls)
        MODE[0] = 'v2rayn'; V2[0] = v
        o.fails[:0] = list(qfails or [])
        if browser_probe(o, prof, tick, True) and prof and BR['name'] == 'Chrome' and not o.fails[len(qfails or []):]: save_snap(prof)
        del o.fails[:len(qfails or [])]
        return
    MODE[0] = 'clash'; VPROXY[0] = None
    o.info(f"用的 {BR['name']} 用户", pname or '默认')
    if prof: chrome_settings(o, prof, ls)
    n0 = len(qfails or []); o.fails[:0] = list(qfails or [])
    before = chrome_windows()   # 探路之前就记下顾客原来的窗口，测完把多出来的（探路窗口没关掉的也算）都关掉
    passed = browser_probe(o, prof, tick, False)
    del o.fails[:n0]
    if not passed: return
    o.head('浏览器实测（探路通过后才打开 Google/Claude）')
    URLS = ('https://www.google.com', 'https://accounts.google.com', 'https://www.youtube.com', 'https://claude.ai', 'https://claude.com')
    for i, u in enumerate(URLS):   # 第一个网址开一个新窗口，其余的跟进这个窗口；测完只关这个新窗口，不动顾客原来开着的
        try: subprocess.Popen([CHROME] + ([f'--profile-directory={prof}'] if prof else []) + (['--new-window'] if i == 0 else []) + [u]); time.sleep(3)
        except Exception: pass
    NEED = ('www.google.com', 'accounts.google.com', 'www.youtube.com', 'claude.ai', 'claude.com')
    hit = lambda h: any(h == s or h.endswith('.' + s) for s in SUF)
    seen, end, all_at = {}, time.time() + BROWSER_SECONDS, None
    while time.time() < end:
        if all_at is None and all(any(v[0] == n for v in seen.values()) for n in NEED):
            all_at = time.time(); end = min(end, all_at + 20)
        try:
            for c in get('/connections').get('connections') or []:
                m = c['metadata']; h = m.get('host') or ''
                if hit(h): seen[c['id']] = (h, m.get('network'), c['chains'][0] if c['chains'] else '', c.get('rule', ''))
        except Exception: pass
        tick(f'浏览器实测中：还剩 {int(end - time.time())} 秒，已看到 {len(seen)} 条相关连接')
        time.sleep(2)
    bad = [v for v in seen.values() if v[2] == 'DIRECT' or not v[3]]
    nt = sum(1 for v in seen.values() if v[1] == 'tcp')
    if not seen: o.say(None, '浏览器实测', '一条相关连接都没看到，可能网页没打开，再测一次')
    else: o.say(not bad, '打开 Google/Claude 时 0 条直连', f'共 {len(seen)} 条（TCP {nt}、UDP {len(seen)-nt}），走 {sorted(set(v[2] for v in seen.values()))}' + (f'；直连/没命中规则 {len(bad)} 条！' if bad else ''))
    for v in bad[:15]: o.say(None, '  有问题的连接', str(v))
    if seen and not bad and BR['name'] == 'Chrome': save_snap(prof)
    new = [h for h in chrome_windows() if h not in before]
    for h in new: ctypes.windll.user32.PostMessageW(ctypes.c_void_p(h), 0x0010, 0, 0)   # WM_CLOSE，和点右上角 × 一样
    if not new: o.info('测试打开的网页', f"没认出单独的新窗口（可能开在了你原来的 {BR['name']} 里），没有自动关，可以手动关掉这几个标签页")
    if new:
        time.sleep(3); now = chrome_windows(); left = [h for h in new if h in now]; kept = sum(1 for h in before if h in now)
        o.info(f"测试打开的 {BR['name']} 窗口", ('已自动关掉' if not left else f'还有 {len(left)} 个没关掉，可以手动关（不影响结果）') + (f"；原来开着的 {kept} 个 {BR['name']} 窗口没动" if before else ''))

# ---------------- 深度检查 / 断网开关（管理员） ----------------
KNOWN_CERTS = [(r'Array ?Networks', '学校/公司 VPN（Array Networks）'), (r'EagleCloud', '亿格云（公司办公网软件）'), (r'Ruijie', '锐捷（校园网/公司网认证软件）'), (r'XunYou', '迅游加速器'), (r'AddTrust', '老的正规根证书（已停用）'),
    (r'NetEase|UURoot|\bUU\b', '网易 UU 加速器'), (r'Lenovo', '联想'), (r'Sangfor', '深信服 VPN'), (r'Alibaba|Alipay|AliPay', '阿里/支付宝'),
    (r'Tencent', '腾讯'), (r'Huorong', '火绒'), (r'Qihoo|360', '360'), (r'Kingsoft|WPS', '金山/WPS'), (r'China Financial|CFCA', '中国金融认证中心'),
    (r'Hewlett|HP Inc', '惠普'), (r'Dell', '戴尔'), (r'ASUSTeK|ASUS', '华硕'), (r'Huawei', '华为'), (r'Xiaomi', '小米'), (r'Thawte|Verisign|Symantec', '老的正规根证书')]
KNOWN_DRIVERS = [(r'NVIDIA', 'NVIDIA 显卡'), (r'Advanced Micro|AMD', 'AMD'), (r'Intel', 'Intel'), (r'Realtek', 'Realtek 声卡/网卡'),
    (r'Lenovo', '联想'), (r'ALIBABA', '阿里/支付宝安全组件'), (r'Huorong|火绒', '火绒'), (r'Tencent', '腾讯'), (r'NetEase|Hangzhou NetEase', '网易'),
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

def deep_check(o):
    o.head('深度检查（电脑干净检查）')
    dt = os.path.join(desktop(), '电脑干净检查.txt')
    txt, code = run_elevated(script('电脑干净检查_只读.ps1'), extra_after=GD_PS, timeout=600)
    if txt is None: o.skipped = True; o.say(None, '深度检查没做成', 'Windows 的确认框没有点「是」（可能点了「否」，也可能弹窗藏在任务栏里没看到、等太久自己关了）。再点一次这张卡片，留意屏幕上或任务栏里闪烁的盾牌图标，点它再点「是」。'); return
    body = open(dt, encoding='utf-8-sig', errors='replace').read() if os.path.exists(dt) else txt
    try: os.remove(dt)   # 内容已收进报告，免得桌面多一个文件
    except Exception: pass
    try:
        gl = open(os.path.join(LAST_ELEV[0], 'gd.txt'), encoding='utf-8-sig', errors='replace').read().splitlines()
        gl = [l.lstrip(chr(0xfeff)) for l in gl]
        nf = int(next((l[6:] for l in gl if l.startswith('FILES|')), '0') or 0)
        hits = sorted(gd_parse(l[2:]) for l in gl if l.startswith('L|'))
        gd_report(o, nf, hits, 'Clash 服务日志：')
        if not nf: o.info('Clash 服务日志', '这台电脑没有（最近 30 天）')
    except Exception as e: o.info('Clash 服务日志', '没读到：' + repr(e)[:120])
    sec, cur = {}, None
    for line in body.splitlines():
        m = re.match(r'== (\d)\.', line.strip())
        if m: cur = m.group(1); sec[cur] = []; continue
        if cur and line.strip(): sec[cur].append(line.strip())
    KNOWN = {'uunetfilter': '网易 UU 加速器的驱动，正常'}   # 名字撞上木马特征词、但其实是正常软件的
    alarm = [l for v in sec.values() for l in v if l.startswith('!!!')]
    known = [(l, d) for l in alarm for k, d in KNOWN.items() if k in l.lower()]
    alarm = [l for l in alarm if not any(l == x for x, _ in known)]
    o.say(not alarm, '没发现已知木马特征', '；'.join(alarm)[:300])
    for l, d in known: o.info('认得的正常软件', d)
    iss = [l.split('颁发者:')[1].strip() for l in sec.get('1', []) if '颁发者:' in l]
    okiss = r"Google Trust Services|\bW[ER]\d\b|Let's Encrypt|SSL\.com|DigiCert|Sectigo|GlobalSign|Cloudflare"
    o.say((all(re.search(okiss, i) for i in iss)) if iss else None, 'HTTPS 证书是正规机构签的（没被中间人）', '；'.join(iss)[:200] or '没连上')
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
    if not kc and not uc: o.say(True, '没有可疑的根证书', '')
    if kc: o.info(f'认得的软件装的根证书 {len(kc)} 个（正常）', '、'.join(sorted(set(kc))))
    if uc: o.say(None, f'有 {len(uc)} 个不认识的根证书', '已写进报告，帮你配置的人会看：' + '、'.join(uc))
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
    if ud: o.say(None, f'有 {len(ud)} 个不认识的驱动', '已写进报告，帮你配置的人会看：' + '、'.join(ud))
    if not kd and not ud: o.say(True, '没有可疑驱动', '')
    n4 = [l for l in sec.get('4', []) if l.startswith('!!!') or '读不了' in l]
    o.say(False if any(l.startswith('!!!') for l in n4) else (None if n4 else True), 'winlogon 里没有没签名的 DLL', '；'.join(n4)[:200])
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

def guard_status(o):
    o.head('断网开关状态')
    g = os.path.join(GUARD, 'guard.ps1')
    if not os.path.exists(g):
        v = ps("(Get-NetFirewallProfile | Select -Expand DefaultOutboundAction) -join ','", 20)
        o.say(None, '这台电脑没装断网开关', '防火墙默认出站：' + (v or '查不到')); return
    txt, code = run_elevated(g, '-Mode status', timeout=120)
    if txt is None: o.skipped = True; o.say(None, '断网开关没查成', 'Windows 的确认框没有点「是」（可能点了「否」，也可能弹窗藏在任务栏里没看到、等太久自己关了）。再点一次这张卡片，留意屏幕上或任务栏里闪烁的盾牌图标，点它再点「是」。'); return
    try: s = json.loads(txt[txt.index('{'): txt.rindex('}') + 1])
    except Exception: o.say(None, '断网开关状态', '看不懂返回结果：' + txt[:300]); return
    if s.get('offFlag'): o.say(False, '断网开关是关着的', '之前有人手动关了'); return
    o.say(all(p.endswith('Out=Block') and 'Enabled=True' in p for p in s.get('profiles', [])), '防火墙三个配置都默认拦出站', '；'.join(s.get('profiles', [])))
    o.say(not s.get('rulesMissing'), '放行 Clash 的规则都在', '缺：' + '、'.join(s['rulesMissing']) if s.get('rulesMissing') else '')
    # 别的程序的出站放行规则：guard 的计数在只有 1 条时会变成 null，这里自己查是谁
    try:
        kept = json.load(open(os.path.join(GUARD, 'kept-rules.json'), encoding='utf-8-sig'))
    except Exception: kept = []
    try:
        rs = json.loads(ps("@(Get-NetFirewallRule -PolicyStore PersistentStore -Direction Outbound -Enabled True -Action Allow -EA SilentlyContinue | "
                           "? { $_.Name -notlike 'CG-*' } | Select Name,DisplayName) | ConvertTo-Json -Compress", 60) or '[]')
        rs = rs if isinstance(rs, list) else [rs]
        stray = [r for r in rs if r['Name'] not in kept]
    except Exception: stray = None
    if stray is None:
        n = s.get('otherOutboundAllowEnabled')
        o.say(n == 0, '没有别的程序偷偷放行', '' if n == 0 else '查不清楚，已写进报告')
    elif not stray:
        o.say(True, '没有别的程序偷偷放行', '')
    else:
        win = [r for r in stray if r['Name'].startswith('Microsoft.') or r['Name'].startswith('Microsoft-')]
        other = [r for r in stray if r not in win]
        if win: o.info('Windows 自带程序有放行规则（正常）', '、'.join(sorted({r['DisplayName'] for r in win})) +
                      '。断网开关每分钟会自动关掉它；它只连微软，不影响 Google/Claude')
        if other: o.say(False, '有别的程序在放行（可能绕过代理）', '、'.join(sorted({r['DisplayName'] for r in other})))
    o.say(s.get('task') != 'missing', '自动修复任务在（重启后会自己恢复）', s.get('task', ''))
    try: old = '= (Get-StrayRules).Count' in open(g, encoding='utf-8-sig', errors='replace').read()
    except Exception: old = False
    if old: o.info('断网开关脚本是旧版（给配置的人看）', '数数有个小毛病，偶尔误报「没在工作」，不影响拦截；可发修复命令 fix-guard-count')
    core = (not s.get('offFlag') and not s.get('rulesMissing') and s.get('task') != 'missing'
            and all(p.endswith('Out=Block') and 'Enabled=True' in p for p in s.get('profiles', [])))
    o.say(core, '断网开关整体在工作', '' if core else '有关键项不对，看上面红色的那行')

def guard_off(o):
    o.head('关闭断网开关')
    f = os.path.join(GUARD, 'off.ps1')
    if not os.path.exists(f): o.say(None, '关闭断网开关', '这台电脑没装断网开关，不用关'); return
    txt, code = run_elevated(f, timeout=300)
    if txt is None: o.skipped = True; o.say(None, '断网开关没有关', 'Windows 的确认框没有点「是」，所以什么都没改。'); return
    o.say(code == '0', '断网开关已关闭，防火墙恢复原样', '' if code == '0' else f'有步骤没成功（代码 {code}），把报告发给帮你配置的人')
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
    us += [c.get('url') for c in r.get('checked') or []] + [e.get('url') for e in r.get('head_evidence') or [] if isinstance(e, dict)]
    for key in ('fails', 'warns', 'goods', 'infos'):
        for x in r.get(key) or []: us += [e.get('url') for e in x.get('evidence') or [] if isinstance(e, dict)]
    return [u for u in us if u]

def ip_checked(o, r, suffix=''):
    # 逐个列出查了哪些网站、各自查到什么（顾客嫌看起来只查了两个网站）
    ck = r.get('checked') or []
    if not ck: return
    o.head('查了哪些网站' + suffix)
    for c in ck:
        if c.get('ok'): o.info(c.get('name', ''), c.get('result', ''))
        else: o.say(None, f"{c.get('name', '')}（没查到）", c.get('result', ''))
        if c.get('url'): o.emit('ev', '原始数据', c['url'])
    done = {c.get('name') for c in ck}
    rest = [l.get('name') for l in r.get('manual_links') or [] if isinstance(l, dict) and l.get('name') not in done]
    if rest: o.info('、'.join(rest), '要在浏览器里看，下面有链接')

def ip_show(o, r, title=None):
    v = r.get('verdict')
    if title: o.head(title)
    o.say({'PASS': True, 'FAIL': False}.get(v), r.get('head') or '没有结论', f"用时 {r.get('seconds', '?')} 秒")
    ip_ev(o, r.get('head_evidence'))
    for key, ok in (('fails', False), ('warns', None), ('goods', True)):
        for x in r.get(key) or []: o.say(ok, x.get('msg', ''), ''); ip_ev(o, x.get('evidence'))
    for x in r.get('infos') or []: x.get('code') != 'sources_checked' and (o.info(x.get('msg', ''), ''), ip_ev(o, x.get('evidence')))
    if r.get('sources_failed'): o.say(None, '部分网站没查到，结论可能不全', '、'.join(r['sources_failed']))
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
    if not ip_check: o.say(False, '查 IP 模块没找到', '软件不完整，重新下载一次'); return
    r = ip_check.check_my_exit(proxy=clash_proxy())
    IP_LAST['ipme'] = [r]
    v = r.get('verdict')
    if v == 'NO_PROXY':
        o.say(False, r.get('head') or '出口是国内 IP，没走代理', '先打开 Clash Verge，再查一次'); return
    o.say({'PASS': True, 'FAIL': False}.get(v), r.get('head') or '没有结论', (f"出口 IP：{r.get('exit_ip')}　" if r.get('exit_ip') else '') + f"用时 {r.get('seconds', '?')} 秒")
    ip_ev(o, r.get('head_evidence'))
    tz = r.get('tz') or {}
    if tz: o.info('时区', f"电脑 {tz.get('system_offset', '?')}，IP 所在地 {tz.get('ip_offset', '?')}（{tz.get('ip_timezone', '')}）")
    o.head('详细')
    for key, ok in (('fails', False), ('warns', None), ('goods', True)):
        for x in r.get(key) or []: o.say(ok, x.get('msg', ''), ''); ip_ev(o, x.get('evidence'))
    for x in r.get('infos') or []: x.get('code') != 'sources_checked' and (o.info(x.get('msg', ''), ''), ip_ev(o, x.get('evidence')))
    if r.get('sources_failed'): o.say(None, '部分网站没查到，结论可能不全', '、'.join(r['sources_failed']))
    ip_checked(o, r, '')
    # DNS / WebRTC：用快速体检已有的结果，不重复查
    o.head('DNS 和 WebRTC（用「快速体检」的结果）')
    L = {a: (k, b) for k, a, b in (quick or {}).get('lines', []) if k in ('ok', 'bad', 'note')}
    got = False
    for n, show in (('DNS 都交给了 Clash（198.18 开头的假地址）', 'DNS 没有漏'), ('UDP 去 Google/Claude 没有走直连', 'WebRTC / UDP 没有走直连')):
        if n in L: got = True; o.say({'ok': True, 'bad': False}.get(L[n][0]), show if L[n][0] == 'ok' else n, L[n][1])
    if not got: o.info('快速体检还没做完' if quick and not quick.get('done') else '还没有快速体检的结果', '做完「快速体检」后，再点一次「查我现在的出口」，这里就会一起显示 DNS 和 WebRTC')
    ip_links(o, [r])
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
    ips, badw = parse_ips(text)
    o.head('结论')
    if not ip_check: o.say(False, '查 IP 模块没找到', '软件不完整，重新下载一次'); return
    if badw: o.say(None, '这些不是能查的 IP，跳过了', '、'.join(badw[:10]) + '。IP 的样子像 63.88.221.28')
    if not ips:
        if not badw: o.say(None, '没填 IP', '在弹框里填一个或几个 IP')
        return
    px, rs = clash_proxy(), []
    for ip in ips:
        r = ip_check.check_ip(ip, proxy=px); rs.append(r)
    IP_LAST['ipq'] = rs
    for ip, r in zip(ips, rs):
        o.say({'PASS': True, 'FAIL': False}.get(r.get('verdict')), f"{ip}：{r.get('head') or '没有结论'}", f"用时 {r.get('seconds', '?')} 秒")
        ip_ev(o, r.get('head_evidence'))
    for ip, r in zip(ips, rs):
        o.head(f'{ip} 的详细' if len(rs) > 1 else '详细')
        for key, ok in (('fails', False), ('warns', None), ('goods', True)):
            for x in r.get(key) or []: o.say(ok, x.get('msg', ''), ''); ip_ev(o, x.get('evidence'))
        for x in r.get('infos') or []: x.get('code') != 'sources_checked' and (o.info(x.get('msg', ''), ''), ip_ev(o, x.get('evidence')))
        if r.get('sources_failed'): o.say(None, '部分网站没查到，结论可能不全', '、'.join(r['sources_failed']))
        ip_checked(o, r, f'（{ip}）' if len(rs) > 1 else '')
    ip_links(o, rs, ips)
    o.head('说明'); o.info((rs[0].get('note') if rs else '') or '合格只代表能用，不代表马上能用，还要做配置检查。', '')

def ban_scan(o, ban_text, extra):
    o.head('结论')
    if not ban_check: o.say(False, '封号排查模块没找到', '软件不完整，重新下载一次'); return
    try: get('/configs'); clash = True
    except Exception: clash = False
    if not clash and find_v2rayn():
        o.say(None, 'v2rayN 没开日志，查不了封号原因', '封号排查要读代理软件的连接日志，v2rayN 默认不记。可以把出事前后的情况发给帮你配置的人，或者点「请人帮我看」'); return
    r = ban_check.run(run_elevated, ban_text, extra=extra, last_dir=lambda: LAST_ELEV[0])
    BAN_LAST[0] = r
    v = r.get('verdict')
    hl = (r.get('head') or '').split('\n')
    o.say(True if v == 'none' else None if v == 'uncovered' else False, hl[0], '\n'.join(x for x in hl[1:] + ['' if r.get('admin') else '没点「是」，Clash 服务日志没读到，结论可能不全'] if x))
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

ORDER = ['quick', 'browser', 'deep', 'guard', 'off']
TITLE = {'ipme': '查我现在的出口', 'ipq': '输入 IP 查', 'quick': '快速体检', 'browser': '浏览器实测', 'deep': '深度检查', 'guard': '断网开关状态', 'off': '关闭断网开关', 'ban': '封号排查'}
TAGW = {'ok': '通过', 'bad': '失败', 'note': '注意', 'info': '信息'}

# ---------------- 使用情况上报（顾客同意后才发；不发密码） ----------------
SERVER = 'https://proxy-self-check.psc-v3y0aj.workers.dev'
DATA = os.path.join(os.environ.get('LOCALAPPDATA', tempfile.gettempdir()), 'ProxySelfCheck')
SET_F, Q_F = os.path.join(DATA, 'settings.json'), os.path.join(DATA, 'queue.json')
def _rj(f, d):
    try: return json.load(open(f, encoding='utf-8'))
    except Exception: return d
def _wj(f, v):
    try: os.makedirs(DATA, exist_ok=True); json.dump(v, open(f, 'w', encoding='utf-8'), ensure_ascii=False)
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
    def post(self, path, obj, timeout=20):
        data = json.dumps(dict(obj, cid=self.s.get('cid', ''), did=self.s['did'], ver=VERSION), ensure_ascii=False).encode('utf-8')
        req = urllib.request.Request(SERVER + path, data=data, headers={'Content-Type': 'application/json', 'User-Agent': 'ProxySelfCheck'})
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

class Api:
    def __init__(self):
        self.res, self.busy, self.status, self.ver = {}, None, '', 0
        self.busy2, self.status2 = None, ''   # 查 IP 单独一条线
        self.profs, self.last, self.ls = chrome_profiles()
        self.profs = [(d, 'Chrome · ' + n) for d, n in self.profs] + (edge_profiles() if EDGE else [])
        self.lock = threading.Lock()
    def info(self):
        return {'version': VERSION, 'chrome': bool(CHROME), 'edge': bool(EDGE), 'browsers': TELE.s.get('browsers'), 'last': self.last,
                'profiles': [{'dir': d, 'name': n} for d, n in self.profs],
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
    def send_report(self):
        if not any(self.res.get(k, {}).get('done') for k in ORDER): return {'ok': False, 'msg': '还没有检查结果，先做一下「快速体检」。'}
        TELE.track('click', 'send_report')
        try: TELE.post('/report', {'summary': self.summary().get('text', ''), 'body': self.report_text()}, 40); return {'ok': True}
        except Exception: return {'ok': False, 'msg': '网络不通，没发出去。可以点「导出报告」存到桌面，再用微信发给帮你配置的人。'}
    def help_body(self):
        missing = [TITLE[k] for k in ORDER if k != 'off' and not self.res.get(k, {}).get('done')]
        return self.report_text() + ('\n（还没做的：' + '、'.join(missing) + '）' if missing else '')
    def help_preview(self):
        # 发之前先给顾客看：摘要 + 可展开的完整内容（和真正发出去的一模一样）
        if not any(self.res.get(k, {}).get('done') for k in ORDER) and not IP_LAST: return {'ok': False, 'msg': '还没有检查结果，先等「快速体检」做完。'}
        body = self.help_body(); sm = self.summary()
        done = [TITLE[k] for k in ORDER + ['ipme', 'ipq'] if (self.res.get(k) or {}).get('done')]
        brief = '结论：' + sm.get('text', '') + '\n包含：' + ('、'.join(done) or '无')
        return {'ok': True, 'brief': brief, 'text': body, 'size': len(body)}
    def help_me(self):
        # 「请人帮我看」：顾客在预览里点了「发送」才发；帮忙的人按编号在后台查
        TELE.track('click', 'help_me')
        if not any(self.res.get(k, {}).get('done') for k in ORDER) and not IP_LAST: return {'ok': False, 'msg': '还没有检查结果，先等「快速体检」做完。'}
        try:
            TELE.post('/report', {'summary': '【请人帮我看】' + self.summary().get('text', ''), 'body': self.help_body()}, 40)
            return {'ok': True, 'cid': TELE.s.get('cid', '')}
        except Exception: return {'ok': False, 'msg': '网络不通，没发出去。可以点「导出报告」存到桌面，再用微信发给我们。'}
    def ip_text(self):
        if not ip_check: return ''
        out = []
        for k in ('ipme', 'ipq'):
            for r in IP_LAST.get(k) or []:
                try: out.append('\n\n【查IP】' + TITLE[k] + '\n' + mask(ip_check.to_text(r)))
                except Exception: pass
        return ''.join(out)
    def ip_parse(self, text):
        ips, badw = parse_ips(str(text or '')[:400])
        return {'ips': ips, 'bad': badw[:10]}
    def open_url(self, url):
        ok = any(url in ip_urls(r) for rs in IP_LAST.values() for r in rs)
        if ok and str(url).startswith(('https://', 'http://')): os.startfile(url)
        return ok
    def ban_extra(self):
        # 从最近一次快速体检里带几条旁证给封号排查
        q = self.res.get('quick')
        if not q: return ['（这次打开还没做快速体检，没有当前配置的旁证）']
        want = ('运行模式是「规则」', 'GLOBAL 没有选直连', '现在正在直连', '最后两条是「其余走出口」和「兜底拒绝」', '防火墙默认拦截出站（断网开关在工作）',
                '没有别的代理/VPN 软件在运行', '没有别的虚拟网卡在用', '出口 IP 在海外')
        return [f'现在：[{TAGW[k]}] {disp(k, a)}' + (f'：{b}' if b else '') for k, a, b in q['lines'] if k in ('ok', 'bad', 'note') and str(a).startswith(want)]
    def ban_report(self):
        r = BAN_LAST[0]
        if not r: return {'ok': False, 'text': ''}
        kind = getattr(ban_check, 'KIND', {})
        cnt = '；'.join(f'{k} 类{kind.get(k, "")} {n} 条' for k, n in (r.get('counts') or {}).items() if n)
        brief = (r.get('head') or '') + ('\n\n找到的记录：' + cnt if cnt else '')
        return {'ok': True, 'brief': mask(brief), 'text': mask(r['report']), 'size': len(r['report'])}
    def ban_send(self):
        r = BAN_LAST[0]
        if not r: return {'ok': False, 'msg': '还没做封号排查。'}
        TELE.track('click', 'ban_send')
        try:
            TELE.post('/report', {'summary': '【封号排查】' + r.get('head', ''), 'body': mask(r['report'])}, 40)
            return {'ok': True, 'cid': TELE.s.get('cid', '')}
        except Exception: return {'ok': False, 'msg': '网络不通，没发出去。等网好了再点一次。'}
    def start(self, key, prof=None):
        ip = key in ('ipme', 'ipq')   # 查 IP 不碰 Google/Claude、不弹授权框，可以和别的检查同时做
        cur = self.busy2 if ip else self.busy
        if cur: return cur == key   # 同一条线上已经有一项在做
        fn = {'quick': quick_check, 'deep': deep_check, 'guard': guard_status, 'off': guard_off}.get(key)
        args = ()
        if key == 'ban':
            fn, args = ban_scan, (str(prof or '').strip()[:60], self.ban_extra())
        if key == 'ipme': fn, args = ip_me, (self.res.get('quick'),)
        if key == 'ipq': fn, args = ip_query, (str(prof or '')[:400],)
        if key == 'browser':
            items = [str(x)[:80] for x in prof] if isinstance(prof, list) else [prof]
            items = [x for x in items if (EDGE if str(x or '').startswith('edge:') else CHROME)][:2]
            if not items: return False
            names = [next((n for d, n in self.profs if d == x), 'Edge' if str(x or '').startswith('edge:') else '默认') for x in items]
            qr = self.res.get('quick') or {}
            fn, args = browser_multi, (items, names, self.ls, self.tick, list(qr.get('fails') or []) if qr.get('done') else ['还没做快速体检'])
        TELE.track('start', key); t0 = time.time()
        if ip:
            n = len([x for x in re.split(r'[\s,，;；、]+', str(prof or '')) if x]) if key == 'ipq' else 1
            self.busy2, self.status2 = key, f'正在「{TITLE[key]}」，' + (f'{n} 个 IP 大约 {n * 10} 秒……' if n > 1 else '大约 15 秒……')
        else:
            self.busy = key; self.status = f'正在做「{TITLE[key]}」，请稍等，不要关窗口……'
            if key in ('deep', 'guard', 'off', 'ban'): self.status += '马上会弹出 Windows「是否允许更改」，请点「是」；没看到的话，点任务栏里闪烁的盾牌图标。'
            TICK[0] = self.tick
        r = self.res[key] = {'lines': [], 'fails': [], 'time': time.strftime('%H:%M:%S'), 'done': False}
        def emit(kind, a, b):
            with self.lock: r['lines'].append((kind, a, b)); self.ver += 1
        def work():
            o = Out(emit)
            try: fn(o, *args)
            except Exception as e: o.say(False, '程序出错', repr(e)[:300])
            with self.lock:
                r['fails'], r['done'], r['skipped'], r['usable'], r['bhint'], r['blocked'] = o.fails, True, o.skipped, getattr(o, 'usable', None), getattr(o, 'browser_hint', None), o.blocked
                if key == 'quick' and (self.res.get('browser') or {}).get('blocked'): self.res.pop('browser')
                q = self.res.get('quick')
                if key == 'browser' and q and not o.fails and not o.blocked and any(not str(x or '').startswith('edge:') for x in args[0]):
                    q['lines'] = [('ok', '这个 Chrome 用户做过「浏览器实测」', '刚测过，通过') if kind == 'note' and (a == '这个 Chrome 用户还没做过「浏览器实测」' or a == 'Chrome 有变化，建议再做一次「浏览器实测」') else (kind, a, b) for kind, a, b in q['lines']]
                    q['bhint'] = None   # 旧的「没做」作废，按新体检结果重新点
                if ip: self.busy2, self.status2 = None, ''
                else:
                    self.busy = None
                    self.status = (f'「{TITLE[key]}」没做成，可以再点一次。' if o.skipped else f'「{TITLE[key]}」没做：{o.blocked}' if o.blocked else f'「{TITLE[key]}」做完了，可以点下一张。')
                self.ver += 1
            TELE.track('done', key, {'r': 'skip' if o.skipped else 'blocked' if o.blocked else ('fail' if o.fails else 'pass'), 'fails': o.fails[:20], 'notes': [mask(str(a))[:60] for kind, a, _ in r['lines'] if kind == 'note'][:20], 'secs': int(time.time() - t0)})
        threading.Thread(target=work, daemon=True).start()
        return True
    def tick(self, t):
        with self.lock: self.status = t; self.ver += 1
    def poll(self, ver):
        with self.lock:
            if ver == self.ver: return None
            secs = []
            for k in ORDER + ['ban', 'ipme', 'ipq']:
                r = self.res.get(k)
                if not r: continue
                secs.append({'key': k, 'title': TITLE[k], 'time': r['time'], 'done': r['done'], 'skipped': r.get('skipped', False), 'blocked': r.get('blocked', ''), 'fails': len(r['fails']),
                             'lines': [[kind, mask(str(disp(kind, a))), mask(str(b))] for kind, a, b in r['lines']]})
            return {'ver': self.ver, 'busy': self.busy, 'status': self.status, 'busy2': self.busy2, 'status2': self.status2, 'sections': secs, 'summary': self.summary(), 'chips': self.chips(), 'daily': self.daily()}
    def chips(self):
        # 快速体检里最要紧的几条，放到最上面，不用往下翻
        q = self.res.get('quick')
        if not q: return []
        L = {a: (k, b) for k, a, b in q['lines'] if k in ('ok', 'bad', 'note')}
        st = lambda n: {'ok': True, 'bad': False}.get(L[n][0]) if n in L else None   # 黄色「注意」显示成灰色
        def all_ok(*ns):
            v = [st(n) for n in ns if n in L]
            return None if not v else all(v)
        cl = L.get('能打开 Claude', ('', ''))[1]
        loc = (re.search(r'在 (\w+)', cl) or [None, None])[1]
        ex = L.get('出口 IP 在海外', ('', ''))[1].split()
        out = [(st('能打开 Google'), 'Google 能打开' if st('能打开 Google') else 'Google 打不开'),
               (st('能打开 Claude'), (f'Claude 能打开（看到你在 {loc}）' if loc else 'Claude 能打开') if st('能打开 Claude') else 'Claude 没测' if cl.startswith('没测') else 'Claude 打不开' + (f'（看到你在 {loc}）' if loc else '')),
               (st('出口 IP 在海外'), f'出口 IP：{ex[0]} {ex[1]}' if len(ex) >= 2 else '出口 IP'),
               (all_ok('DNS 都交给了 Clash（198.18 开头的假地址）', 'UDP 去 Google/Claude 没有走直连', 'Claude 的 UDP 没有走直连', '没有暴露本地 IPv6', '不走代理时 IPv6 连不出去', '不走代理时 IPv6 能直接连出去'), '没有漏到国内'),
               (st('防火墙默认拦截出站（断网开关在工作）'), '断网开关在工作')]
        if any(n in L for n in ('Chrome 没开「安全 DNS」', '没有能改代理的 Chrome 插件')):
            names = ('Chrome 没开「安全 DNS」', '没有能改代理的 Chrome 插件', '现在去 Google/Claude 的连接没有直连', 'Chrome 和上次实测通过时一样')
            v = [st(n) for n in names if n in L]
            cv = False if False in v else (None if None in v or 'Chrome 和上次实测通过时一样' not in L else True)
            out.append((cv, {True: 'Chrome 没问题', False: 'Chrome 有问题', None: 'Chrome 建议实测一次'}[cv]))
        return [{'ok': s, 'text': t} for s, t in out if s is not None or q['done']]   # 还在做时只显示已出结果的
    DAILY = [  # 首页「每天检查」清单：把快速体检的结果按项拆开，一项一行
        ('web', '能打开 Google / Claude', ('先探路（快速体检，不碰 Claude）',), ('能打开 Google', '能打开 Claude')),
        ('ip', '出口 IP', ('出口 IP',), None),
        ('dns', 'DNS 有没有漏', ('DNS 泄露测试网站',), ('DNS 都交给了 Clash（198.18 开头的假地址）',)),
        ('udp', 'UDP 有没有漏', None, ('UDP 去 Google/Claude 没有走直连', 'Claude 的 UDP 没有走直连')),
        ('v6', 'IPv6', None, ('没有暴露本地 IPv6', '不走代理时 IPv6 连不出去', '不走代理时 IPv6 能直接连出去', '正在用的网卡都关了 IPv6', '正在用的网卡还开着 IPv6')),
        ('tz', '电脑时区', None, ('电脑时区和出口 IP 一致', '电脑时区（没查到 IP 的时区）')),
        ('clash', '代理软件和规则', ('Clash', '规则', '策略组', '规则更新', 'v2rayN', 'v2rayN 规则'), None),
        ('guard', '断网开关', ('断网开关（简单看）',), None),
        ('chrome', '浏览器和定位', ('浏览器（Chrome）', '其它浏览器', '定位'), None),
        ('other', '别的代理 / Claude 软件', ('别的代理 / VPN', '分段测速（哪一段坏了）', 'Claude Code', '先探路（Claude Code，不碰 Claude）', 'Claude 桌面版'), None),
    ]
    def daily(self):
        q = self.res.get('quick')
        if not q: return []
        items = {k: [] for k, *_ in self.DAILY}
        head = ''
        for kind, a, b in q['lines']:
            if kind == 'head': head = a; continue
            for k, _, heads, names in self.DAILY:
                if (names and a in names) or (heads and head in heads and not (k == 'ip' and a in ('没有暴露本地 IPv6', '不走代理时 IPv6 连不出去', '正在用的网卡都关了 IPv6', '不走代理时 IPv6 能直接连出去', '正在用的网卡还开着 IPv6', '没在用的网卡还开着 IPv6', '网卡的 IPv6 开关', '电脑时区和出口 IP 一致', '电脑时区（没查到 IP 的时区）'))):
                    items[k].append([kind, mask(str(disp(kind, a))), mask(str(b))]); break
        L = {a: (kind, b) for kind, a, b in q['lines'] if kind in ('ok', 'bad', 'note')}
        out = []
        for k, name, _, _ in self.DAILY:
            it = items[k]; ks = [i[0] for i in it]
            st = 'bad' if 'bad' in ks else 'note' if 'note' in ks else 'ok' if 'ok' in ks else ('na' if q['done'] else 'run')
            first = next((i[1] for i in it if i[0] == st), '')
            text = {'run': '检查中…', 'na': '没查到'}.get(st, first)
            if st == 'ok':
                if k == 'web':
                    loc = (re.search(r'在 (\w+)', L.get('能打开 Claude', ('', ''))[1]) or [None, None])[1]
                    text = '都能打开' + (f' · 你在 {loc}' if loc else '')
                elif k == 'ip':
                    ex = L.get('出口 IP 在海外', ('', ''))[1].split(maxsplit=2)
                    ipm = re.sub(r'^(\d+\.\d+)\.\d+\.\d+$', r'\1.*.*', ex[0]) if ex else ''
                    org = ' '.join(re.sub(r'^AS\d+\s*', '', ex[2] if len(ex) > 2 else '').split()[:2]).rstrip(',')
                    text = ' · '.join(x for x in (ipm, ex[1] if len(ex) > 1 else '', org) if x) or '在海外'
                else:
                    text = {'dns': '没漏，都交给了 Clash', 'udp': '没漏，没有走直连', 'v6': '关干净了，没有暴露',
                            'clash': '规则模式，GLOBAL 没选直连', 'tz': '一致', 'guard': '开着', 'chrome': '没发现问题', 'other': '没发现问题'}[k]
            if k == 'web' and L.get('能打开 Claude', ('', ''))[1].startswith('没测'): text = 'Claude 没测：' + L['能打开 Claude'][1][3:].split('，')[0]
            if k == 'tz' and st in ('ok', 'note'):
                d = next((i[2] for i in it), '')
                if st == 'ok': text = '一致 · ' + (d.split('，')[0].replace('电脑 ', '') if d else '')
                else: text = '不一致，建议改成 IP 的时区' if d.startswith('不一致') else '没查到 IP 的时区'
            if k == 'clash' and st == 'ok' and any(str(i[1]).startswith('v2rayN') or '用的代理软件是 v2rayN' in str(i[1]) for i in it): text = 'v2rayN，规则没发现问题'
            if st == 'na' and k == 'chrome': text = '没找到 Chrome'
            if st == 'na' and k == 'other': text = '没发现问题'; st = 'ok' if q['done'] else st
            out.append({'id': k, 'name': name, 'st': st, 'text': text, 'items': it})
        return out
    def summary(self):
        fails = [f for k in ORDER if k in self.res for f in self.res[k]['fails']]
        done = [TITLE[k] for k in ORDER if k in self.res and self.res[k]['done'] and k != 'off']
        skip = [TITLE[k] for k in ORDER if k in self.res and self.res[k].get('skipped') and k != 'off']
        sk = f'「{"、".join(skip)}」没做成，可以再点一次。' if skip else ''
        if not done and not fails: return {'kind': 'idle', 'text': '正在查「能不能用」，大约 2 分钟……' if self.busy == 'quick' else '点「快速体检」开始，大约 2 分钟。'}
        q = self.res.get('quick') or {}
        if fails:
            cant = [x for x in ('能打开 Google', '能打开 Claude') if x in fails]
            head = ('现在打不开 ' + ' 和 '.join(x[3:] for x in cant)) if cant else f'有 {len(fails)} 项失败'
            if any(f.startswith('现在正在直连') for f in fails): head = '现在正在直连，不要登录 Claude / Google'
            return {'kind': 'bad', 'text': f'{head}：{"、".join(disp("bad", f) for f in fails[:5])}{"……" if len(fails) > 5 else ""}',
                    'sub': '先别登录 Google / Claude。照下面红色项后面的说明改，改完再点一次「快速体检」；看不懂或改不好就点右上角「请人帮我看」。'}
        blk = (self.res.get('browser') or {}).get('blocked')
        if blk: return {'kind': 'idle', 'text': f'「浏览器实测」没做：{blk}', 'sub': '没做的项不算通过。按上面的提示处理后，再点一次「浏览器实测」。' + sk}
        if skip: return {'kind': 'idle', 'text': f'「{"、".join(skip)}」还没做完', 'sub': '多半是 Windows「是否允许更改」没点「是」。再点一次那张卡片，弹出时点「是」；没看到就点任务栏里闪烁的盾牌图标。'}
        notes = sum(1 for k in ORDER if k in self.res for kind, _, _ in self.res[k]['lines'] if kind == 'note')
        ns = f'有 {notes} 项黄色「注意」（比如浏览器语言、网慢、IP 类型），不影响安全，建议看一眼、能改就改。' if notes else ''
        if 'browser' not in self.res:
            if q.get('bhint'): return {'kind': 'ok', 'text': '可以用，但建议点一次「浏览器实测」' + (f'；另有 {notes} 项黄色提醒' if notes else ''), 'sub': f'{q["bhint"]}，用你的浏览器真的打开一次网页确认没漏（每个浏览器大约 2 分钟）。' + ns + sk}
            first = '' if any(k in self.res for k in ('deep', 'guard')) else '右边还有 3 项「首次配置检查」没做，第一次用建议都做一下。'
            if q.get('usable'): return {'kind': 'ok', 'text': '可以正常用：Google 和 Claude 都能打开，也没发现泄露' + (f'；另有 {notes} 项黄色提醒' if notes else ''), 'sub': ns + sk + (first or '每天开机查这一项就够。')}
            return {'kind': 'ok', 'text': '目前没发现会泄露的问题', 'sub': ns + sk + (first or '建议再做一次「浏览器实测」。')}
        left = [TITLE[k] for k in ('deep', 'guard') if not (self.res.get(k) or {}).get('done') or self.res[k].get('skipped') or self.res[k].get('blocked')]
        if left: return {'kind': 'ok', 'text': (f'做过的安全检查都通过；另有 {notes} 项设置建议改一下' if notes else '做过的几项都通过，可以正常用'), 'sub': ns + sk + f'还有「{"、".join(left)}」没做，第一次用时建议也做一下。'}
        return {'kind': 'ok', 'text': '没发现会泄露的问题，可以正常用' + (f'；另有 {notes} 项黄色提醒' if notes else ''), 'sub': (ns + sk) or '四项都做过，全部通过。'}
    def report_text(self):
        sm = self.summary()
        L = [f'代理自检报告 {VERSION}  {time.strftime("%Y-%m-%d %H:%M:%S")}  电脑名 {os.environ.get("COMPUTERNAME", "")}',
             '结论：' + sm['text'] + ('。' + sm['sub'] if sm.get('sub') else '')]
        ch = self.chips()
        if ch: L.append('顶部标签：' + '  '.join({True: '✓', False: '✗', None: '?'}[c['ok']] + c['text'] for c in ch))
        L.append('')
        for k in ORDER:
            r = self.res.get(k)
            if not r: continue
            L.append(f"■ {TITLE[k]}（{r['time']}）")
            for kind, a, b in r['lines']:
                if kind == 'head': L.append(f'\n【{a}】')
                elif kind == 'raw': L.append(str(a).rstrip())
                else: L.append(f'[{TAGW[kind]}] {disp(kind, a)}' + (f'：{b}' if b else ''))
            L.append('')
        return mask('\n'.join(L) + self.ip_text())
    def export(self):
        TELE.track('start', 'export')
        if not self.res and not IP_LAST: return {'ok': False, 'msg': '还没有结果，先做「快速体检」。'}
        fn = os.path.join(desktop(), '代理自检报告_' + time.strftime('%m%d_%H%M') + '.txt')
        try:
            open(fn, 'w', encoding='utf-8-sig').write(self.report_text())
            subprocess.Popen(['explorer', '/select,', fn])
            return {'ok': True, 'msg': os.path.basename(fn)}
        except Exception as e: return {'ok': False, 'msg': str(e)}

EDGE = next((e for e in (os.path.expandvars(r'%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe'),
                         os.path.expandvars(r'%ProgramFiles%\Microsoft\Edge\Application\msedge.exe')) if os.path.exists(e)), None)
TOKEN = secrets.token_urlsafe(16)
LAST_SEEN = [time.time()]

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
            if self.headers.get('X-Token') != TOKEN: return self.send(403, b'{}')
            m = self.path.strip('/').split('/')[-1]
            if m not in ('info', 'start', 'poll', 'export', 'settings', 'set_browsers', 'click', 'feedback', 'send_report', 'help_me', 'help_preview', 'ban_report', 'ban_send', 'open_url', 'ip_parse'): return self.send(404, b'{}')
            n = int(self.headers.get('Content-Length') or 0)
            args = json.loads(self.rfile.read(n) or b'[]') if n else []
            LAST_SEEN[0] = time.time()
            try: r = getattr(api, m)(*args)
            except Exception as e: r = {'error': repr(e)}
            self.send(200, json.dumps(r, ensure_ascii=False).encode('utf-8'))
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    PORT[0] = srv.server_address[1]
    return srv.server_address[1]

RUNF = os.path.join(os.environ.get('LOCALAPPDATA', tempfile.gettempdir()), 'ProxySelfCheck', 'run.json')
SINGLE = [None]
def single_instance():
    # 已经有一个在跑：窗口还开着（或正在启动）就提示一下；窗口关了但程序还没退，就重新打开它的窗口
    k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    SINGLE[0] = k32.CreateMutexW(None, False, 'Local\\ProxySelfCheck_single')
    if ctypes.get_last_error() != 183: return
    try: j = json.load(open(RUNF, encoding='utf-8'))
    except Exception: j = {}
    if j.get('url') and time.time() - float(j.get('seen') or 0) > 15 and EDGE:
        subprocess.Popen([EDGE, f"--app={j['url']}", f"--user-data-dir={j.get('prof')}", '--window-size=900,640', '--no-first-run', '--no-default-browser-check', '--disable-sync', '--disable-extensions'])
    else:
        ctypes.windll.user32.MessageBoxW(None, '「代理自检」已经打开了（刚打开时要等十几秒窗口才出来）。\n请在任务栏里找它，不用再双击。', '代理自检', 0x40)
    sys.exit(0)
def save_run(url, prof):
    try:
        os.makedirs(os.path.dirname(RUNF), exist_ok=True)
        json.dump({'url': url, 'prof': prof, 'seen': LAST_SEEN[0]}, open(RUNF, 'w', encoding='utf-8'))
    except Exception: pass

if __name__ == '__main__':
    single_instance()
    ui_api = Api()
    TELE.track('open', 'app')
    port = serve(ui_api)
    url = f'http://127.0.0.1:{port}/#{TOKEN}'
    prof = os.path.join(os.environ.get('LOCALAPPDATA', tempfile.gettempdir()), 'ProxySelfCheck', 'edge')
    save_run(url, prof)
    if EDGE:
        subprocess.Popen([EDGE, f'--app={url}', f'--user-data-dir={prof}', '--window-size=900,640',
                          '--no-first-run', '--no-default-browser-check', '--disable-sync', '--disable-extensions'])
    else:
        os.startfile(url)
    # 窗口关掉后页面不再来问进度，30 秒后自己退出（正在做检查时不退）
    while True:
        time.sleep(5); save_run(url, prof)
        if not ui_api.busy and not ui_api.busy2 and time.time() - LAST_SEEN[0] > 30: TELE.flush(); break
