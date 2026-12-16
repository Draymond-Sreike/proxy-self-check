"""封号排查：读 Clash 日志，找出 Claude / Google 被直连（用国内真实 IP 出去）的证据，排时间线，出报告。只读，不改任何配置。

用法（接进软件）：
    import ban_check as bc
    r = bc.run(run_elevated, ban_text='2026-12-06')   # run_elevated 用主程序里的那个；只弹一次「是」
    r['report']   # 报告全文（第一行是结论；只含和 Claude/Google 有关的日志行，可以直接给顾客看、再上传）
    r['verdict']  # 'A' / 'B' / 'C' / 'none' / 'uncovered'
单独测试：python ban_check.py --dump 顾客1查日志.txt --ban 2026-12-06
"""
import os, re, sys, glob, time, datetime as dt, subprocess, tempfile

BJ = dt.timezone(dt.timedelta(hours=8))
CLAUDE = r'claude|anthropic|statsig'
GOOGLE = r'google|gstatic|googleapis|youtube|ytimg|googlevideo|ggpht|gvt1|gvt2'
TARGET = re.compile(rf'({CLAUDE}|{GOOGLE})', re.I)
IS_CLAUDE = re.compile(CLAUDE, re.I)
CN_RULE = re.compile(r'(GeoSite|GeoIP|RuleSet|DomainSuffix|Domain|DomainKeyword|IPCIDR|SrcIPCIDR)\s*[(/][^)]*?(?<!!)\bcn\b|(GeoSite|GeoIP)[(/]\s*(cn|private|[^)!]*-cn)\b', re.I)

KIND = {'A': '全局直连', 'B': '没命中规则走直连', 'C': '海外网站命中了国内规则走直连'}
KIND_LONG = {
    'A': '全局模式下 GLOBAL 选了直连（DIRECT）：Claude/Google 直接看到了你的国内真实 IP',
    'B': '这条连接没有命中任何规则，直接走了直连（常见原因：节点不支持 UDP，UDP 跳过了所有规则）',
    'C': '海外网站被国内规则（GeoSite/GeoIP cn）判成国内，走了直连'}

# ---------------- 一行日志 → 记录 ----------------
LINE = re.compile(r'(\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?\]\s*)?time="(?P<iso>[^"]+)".*?msg="(?P<msg>.*)"\s*$|'
                  r'^\[(?P<br>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:\.\d+)?\]\s*(?P<msg2>.*)$')
CONN = re.compile(r'\[(?P<proto>TCP|UDP)\]\s+(?:dial (?P<dialvia>.+?) \((?P<dialrule>[^)]*)\)\s+)?(?P<src>\S+)\s+-->\s+(?P<host>[^\s:]+|\[[^\]]+\]):(?P<port>\d+)\s*(?P<rest>.*)')

def fix_mojibake(s):
    # 「ç¾Žå›½」这种：UTF-8 被当成 Windows-1252 读了。还原失败就原样返回
    if not re.search('[ÃÂâåäæçèéï¼½]', s): return s
    for enc in ('cp1252', 'latin-1'):
        try: return s.encode(enc).decode('utf-8')
        except Exception: pass
    return s

def parse_time(iso=None, local=None):
    """有时区偏移就按偏移换成北京时间；没有就当作本机时间。返回 (北京时间 datetime, 是否用了本机时区)"""
    if iso:
        m = re.match(r'(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d+)?(Z|[+-]\d{2}:?\d{2})?', iso)
        if m:
            base, frac, tz = m.group(1), (m.group(2) or '')[:7], m.group(3)
            if tz:
                tz = '+00:00' if tz == 'Z' else (tz if ':' in tz else tz[:3] + ':' + tz[3:])
                return dt.datetime.fromisoformat(base + frac + tz).astimezone(BJ), False
            local = base.replace('T', ' ') + frac
    if local:
        t = dt.datetime.strptime(local[:19], '%Y-%m-%d %H:%M:%S')
        return t.astimezone(BJ), True     # 不带时区 → 按本机时区换
    return None, True

def parse_line(raw):
    """返回 dict 或 None。kind: A/B/C/D(走代理)/R(被拒绝)/X(其它直连)；target: 是不是 Claude/Google"""
    raw = raw.rstrip('\r\n')
    m = LINE.search(raw)
    if not m: return None
    msg = m.group('msg') if m.group('msg') is not None else m.group('msg2')
    t, local = parse_time(m.group('iso'), m.group('br'))
    rec = {'t': t, 'local': local, 'raw': fix_mojibake(raw.strip()), 'global': 'GLOBAL[' in msg}
    c = CONN.search(msg)
    if not c: return rec if rec['global'] else None
    host, port, rest, proto = c.group('host'), c.group('port'), c.group('rest'), c.group('proto')
    rule = ''; via = ''
    mm = re.search(r"(doesn't match any rule|match\s+(?P<rule>.+?))\s+using\s+(?P<via>\S+.*?)\s*$", rest)
    if mm: rule, via = (mm.group('rule') or '没命中规则'), mm.group('via')
    elif c.group('dialrule'):
        rule, via = c.group('dialrule').replace('match ', ''), c.group('dialvia').strip()
        via += '（直连失败）' if 'DIRECT' in via else '（走代理但连接失败）'
    via = fix_mojibake(via)
    target = bool(TARGET.search(host))
    nomatch = "doesn't match any rule" in rest
    if 'GLOBAL[DIRECT]' in via or (rec['global'] and 'DIRECT' in via): kind = 'A'
    elif via.startswith('DIRECT') and nomatch: kind = 'B'
    elif via.startswith('DIRECT') and CN_RULE.search(rule or ''): kind = 'C'
    elif via.startswith('DIRECT'): kind = 'X'
    elif via.startswith('REJECT'): kind = 'R'
    else: kind = 'D'
    node = re.search(r'\[(.+)\]', via)
    rec.update(proto=proto, host=host, port=port, rule=rule, via=via, kind=kind, target=target,
               claude=bool(IS_CLAUDE.search(host)), node=node.group(1) if node else via)
    return rec

# ---------------- 收集日志（管理员一次读完） ----------------
SVC = r'C:\ProgramData\clash-verge-service\users'
USER_LOGS = [r'%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\logs\*.log',
             r'%LOCALAPPDATA%\io.github.clash-verge-rev.clash-verge-rev\logs\*.log',
             r'%APPDATA%\clash_win\logs\*.log', r'%USERPROFILE%\.config\clash\logs\*.log',
             r'%APPDATA%\mihomo-party\logs\*.log', r'%APPDATA%\mihomo-party\work\*.log']
CONFIGS = [SVC + r'\*\runtime\*.yaml', r'%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\*.yaml',
           r'%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\profiles\*.yaml', r'%APPDATA%\clash_win\config.yaml',
           r'%USERPROFILE%\.config\clash\config.yaml', r'%APPDATA%\mihomo-party\*.yaml']
KEEP = r"GLOBAL\[|doesn't match any rule|using DIRECT|dial DIRECT|claude|anthropic|statsig|google|gstatic|youtube|ytimg|googlevideo|ggpht"

def PSL(paths):
    # Python 里的 %APPDATA% 写法 → PowerShell 的 "$env:APPDATA\..."
    return ','.join('"' + re.sub(r'%(\w+)%', r'$env:\1', p) + '"' for p in paths)

# 管理员 PowerShell：每份日志输出 F|路径|大小|修改时间、S|第一行、E|最后一行、L|相关的行；配置文件输出 M|路径|修改时间|mode
PS_COLLECT = r'''
$o = Join-Path $PSScriptRoot 'ban.txt'
$pat = "''' + KEEP.replace('"', '`"') + r'''"
$logs = @(''' + PSL([SVC + r'\*\logs\*.log'] + USER_LOGS) + r''')
$cfg = @(''' + PSL(CONFIGS) + r''')
"BEGIN|$([TimeZoneInfo]::Local.Id)|$([TimeZoneInfo]::Local.BaseUtcOffset)" | Out-File -FilePath $o -Encoding utf8
# 12-16：原来一行一行走 PowerShell 管道，日志多的电脑要 10 分钟；改成 .NET 直接读写，快几十倍。每读一段往 $psc_prog 写进度「#读了几个/一共几个/百分之几」
$lg = @(); foreach ($g in $logs) { $lg += @(Get-ChildItem $g -EA SilentlyContinue) }
$u8 = New-Object Text.UTF8Encoding $false
$re = New-Object Text.RegularExpressions.Regex($pat, ([Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant, Compiled'))
$tot = 0; foreach ($f in $lg) { $tot += $f.Length }; if ($tot -le 0) { $tot = 1 }
$n = 0; $dn = 0; $tk = [Diagnostics.Stopwatch]::StartNew()
function Say-Prog([int]$k, [double]$b) { if ($psc_prog) { try { "#$k/$($lg.Count)/$([int][Math]::Min(99, $b * 100 / $tot))" | Out-File -FilePath $psc_prog -Encoding utf8 -Append } catch {} } }
$w = New-Object IO.StreamWriter($o, $true, $u8)
try { foreach ($f in $lg) {
  $w.WriteLine("F|$($f.FullName)|$($f.Length)|$($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))")
  $r = $null
  try {
    $fs = New-Object IO.FileStream($f.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]'ReadWrite, Delete'), 1048576)
    $r = New-Object IO.StreamReader($fs, $u8); $first = $null; $last = $null; $c = 0
    while ($null -ne ($l = $r.ReadLine())) {
      if ($null -eq $first) { $first = $l; $w.WriteLine('S|' + $l) }
      if ($l) { $last = $l }
      if ($re.IsMatch($l)) { $w.WriteLine('L|' + $l) }
      if ((++$c % 2000) -eq 0 -and $tk.ElapsedMilliseconds -gt 1000) { Say-Prog $n ($dn + $fs.Position); $tk.Restart() }
    }
    if ($last) { $w.WriteLine('E|' + $last) }
  } catch { $w.WriteLine("ERR|$($_.Exception.Message)") } finally { if ($r) { $r.Dispose() } }
  $n++; $dn += $f.Length; Say-Prog $n $dn
} } finally { $w.Dispose() }
foreach ($g in $cfg) { foreach ($f in @(Get-ChildItem $g -EA SilentlyContinue)) {
  $m = (Select-String -LiteralPath $f.FullName -Pattern '^\s*mode:\s*(\S+)' -EA SilentlyContinue | Select-Object -First 1)
  "M|$($f.FullName)|$($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))|$(if ($m) { $m.Matches[0].Groups[1].Value } else { '' })" | Out-File -FilePath $o -Encoding utf8 -Append
} }
"END" | Out-File -FilePath $o -Encoding utf8 -Append
'''

def collect_user():
    """普通权限能读的那几份（顾客没点「是」时用）：输出和 PS_COLLECT 一样的格式"""
    out = ['BEGIN|本机|' + time.strftime('%z')]
    for g in USER_LOGS:
        for f in glob.glob(os.path.expandvars(g)):
            st = os.stat(f); out.append(f'F|{f}|{st.st_size}|{time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime))}')
            try:
                lines = open(f, encoding='utf-8', errors='replace').read().splitlines()
                if lines: out += ['S|' + lines[0], 'E|' + lines[-1]]
                out += ['L|' + l for l in lines if re.search(KEEP, l, re.I)]
            except Exception as e: out.append('ERR|' + repr(e))
    for g in CONFIGS:
        for f in glob.glob(os.path.expandvars(g)):
            try: m = re.search(r'(?m)^\s*mode:\s*(\S+)', open(f, encoding='utf-8', errors='replace').read())
            except Exception: m = None
            out.append(f'M|{f}|{time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(os.path.getmtime(f)))}|{m.group(1) if m else ""}')
    out.append('END')
    return out

def other_vpn():
    """别的代理 / VPN 软件的痕迹（文件夹名），读不出逐连接路由，只列出来当旁证"""
    pat = re.compile(r'vpn|v2ray|xray|clash(?!-verge|_win|-guard)|shadowsocks|sing-?box|nekoray|hiddify|trojan|ikuuu|surge|quantumult|mihomo-party|letsvpn|astrill|expressvpn|nordvpn', re.I)
    roots = [os.environ.get('APPDATA', ''), os.environ.get('LOCALAPPDATA', ''), r'C:\ProgramData', r'C:\Program Files', r'C:\Program Files (x86)']
    hits = []
    for r in roots:
        try:
            for n in os.listdir(r):
                if pat.search(n):
                    p = os.path.join(r, n)
                    hits.append((n, p, time.strftime('%Y-%m-%d %H:%M', time.localtime(os.path.getmtime(p)))))
        except Exception: pass
    return hits

# ---------------- 分析 ----------------
def parse_collected(lines):
    files, cur, recs, cfgs, tzinfo = [], None, [], [], ''
    for l in lines:
        l = l.lstrip('\ufeff')
        tag, _, v = l.partition('|')
        if tag == 'BEGIN': a, _, b = v.partition('|'); tzinfo = f'{a}，UTC{b[:6] if b[:1] in "+-" else "+" + b[:5]}' if b else a
        elif tag == 'F':
            p, size, mt = (v.split('|') + ['', '', ''])[:3]
            cur = {'path': p, 'size': size, 'mtime': mt, 'start': None, 'end': None, 'err': ''}; files.append(cur)
        elif tag in ('S', 'E') and cur:
            r = parse_line(v)
            if r and r.get('t'): cur['start' if tag == 'S' else 'end'] = r['t']; cur['local'] = cur.get('local') or r['local']
            elif tag == 'S':   # 第一行不是连接日志：找出任意时间
                m = re.search(r'\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}', v)
                if m: cur['start'] = parse_time(local=m.group(0).replace('T', ' '))[0]; cur['local'] = True
            else:
                m = re.search(r'\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}', v)
                if m: cur['end'] = parse_time(local=m.group(0).replace('T', ' '))[0]; cur['local'] = True
        elif tag == 'L':
            r = parse_line(v)
            if r: r['file'] = cur['path'] if cur else ''; recs.append(r)
        elif tag == 'ERR' and cur: cur['err'] = v
        elif tag == 'M':
            p, mt, mode = (v.split('|') + ['', '', ''])[:3]; cfgs.append({'path': p, 'mtime': mt, 'mode': mode})
    return files, recs, cfgs, tzinfo

def parse_dump(text):
    """测试用：从任意文本（比如顾客发来的排查摘录）里挑出日志行，去重"""
    seen, recs = set(), []
    for l in text.splitlines():
        i = l.find('[20'); j = l.find('time="')
        k = i if i >= 0 else j
        if k < 0: continue
        r = parse_line(l[k:])
        if not r: continue
        key = (r['t'], r['raw'][r['raw'].find('msg='):])
        if key in seen: continue
        seen.add(key); r['file'] = ''; recs.append(r)
    return recs

def parse_ban(text):
    """顾客填的封号时间 → (开始, 结束, 说明)。支持：2026-12-06 / 2026-12-06 03:00 / 2026-12-01~2026-12-07 / 12-06；空 → None"""
    text = (text or '').strip()
    if not text: return None
    parts = re.split(r'\s*(?:~|～|到|至|—|--)\s*', text)
    def one(s, end=False):
        s = s.strip().replace('/', '-').replace('.', '-').replace('年', '-').replace('月', '-').replace('日', '')
        if re.match(r'^\d{1,2}-\d{1,2}', s): s = f'{dt.date.today().year}-' + s
        m = re.match(r'(\d{4})-(\d{1,2})-(\d{1,2})(?:[ T](\d{1,2})(?::(\d{2}))?)?', s)
        if not m: return None, False
        y, mo, d, h, mi = m.groups()
        t = dt.datetime(int(y), int(mo), int(d), int(h or (23 if end else 0)), int(mi or (59 if end and not h else 0)), tzinfo=BJ)
        return t, bool(h)
    a, exact = one(parts[0])
    if not a: return None
    if len(parts) > 1:
        b, _ = one(parts[1], end=True)
        if b: return a - dt.timedelta(hours=48), b + dt.timedelta(hours=48), f'{parts[0]} 到 {parts[1]}（前后各多看 48 小时）'
    if exact: return a - dt.timedelta(hours=48), a + dt.timedelta(hours=48), f'{text}（前后各 48 小时）'
    return a - dt.timedelta(hours=48), a + dt.timedelta(hours=24 + 48), f'{text} 全天（前后各 48 小时）'

def fmt(t): return t.strftime('%m-%d %H:%M:%S') if t else '?'

def analyze(recs, files=(), cfgs=(), ban_text='', tzinfo='', vpn=(), extra=()):
    ban = parse_ban(ban_text)
    tg = [r for r in recs if r.get('kind') and r['target']]
    inwin = (lambda r: r['t'] and ban[0] <= r['t'] <= ban[1]) if ban else (lambda r: True)
    ev = sorted([r for r in tg if r['kind'] in 'ABC' and inwin(r)], key=lambda r: r['t'] or dt.datetime.min.replace(tzinfo=BJ))
    ev_all = sorted([r for r in tg if r['kind'] in 'ABC'], key=lambda r: r['t'] or dt.datetime.min.replace(tzinfo=BJ))
    # 顾客给的日期只当参考：所选时间段里没有，但别的时间有，就用别的时间的记录下结论，并写明「日期可能记错」
    off = bool(ban and not ev and ev_all)
    if off: ev = ev_all
    evid = {id(r) for r in ev}
    by = {k: [r for r in ev if r['kind'] == k] for k in 'ABC'}
    mid = (ban[0] + (ban[1] - ban[0]) / 2) if ban else None
    # 日志覆盖
    cov = sorted([(f['start'], f['end'], f) for f in files if f['start'] and f['end']], key=lambda x: x[0])
    covered = None
    if ban:
        covered = any(s <= ban[1] and e >= ban[0] for s, e, _ in cov) or any(ban[0] <= r['t'] <= ban[1] for r in recs if r.get('t'))
    # 结论
    def pick(k):
        L = by[k]; c = [r for r in L if r['claude']]; L = c or L
        if not L: return None
        if mid: return min(L, key=lambda r: abs((r['t'] - mid).total_seconds()) if r['t'] else 9e18)   # 离所选日期最近的
        return L[0]
    verdict, head = 'none', ''
    for k in 'ABC':
        r = pick(k)
        if r:
            strong = k == 'A' or r['claude']
            verdict = k
            who = 'Claude' if r['claude'] else 'Google'
            n = sum(1 for x in by[k] if x['claude'] == r['claude'])
            head = f'{"最可能原因" if strong else "可能原因"}：{KIND[k]}（北京时间 {r["t"].strftime("%m-%d %H:%M") if r["t"] else "?"} 有 {n} 条 {who} 直连）'
            if not strong: head += '，是 Google 的连接、不是 Claude 本身，证据偏弱'
            if off: head += f'\n你选的时间（{ban_text.strip()}）前后 48 小时内没有发现直连，这条不在你选的时间内，可能是封号日期记错了'
            break
    if verdict == 'none':
        if ban and covered is False:
            verdict, head = 'uncovered', f'日志覆盖不到封号那段时间（{ban[2]}），无法确定原因。'
        elif ban and covered is None:
            verdict, head = 'uncovered', '没读到带时间的日志，无法确定原因。'
        else:
            head = ('日志里没有发现 Claude / Google 被直连的记录。' + ('（这是封号那段时间的结论）' if ban else '') +
                    '可能是别的原因（出口 IP 被标记、账号本身风控、支付或注册信息等），这些日志里看不出来，缺证据，只能写「可能」。')
    NOW = '这是从以前的日志里找到的记录，不代表现在还有问题；软件左边显示的是现在的状态。'
    if verdict in 'ABC': head += '\n' + NOW
    out = ['结论：' + head, '']
    out.append('查的时间段：' + (f'重点看了 {ban[2]}，北京时间 {fmt(ban[0])} ~ {fmt(ban[1])}；同时也查了全部日志（顾客给的日期只当参考）' +
                                 ('。所选时间段里没有直连记录，下面列的是全部日志里的直连记录' if off else '')
                                 if ban else '没填封号日期，查了全部日志，以下是日志覆盖期内全部可疑记录'))
    if any(r.get('local') for r in recs if r.get('kind')) or any(f.get('local') for f in files):
        out.append(f'注意：有的日志行没带时区，按这台电脑的时区（{tzinfo or "本机"}）换算成北京时间')
    else: out.append('时间都已按日志自带的时区换算成北京时间' + (f'（这台电脑的时区：{tzinfo}）' if tzinfo else ''))
    if not ban:
        cl = [r for r in recs if r.get('kind') and r.get('claude') and r['t']]
        if cl:
            last = max(cl, key=lambda r: r['t'])
            out.append(f'参考：日志里最后一次连 Claude 是北京时间 {fmt(last["t"])}（{last["host"]}，{"直连" if last["kind"] in "ABCX" else "走 " + last["node"]}）；封号一般在这附近')
    if ban:
        outside = [r for r in ev_all if id(r) not in evid]
        if outside: out.append(f'另外：查的时间段以外还有 {len(outside)} 条直连记录，见最后「其它时间的直连记录」')
    out.append('')
    out.append(f'【直连证据】A 全局直连 {len(by["A"])} 条，B 没命中规则走直连 {len(by["B"])} 条，C 海外网站命中国内规则 {len(by["C"])} 条')
    for k in 'ABC':
        if by[k]: out.append(f'  {k} 类是什么：{KIND_LONG[k]}')
    for r in ev[:200]:
        out.append(f'  {fmt(r["t"])}  {r["kind"]} {KIND[r["kind"]]}  {r["proto"]} {r["host"]}:{r["port"]}  规则：{r["rule"]}  走：{r["via"]}')
        out.append(f'      日志原文：{r["raw"]}')
    # 正常走代理
    dd = sorted([r for r in tg if r['kind'] == 'D' and inwin(r) and r['t']], key=lambda r: r['t'])
    rj = [r for r in tg if r['kind'] == 'R' and inwin(r)]
    out += ['', f'【正常走代理】Claude/Google 连接 {len(dd)} 条走了代理，{len(rj)} 条被拒绝（拒绝 = 被挡住，不会泄露）']
    fail = [r for r in dd if '连接失败' in r['via']]   # 走代理但连接失败：不是一个节点，不计入节点数
    nodes = {}
    for r in dd:
        if '连接失败' in r['via']: continue   # 12-16：原来写 r in fail，两份几万条逐条比，日志多的电脑要好几分钟
        nodes.setdefault(r['node'], [r['t'], r['t'], 0]); nodes[r['node']][1] = r['t']; nodes[r['node']][2] += 1
    for n, (a, b, c) in sorted(nodes.items(), key=lambda x: x[1][0]):
        out.append(f'  走「{n}」{c} 条，{fmt(a)} ~ {fmt(b)}')
    if len(nodes) > 1: out.append('  （用过不止一个节点：中途换过出口，出口 IP 可能变过）')
    if fail: out.append(f'  另有 {len(fail)} 条走代理但连接失败（{fmt(fail[0]["t"])} ~ {fmt(fail[-1]["t"])}），连接没成功，不算换节点')
    # 全局模式
    gl = sorted([r['t'] for r in recs if r.get('global') and r.get('t')])
    out += ['', '【全局模式】']
    if gl:
        runs, s, p = [], gl[0], gl[0]
        for t in gl[1:]:
            if (t - p).total_seconds() > 1800: runs.append((s, p)); s = t
            p = t
        runs.append((s, p))
        for a, b in runs: out.append(f'  日志里出现「GLOBAL[」（= 在全局模式）：北京时间 {fmt(a)} ~ {fmt(b)}')
    else: out.append('  日志里没有出现「GLOBAL[」，没看到切过全局模式')
    prof = {}
    for c in cfgs:
        if not c['mode']: continue
        if os.sep + 'profiles' + os.sep in c['path']: prof.setdefault(c['mode'].lower(), []).append(c['mtime']); continue
        out.append(f'  配置文件 mode: {c["mode"]}，改于 {c["mtime"]}（本机时间） {short(c["path"])}')
    for m, ts in prof.items(): out.append(f'  订阅配置（profiles）里 {len(ts)} 份是 mode: {m}，最近一份改于 {max(ts)}（本机时间）')
    # 日志覆盖
    out += ['', '【日志覆盖范围】（北京时间）']
    for s, e, f in cov: out.append(f'  {fmt(s)} ~ {fmt(e)}  {short(f["path"])}')
    for f in files:
        if not (f['start'] and f['end']): out.append(f'  （没读出时间）{short(f["path"])} {f["err"]}')
    if not files: out.append('  （没有读到日志文件）')
    gaps = []
    for (s1, e1, _), (s2, e2, _) in zip(cov, cov[1:]):
        if (s2 - e1).total_seconds() > 3600: gaps.append((e1, s2))
    for a, b in gaps: out.append(f'  没覆盖到：{fmt(a)} ~ {fmt(b)}')
    if ban and cov:
        if cov[0][0] > ban[0]: out.append(f'  没覆盖到：查的时间段开头 {fmt(ban[0])} ~ {fmt(cov[0][0])}')
        last = max(e for _, e, _ in cov)
        if last < ban[1]: out.append(f'  没覆盖到：{fmt(last)} ~ 查的时间段结尾 {fmt(ban[1])}')
    # 旁证
    out += ['', '【旁证】']
    for line in extra: out.append('  ' + line)
    if vpn:
        out.append('  电脑里有别的代理 / VPN 软件的痕迹（它们的日志读不出逐条连接，只能当旁证）：')
        for n, p, m in vpn: out.append(f'    {n}（改于 {m}）{p}')
    else: out.append('  没发现别的代理 / VPN 软件的文件夹')
    other = sum(1 for r in recs if r.get('kind') and not r['target'])
    out += ['', f'【隐私】和 Claude/Google 无关的连接 {other} 条，只统计条数，没有列出、不会上传']
    # 原文
    raw = [r for r in ev]
    out += ['', '【日志原文】（只有上面的直连证据）'] + [r['raw'] for r in raw[:100]]
    if ban:
        outside = sorted([r for r in ev_all if id(r) not in evid], key=lambda r: r['t'] or dt.datetime.min.replace(tzinfo=BJ))
        if outside: out += ['', '【其它时间的直连记录】'] + [f'  {fmt(r["t"])} {r["kind"]} {r["host"]}:{r["port"]}  {r["raw"]}' for r in outside[:50]]
    return {'verdict': verdict, 'off_window': off, 'head': head, 'counts': {k: len(v) for k, v in by.items()}, 'report': '\n'.join(out), 'events': ev}

def short(p):
    p = re.sub(r'\\users\\[0-9a-f]{20,}\\', r'\\users\\…\\', p)
    return p.replace(os.environ.get('USERPROFILE', '~~~'), '%USERPROFILE%')

# ---------------- 一键运行（接进软件用） ----------------
def run(run_elevated=None, ban_text='', extra=(), last_dir=None):
    """run_elevated(ps1路径, extra_after=…) 用主程序的；顾客点「否」就只读普通权限能读的日志，并在报告里写明"""
    lines, admin = None, False
    if run_elevated:
        d = tempfile.mkdtemp(prefix='ban_'); ps = os.path.join(d, 'noop.ps1'); open(ps, 'w').write('')
        txt, code = run_elevated(ps, extra_after=PS_COLLECT)
        if txt is not None:
            d0 = last_dir() if last_dir else ''   # 主程序传 lambda: LAST_ELEV[0]
            cand = [os.path.join(d0, 'ban.txt')] if d0 and os.path.exists(os.path.join(d0, 'ban.txt')) else                 sorted(glob.glob(os.path.join(tempfile.gettempdir(), 'ProxySelfCheck', '*', 'ban.txt')), key=os.path.getmtime)
            if cand:
                lines = open(cand[-1], encoding='utf-8-sig', errors='replace').read().splitlines(); admin = True
                try: os.remove(cand[-1])   # 里面有浏览记录，读完就删
                except Exception: pass
    if lines is None: lines = collect_user()
    files, recs, cfgs, tzi = parse_collected(lines)
    ex = list(extra)
    if not admin: ex.insert(0, '没有管理员权限（没点「是」）：Clash Verge 服务日志没读到，这份最关键，结论可能不全')
    r = analyze(recs, files, cfgs, ban_text, tzi, other_vpn(), ex)
    r['admin'] = admin
    return r

if __name__ == '__main__':
    import argparse
    ap = argparse.ArgumentParser(); ap.add_argument('--dump'); ap.add_argument('--ban', default=''); ap.add_argument('--user', action='store_true')
    a = ap.parse_args()
    sys.stdout.reconfigure(encoding='utf-8')
    if a.dump:
        r = analyze(parse_dump(open(a.dump, encoding='utf-8-sig', errors='replace').read()), ban_text=a.ban)
    else:
        r = run(None, a.ban)
    print(r['report'])
