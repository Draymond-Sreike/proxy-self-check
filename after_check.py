# 事后复查 v0.1（2026-12-13 Claude 写）。独立小程序，还没并入「代理自检」。
# 用途：Clash 崩溃、被关、断网、睡眠、重启以后，查那段时间里「断网开关的锁」有没有一直在。
# 锁 = 防火墙三个配置默认拦出站 + CG-* 规则 + 没有别的出站放行规则 + 没有 off.flag。
# 规矩：只读（不改防火墙、不碰 Clash）；普通权限；不联网；不读也不打印 Clash 的 secret。
# 没查到 ≠ 通过：记录不够就写「查不到，不算通过」，不给绿、不降成黄。
import os, re, sys, json, time, glob, fnmatch, subprocess, threading, tempfile, http.server, secrets, ctypes

VERSION = 'v0.3'
GUARD = r'C:\ProgramData\clash-guard'
VERGE = os.path.expandvars(r'%APPDATA%\io.github.clash-verge-rev.clash-verge-rev')
STATE = os.path.join(os.environ.get('LOCALAPPDATA', tempfile.gettempdir()), 'AfterIncidentCheck', 'last.json')
FW = 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'
NOWIN = 0x08000000
INF = float('inf')
MERGE_GAP = 60          # 两段出事时间相隔不到 60 秒就合成一段
REPAIR_LOOKBACK = 180   # 守护脚本补回来之前 3 分钟内的「可疑改动」，算作这次破坏的开始
SHORT = 600            # 不到 10 分钟的绿色段折叠
APPROX = 120            # 只看到「补回来」、没看到什么时候坏的：守护每分钟跑一次，按 2 分钟前算（标「大约」）

# ---------------- 收集（一次 PowerShell，只读） ----------------
COLLECT_PS = r"""
$ErrorActionPreference='SilentlyContinue'
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$S=[datetime]::Parse('__START__').ToUniversalTime().ToLocalTime()
function U($t){ if($t){ $t.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ') } }
function D($e){ $h=[ordered]@{}; $i=0; $x=([xml]$e.ToXml()).Event.EventData; foreach($d in @($x.Data)){ $n=$d.Name; if(-not $n){$n="p$i"}; $h[$n]="$($d.'#text')"; $i++ }; if($x.Binary){ $h['_bin']="$($x.Binary)" }; $h }
function Old($log){ try { U (Get-WinEvent -LogName $log -Oldest -MaxEvents 1 -EA Stop).TimeCreated } catch { $null } }
$o=[ordered]@{}
$li=Get-WinEvent -ListLog $FWLOG
$o.fw_enabled = [bool]$li.IsEnabled
$o.fw_oldest = Old $FWLOG
$o.fw = @(try { Get-WinEvent -FilterHashtable @{LogName=$FWLOG; Id=2002,2003,2004,2005,2006,2032,2033,2052,2059,2060,2071,2073,2082,2097,2099} -EA Stop | % { $x=[ordered]@{id=$_.Id; t=(U $_.TimeCreated); d=(D $_)}; if($_.Id -in 2002,2003,2082){ $x.msg="$($_.Message)" }; $x } } catch { })
$NP='Microsoft-Windows-NetworkProfile/Operational'
$o.net_oldest = Old $NP
$o.net = @(try { Get-WinEvent -FilterHashtable @{LogName=$NP; Id=10000,10001; StartTime=$S.AddDays(-2)} -EA Stop | % { [ordered]@{id=$_.Id; t=(U $_.TimeCreated); name="$((D $_).Name)"} } } catch { })
$o.app_oldest = Old 'Application'
$o.app = @(try { Get-WinEvent -FilterHashtable @{LogName='Application'; Id=1000,1001,1002; StartTime=$S.AddDays(-2)} -EA Stop | ? { $_.Message -match 'mihomo|clash' } | % { [ordered]@{id=$_.Id; t=(U $_.TimeCreated); prov=$_.ProviderName; app="$((D $_).p0)"} } } catch { })
$o.sys_oldest = Old 'System'
$o.sys = @(try { Get-WinEvent -FilterHashtable @{LogName='System'; Id=1,12,13,41,42,104,107,6005,6006,6008,7036; StartTime=$S.AddDays(-14)} -EA Stop | ? {
   ($_.Id -in 12,13 -and $_.ProviderName -eq 'Microsoft-Windows-Kernel-General') -or
   ($_.Id -in 41,42,107 -and $_.ProviderName -eq 'Microsoft-Windows-Kernel-Power') -or
   ($_.Id -eq 1 -and $_.ProviderName -eq 'Microsoft-Windows-Power-Troubleshooter') -or
   ($_.Id -in 6005,6006,6008 -and $_.ProviderName -eq 'EventLog') -or
   ($_.Id -eq 104 -and $_.ProviderName -eq 'Microsoft-Windows-Eventlog') -or
   ($_.Id -eq 7036 -and $_.ProviderName -eq 'Service Control Manager') } | % {
   $d=D $_; if($_.Id -eq 7036 -and "$($d['_bin'])" -notmatch '(?i)4d0070007300530076006300') { return }
   [ordered]@{id=$_.Id; t=(U $_.TimeCreated); prov=$_.ProviderName; d=$d} } } catch { })
$p=@(Get-NetFirewallProfile | % { [ordered]@{n="$($_.Name)";e="$($_.Enabled)";o="$($_.DefaultOutboundAction)"} })
$c=@(Get-NetFirewallRule -Name 'CG-*' | % { [ordered]@{n=$_.Name;e="$($_.Enabled)"} })
$s=@(Get-NetFirewallRule -PolicyStore PersistentStore -Direction Outbound -Enabled True -Action Allow | ? { $_.Name -notlike 'CG-*' } | % { [ordered]@{n=$_.Name;d=$_.DisplayName} })
$o.now=[ordered]@{p=$p;c=$c;s=$s}
$o.now_t = U (Get-Date)
$o | ConvertTo-Json -Compress -Depth 6
"""

capture = subprocess.run   # 自检界面可以提供支持停止的执行器

def ps_json(script, timeout=180):
    r = capture(['powershell', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script],
                       capture_output=True, timeout=timeout, creationflags=NOWIN)
    out = r.stdout.decode('utf-8', 'replace').strip()
    return json.loads(out[out.find('{'):]) if '{' in out else {}

def read_text(path):
    with open(path, 'rb') as f: b = f.read()
    for enc in ('utf-8-sig', 'gbk'):
        try: return b.decode(enc)
        except UnicodeDecodeError: pass
    return b.decode('utf-8', 'replace')

def read_json(path, default):
    try: return json.loads(read_text(path))
    except Exception: return default

def tun_names():
    # TUN 网卡名只从 clash-verge.yaml 的 tun.device 读这一行，别的（含 secret）都不碰
    names = {'Mihomo', 'Meta'}
    try:
        s = read_text(os.path.join(VERGE, 'clash-verge.yaml'))
        m = re.search(r'^tun:\s*\n((?:[ \t]+.*\n?)+)', s, re.M)
        d = re.search(r'^\s+device:\s*["\']?([^"\'\n]+)', m.group(1), re.M) if m else None
        if d and d.group(1).strip(): names.add(d.group(1).strip())
    except Exception: pass
    return sorted(names)

def verge_log_events():
    # Clash Verge 界面日志：内核启动/停止、程序启动/退出。只取这几种，不把原文（可能有订阅地址）带出去
    ev = []
    for f in glob.glob(os.path.join(VERGE, 'logs', '*.log')):
        try: txt = read_text(f)
        except Exception: continue
        for line in txt.splitlines():
            m = re.match(r'\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)(?:\.\d+)?\]\s+\w+\s+\[([^\]]+)\]\s+(.*)', line)
            if not m: continue
            t = time.mktime(time.strptime(m.group(1), '%Y-%m-%d %H:%M:%S'))
            msg = m.group(3)
            k = re.search(r'Core running mode changed:\s*(\w+)\s*->\s*(\w+)', msg)
            if k: ev.append({'t': t, 'kind': 'core_stop' if k.group(2) == 'NotRunning' else 'core_start'})
            elif '应用就绪' in msg or 'Application ready' in msg: ev.append({'t': t, 'kind': 'app_start'})
            elif 'Application exited' in msg: ev.append({'t': t, 'kind': 'app_exit'})
    return sorted({(e['t'], e['kind']): e for e in ev}.values(), key=lambda e: e['t'])

def guard_log_lines():
    out = []
    for f in (os.path.join(GUARD, 'guard.log.1'), os.path.join(GUARD, 'guard.log')):
        if not os.path.exists(f): continue
        try: txt = read_text(f)
        except Exception: continue
        for line in txt.splitlines():
            m = re.match(r'\D*(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) \[(\w+)\] (.*)', line)
            if m: out.append({'t': time.mktime(time.strptime(m.group(1), '%Y-%m-%d %H:%M:%S')), 'mode': m.group(2), 'msg': m.group(3)})
    return out

def collect(start):
    script = COLLECT_PS.replace('__START__', time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(start))).replace('$FWLOG', "'" + FW + "'")
    D = ps_json(script)
    D['guard_installed'] = os.path.exists(os.path.join(GUARD, 'guard.ps1'))
    D['guard_log'] = guard_log_lines()
    D['guard_log_rotated'] = os.path.exists(os.path.join(GUARD, 'guard.log.1'))
    D['kept'] = read_json(os.path.join(GUARD, 'kept-rules.json'), [])
    cfg = read_json(os.path.join(GUARD, 'config.json'), {})
    D['programs_n'] = len(cfg.get('programs') or [])
    keep = cfg.get('keep') or {}
    D['keep_names'] = [x for x in (keep.get('namePatterns') or []) if x]
    D['keep_progs'] = [x for x in (keep.get('programPatterns') or []) if x]
    off = os.path.join(GUARD, 'off.flag')
    D['off_flag'] = None
    if os.path.exists(off):
        st = os.stat(off); D['off_flag'] = {'ctime': st.st_ctime, 'mtime': st.st_mtime}
    D['verge'] = verge_log_events()
    D['tun_names'] = tun_names()
    return D

# ---------------- 判断（纯函数，测试直接喂假数据） ----------------
def ts(v):
    if v is None or isinstance(v, (int, float)): return v
    v = str(v).replace('Z', '+00:00')
    from datetime import datetime
    return datetime.fromisoformat(v).timestamp()

def lst(x): return x if isinstance(x, list) else ([x] if x else [])
def fmt(t, ref=None):
    if t in (None, INF, -INF): return '？'
    lt = time.localtime(t)
    if ref is not None and time.localtime(ref)[:3] == lt[:3]: return time.strftime('%H:%M', lt)
    return f'{lt.tm_mon}月{lt.tm_mday}日 ' + time.strftime('%H:%M', lt)
def span(s, e, ongoing=False):
    return f'{fmt(s)} 到 ' + ('现在' if ongoing else fmt(e, s))

def is_windows_part(rid, name, app):
    s = (rid + ' ' + name + ' ' + app).lower()
    if 'edge' in s or 'webview' in s: return False     # 浏览器类不算「Windows 自带」，照样算漏洞
    # 12-16：Windows 自带杀毒更新时自己加的规则，只放行 MsMpEng.exe 这个服务（按程序路径认，不按规则名；这两个文件夹普通程序写不进去）
    if app and re.fullmatch(r'(%programdata%|[a-z]:\\programdata)\\microsoft\\windows defender\\platform\\[^\\]+\\msmpeng\.exe|(%programfiles%|[a-z]:\\program files)\\windows defender\\msmpeng\.exe', app.lower()): return True
    if app: return app.lower().startswith(('c:\\windows\\systemapps\\', '%systemroot%\\systemapps\\'))   # System32 里的 curl/powershell 能连任何地方，不算
    return bool(re.match(r'(microsoft|microsoftwindows|windows)[.\-_]', rid.lower()))

def find_incidents(D, now):
    inc = []
    tun = set(D.get('tun_names') or ['Mihomo'])
    ignore = {'正在识别...', 'Identifying...', '', None}
    net = sorted(({'id': int(e['id']), 't': ts(e['t']), 'name': e.get('name')} for e in lst(D.get('net'))), key=lambda e: (e['t'], -e['id']))
    tdown, phys, pdown = None, set(), None
    for e in net:
        if e['name'] in tun:
            if e['id'] == 10001 and tdown is None: tdown = e['t']
            elif e['id'] == 10000 and tdown is not None: inc.append([tdown, e['t'], 'Clash 的 TUN 网卡断开']); tdown = None
        elif e['name'] not in ignore:
            if e['id'] == 10000:
                phys.add(e['name'])
                if pdown is not None: inc.append([pdown, e['t'], '断网']); pdown = None
            else:
                phys.discard(e['name'])
                if not phys and pdown is None: pdown = e['t']
    if tdown is not None: inc.append([tdown, now, 'Clash 的 TUN 网卡断开（到现在没恢复）'])
    if pdown is not None: inc.append([pdown, now, '断网（到现在没恢复）'])
    tun_up = [e['t'] for e in net if e['name'] in tun and e['id'] == 10000]
    verge = [{'t': ts(e['t']), 'kind': e['kind']} for e in lst(D.get('verge'))]
    starts = sorted(tun_up + [e['t'] for e in verge if e['kind'] == 'core_start'])
    def until_clash(t):
        n = [x for x in starts if x > t]
        return (n[0], False) if n else (now, True)
    for e in lst(D.get('app')):
        t = ts(e['t']); u, open_ = until_clash(t)
        inc.append([t, u, f"Clash 崩溃（{e.get('app') or '程序'}）" + ('，到现在没再启动' if open_ else '')])
    for e in verge:
        if e['kind'] == 'core_stop':
            u, open_ = until_clash(e['t']); inc.append([e['t'], u, 'Clash 内核停止' + ('，到现在没再启动' if open_ else '')])
    sysv = sorted(({'id': int(e['id']), 't': ts(e['t']), 'prov': e.get('prov', '')} for e in lst(D.get('sys'))), key=lambda e: e['t'])
    for e in sysv:
        if e['id'] == 12 and 'Kernel-General' in e['prov']:
            u, open_ = until_clash(e['t']); inc.append([e['t'], u, '电脑开机，Clash 还没起来'])
        elif e['id'] == 42:
            w = [x['t'] for x in sysv if x['t'] > e['t'] and (x['id'] == 107 or (x['id'] == 1 and 'Power-Troubleshooter' in x['prov']))]
            inc.append([e['t'], w[0] if w else now, '电脑睡眠'])
        elif e['id'] in (41, 6008):
            inc.append([e['t'], e['t'], '上次是非正常关机'])
    inc.sort()
    merged = []
    for s, e, lab in inc:
        if merged and s <= merged[-1][1] + MERGE_GAP:
            merged[-1][1] = max(merged[-1][1], e)
            if lab not in merged[-1][2]: merged[-1][2].append(lab)
        else: merged.append([s, e, [lab]])
    return merged

def find_holes(D, now):
    """锁没在的时间段。sev: red=锁破了 / note=只提一下（不影响结论） / unknown=说不清。"""
    holes, open_ = [], {}
    kept = set(lst(D.get('kept')))
    kn, kp = lst(D.get('keep_names')), lst(D.get('keep_progs'))
    def kept_rule(rid, app):
        if rid in kept or any(fnmatch.fnmatch(rid, k) for k in kn): return True
        return bool(app) and app not in ('Any', 'System') and any(fnmatch.fnmatch(app.lower(), k.lower()) for k in kp)
    def opn(key, t, sev, what, exact=True):
        if key not in open_: open_[key] = {'s': t, 'e': None, 'sev': sev, 'what': what, 's_exact': exact, 'e_exact': True}
    last_stray_close = [-INF]
    def close(key, t):
        h = open_.pop(key, None)
        if h:
            h['e'] = t; holes.append(h)
            if key.startswith('stray:'): last_stray_close[0] = t
    suspects = []   # 可疑改动（看不出改了什么）：要是紧跟着守护补规则/补默认动作，就是这次破坏的开始
    def on_fw(e):
        i, t, d = int(e['id']), ts(e['t']), e.get('d') or {}
        rid, name, app = str(d.get('RuleId') or ''), str(d.get('RuleName') or ''), str(d.get('ApplicationPath') or '')
        if i in (2004, 2005, 2071, 2073, 2097, 2099):
            out_allow_on = d.get('Direction') == '2' and d.get('Action') == '3' and d.get('Active') == '1'
            if rid.startswith('CG-'):
                good = d.get('Active') == '1'
                if good: close('rule:' + rid, t)
                elif i in (2005, 2073, 2099):
                    opn('rule:' + rid, t, 'red' if rid.startswith('CG-Block') else 'note',
                        f'断网开关的规则 {rid} 被停用' + ('' if rid.startswith('CG-Block') else '（这只会让网更断，不会直连）'))
            elif out_allow_on and not kept_rule(rid, app):
                if is_windows_part(rid, name, app):
                    opn('stray:' + rid, t, 'note', f'Windows 自带组件「{short(name or rid, app=app)}」有出站放行规则（只能让它自己连微软，Claude 和浏览器出不去）')
                else:
                    opn('stray:' + rid, t, 'red', f'「{short(name or app or rid, app=app)}」有出站放行规则，它可以不经过 Clash 直接连网')
            elif not out_allow_on:
                close('stray:' + rid, t)
        elif i in (2006, 2052):
            if rid.startswith('CG-'):
                opn('rule:' + rid, t, 'red' if rid.startswith('CG-Block') else 'note',
                    f'断网开关的规则 {rid} 被删' + ('' if rid.startswith('CG-Block') else '（这只会让网更断，不会直连）'))
            else: close('stray:' + rid, t)
        elif i in (2002, 2003, 2082):
            kind = profile_change(e)
            if kind == 'weak': opn('profile', t, 'red', '防火墙默认出站被改成放行（或防火墙被关）')
            elif kind == 'strong': close('profile', t)
            else: suspects.append(t)
        elif i in (2032, 2060):
            suspects.append(t)
            opn('reset', t, 'red', '防火墙被恢复成默认设置（默认放行出站）')
        elif i in (2033, 2059):
            suspects.append(t)
    def on_sys(e):   # 防火墙服务被停（System 7036，MpsSvc）
        st = svc_state((e.get('d') or {}).get('_bin', ''))
        if st == 1: opn('mpssvc', ts(e['t']), 'red', 'Windows 防火墙服务被停了')
        elif st == 4: close('mpssvc', ts(e['t']))
    # guard.log：关开关、守护补回来的记录
    gl = sorted(lst(D.get('guard_log')), key=lambda e: ts(e['t']))
    first_install = next((g for g in gl if g['mode'] == 'install' and 'install end' in g['msg']), None)
    if first_install and not D.get('guard_log_rotated') and gl and gl[0]['mode'] == 'install':
        holes.append({'s': -INF, 'e': ts(first_install['t']), 'sev': 'red', 'what': '断网开关还没装', 's_exact': True, 'e_exact': True})
    def start_from_suspect(t):
        c = [x for x in suspects if t - REPAIR_LOOKBACK <= x <= t]
        return (c[0], True) if c else (t - APPROX, False)
    def on_guard(g):
        t, m = ts(g['t']), g['msg']
        if g['mode'] == 'off':
            opn('off', t, 'red', '断网开关被手动关掉（off）')
        elif g['mode'] == 'install' and 'install end' in m:
            close('off', t); close('reset', t); close('profile', t)
        elif g['mode'] == 'ensure':
            r = re.match(r'rule added (CG-\S+)', m)
            p = re.match(r'profile (\w+): Enabled=True DefaultOutbound=Block', m)
            k = re.match(r'disabled (\d*) ?other outbound-allow', m)
            if r:
                key = 'rule:' + r.group(1)
                if key not in open_:
                    s, ex = start_from_suspect(t)
                    opn(key, s, 'red' if r.group(1).startswith('CG-Block') else 'note',
                        f'断网开关的规则 {r.group(1)} 丢过，守护脚本补了回来' + ('' if r.group(1).startswith('CG-Block') else '（这只会让网更断，不会直连）'), ex)
                close(key, t)
            elif p:
                if 'profile' not in open_ and 'reset' not in open_:
                    s, ex = start_from_suspect(t)
                    opn('profile', s, 'red', f'防火墙 {p.group(1)} 配置的默认出站不是「拦截」，守护脚本改了回来', ex)
                close('profile', t); close('reset', t)
            elif k:
                strays = [x for x in open_ if x.startswith('stray:')]
                for x in strays: close(x, t)
                if not strays and k.group(1) and int(k.group(1)) > 0 and t - last_stray_close[0] > 30:
                    s, ex = start_from_suspect(t)
                    opn('stray-unknown', s, 'red', f'有 {k.group(1)} 条别的程序的出站放行规则，守护脚本关掉了（防火墙日志里没看到是谁）', ex)
                    close('stray-unknown', t)
    # 三个来源按时间排成一条线，一起走（守护「关掉了」要能对上前面防火墙日志里「加了」）
    stream = [(ts(e['t']), 0, on_fw, e) for e in lst(D.get('fw'))]
    stream += [(ts(e['t']), 1, on_sys, e) for e in lst(D.get('sys')) if int(e['id']) == 7036]
    stream += [(ts(g['t']), 2, on_guard, g) for g in gl]
    for _, _, f, e in sorted(stream, key=lambda x: (x[0], x[1])): f(e)
    # off.flag 现在还在
    off = D.get('off_flag')
    if off:
        opn('offflag', min(off.get('ctime') or now, off.get('mtime') or now), 'red', '断网开关被关掉（有 off.flag 文件）')
    # 还开着的：看现在的状态
    cur = now_state(D)
    still = {('stray:' + x['n']) for x in cur['strays']}
    for key, h in list(open_.items()):
        h['e'] = now
        if key.startswith('stray:') and key not in still: h['e_exact'] = False   # 现在已经没了，但不知道几点没的
        h['ongoing'] = h['e_exact']
        holes.append(h)
    open_.clear()
    # 现在锁不在，又找不到是从什么时候开始的 → 说不清
    if not cur['ok'] and not any(h['sev'] == 'red' and h.get('ongoing') for h in holes):
        holes.append({'s': -INF, 'e': now, 'sev': 'unknown', 'what': '现在锁不在，日志里找不到是从什么时候开始的', 's_exact': False, 'e_exact': True, 'ongoing': True})
    return holes

def short(s, n=40, app=''):
    s = re.sub(r'^@\{([^_?]+).*', r'\1', str(s))
    if s.startswith('ms-resource') and app: s = os.path.basename(app.replace('\\', '/'))
    return s if len(s) <= n else s[:n] + '…'

def svc_state(hexs):
    try: s = bytes.fromhex(hexs).decode('utf-16-le', 'replace')
    except Exception: return None
    m = re.search(r'(?i)mpssvc/(\d)', s)
    return int(m.group(1)) if m else None

def profile_change(e):
    # 2082/2003：某个配置文件（域/专用/公用）的设置改了。看「类型」：默认出站 / 启用防火墙 才和锁有关
    msg = str(e.get('msg') or '')
    d = e.get('d') or {}
    typ = re.search(r'(?:Type|类型)\s*[:：]\s*(.+)', msg)
    val = re.search(r'(?:Value|值)\s*[:：]\s*(.+)', msg)
    typ = (typ.group(1) if typ else str(d.get('SettingType', ''))).strip().lower()
    val = (val.group(1) if val else str(d.get('SettingValueString') or d.get('SettingValueDisplay') or '')).strip().lower()
    if 'outbound' in typ or '出站' in typ:
        return 'strong' if ('block' in val or '阻止' in val or '拦截' in val) else 'weak'
    if ('enable' in typ and 'firewall' in typ) or '启用' in typ:
        return 'strong' if val in ('yes', 'true', '1', '是', 'on', '启用') else 'weak'
    return 'other'

def now_state(D):
    n = D.get('now') or {}
    prof, cg, stray = lst(n.get('p')), lst(n.get('c')), lst(n.get('s'))
    kept = set(lst(D.get('kept')))
    probs = []
    if not D.get('guard_installed'): probs.append('没装断网开关（找不到 C:\\ProgramData\\clash-guard\\guard.ps1）')
    if not prof: probs.append('读不到防火墙设置')
    bad = [f"{x.get('n')}（出站={x.get('o')}，启用={x.get('e')}）" for x in prof if x.get('o') != 'Block' or x.get('e') != 'True']
    if bad: probs.append('防火墙默认出站不是「拦截」：' + '、'.join(bad))
    n_prog = D.get('programs_n') or 0
    want = [f'CG-Allow-Prog-{i}' for i in range(1, n_prog + 1)] + ['CG-Allow-TUN', 'CG-Allow-LAN4', 'CG-Allow-LAN6', 'CG-Block-LANDNS-UDP', 'CG-Block-LANDNS-TCP']
    have = {x.get('n') for x in cg if x.get('e') == 'True'}
    miss = [w for w in want if w not in have]
    if D.get('guard_installed') and miss: probs.append('缺断网开关的规则：' + '、'.join(miss))
    strays = [x for x in stray if x.get('n') not in kept and not is_windows_part(str(x.get('n')), str(x.get('d') or ''), '')]
    if strays: probs.append('有别的程序能直接连网：' + '、'.join(sorted({short(x.get('d') or x.get('n')) for x in strays})))
    if D.get('off_flag'): probs.append('断网开关被关掉了（有 off.flag）')
    return {'ok': not probs, 'problems': probs, 'strays': [x for x in stray if x.get('n') not in kept]}

LIMITS = ('这个方法查不到的：Windows 不记每一条连接（防火墙连接日志没开，Clash 内核的连接日志要管理员才能看），'
          '所以只能证明「那段时间锁一直在、普通程序连不出去」，不能逐条列出连过哪里。'
          '守护脚本每分钟检查一次（装了门铃的话，有程序加放行规则时约 10 秒内就会被关掉），规则被改到被改回之间的空档能从日志里看出来。')

DOORBELL_OK = 25      # 新放行规则 25 秒内被关掉算门铃起作用（实测 6–10 秒；守护每次约 8 秒，碰上正忙会多等一轮）
DOORBELL_BAD = 40     # 超过 40 秒才关：门铃没响，是每分钟巡逻关的
def doorbell(D):
    """门铃（防火墙事件触发守护）有没有起作用。普通权限看不到 SYSTEM 计划任务，只能看记录里
    「新出站放行规则出现」到「被守护关掉」隔了多久。没记录就说没法确认，不给绿。"""
    kept = set(lst(D.get('kept')))
    kn = lst(D.get('keep_names'))
    opens, ids = [], set()
    closes = []
    for e in lst(D.get('fw')):
        i, t, d = int(e['id']), ts(e['t']), e.get('d') or {}
        rid = str(d.get('RuleId') or '')
        if i not in (2004, 2005, 2071, 2073, 2097, 2099) or rid.startswith('CG-'): continue
        if rid in kept or any(fnmatch.fnmatch(rid, k) for k in kn): continue
        if d.get('Direction') == '2' and d.get('Action') == '3':
            if d.get('Active') == '1': opens.append(t); ids.add(rid)
            elif i in (2005, 2073, 2099): closes.append((t, rid))
    closes = [t for t, rid in closes if rid in ids]
    closes += [ts(g['t']) for g in lst(D.get('guard_log')) if g.get('mode') == 'ensure' and re.match(r'disabled \d+ other', g.get('msg', ''))]
    opens.sort(); closes.sort()
    eps, last_c = [], -INF
    for o in opens:
        if o <= last_c: continue
        c = next((x for x in closes if x >= o), None)
        if c is None or c - o > 300: continue          # 没被守护关（比如程序自己删了）：不算
        eps.append((o, c - o)); last_c = c
    recent = eps[-3:]
    if not recent:
        return {'verdict': 'unknown', 'text': '最近没有程序自己加过放行规则，暂时没法确认门铃有没有起作用（不算通过，也不算出错）。'}
    desc = '、'.join(f'{fmt(o)} {int(round(dl))} 秒' for o, dl in recent)
    o, dl = recent[-1]
    if dl > DOORBELL_BAD:
        return {'verdict': 'red', 'text': f'最近一次（{fmt(o)}）新放行规则过了 {int(round(dl))} 秒才被关掉，门铃没起作用（可能没装，或正好碰上守护在忙）。最近几次：{desc}。'}
    if len(eps) >= 2 and all(x <= DOORBELL_OK for _, x in eps[-2:]):
        return {'verdict': 'green', 'text': f'门铃在起作用：有程序自己加放行规则时，很快就被关掉了。最近几次：{desc}（正常约 10 秒；没有门铃时要等到 1 分钟）。'}
    return {'verdict': 'unknown', 'text': f'记录还太少或时快时慢，暂时没法确认门铃有没有起作用。最近几次：{desc}。'}


def analyze(D, now, start, label=''):
    now, start = ts(now), ts(start)
    fw_old = ts(D.get('fw_oldest'))
    clears = [ts(e['t']) for e in lst(D.get('sys')) if int(e['id']) == 104 and FW.lower() in str((e.get('d') or {}).get('Channel', '')).lower()]
    cover = max([x for x in [fw_old] + clears if x is not None], default=None)
    incidents = [w for w in find_incidents(D, now) if w[1] >= start]
    holes = find_holes(D, now)
    cur = now_state(D)
    rows = []
    for s, e, labs in incidents:
        what = '、'.join(labs)
        ongoing = e >= now - 1 and any('现在' in l for l in labs)
        when = span(s, e, ongoing)
        hit = [h for h in holes if h['s'] < max(e, s + 1) and h['e'] > s]
        red = [h for h in hit if h['sev'] == 'red']
        unk = [h for h in hit if h['sev'] == 'unknown']
        notes = [h for h in hit if h['sev'] == 'note']
        detail = list(dict.fromkeys(f"{hole_span(h)}：{h['what']}" for h in notes))
        if not D.get('fw_enabled', True):
            v, txt = 'unknown', f'{when} {what}。防火墙日志被关掉了，查不到，不算通过。'
        elif cover is None or cover > s:
            v, txt = 'unknown', f'{when} {what}。这段时间比防火墙日志最早的记录（{fmt(cover)}）还早，记录被覆盖了，查不到，不算通过。'
        elif red:
            v = 'red'
            txt = f'{when} {what}，这期间锁断过：' + '；'.join(dict.fromkeys(f"{hole_span(h)} {h['what']}" for h in red)) + '。这段时间没有保护，可能直连过。'
        elif unk:
            v, txt = 'unknown', f'{when} {what}。' + '；'.join(h['what'] for h in unk) + '，查不到，不算通过。'
        else:
            v, txt = 'green', f'{when} {what}，但锁一直在，这段时间不可能直连。'
        short = v == 'green' and not detail and e - s < SHORT   # 很短、没出事的绿色段：界面上折叠成一行
        rows.append({'s': s, 'e': e, 'verdict': v, 'text': txt, 'details': detail, 'short': short})
    # 不在出事时间段里的破洞：只提一下（Clash 正常时流量走 TUN，不会直连）
    others = [h for h in holes if h['sev'] == 'red' and h['e'] >= start and not any(h['s'] < max(r['e'], r['s'] + 1) and h['e'] > r['s'] for r in rows)]
    other_txt = list(dict.fromkeys(f"{hole_span(h)}：{h['what']}（那时 Clash 在正常工作，流量走 Clash）" for h in others if not h.get('ongoing')))
    vs = [r['verdict'] for r in rows]
    if not cur['ok']: overall = 'red'
    elif 'red' in vs: overall = 'red'
    elif 'unknown' in vs: overall = 'unknown'
    elif rows: overall = 'green'
    else: overall = 'none'
    head = {
        'red': '有一段时间没有保护' if 'red' in vs else '现在锁不在',
        'unknown': '有的时间段查不到，不算通过',
        'green': '出事的时候锁都在，没有直连',
        'none': '没有断网或 Clash 崩溃',
    }[overall]
    if overall == 'red' and 'red' in vs and not cur['ok']: head = '有一段时间没有保护，而且现在锁也不在'
    return {'version': VERSION, 'overall': overall, 'headline': head, 'range': f'{fmt(start)} 到 {fmt(now)}' + (f'（{label}）' if label else ''),
            'rows': rows, 'now_ok': cur['ok'], 'now_problems': cur['problems'], 'others': other_txt,
            'cover': f'防火墙日志最早到 {fmt(cover)}' if cover else '防火墙日志读不到', 'limits': LIMITS,
            'doorbell': doorbell(D)}

def hole_span(h):
    s = '？' if h['s'] == -INF else (('大约 ' if not h.get('s_exact', True) else '') + fmt(h['s']))
    e = '现在' if h.get('ongoing') else (('不晚于 ' if not h.get('e_exact', True) else '') + fmt(h['e'], h['s'] if h['s'] != -INF else None))
    return f'{s} 到 {e}'

def to_text(r):
    mark = {'green': '【绿】', 'red': '【红】', 'unknown': '【查不到】', 'none': '【无事】'}
    out = [f"事后复查 {r['version']}   查的时间：{r['range']}   {r['cover']}", f"{mark[r['overall']]} {r['headline']}", '']
    shorts = [x for x in r['rows'] if x.get('short')]
    for x in [x for x in r['rows'] if not x.get('short')]:
        out.append(f"{mark[x['verdict']]} {x['text']}")
        for d in x['details']: out.append(f'    · {d}')
    if shorts:
        out.append(f"{mark['green']} 另有 {len(shorts)} 段很短的断网/睡眠/Clash 重启（每段不到 10 分钟），锁都在：")
        for x in shorts: out.append(f"    · {x['text']}")
    if not r['rows']: out.append('这段时间没有断网或 Clash 崩溃。')
    for o in r['others']: out.append(f'  提示：{o}')
    db = r.get('doorbell')
    if db: out += ['', f"门铃：{mark[db['verdict']]} {db['text']}"]
    out += ['', '现在的锁：' + ('在（三个配置都默认拦出站、规则齐、没有别的放行、没有 off.flag）' if r['now_ok'] else '不在！' + '；'.join(r['now_problems'])), '', r['limits']]
    return '\n'.join(out)

# ---------------- 上次运行时间 ----------------
def load_last():
    try: return float(json.load(open(STATE, encoding='utf-8'))['last'])
    except Exception: return None
def save_last(t):
    try:
        os.makedirs(os.path.dirname(STATE), exist_ok=True)
        json.dump({'last': t}, open(STATE, 'w', encoding='utf-8'))
    except Exception: pass

def run_check(mode, save=True):
    now = time.time()
    last = load_last()
    if mode == '24h': start, label = now - 86400, '最近 24 小时'
    elif mode == '7d' or last is None: start, label = now - 7 * 86400, '最近 7 天' + ('（第一次运行）' if mode == 'last' else '')
    else: start, label = last - 300, '从上次复查到现在'
    D = collect(start)
    r = analyze(D, now, start, label)
    if save and (last is None or start <= last): save_last(now)
    return r

# ---------------- 界面：本机小网页，用 Edge 应用窗口打开 ----------------
PAGE = r"""<!doctype html><html lang="zh"><head><meta charset="utf-8"><title>事后复查</title><style>
body{font-family:"Microsoft YaHei",sans-serif;margin:0;background:#f5f6f8;color:#222}
header{padding:14px 20px;background:#fff;border-bottom:1px solid #ddd}
h1{font-size:18px;margin:0 0 6px}.sub{color:#666;font-size:13px}
.bar{padding:10px 20px}button{font-size:14px;padding:7px 14px;margin-right:8px;border:1px solid #bbb;background:#fff;border-radius:6px;cursor:pointer}
button.on{background:#2563eb;color:#fff;border-color:#2563eb}
#out{padding:0 20px 20px}.big{font-size:20px;font-weight:bold;padding:16px;border-radius:8px;margin:8px 0}
.green{background:#dcfce7;color:#14532d}.red{background:#fee2e2;color:#7f1d1d}.unknown{background:#e5e7eb;color:#111}.none{background:#dcfce7;color:#14532d}
.row{background:#fff;border-left:6px solid #999;padding:10px 12px;margin:8px 0;border-radius:4px;font-size:14px;line-height:1.6}
.row.green{border-color:#16a34a;background:#fff}summary{cursor:pointer}.row.red{border-color:#dc2626;background:#fff}.row.unknown{border-color:#6b7280;background:#fff}
.det{color:#555;font-size:13px}.small{color:#666;font-size:12.5px;line-height:1.6;margin-top:14px}
</style></head><body><header><h1>事后复查：断网 / Clash 出事那段时间，有没有直连</h1>
<div class="sub">只看记录，不改任何设置，不联网。</div></header>
<div class="bar"><button data-m="last" class="on">从上次复查到现在</button><button data-m="24h">最近 24 小时</button><button data-m="7d">最近 7 天</button></div>
<div id="out">正在查，约 10–30 秒……</div><script>
const T=location.hash.slice(1);const L={green:'绿',red:'红',unknown:'查不到',none:'无事'};
function esc(s){return String(s).replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]))}
async function go(m){document.querySelectorAll('button').forEach(b=>b.classList.toggle('on',b.dataset.m==m));
 const o=document.getElementById('out');o.innerHTML='正在查，约 10–30 秒……';
 try{const r=await (await fetch('/run?m='+m,{headers:{'X-Token':T}})).json();
 if(r.error){o.innerHTML='<div class="big unknown">出错了，查不到，不算通过</div><div class="det">'+esc(r.error)+'</div>';return}
 let h='<div class="sub">查的时间：'+esc(r.range)+'　'+esc(r.cover)+'</div><div class="big '+r.overall+'">'+esc(r.headline)+'</div>';
 const sh=r.rows.filter(x=>x.short);
 for(const x of r.rows.filter(x=>!x.short)){h+='<div class="row '+x.verdict+'"><b>【'+L[x.verdict]+'】</b>'+esc(x.text);for(const d of x.details)h+='<div class="det">· '+esc(d)+'</div>';h+='</div>'}
 if(sh.length){h+='<details class="row green"><summary><b>【绿】</b>另有 '+sh.length+' 段很短的断网/睡眠/Clash 重启（每段不到 10 分钟），锁都在。点开看明细</summary>';for(const x of sh)h+='<div class="det">· '+esc(x.text)+'</div>';h+='</details>'}
 if(!r.rows.length)h+='<div class="row green">这段时间没有断网或 Clash 崩溃。</div>';
 for(const t of r.others)h+='<div class="det">提示：'+esc(t)+'</div>';
 h+='<div class="row '+(r.now_ok?'green':'red')+'"><b>现在的锁：</b>'+(r.now_ok?'在（三个配置都默认拦出站、规则齐、没有别的放行、没有 off.flag）':'不在！'+esc(r.now_problems.join('；')))+'</div>';
 if(r.doorbell)h+='<div class="row '+r.doorbell.verdict+'"><b>门铃（新放行规则多快被关掉）：【'+L[r.doorbell.verdict]+'】</b>'+esc(r.doorbell.text)+'</div>';
 h+='<div class="small">'+esc(r.limits)+'</div>';o.innerHTML=h}catch(e){o.innerHTML='<div class="big unknown">出错了，查不到，不算通过</div>'}}
document.querySelectorAll('button').forEach(b=>b.onclick=()=>go(b.dataset.m));go('last');
setInterval(()=>fetch('/ping',{headers:{'X-Token':T}}).catch(()=>{}),5000);
</script></body></html>"""

SEEN = [time.time()]
BUSY = [0]
def serve():
    token = secrets.token_hex(16)
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def send(self, code, body, ct='application/json; charset=utf-8'):
            self.send_response(code); self.send_header('Content-Type', ct); self.send_header('Cache-Control', 'no-store'); self.end_headers(); self.wfile.write(body)
        def do_GET(self):
            p = self.path.split('?')[0]
            if p == '/': return self.send(200, PAGE.encode('utf-8'), 'text/html; charset=utf-8')
            if self.headers.get('X-Token') != token: return self.send(403, b'{}')
            SEEN[0] = time.time()
            if p == '/ping': return self.send(200, b'{}')
            if p == '/run':
                m = (self.path.split('m=') + ['last'])[1][:4]
                BUSY[0] += 1
                try: r = run_check(m if m in ('last', '24h', '7d') else 'last')
                except Exception as e: r = {'error': repr(e)}
                finally: BUSY[0] -= 1
                return self.send(200, json.dumps(r, ensure_ascii=False).encode('utf-8'))
            self.send(404, b'{}')
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return f'http://127.0.0.1:{srv.server_address[1]}/#{token}'

def edge():
    for p in (r'%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe', r'%ProgramFiles%\Microsoft\Edge\Application\msedge.exe', r'%LOCALAPPDATA%\Microsoft\Edge\Application\msedge.exe'):
        p = os.path.expandvars(p)
        if os.path.exists(p): return p

def main_ui():
    url = serve()
    e = edge()
    prof = os.path.join(os.path.dirname(STATE), 'edge')
    if e:
        subprocess.Popen([e, f'--app={url}', f'--user-data-dir={prof}', '--window-size=820,700', '--no-first-run',
                          '--no-default-browser-check', '--disable-sync', '--disable-extensions'])
    else: os.startfile(url)
    while True:   # 窗口关了（30 秒没心跳）就退出
        time.sleep(3)
        if not BUSY[0] and time.time() - SEEN[0] > 30: os._exit(0)

if __name__ == '__main__':
    if '--text' in sys.argv:   # 命令行版：事后复查.exe app\main.py --text [last|24h|7d]
        m = next((a for a in sys.argv if a in ('last', '24h', '7d')), 'last')
        out = to_text(run_check(m, save='--save' in sys.argv))
        if '--out' in sys.argv:   # 双击版（pythonw）没有黑窗口，用 --out 文件名 把结果写进文件
            with open(sys.argv[sys.argv.index('--out') + 1], 'w', encoding='utf-8') as f: f.write(out)
        else:
            try: sys.stdout.reconfigure(encoding='utf-8')
            except Exception: pass
            print(out)
    else: main_ui()
