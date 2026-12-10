# -*- coding: utf-8 -*-
"""查 IP 质量（顾客自检软件的第三个功能模块）。

只用标准库。规则来源：代理配置提示词\\查IP\\check-ip.ps1 v2.1 + 查IP说明.md（由查IP会话维护）。
对外两个函数：
    check_ip(ip, proxy=None)      只查 IP 质量
    check_my_exit(proxy=None)     先拿当前出口 IP（拿到 CN = 没走代理），再查质量 + 比时区
proxy: None = 用系统代理设置；'' = 直连；'http://127.0.0.1:7897' = 指定代理。
"""
import json
import os
import subprocess
import tempfile
import re
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

VERSION = '1.0 (rules = check-ip.ps1 v2.1, 2026-12-09)'
UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131 Safari/537.36'
TIMEOUT = 15
CARRIERS = ['Verizon', 'AT&T', 'Comcast', 'Charter', 'Spectrum', 'Cox', 'T-Mobile',
            'CenturyLink', 'Lumen', 'Frontier', 'Optimum', 'Altice']
IPAPI_FIELDS = ('status,message,query,country,countryCode,regionName,city,timezone,offset,'
                'isp,org,as,reverse,mobile,proxy,hosting')
SCAM_KEYS = ['Datacenter', 'Firehol', 'IP2ProxyLite', 'IPsum', 'Spamhaus', 'X4Bnet Spambot',
             'Anonymizing VPN', 'Tor Exit Node', 'Server', 'Public Proxy', 'Web Proxy',
             'Residential Proxy']
SAMPLE = {  # 用户备用号 63.88.221.28 的样板数值（12-09）
    'ip': '63.88.221.28', 'net.coffee': '100/100', 'scamalytics': '4', 'iping': '原生 / ISP / 威胁 1~9% / 共用 1-10',
    'ippure': '系数 3%', 'ipinfo.cv': '100 分，12/12 一致，AbuseIPDB 0'}
NOTE = '合格只代表能用，不代表马上能用；最准的还是用浏览器搜几次 Google，看弹不弹验证。'


# ---------------- 网络 ----------------
def _opener(proxy):
    if proxy is None:
        return urllib.request.build_opener()                       # 系统代理
    if proxy == '':
        return urllib.request.build_opener(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(urllib.request.ProxyHandler({'http': proxy, 'https': proxy}))


def _get(url, proxy):
    req = urllib.request.Request(url, headers={'User-Agent': UA})
    with _opener(proxy).open(req, timeout=TIMEOUT) as r:
        return r.read().decode('utf-8', 'replace')


def _try(fn, *a):
    """返回 {'ok': bool, 'data': ..., 'error': str}"""
    try:
        return {'ok': True, 'data': fn(*a), 'error': ''}
    except Exception as e:  # noqa
        return {'ok': False, 'data': None, 'error': f'{type(e).__name__}: {e}'}


# ---------------- 各数据源：抓取 + 解析（解析单独拆出来，方便离线测试） ----------------
def _tokens(html):
    t = re.sub(r'[\r\n]', ' ', html)
    t = re.sub(r'<[^>]*>', '|', t)
    return re.sub(r'\|[\|\s]*', '|', t)


def parse_scamalytics(html):
    m = re.search(r'Fraud Score:\s*(\d+)', html)
    if not m:
        raise ValueError('no Fraud Score in page')
    tk = _tokens(html)
    flagged = [k for k in SCAM_KEYS if re.search(r'\|' + re.escape(k) + r'\|\s*Yes\s*\|', tk)]
    return {'score': int(m.group(1)), 'flagged': flagged,
            'own_traffic': 'have no visibility into the web traffic directly' not in html}


def parse_iping(html):
    tk = _tokens(html)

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
    m = re.search(r'"value":\s*"(\d+)/100"', html)
    if not m:
        raise ValueError('no trust score in page')
    return {'score': int(m.group(1))}


def parse_ip2location(html):
    """ip2location.com/<ip> 的 Geolocation + Proxy 两张表（IP2Location DB26 + IP2Proxy PX12）。"""
    t = re.sub(r'<script.*?</script>|<style.*?</style>', '', html, flags=re.S)
    t = re.sub(r'<[^>]+>', '|', t)
    t = re.sub(r'(&nbsp;|\s|\|)*\|(&nbsp;|\s|\|)*', ' | ', t)
    i = t.find('Geolocation Data')
    j = t.find('IP2Location.io IP Geolocation API')
    if i < 0 or j < 0:
        raise ValueError('no result table in page')
    t = t[i:j]

    def f(label, after=0):
        m = re.search(r'\| ' + re.escape(label) + r' \| (.*?) \|', t[after:])
        return m.group(1).strip() if m else None
    pi = t.find('Proxy Data')
    d = {'usage_type': f('Usage Type'), 'as_usage_type': f('AS Usage Type'), 'category': f('Category'),
         'isp': f('ISP'), 'timezone': f('Olson Time Zone'),
         'anonymous_proxy': f('Anonymous Proxy', pi), 'proxy_type': f('Proxy Type', pi),
         'proxy_usage_type': f('Proxy Usage Type', pi), 'threat': f('Threat', pi), 'fraud_score': f('Fraud Score', pi)}
    if d['usage_type'] is None or d['anonymous_proxy'] is None:
        raise ValueError('ip2location fields missing')
    try:
        d['fraud_score'] = int(d['fraud_score'])
    except (TypeError, ValueError):
        d['fraud_score'] = None
    return d


_BROWSERS = [r'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe',
             r'C:\Program Files\Microsoft\Edge\Application\msedge.exe',
             r'C:\Program Files\Google\Chrome\Application\chrome.exe',
             r'C:\Program Files (x86)\Google\Chrome\Application\chrome.exe']


def _render(url, proxy, budget_ms=12000, timeout=45):
    """用本机 Edge/Chrome 无界面打开网页，等它的 JS 跑完再取页面（IPPure 这类站只能这样查）。"""
    exes = [b for b in _BROWSERS if os.path.exists(b)]
    if not exes:
        raise RuntimeError('本机没有 Edge/Chrome')
    out = b''
    for n, exe in enumerate(exes):          # Edge 有时直接返回空，就换下一个浏览器
        args = [exe, '--headless', '--disable-gpu', '--no-first-run', '--disable-extensions',
                '--user-data-dir=' + os.path.join(tempfile.gettempdir(), f'ipcheck_render{n}'),
                f'--virtual-time-budget={budget_ms}', '--dump-dom', url]
        if proxy == '':
            args.insert(1, '--no-proxy-server')
        elif proxy:
            args.insert(1, '--proxy-server=' + proxy)
        try:
            out = subprocess.run(args, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL,
                                 creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0)).stdout
        except subprocess.TimeoutExpired:
            continue
        if len(out) > 1000:
            break
    if len(out) <= 1000:
        raise RuntimeError('无界面浏览器没取到页面')
    return out.decode('utf-8', 'replace')


def parse_ippure(html, ip):
    t = re.sub(r'<script.*?</script>|<style.*?</style>|<svg.*?</svg>', '', html, flags=re.S)
    t = re.sub(r'<[^>]+>', '|', t)
    t = re.sub(r'(\s|\|)*\|(\s|\|)*', ' | ', t)
    i = t.find('| IP | ' + ip)
    if i < 0:
        raise ValueError('IPPure 页面里没有这个 IP 的结果')
    t = t[i:i + 3000]

    def f(label):
        m = re.search(r'\| ' + re.escape(label) + r' \| (.*?) \|', t)
        return m.group(1).strip() if m else None
    d = {'source': f('IP来源'), 'type': f('IP属性'), 'score': f('IPPure系数'), 'asn': f('ASN')}
    m = re.search(r'human ([\d.]+)% \| bot ([\d.]+)%', t)
    d['bot'] = m.group(2) + '%' if m else None
    if not d['type'] and not d['score']:
        raise ValueError('IPPure 结果没加载出来')
    return d


def _ippure(ip, proxy): return parse_ippure(_render('https://ippure.com/?ip=' + ip, proxy), ip)


def _ipapi(ip, proxy):
    d = json.loads(_get(f'http://ip-api.com/json/{ip}?fields={IPAPI_FIELDS}', proxy))
    if d.get('status') != 'success':
        raise ValueError(d.get('message') or 'ip-api failed')
    return d


def _ipinfo(ip, proxy):
    return json.loads(_get(f'https://ipinfo.io/{ip}/json' if ip else 'https://ipinfo.io/json', proxy))


def _scam(ip, proxy): return parse_scamalytics(_get(f'https://scamalytics.com/ip/{ip}', proxy))
def _iping(ip, proxy): return parse_iping(_get(f'https://www.iping.cc/ip/{ip}', proxy))
def _ip2l(ip, proxy): return parse_ip2location(_get(f'https://www.ip2location.com/{ip}', proxy))
def _coffee(ip, proxy): return parse_coffee(_get(f'https://ip.net.coffee/ip/{ip}', proxy))


SOURCES = {'ip-api': _ipapi, 'ipinfo': _ipinfo, 'scamalytics': _scam, 'iping': _iping, 'net.coffee': _coffee, 'ip2location': _ip2l, 'ippure': _ippure}


def fetch_all(ip, proxy=None):
    with ThreadPoolExecutor(max_workers=len(SOURCES)) as ex:
        futs = {k: ex.submit(_try, f, ip, proxy) for k, f in SOURCES.items()}
        return {k: f.result() for k, f in futs.items()}


# ---------------- 判断（规则 = check-ip.ps1 v2.1） ----------------
_SITE = {'ip-api': 'ip-api.com', 'ipinfo': 'ipinfo.io', 'scamalytics': 'Scamalytics',
         'iping': 'iping.cc', 'net.coffee': 'ip.net.coffee', 'ip2location': 'IP2Location', 'ippure': 'IPPure'}


def _checked_list(ip, src):
    out = []
    for k, v in src.items():
        d = v['data'] if v['ok'] else None
        if not d:
            res = '这次没自动查到，请在浏览器里看（下方链接）' if k == 'ippure' else '没查到'
        elif k == 'scamalytics':
            res = f"欺诈分 {d.get('score')}"
        elif k == 'iping':
            res = f"类型 {d.get('ip_type') or '?'}，用途 {d.get('usage') or '?'}"
        elif k == 'net.coffee':
            res = f"信任分 {d.get('score')}/100"
        elif k == 'ippure':
            res = f"{d.get('source')}，{d.get('type')}，系数 {d.get('score')}，机器流量 {d.get('bot')}"
        elif k == 'ip2location':
            res = f"用途 {d.get('usage_type')}；匿名代理 {d.get('anonymous_proxy')}；欺诈分 {d.get('fraud_score')}"
        elif k == 'ip-api':
            res = f"{d.get('isp') or d.get('as') or '?'}，时区 {d.get('timezone') or '?'}"
        else:
            res = f"{d.get('org') or '?'}，时区 {d.get('timezone') or '?'}"
        out.append({'name': _SITE.get(k, k), 'ok': bool(d), 'result': res, 'url': _URL[k].format(ip=ip)})
    return out



_URL = {'ip-api': 'http://ip-api.com/json/{ip}', 'ipinfo': 'https://ipinfo.io/{ip}/json',
        'scamalytics': 'https://scamalytics.com/ip/{ip}', 'iping': 'https://www.iping.cc/ip/{ip}',
        'net.coffee': 'https://ip.net.coffee/ip/{ip}', 'ip2location': 'https://www.ip2location.com/{ip}', 'ippure': 'https://ippure.com/?ip={ip}'}


def _evidence(ip, src, code):
    """每条结论的查询依据：[{site, text, url}]，便于用户自己核查。"""
    def d(k): return src[k]['data'] if k in src and src[k]['ok'] and src[k]['data'] else {}
    def ev(k, text): return {'site': _SITE[k], 'text': text, 'url': _URL[k].format(ip=ip)}
    a, b, sc, ip_, cf = d('ip-api'), d('ipinfo'), d('scamalytics'), d('iping'), d('net.coffee')
    asinfo = f"AS={a.get('as', '?')}；ISP={a.get('isp', '?')}；Org={a.get('org', '?')}"
    if code in ('carrier_own', 'leased', 'not_carrier'):
        out = [ev('ip-api', asinfo)]
        if b: out.append(ev('ipinfo', f"org={b.get('org', '?')}"))
        return out
    if code == 'business': return [ev('ip-api', asinfo)]
    if code in ('tz_agree', 'tz_disagree'):
        return [ev('ip-api', f"timezone={a.get('timezone', '?')}"), ev('ipinfo', f"timezone={b.get('timezone', '?')}")]
    if code == 'country_disagree':
        return [ev('ip-api', f"countryCode={a.get('countryCode', '?')}"), ev('ipinfo', f"country={b.get('country', '?')}")]
    if code in ('ipapi_hosting', 'ipapi_proxy', 'mobile'):
        return [ev('ip-api', f"hosting={a.get('hosting')}；proxy={a.get('proxy')}；mobile={a.get('mobile')}")]
    if code == 'rdns': return [ev('ip-api', f"reverse={a.get('reverse', '')}")]
    if code in ('scam_score', 'scam_datacenter', 'scam_flag', 'scam_asn_avg'):
        return [ev('scamalytics', f"欺诈分={sc.get('score')}；标记={sc.get('flagged') or '无'}；是否有该 IP 自己的流量数据={'是' if sc.get('own_traffic') else '否'}")]
    if code in ('not_native', 'iping_datacenter', 'iping_proxy', 'shared_users'):
        return [ev('iping', f"类型={ip_.get('ip_type')}；用途={ip_.get('usage')}；代理={ip_.get('is_proxy')}；共用人数={ip_.get('shared')}")]
    if code in ('ip2l_datacenter', 'ip2l_proxy', 'ip2l_threat', 'ip2l_fraud', 'ip2l_not_isp'):
        x = d('ip2location')
        return [ev('ip2location', f"Usage Type={x.get('usage_type')}；Anonymous Proxy={x.get('anonymous_proxy')}；Proxy Type={x.get('proxy_type')}；Threat={x.get('threat')}；Fraud Score={x.get('fraud_score')}")]
    if code in ('ippure_datacenter', 'ippure_not_native'):
        x = d('ippure')
        return [ev('ippure', f"IP来源={x.get('source')}；IP属性={x.get('type')}；IPPure系数={x.get('score')}")]
    if code == 'coffee_low': return [ev('net.coffee', f"信任分={cf.get('score')}/100")]
    return []


def _conclusion_evidence(ip, src):
    """总结论（合格/不合格）的依据：5 个网站各自给了什么。"""
    out = []
    for k in ('ip-api', 'ipinfo', 'scamalytics', 'iping', 'net.coffee', 'ip2location', 'ippure'):
        if k not in src:
            continue
        v = src[k]
        dd = v['data'] if v['ok'] and v['data'] else None
        if not dd:
            t = ('这次没自动查到，没参与判断；请在浏览器里看（下方链接）' if k == 'ippure'
                 else '没查到，这一项没参与判断')
        elif k == 'ip-api': t = f"是否机房 hosting={dd.get('hosting')}；是否代理 proxy={dd.get('proxy')}"
        elif k == 'ipinfo': t = f"org={dd.get('org', '?')}（本站只用来核对运营商、时区、国家）"
        elif k == 'scamalytics':
            fl = dd.get('flagged') or []
            t = (f"标记={'、'.join(fl)}（标成了机房/代理，判不合格）" if fl
                 else '标记=无（没有标成机房/代理）')
        elif k == 'iping': t = f"类型={dd.get('ip_type')}；用途={dd.get('usage')}；代理={dd.get('is_proxy')}"
        elif k == 'ippure': t = f"IP来源={dd.get('source')}；IP属性={dd.get('type')}；系数={dd.get('score')}"
        elif k == 'ip2location': t = f"用途={dd.get('usage_type')}；匿名代理={dd.get('anonymous_proxy')}；代理类型={dd.get('proxy_type')}"
        else: t = f"信任分={dd.get('score')}/100（只做提醒，不判不合格）"
        out.append({'site': _SITE[k], 'text': t, 'url': _URL[k].format(ip=ip)})
    return out


def judge(ip, src):
    fails, warns, goods, infos = [], [], [], []

    def add(lst, code, msg): lst.append({'code': code, 'msg': msg})
    a = src['ip-api']['data'] if src['ip-api']['ok'] else None
    b = src['ipinfo']['data'] if src['ipinfo']['ok'] else None

    s = src['scamalytics']
    if s['ok']:
        d = s['data']
        if d['score'] >= 10:
            add(warns, 'scam_score', f"Scamalytics 欺诈分 {d['score']}（样板是 4；用户见过 50 多也能用，只当注意点）")
        if d['flagged']:
            dc = 'Datacenter' in d['flagged'] or 'Server' in d['flagged']
            add(fails, 'scam_datacenter' if dc else 'scam_flag', 'Scamalytics 标记了：' + '、'.join(d['flagged']))
        if not d['own_traffic']:
            add(infos, 'scam_asn_avg', 'Scamalytics 看不到这个 IP 自己的流量，分数是整个运营商的平均值，参考价值小')

    p = src['iping']
    if p['ok']:
        d = p['data']
        if d['ip_type'] and d['ip_type'].lower() != 'native':
            add(fails, 'not_native', f"iping 说不是原生 IP（{d['ip_type']}）")
        if re.search(r'DCH|IDC|Data|Hosting', d['usage'] or '', re.I):
            add(fails, 'iping_datacenter', f"iping 说用途像机房（{d['usage']}）")
        if (d['is_proxy'] or '').lower() == 'true':
            add(fails, 'iping_proxy', 'iping 说是代理')
        if d['shared'] and '1-10' not in d['shared']:
            add(warns, 'shared_users', f"iping 估计共用人数 {d['shared']}（最好是 1-10）")

    x = src.get('ip2location')
    if x and x['ok']:
        d = x['data']
        ut = d['usage_type'] or ''
        if 'DCH' in ut:
            add(fails, 'ip2l_datacenter', f"IP2Location 说用途是数据中心/机房（{ut}）")
        if (d['anonymous_proxy'] or '').lower() == 'yes' or (d['proxy_type'] or '-') not in ('-', ''):
            add(fails, 'ip2l_proxy', f"IP2Location 的代理库收录了它（类型 {d['proxy_type']}）")
        if ut and not re.search(r'ISP|MOB', ut):
            add(warns, 'ip2l_not_isp', f"IP2Location 说用途是 {ut}，不是普通宽带/手机网络")
        if (d['threat'] or '-') not in ('-', ''):
            add(warns, 'ip2l_threat', f"IP2Location 标了威胁：{d['threat']}")
        if d['fraud_score'] is not None and d['fraud_score'] >= 10:
            add(warns, 'ip2l_fraud', f"IP2Location 欺诈分 {d['fraud_score']}（只当注意点）")

    x = src.get('ippure')
    if x and x['ok']:
        d = x['data']
        if re.search(r'机房|数据中心|IDC|托管', d['type'] or ''):
            add(fails, 'ippure_datacenter', f"IPPure 说是{d['type']}")
        if d['source'] and '原生' not in d['source']:
            add(warns, 'ippure_not_native', f"IPPure 说 IP 来源是{d['source']}（不是原生）")

    c = src['net.coffee']
    if c['ok'] and c['data']['score'] < 80:
        add(warns, 'coffee_low', f"net.coffee 信任分 {c['data']['score']}（样板是 100）")

    if a:
        if a.get('hosting'): add(fails, 'ipapi_hosting', 'ip-api 说是机房 IP')
        if a.get('proxy'): add(fails, 'ipapi_proxy', 'ip-api 说是代理/VPN')
        if a.get('mobile'): add(infos, 'mobile', '这是手机网络 IP')
        as_, org, isp = a.get('as', ''), a.get('org', ''), a.get('isp', '')
        carrier = next((x for x in CARRIERS if x in as_), None)
        if not carrier:
            add(warns, 'not_carrier', f'网络不属于常见的美国运营商（{as_}）')
        elif carrier in org and carrier in isp:
            add(goods, 'carrier_own', f'运营商自己在用（{carrier}），最干净的一类')
        else:
            add(warns, 'leased', f'{carrier} 的线路转租给了第三方（ISP={isp} / Org={org}），风险高一些')
        if 'Business' in as_ or 'Enterprise' in as_ or 'Business' in isp:
            add(infos, 'business', '登记的是企业线；很多网站仍会标成住宅/ISP，不矛盾')
        if a.get('reverse'):
            add(infos, 'rdns', f"有反查域名 {a['reverse']}，看一眼是不是以前某公司的服务器")
        if b and b.get('timezone') and a.get('timezone'):
            if b['timezone'] == a['timezone']:
                add(goods, 'tz_agree', f"两个 IP 数据库查到的时区一致：{a['timezone']}（城市对不上不用管，只看时区）")
            else:
                add(warns, 'tz_disagree', f"两个 IP 数据库查到的时区不一致（{a['timezone']} / {b['timezone']}），多查几家取多数")
        if b and b.get('country') and b['country'] != 'US' and a.get('countryCode') == 'US':
            add(warns, 'country_disagree', f"ipinfo 说国家是 {b['country']}，不是美国")

    for lst in (fails, warns, goods, infos):
        for it in lst:
            it['evidence'] = _evidence(ip, src, it['code'])
    checked = _checked_list(ip, src)
    infos.insert(0, {'code': 'sources_checked', 'msg': '查了这些网站：' + '；'.join(
        f"{c['name']}（{c['result']}）" for c in checked) + '；另有 IPinfo.CV 需要浏览器手动看'})

    ok_n = sum(1 for v in src.values() if v['ok'])
    if fails:
        verdict, head = 'FAIL', '不合格：' + '；'.join(f['msg'] for f in fails)
    elif ok_n == 0:
        verdict, head = 'ERROR', '所有数据源都没查到，检查网络/代理后重试'
    else:
        verdict = 'PASS'
        head = '合格：没有网站判成机房或代理，是原生 IP' + (f'（有 {len(warns)} 条提醒）' if warns else '')
    return {'ip': ip, 'verdict': verdict, 'head': head, 'fails': fails, 'warns': warns,
            'goods': goods, 'infos': infos, 'sources': src,
            'checked': checked, 'head_evidence': _conclusion_evidence(ip, src), 'sources_failed': [k for k, v in src.items() if not v['ok']],
            'manual_links': ([{'name': 'IPPure', 'url': 'https://ippure.com/?ip=' + ip}]
                             if 'ippure' in src and not src['ippure']['ok'] else [])
                            + [{'name': 'IPinfo.CV', 'url': 'https://ipinfo.cv/'}],
            'sample': SAMPLE, 'note': NOTE}


def check_ip(ip, proxy=None):
    t0 = time.time()
    r = judge(ip.strip(), fetch_all(ip.strip(), proxy))
    r['seconds'] = round(time.time() - t0, 1)
    return r


# ---------------- 查当前出口 ----------------
def _local_offset():
    lt = time.localtime()
    return lt.tm_gmtoff if lt.tm_gmtoff is not None else -(time.altzone if lt.tm_isdst else time.timezone)


def _fmt_off(sec):
    h, m = divmod(abs(int(sec)) // 60, 60)
    return f"UTC{'+' if sec >= 0 else '-'}{h}" + (f':{m:02d}' if m else '')


def check_my_exit(proxy=None):
    t0 = time.time()
    e1 = _try(lambda: json.loads(_get(f'http://ip-api.com/json/?fields={IPAPI_FIELDS}', proxy)))
    e2 = _try(_ipinfo, '', proxy)
    ip = (e1['data'] or {}).get('query') or (e2['data'] or {}).get('ip')
    base = {'exit': {'ip-api': e1, 'ipinfo': e2}, 'exit_ip': ip}
    if not ip:
        return {**base, 'ip': '', 'verdict': 'ERROR', 'head': '拿不到出口 IP，检查网络/代理后重试',
                'fails': [], 'warns': [], 'goods': [], 'infos': [], 'seconds': round(time.time() - t0, 1)}
    cc = (e1['data'] or {}).get('countryCode') or (e2['data'] or {}).get('country')
    if cc == 'CN':
        return {**base, 'ip': ip, 'verdict': 'NO_PROXY',
                'head': f'这次没走代理：出口是国内 IP {ip}。先打开代理再查',
                'fails': [{'code': 'no_proxy', 'msg': f'出口是国内 IP（{ip}）'}], 'warns': [], 'goods': [], 'infos': [],
                'seconds': round(time.time() - t0, 1)}

    r = check_ip(ip, proxy)
    r.update(base)
    ip2 = (e2['data'] or {}).get('ip') if e2['ok'] else None
    if ip2 and ip2 != ip:
        r['warns'].append({'code': 'exit_mismatch',
                           'msg': f'http 和 https 的出口不一样（{ip} / {ip2}），可能有的流量走了别的线路'})
    # 时区：系统 vs IP（用当前 UTC 偏移比，避开 Windows 时区名）
    ipoff = (r['sources']['ip-api']['data'] or {}).get('offset') if r['sources']['ip-api']['ok'] else None
    sysoff = _local_offset()
    r['tz'] = {'system_offset': _fmt_off(sysoff), 'ip_offset': _fmt_off(ipoff) if ipoff is not None else '',
               'ip_timezone': (r['sources']['ip-api']['data'] or {}).get('timezone', '')}
    if ipoff is not None:
        ok = int(ipoff) == int(sysoff)
        sys_item = {'code': 'sys_tz_ok' if ok else 'sys_tz_mismatch',
                    'msg': (f"电脑系统时区（{_fmt_off(sysoff)}）和 IP 所在时区一致" if ok else
                            f"电脑系统时区是 {_fmt_off(sysoff)}，IP 在 {r['tz']['ip_timezone']}（{_fmt_off(ipoff)}），"
                            f"网站能看出来；建议把系统时区改成 {r['tz']['ip_timezone']}"),
                    'evidence': [{'site': '本机 + ip-api.com',
                                  'text': f"电脑当前 UTC 偏移={_fmt_off(sysoff)}；IP 的偏移={_fmt_off(ipoff)}（{r['tz']['ip_timezone']}）",
                                  'url': 'http://ip-api.com/json/'}]}
        _place_tz_pair(r, sys_item, 'goods' if ok else 'warns')
    if r['verdict'] == 'PASS':
        n = len(r['warns'])
        r['head'] = '合格：没有网站判成机房或代理，是原生 IP' + (f'（有 {n} 条提醒）' if n else '')
    r['seconds'] = round(time.time() - t0, 1)
    return r


def _place_tz_pair(r, sys_item, sys_list):
    """两条时区紧挨着：「两个 IP 数据库」那条在前，「电脑系统时区」紧跟在后。
    两条状态不同时，一起放进更严重的「提醒」里，免得被拆到两个分组。"""
    db_item, db_list = None, None
    for name in ('goods', 'warns'):
        for i, x in enumerate(r[name]):
            if x.get('code') in ('tz_agree', 'tz_disagree'):
                db_item, db_list = r[name].pop(i), name
                break
        if db_item:
            break
    target = 'warns' if 'warns' in (sys_list, db_list) else 'goods'
    if db_item and db_list == target:
        r[target].insert(i, db_item)
        r[target].insert(i + 1, sys_item)
    else:
        if db_item:
            r[target].append(db_item)
        r[target].append(sys_item)


def to_text(r):
    """给日志/上传用的纯文本报告。"""
    out = [r['head'], f"IP：{r.get('ip', '')}   用时 {r.get('seconds', '?')} 秒"]
    if r.get('head_evidence'):
        out.append('【结论依据】')
        out += [f"  - {e['site']}：{e['text']} {e['url']}" for e in r['head_evidence']]
    for title, k in (('不合格', 'fails'), ('提醒', 'warns'), ('好的', 'goods'), ('说明', 'infos')):
        if r.get(k):
            out.append(f'【{title}】')
            for x in r[k]:
                out.append('  - ' + x['msg'])
                for e in x.get('evidence', []):
                    out.append(f"      依据：{e['site']} {e['text']} {e['url']}")
    if r.get('sources_failed'):
        out.append('没查到的数据源：' + '、'.join(r['sources_failed']))
    for l in r.get('manual_links', []):
        out.append(f"手动再看：{l['name']} {l['url']}")
    if r.get('note'):
        out.append(r['note'])
    return '\n'.join(out)


if __name__ == '__main__':
    import sys
    args = sys.argv[1:]
    px = None
    if args and args[0].startswith('--proxy='):
        px = args.pop(0).split('=', 1)[1]
    for x in (args or ['me']):
        print(to_text(check_my_exit(px) if x == 'me' else check_ip(x, px)))
        print()
