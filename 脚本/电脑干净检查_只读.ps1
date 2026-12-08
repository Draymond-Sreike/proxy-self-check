# 电脑干净检查（只读，不改任何东西）
# 用法：右键开始按钮 → 终端(管理员) → 整段粘贴 → 回车。跑完桌面上会出现「电脑干净检查.txt」，把它发回来。
# 查 之前案例中过的三类东西：假根证书（HTTPS 被中间人）、第三方网络过滤驱动、winlogon 里的未签名 DLL，外加几个常见被改的启动位置。

$out = Join-Path ([Environment]::GetFolderPath('Desktop')) '电脑干净检查.txt'
$r = New-Object System.Collections.Generic.List[string]
function W($s) { $r.Add([string]$s) }
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
W "时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')   管理员: $isAdmin   系统: $([Environment]::OSVersion.VersionString)"

# 1. 实际连 Google/Cloudflare 看 HTTPS 证书是谁签的（被中间人时颁发者会是奇怪的名字）
W "`n== 1. HTTPS 证书颁发者（正常：google 是 Google Trust Services / WR2 / WE2 之类；cloudflare 是 Google Trust Services 或 Let's Encrypt / SSL.com 之类）=="
foreach ($h in 'www.google.com','www.cloudflare.com') {
  try {
    $tcp = New-Object Net.Sockets.TcpClient; $tcp.Connect($h, 443)
    $ssl = New-Object Net.Security.SslStream($tcp.GetStream(), $false, { $true })
    $ssl.AuthenticateAsClient($h, $null, ([Security.Authentication.SslProtocols]3072 -bor [Security.Authentication.SslProtocols]12288), $false)
    $c = New-Object Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
    $ch = New-Object Security.Cryptography.X509Certificates.X509Chain; [void]$ch.Build($c)
    $root = $ch.ChainElements[$ch.ChainElements.Count - 1].Certificate
    W "$h  颁发者: $($c.Issuer)"
    W "$h  根证书: $($root.Subject)  指纹 $($root.Thumbprint)"
    $ssl.Close(); $tcp.Close()
  } catch { W "$h  连接失败: $($_.Exception.Message)" }
}

# 2. 根证书：列出不属于常见大厂的
W "`n== 2. 本机根证书里不常见的（空 = 没有可疑）=="
$known = 'Microsoft|DigiCert|GlobalSign|Sectigo|COMODO|USERTrust|AAA Certificate|Entrust|ISRG|Internet Security Research|GTS Root|Google Trust|Amazon|Baltimore|VeriSign|Symantec|Starfield|Go Daddy|GoDaddy|QuoVadis|Certum|Actalis|SSL\.com|IdenTrust|DST Root|thawte|SecureTrust|Trustwave|Buypass|HARICA|Hellenic|T-TeleSec|D-TRUST|SwissSign|Certigna|Izenpe|AC RAIZ|Autoridad|Chambers|Global Chambersign|Hongkong Post|TWCA|Chunghwa|SECOM|Security Communication|GDCA|CFCA|UCA|WoSign|Telia|Sonera|emSign|Atos|NetLock|e-Szigno|Microsec|TrustCor|Certainly|Telekom|Network Solutions|XRamp|Class 3 Public|Class 2 Primary|UTN|AffirmTrust|Cybertrust|GeoTrust|OISTE|E-Tugra|Staat der|Federal Common|Apple|ANF|vTrus|BJCA|SHECA|TunTrust|NAVER|Telstra|Equifax|Copyright \(c\) 1997'
foreach ($store in 'LocalMachine','CurrentUser') {
  Get-ChildItem "Cert:\$store\Root" | Where-Object { $_.Subject -notmatch $known } | ForEach-Object {
    W "[$store] $($_.Subject) | 有效期起 $($_.NotBefore.ToString('yyyy-MM-dd')) | 指纹 $($_.Thumbprint)"
  }
}
Get-ChildItem Cert:\LocalMachine\Root,Cert:\CurrentUser\Root | Where-Object { $_.Thumbprint -eq '7193F891BD0970FF33B5192B358E3E45D688D5E3' -or $_.Subject -match 'DigiTrust' } | ForEach-Object { W "!!! 发现 之前案例的假证书: $($_.Subject) $($_.Thumbprint)" }

# 3. 正在运行的驱动里，不是微软签名的
W "`n== 3. 正在运行的非微软驱动（显卡、声卡、杀毒、Clash 的 TUN 驱动属正常）=="
Get-CimInstance Win32_SystemDriver | Where-Object { $_.State -eq 'Running' } | ForEach-Object {
  $p = $_.PathName -replace '^\\\?\?\\','' -replace '^\\SystemRoot', $env:SystemRoot -replace '^System32', "$env:SystemRoot\System32" -replace '^system32', "$env:SystemRoot\System32"
  $sig = $null; if ($p -and (Test-Path -LiteralPath $p)) { $sig = Get-AuthenticodeSignature -LiteralPath $p }
  $signer = if ($sig -and $sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '无法读取签名' }
  if ($signer -notmatch 'O=Microsoft') {
    $t = if (Test-Path -LiteralPath $p) { (Get-Item -LiteralPath $p).CreationTime.ToString('yyyy-MM-dd') } else { '-' }
    W "$($_.Name) | $p | 建于 $t | 状态 $($sig.Status) | $signer"
  }
}
W "-- 名字像 之前案例木马的驱动/服务（空 = 没有）--"
Get-CimInstance Win32_SystemDriver | Where-Object { $_.Name -match 'NdisHlp|netfilter|nfwfp|nfdrv' -or $_.PathName -match 'netfilter|NdisHlp|\\wbem\\[a-z]{8,}\.sys|\\Temp\\' } | ForEach-Object { W "!!! $($_.Name) | $($_.PathName) | $($_.State) | Start=$($_.StartMode)" }
$wn = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\WinNat' -ErrorAction SilentlyContinue).ImagePath
W "WinNat 路径: $wn  （正常是 system32\drivers\winnat.sys）"

# 4. winlogon 里加载的 DLL，列出没有有效签名的
W "`n== 4. winlogon 里没有有效签名的模块（空 = 干净）=="
try {
  Get-Process winlogon -ErrorAction Stop | ForEach-Object { $_.Modules } | Select-Object -ExpandProperty FileName -Unique | ForEach-Object {
    $s = Get-AuthenticodeSignature -LiteralPath $_
    if ($s.Status -ne 'Valid') { W "!!! $_ | $($s.Status)" }
  }
} catch { W "读不了 winlogon 模块（不是管理员？）: $($_.Exception.Message)" }

# 5. 常被木马改的启动位置
W "`n== 5. 启动位置 =="
$wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
W "Winlogon Shell: $($wl.Shell)   （正常 explorer.exe）"
W "Winlogon Userinit: $($wl.Userinit)   （正常 C:\Windows\system32\userinit.exe,）"
foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows') {
  $a = (Get-ItemProperty $k -ErrorAction SilentlyContinue).AppInit_DLLs; W "AppInit_DLLs ($k): [$a]   （正常为空）"
}
$st = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Setup\State' -ErrorAction SilentlyContinue
$dllv = $st.PSObject.Properties | Where-Object { $_.Name -like 'Dll*' } | ForEach-Object { $_.Name }
W "Setup\State 里 Dll 开头的值: [$($dllv -join ', ')]   （正常为空；之前案例藏木马 DLL 的地方）"
W "-- 开机自启（Run 键）--"
foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run') {
  $p = Get-ItemProperty $k -ErrorAction SilentlyContinue
  if ($p) { $p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { W "$($_.Name) = $($_.Value)" } }
}
W "-- 非微软的计划任务 --"
Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object {
  $a = ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' ; '
  W "$($_.TaskPath)$($_.TaskName) | $($_.State) | $a"
}

# 6. 临时目录里的可执行文件
W "`n== 6. C:\Windows\Temp 里的 dll/sys/exe（之前案例每次开机这里生成随机名 DLL）=="
Get-ChildItem "$env:SystemRoot\Temp" -File -Include *.dll,*.sys,*.exe -Recurse -ErrorAction SilentlyContinue | Select-Object -First 30 | ForEach-Object { W "$($_.FullName) | $($_.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) | $($_.Length) 字节" }

# 7. Defender 最近发现的威胁
W "`n== 7. Defender 最近记录的威胁 =="
try { Get-MpThreatDetection -ErrorAction Stop | Sort-Object InitialDetectionTime -Descending | Select-Object -First 10 | ForEach-Object { W "$($_.InitialDetectionTime) | $(@($_.Resources)[0])" } ; Get-MpThreat -ErrorAction SilentlyContinue | ForEach-Object { W "威胁名: $($_.ThreatName)" } } catch { W "Defender 查不了（可能装了别的杀毒，比如火绒）: $($_.Exception.Message)" }

$r | Out-File -FilePath $out -Encoding utf8
Write-Host "完成，结果在桌面：电脑干净检查.txt，请把这个文件发回来。" -ForegroundColor Green
