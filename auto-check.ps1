# 自动自检：下载「代理自检」→ 解压到桌面 → 启动 → 依次跑 5 项 → 导出报告到桌面。只读，不改任何设置。
# 用法（普通 PowerShell 即可）：
#   powershell -NoProfile -ExecutionPolicy Bypass -File auto-check.ps1
#   可选：-Zip <本地zip路径>（不下载）  -SkipAdmin（跳过要点「是」的深度检查和断网开关）
# 深度检查、断网开关会弹 Windows「是否允许更改」，必须由人点「是」（程序点不了）。
# 绝不调用「关闭断网开关」（off）。
param([string]$Zip = '', [switch]$SkipAdmin)
$ErrorActionPreference = 'Stop'
$Url = 'https://github.com/Draymond-Sreike/proxy-self-check/releases/latest/download/ProxySelfCheck_v2.0.zip'
$Desk = [Environment]::GetFolderPath('Desktop')
$Dir = Join-Path $Desk '代理自检'
function Say($m) { Write-Host ('[' + (Get-Date -Format HH:mm:ss) + '] ' + $m) }

# 1. 下载并解压
if (-not $Zip) {
  $Zip = Join-Path $env:TEMP 'ProxySelfCheck.zip'
  Say '下载中（约 11 MB）……'
  $ok = $false
  for ($i = 1; $i -le 3 -and -not $ok; $i++) {
    try { & curl.exe -sSfL --retry 3 -o $Zip $Url; if ($LASTEXITCODE -eq 0 -and (Get-Item $Zip).Length -gt 5MB) { $ok = $true } } catch {}
    if (-not $ok) { Say "下载失败，第 $i 次重试……"; Start-Sleep 5 }
  }
  if (-not $ok) { Say '下载失败：先确认代理已经开好、能打开 github.com，再重新运行。'; exit 1 }
}
Get-Process | Where-Object { $_.Path -like "$Dir\*" } | Stop-Process -Force -ErrorAction SilentlyContinue
if (Test-Path $Dir) { Remove-Item $Dir -Recurse -Force }
Expand-Archive $Zip $Desk -Force   # 压缩包里是「代理自检」文件夹
Get-ChildItem $Dir -Recurse -File | Unblock-File
Say "已解压到 $Dir"

# 2. 启动，拿到界面地址和口令
$before = @(Get-CimInstance Win32_Process -Filter "name='msedge.exe'" | ForEach-Object ProcessId)
Start-Process (Join-Path $Dir '代理自检.exe')
$app = $null
for ($i = 0; $i -lt 30 -and -not $app; $i++) {
  Start-Sleep 1
  $app = Get-CimInstance Win32_Process -Filter "name='msedge.exe'" | Where-Object { $_.CommandLine -match '--app=http://127\.0\.0\.1' -and $before -notcontains $_.ProcessId } | Select-Object -First 1
}
if (-not $app) {
  # 没有 Edge 时会用默认浏览器打开，这里拿不到口令
  Say '没找到自检窗口（电脑可能没装 Edge）。请在弹出的窗口里手动依次点 5 个按钮。'; exit 2
}
$u = [regex]::Match($app.CommandLine, '--app=(\S+)').Groups[1].Value
$Base = $u.Split('#')[0]; $Tok = $u.Split('#')[1]
function Api($m, $args2) { Invoke-RestMethod -Method Post -Uri ($Base + 'api/' + $m) -Headers @{ 'X-Token' = $Tok } -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json @($args2) -Compress))) }
function Run($key, $title, $extra) {
  $a = @($key) + @($extra | Where-Object { $_ })
  Say "开始：$title"
  if (-not (Api 'start' $a)) { Say "  没能开始 $title"; return }
  $end = (Get-Date).AddMinutes(12)
  do { Start-Sleep 3; $r = Api 'poll' @(-1) } while ($r.busy -and (Get-Date) -lt $end)
  $s = $r.sections | Where-Object key -eq $key
  if ($s) { Say ("  做完：$title，失败 $($s.fails) 项") ; $s.lines | Where-Object { $_[0] -eq 'bad' } | ForEach-Object { Say ('  失败：' + $_[1] + '：' + $_[2]) } }
}

# 3. 依次跑
$info = Api 'info' @()
Run 'quick' '快速体检'
if ($info.chrome) { Run 'browser' '浏览器实测（会自动打开 Chrome）' $info.last } else { Say '没装 Chrome，跳过浏览器实测' }
if (-not $SkipAdmin) {
  Say '下一步会弹出 Windows「是否允许更改」，请点「是」。'
  Run 'deep' '深度检查'
  Say '还会再弹一次「是否允许更改」，请点「是」。'
  Run 'guard' '断网开关状态'
}

# 4. 导出
$e = Api 'export' @()
$r = Api 'poll' @(-1)
Say ('结论：' + $r.summary.text + '。' + $r.summary.sub)
if ($e.ok) { Say ('报告已存到桌面：' + $e.msg + '。把这个文件发给帮你配置的人。') } else { Say ('导出失败：' + $e.msg) }

