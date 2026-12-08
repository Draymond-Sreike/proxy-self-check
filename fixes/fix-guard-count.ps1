# 修复：断网开关（clash-guard）在只有 1 条「别的程序放行规则」时把数量算成空、误报「没在工作」。
# 只改 C:\ProgramData\clash-guard\guard.ps1 里 4 处数数的写法（加 @(...)），先备份；不动防火墙规则，不断网。
# 用法：普通 PowerShell 里运行即可，会弹一次「是否允许更改」，点「是」。
param([string]$Target = 'C:\ProgramData\clash-guard\guard.ps1', [switch]$FromSelf, [switch]$NoStatus)
$ErrorActionPreference = 'Stop'
$me = $MyInvocation.MyCommand.Path
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
  Write-Host '需要管理员权限，马上会弹出「是否允许更改」，请点「是」……'
  $p = Start-Process powershell -Verb RunAs -Wait -PassThru -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$me`" -FromSelf -Target `"$Target`""
  exit $p.ExitCode
}
$log = Join-Path ([Environment]::GetFolderPath('Desktop')) '断网开关修复结果.txt'
function Say($m) { Write-Host $m; Add-Content -LiteralPath $log -Value $m -Encoding UTF8 }
Set-Content -LiteralPath $log -Value ('断网开关修复 ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')) -Encoding UTF8
$f = $Target
if (-not (Test-Path $f)) { Say '这台电脑没装断网开关，不用修。'; Start-Sleep 5; exit 0 }
$s = [IO.File]::ReadAllText($f)
$new = $s -replace '(?m)(\$stray = )Get-StrayRules(?=\r?$)', '$1@(Get-StrayRules)' `
          -replace '(\$left = )Get-StrayRules', '$1@(Get-StrayRules)' `
          -replace '= \(Get-StrayRules\)\.Count', '= @(Get-StrayRules).Count'
if ($new -eq $s) { Say '已经是修好的版本，不用再修。' }
else {
  $e = $null; [void][Management.Automation.Language.Parser]::ParseInput($new, [ref]$null, [ref]$e)
  if ($e.Count) { Say '修改后脚本有语法问题，没有改动。把这个文件发给帮你配置的人。'; Start-Sleep 8; exit 3 }
  $bak = $f + '.bak-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
  Copy-Item $f $bak
  [IO.File]::WriteAllText($f, $new, (New-Object Text.UTF8Encoding $true))
  Say "已修好（旧版备份在 $bak）。"
}
if ($NoStatus) { exit 0 }
$st = & powershell -NoProfile -ExecutionPolicy Bypass -File $f -Mode status | Out-String
$j = $st.Substring($st.IndexOf('{')) | ConvertFrom-Json
Say ("检查：别的程序放行规则 = " + $(if ($null -eq $j.otherOutboundAllowEnabled) { '空（还没修好）' } else { $j.otherOutboundAllowEnabled }) + "；防火墙 = " + ($j.profiles -join ' ') + "；自动修复任务 = " + $j.task)
Say '完成。结果也存到了桌面「断网开关修复结果.txt」。可以关掉这个窗口，再打开「代理自检」点一次「断网开关」确认。'
Start-Sleep 8
