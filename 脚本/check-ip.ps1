# Check proxy exit IP quality (v3, 2026-12-11).
# Usage:  powershell -NoProfile -ExecutionPolicy Bypass -File check-ip.ps1 1.2.3.4 5.6.7.8
#         (no IP = check the current exit IP)
# All rules live in ip_check.py of the customer self-check app (sibling folder of this one).
# This file is only a launcher. Keep it ASCII-only: PowerShell 5.1 garbles non-ASCII text in .ps1 files.
# The old standalone v2.1 script is kept in the backup subfolder.

$root = Split-Path $PSScriptRoot -Parent
$py = Get-ChildItem -Path $root -Recurse -Filter 'ip_check.py' -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -eq 'ip_check.py' } | Sort-Object LastWriteTime -Descending |
    Select-Object -First 1 -ExpandProperty FullName   # newest copy = latest rules
if (-not $py) { Write-Host 'ip_check.py not found'; exit 1 }

$env:PYTHONIOENCODING = 'utf-8'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
if ($args.Count -eq 0) {
    python $py
} else {
    foreach ($ip in $args) {
        Write-Host "==================== $ip ===================="
        python $py $ip
        Write-Host ''
    }
}
