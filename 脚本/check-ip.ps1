# Check whether proxy exit IPs look like datacenter / leased / carrier-owned.
# Usage:  powershell -NoProfile -ExecutionPolicy Bypass -File check-ip.ps1 1.2.3.4 5.6.7.8
# Sources: ip-api.com (free, http, 45 req/min) + ipinfo.io (free, no key).
# Output is ASCII only on purpose (Windows PowerShell 5.1 encoding).

param([Parameter(Mandatory=$true, ValueFromRemainingArguments=$true)][string[]]$Ips)

$carriers = 'Verizon','AT&T','Comcast','Charter','Spectrum','Cox','T-Mobile','CenturyLink','Lumen','Frontier','Optimum','Altice'

foreach ($ip in $Ips) {
    $a = $null; $b = $null
    try { $a = Invoke-RestMethod -TimeoutSec 15 "http://ip-api.com/json/$($ip)?fields=status,message,country,regionName,city,isp,org,as,reverse,mobile,proxy,hosting" } catch { }
    try { $b = Invoke-RestMethod -TimeoutSec 15 "https://ipinfo.io/$ip/json" } catch { }

    "==================== $ip"
    if (-not $a -or $a.status -ne 'success') { "ip-api: FAILED $($a.message)" } else {
        "ip-api : $($a.city), $($a.regionName), $($a.country)"
        "  AS   : $($a.as)"
        "  ISP  : $($a.isp)"
        "  Org  : $($a.org)"
        "  rDNS : $($a.reverse)"
        "  hosting=$($a.hosting)  proxy=$($a.proxy)  mobile=$($a.mobile)"
    }
    if ($b) { "ipinfo : $($b.city), $($b.region), $($b.country)  org=$($b.org)  hostname=$($b.hostname)" } else { "ipinfo: FAILED" }

    # --- verdict ---
    $notes = @()
    if ($a -and $a.status -eq 'success') {
        if ($a.hosting) { $notes += 'BAD: flagged as datacenter (hosting=true)' }
        if ($a.proxy)   { $notes += 'BAD: flagged as proxy/VPN (proxy=true)' }
        if ($a.mobile)  { $notes += 'INFO: mobile network' }
        $asCarrier  = $carriers | ? { $a.as  -like "*$_*" } | select -First 1
        $orgCarrier = $carriers | ? { $a.org -like "*$_*" -or $a.isp -like "*$_*" } | select -First 1
        if (-not $asCarrier) { $notes += 'WARN: AS is not a known US carrier' }
        elseif ($a.org -like "*$asCarrier*" -and $a.isp -like "*$asCarrier*") { $notes += "GOOD: used by the carrier itself ($asCarrier)" }
        else { $notes += "WARN: carrier block ($asCarrier) leased to third party: isp=$($a.isp) / org=$($a.org)" }
        if ($a.as -like '*Business*' -or $a.as -like '*Enterprise*' -or $a.isp -like '*Business*') { $notes += 'INFO: business/enterprise line, not home broadband' }
        if ($a.reverse) { $notes += "INFO: has reverse DNS ($($a.reverse)) - check if it names an old company server" }
        if ($b -and $b.city -and $a.city -and ($b.city -ne $a.city)) { $notes += "INFO: two databases disagree on city ($($a.city) vs $($b.city)) - common for proxy IPs" }
    }
    "VERDICT:"
    $notes | % { "  - $_" }
    ""
}
"Reminder: databases are only a first filter. Real test = search Google a few times in the browser and see if the 'sorry' page appears; and ask the seller if the IP is dedicated."
