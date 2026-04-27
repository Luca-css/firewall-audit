#Requires -Version 5.1
<#
.SYNOPSIS
    Windows Firewall Auditor — Security Baseline & Rule Analysis
.DESCRIPTION
    Audits Windows Firewall rules: identifies overly permissive rules,
    checks critical exposed ports, calculates a security score 0-100,
    and exports an HTML report with dark theme.
.AUTHOR
    Lucas Santos | TrustIT
.VERSION
    1.0.0
#>

[CmdletBinding()]
param(
    [string]$OutputDir  = $PSScriptRoot,
    [switch]$IncludeDisabled,
    [string]$BaselineFile = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "SilentlyContinue"

# ─── SECURITY BASELINE ────────────────────────────────────────────────────────

# Ports that should NEVER be exposed inbound from Any source
$CriticalInboundPorts = @(
    @{ Port = 22;   Protocol = "TCP"; Name = "SSH";             Severity = "High";     Note = "SSH should use key auth and restrict source IPs"     },
    @{ Port = 23;   Protocol = "TCP"; Name = "Telnet";          Severity = "Critical"; Note = "Telnet is cleartext — block completely"                },
    @{ Port = 3389; Protocol = "TCP"; Name = "RDP";             Severity = "Critical"; Note = "RDP exposed to Any = top attack vector"                },
    @{ Port = 445;  Protocol = "TCP"; Name = "SMB";             Severity = "Critical"; Note = "SMB to internet = EternalBlue risk"                    },
    @{ Port = 139;  Protocol = "TCP"; Name = "NetBIOS/SMB";     Severity = "Critical"; Note = "NetBIOS legacy — disable externally"                   },
    @{ Port = 1433; Protocol = "TCP"; Name = "SQL Server";      Severity = "Critical"; Note = "Database port should never be internet-exposed"         },
    @{ Port = 1434; Protocol = "UDP"; Name = "SQL Browser";     Severity = "High";     Note = "SQL Browser UDP probe exploitation risk"                },
    @{ Port = 5985; Protocol = "TCP"; Name = "WinRM HTTP";      Severity = "High";     Note = "WinRM HTTP — use HTTPS and restrict source"             },
    @{ Port = 5986; Protocol = "TCP"; Name = "WinRM HTTPS";     Severity = "Medium";   Note = "WinRM HTTPS — restrict to management IPs"              },
    @{ Port = 135;  Protocol = "TCP"; Name = "RPC Endpoint";    Severity = "High";     Note = "RPC endpoint mapper exposed to internet"                },
    @{ Port = 4444; Protocol = "TCP"; Name = "Metasploit C2";   Severity = "Critical"; Note = "Default Metasploit listener port"                      },
    @{ Port = 8080; Protocol = "TCP"; Name = "HTTP Alt";        Severity = "Medium";   Note = "Alternate HTTP — verify if intentional"                 },
    @{ Port = 21;   Protocol = "TCP"; Name = "FTP";             Severity = "High";     Note = "FTP is cleartext — use SFTP/FTPS instead"              },
    @{ Port = 69;   Protocol = "UDP"; Name = "TFTP";            Severity = "High";     Note = "TFTP unauthenticated — block externally"                },
    @{ Port = 161;  Protocol = "UDP"; Name = "SNMP";            Severity = "Medium";   Note = "SNMP v1/v2 has weak auth — restrict to NMS IPs"        },
    @{ Port = 2049; Protocol = "TCP"; Name = "NFS";             Severity = "High";     Note = "NFS shares exposed externally"                         }
)

# Score penalties
$PenaltyAnySourceInbound  = 5   # per rule with Any source inbound
$PenaltyAnyDestInbound    = 2   # per rule with Any destination
$PenaltyCriticalPortAny   = 15  # per critical port exposed to Any
$PenaltyHighPortAny       = 8   # per high severity port exposed to Any
$PenaltyMediumPortAny     = 3   # per medium severity port exposed to Any
$PenaltyNoFirewallProfile = 20  # if firewall profile is disabled

# ─── FIREWALL PROFILE STATUS ─────────────────────────────────────────────────

function Get-FirewallProfiles {
    $profiles = @()
    try {
        $netProfiles = Get-NetFirewallProfile -ErrorAction Stop
        foreach ($p in $netProfiles) {
            $profiles += [PSCustomObject]@{
                Name    = $p.Name
                Enabled = $p.Enabled
                DefaultInbound  = $p.DefaultInboundAction.ToString()
                DefaultOutbound = $p.DefaultOutboundAction.ToString()
                LogPath = $p.LogFileName
                LogMaxSize = $p.LogMaxSizeKilobytes
            }
        }
    } catch {
        Write-Warning "Could not retrieve firewall profiles: $_"
    }
    return $profiles
}

# ─── RULE COLLECTION ──────────────────────────────────────────────────────────

function Get-AuditableRules {
    param([bool]$IncludeDisabled = $false)

    Write-Host "[*] Collecting firewall rules..." -ForegroundColor Yellow

    $enabledFilter = if ($IncludeDisabled) { @{} } else { @{Enabled = "True"} }

    try {
        $rules = Get-NetFirewallRule @enabledFilter -ErrorAction Stop
    } catch {
        Write-Warning "Failed to get firewall rules: $_"
        return @()
    }

    $auditRules = @()
    $total = $rules.Count
    $i = 0

    foreach ($rule in $rules) {
        $i++
        if ($i % 100 -eq 0) {
            Write-Progress -Activity "Analyzing rules" -Status "$i / $total" -PercentComplete (($i/$total)*100)
        }

        # Get associated filters
        $portFilter    = $rule | Get-NetFirewallPortFilter    -ErrorAction SilentlyContinue
        $addrFilter    = $rule | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue
        $appFilter     = $rule | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue

        $localPorts  = if ($portFilter.LocalPort)  { ($portFilter.LocalPort  -join ",") } else { "Any" }
        $remotePorts = if ($portFilter.RemotePort) { ($portFilter.RemotePort -join ",") } else { "Any" }
        $remoteAddr  = if ($addrFilter.RemoteAddress) { ($addrFilter.RemoteAddress -join ",") } else { "Any" }
        $localAddr   = if ($addrFilter.LocalAddress)  { ($addrFilter.LocalAddress  -join ",") } else { "Any" }
        $appPath     = if ($appFilter.Program -and $appFilter.Program -ne "Any") { $appFilter.Program } else { "Any" }
        $protocol    = if ($portFilter.Protocol) { $portFilter.Protocol } else { "Any" }

        $auditRules += [PSCustomObject]@{
            Name        = $rule.DisplayName
            Direction   = $rule.Direction.ToString()
            Action      = $rule.Action.ToString()
            Enabled     = $rule.Enabled.ToString()
            Profile     = $rule.Profile.ToString()
            Protocol    = $protocol
            LocalPorts  = $localPorts
            RemotePorts = $remotePorts
            RemoteAddr  = $remoteAddr
            LocalAddr   = $localAddr
            AppPath     = $appPath
            Group       = $rule.DisplayGroup
            Description = $rule.Description
        }
    }

    Write-Progress -Activity "Analyzing rules" -Completed
    Write-Host "    Found $($auditRules.Count) rules" -ForegroundColor Gray
    return $auditRules
}

# ─── ANALYSIS FUNCTIONS ───────────────────────────────────────────────────────

function Find-PermissiveRules {
    param($Rules)
    $findings = @()

    foreach ($r in $Rules) {
        if ($r.Direction -ne "Inbound" -or $r.Action -ne "Allow") { continue }

        $isAnySource = ($r.RemoteAddr -eq "Any" -or $r.RemoteAddr -eq "*")
        $isAnyPort   = ($r.LocalPorts -eq "Any" -or $r.LocalPorts -eq "*")
        $isAnyProto  = ($r.Protocol -eq "Any")

        if ($isAnySource -and $isAnyPort -and $isAnyProto) {
            $findings += [PSCustomObject]@{
                RuleName  = $r.Name
                Severity  = "Critical"
                Issue     = "Allow Any-to-Any Inbound"
                Detail    = "Rule allows ALL inbound traffic from ANY source to ANY port — extremely permissive"
                Direction = $r.Direction
                Protocol  = $r.Protocol
                LocalPort = $r.LocalPorts
                RemoteIP  = $r.RemoteAddr
            }
        } elseif ($isAnySource -and $isAnyPort) {
            $findings += [PSCustomObject]@{
                RuleName  = $r.Name
                Severity  = "High"
                Issue     = "Allow Any-Source Any-Port Inbound"
                Detail    = "Rule allows inbound from ANY source to ANY port on protocol $($r.Protocol)"
                Direction = $r.Direction
                Protocol  = $r.Protocol
                LocalPort = $r.LocalPorts
                RemoteIP  = $r.RemoteAddr
            }
        } elseif ($isAnySource) {
            $findings += [PSCustomObject]@{
                RuleName  = $r.Name
                Severity  = "Medium"
                Issue     = "Allow Any-Source Inbound"
                Detail    = "Rule allows inbound from ANY source to port(s) $($r.LocalPorts) ($($r.Protocol))"
                Direction = $r.Direction
                Protocol  = $r.Protocol
                LocalPort = $r.LocalPorts
                RemoteIP  = $r.RemoteAddr
            }
        }
    }
    return $findings
}

function Find-CriticalPortExposure {
    param($Rules)
    $findings = @()

    foreach ($critPort in $CriticalInboundPorts) {
        foreach ($r in $Rules) {
            if ($r.Direction -ne "Inbound" -or $r.Action -ne "Allow") { continue }

            $localPorts = $r.LocalPorts
            $isAnySource = ($r.RemoteAddr -eq "Any" -or $r.RemoteAddr -eq "*")
            $portMatches = ($localPorts -eq "Any") -or
                           ($localPorts -split "," | Where-Object { $_.Trim() -eq $critPort.Port.ToString() })

            $protoMatches = ($r.Protocol -eq "Any") -or
                            ($r.Protocol -eq $critPort.Protocol) -or
                            ($critPort.Protocol -eq "Any")

            if ($portMatches -and $protoMatches -and $isAnySource) {
                $findings += [PSCustomObject]@{
                    RuleName  = $r.Name
                    Severity  = $critPort.Severity
                    Issue     = "Critical Port Exposed to Any"
                    Detail    = "Port $($critPort.Port)/$($critPort.Protocol) ($($critPort.Name)) exposed from ANY source. $($critPort.Note)"
                    Direction = $r.Direction
                    Protocol  = $r.Protocol
                    LocalPort = $critPort.Port.ToString()
                    RemoteIP  = $r.RemoteAddr
                }
                break  # one finding per critical port
            }
        }
    }
    return $findings
}

function Find-ShadowRules {
    param($Rules)
    # Find disabled rules that were likely disabled to bypass security
    $findings = @()
    $disabledAllow = $Rules | Where-Object { $_.Enabled -eq "False" -and $_.Action -eq "Allow" -and $_.Direction -eq "Inbound" }
    foreach ($r in $disabledAllow) {
        if ($r.LocalPorts -ne "Any" -or $r.RemoteAddr -ne "Any") { continue }
        $findings += [PSCustomObject]@{
            RuleName  = $r.Name
            Severity  = "Low"
            Issue     = "Disabled Permissive Rule"
            Detail    = "Disabled inbound allow-any rule '$($r.Name)' — verify it was intentionally disabled and not a backdoor"
            Direction = $r.Direction
            Protocol  = $r.Protocol
            LocalPort = $r.LocalPorts
            RemoteIP  = $r.RemoteAddr
        }
    }
    return $findings
}

# ─── SCORE CALCULATION ────────────────────────────────────────────────────────

function Get-SecurityScore {
    param($Profiles, $PermissiveFindings, $CriticalPortFindings, $AllRules)

    $score = 100
    $deductions = @()

    # Firewall profile checks
    foreach ($p in $Profiles) {
        if (-not $p.Enabled) {
            $score -= $PenaltyNoFirewallProfile
            $deductions += "Profile '$($p.Name)' disabled: -$PenaltyNoFirewallProfile pts"
        }
        if ($p.DefaultInbound -eq "Allow") {
            $score -= 10
            $deductions += "Profile '$($p.Name)' default inbound ALLOW: -10 pts"
        }
    }

    # Permissive rule penalties
    foreach ($f in $PermissiveFindings) {
        $penalty = switch ($f.Severity) {
            "Critical" { $PenaltyAnySourceInbound * 3 }
            "High"     { $PenaltyAnySourceInbound * 2 }
            "Medium"   { $PenaltyAnySourceInbound }
            default    { 1 }
        }
        $score -= $penalty
        $deductions += "Permissive rule '$($f.RuleName)' ($($f.Severity)): -$penalty pts"
    }

    # Critical port penalties
    foreach ($f in $CriticalPortFindings) {
        $penalty = switch ($f.Severity) {
            "Critical" { $PenaltyCriticalPortAny }
            "High"     { $PenaltyHighPortAny }
            "Medium"   { $PenaltyMediumPortAny }
            default    { 2 }
        }
        $score -= $penalty
        $deductions += "Critical port exposed ($($f.Detail.Split('.')[0])): -$penalty pts"
    }

    $score = [math]::Max(0, [math]::Min(100, $score))
    $grade = switch ($true) {
        ($score -ge 90) { "A — Excellent" }
        ($score -ge 75) { "B — Good" }
        ($score -ge 60) { "C — Acceptable" }
        ($score -ge 40) { "D — Poor" }
        default          { "F — Critical Risk" }
    }

    return [PSCustomObject]@{
        Score      = $score
        Grade      = $grade
        Deductions = $deductions
    }
}

# ─── HTML REPORT ──────────────────────────────────────────────────────────────

function Get-SevColor { param([string]$s)
    switch ($s) {
        "Critical" { "#ff4444" } "High" { "#ff8800" } "Medium" { "#ffdd00" }
        "Low" { "#00d4ff" } default { "#aaaaaa" }
    }
}

function Export-HtmlReport {
    param($Profiles, $PermFindings, $CritFindings, $ShadowFindings, $Score, $AllRules, [string]$Path)

    $ts       = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    $hostname = $env:COMPUTERNAME

    $allFindings = @($PermFindings) + @($CritFindings) + @($ShadowFindings)
    $sOrder = @{Critical=0; High=1; Medium=2; Low=3}
    $allFindings = $allFindings | Sort-Object { $sOrder[$_.Severity] }

    $scoreColor = switch ($true) {
        ($Score.Score -ge 90) { "#00ff88" }
        ($Score.Score -ge 75) { "#00d4ff" }
        ($Score.Score -ge 60) { "#ffdd00" }
        ($Score.Score -ge 40) { "#ff8800" }
        default                { "#ff4444" }
    }

    # Profile rows
    $profRows = ""
    foreach ($p in $Profiles) {
        $enColor = if ($p.Enabled) { "#00ff88" } else { "#ff4444" }
        $inColor = if ($p.DefaultInbound -eq "Block") { "#00ff88" } else { "#ff4444" }
        $profRows += @"
        <tr>
          <td style='color:#00d4ff;font-weight:bold'>$($p.Name)</td>
          <td style='color:$enColor;font-weight:bold'>$($p.Enabled)</td>
          <td style='color:$inColor'>$($p.DefaultInbound)</td>
          <td style='color:#00ff88'>$($p.DefaultOutbound)</td>
          <td style='color:#8892b0;font-size:11px'>$($p.LogPath)</td>
        </tr>
"@
    }

    # Findings rows
    $findRows = ""
    foreach ($f in $allFindings) {
        $sc = Get-SevColor $f.Severity
        $findRows += @"
        <tr>
          <td><span style='background:$sc;color:#000;padding:2px 8px;border-radius:4px;font-weight:bold;font-size:11px'>$($f.Severity)</span></td>
          <td style='color:#00d4ff;font-size:13px'>$($f.Issue)</td>
          <td style='color:#ccd6f6;font-size:12px'>$($f.Detail)</td>
          <td style='color:#8892b0;font-size:11px;word-break:break-all'>$($f.RuleName)</td>
          <td style='color:#aaa;font-size:11px'>$($f.LocalPort) / $($f.Protocol)</td>
          <td style='color:#4a5568;font-size:11px'>$($f.RemoteIP)</td>
        </tr>
"@
    }

    # Deduction rows
    $deducRows = ($Score.Deductions | ForEach-Object { "<li style='color:#ff8800;margin:4px 0;font-size:13px'>$_</li>" }) -join ""

    $html = @"
<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8">
<title>Firewall Audit — $hostname</title>
<style>
  * { box-sizing:border-box; margin:0; padding:0; }
  body { background:#020c1b; color:#ccd6f6; font-family:'Segoe UI',monospace; padding:30px; }
  h1 { color:#00d4ff; font-size:26px; letter-spacing:2px; margin-bottom:4px; }
  .sub { color:#8892b0; font-size:13px; margin-bottom:24px; }
  .cards { display:flex; gap:20px; flex-wrap:wrap; margin-bottom:28px; }
  .card { background:#0a192f; border:1px solid #1e3a5f; border-radius:8px; padding:14px 22px; }
  .card .lbl { color:#8892b0; font-size:11px; text-transform:uppercase; letter-spacing:1px; }
  .card .val { font-size:22px; font-weight:bold; margin-top:4px; }
  .score-circle { width:120px; height:120px; border-radius:50%; background:#0a192f;
    border:6px solid $scoreColor; display:flex; flex-direction:column;
    align-items:center; justify-content:center; }
  .score-num { color:$scoreColor; font-size:36px; font-weight:bold; line-height:1; }
  .score-grade { color:#8892b0; font-size:11px; margin-top:4px; text-align:center; padding:0 8px; }
  table { width:100%; border-collapse:collapse; }
  th { background:#0a192f; color:#00d4ff; padding:10px; font-size:11px; text-transform:uppercase; letter-spacing:1px; border-bottom:2px solid #1e3a5f; text-align:left; }
  td { padding:9px 10px; border-bottom:1px solid #0d2137; vertical-align:middle; }
  tr:hover td { background:#0d2137; }
  .section { color:#00d4ff; font-size:15px; margin:28px 0 10px; border-bottom:1px solid #1e3a5f; padding-bottom:6px; text-transform:uppercase; letter-spacing:2px; }
  .deductions { background:#0a192f; border:1px solid #1e3a5f; border-radius:8px; padding:16px 20px; margin-bottom:20px; }
  ul { list-style:disc; padding-left:20px; }
  footer { margin-top:36px; color:#4a5568; font-size:12px; text-align:center; border-top:1px solid #1e3a5f; padding-top:14px; }
  .empty { color:#00ff88; text-align:center; padding:30px; font-size:15px; }
</style>
</head>
<body>
<h1>WINDOWS FIREWALL AUDITOR</h1>
<div class="sub">Security Baseline Report — $hostname — $ts</div>

<div class="cards">
  <div class="card" style="display:flex;align-items:center;gap:20px;padding:20px">
    <div class="score-circle">
      <div class="score-num">$($Score.Score)</div>
      <div class="score-grade">$($Score.Grade)</div>
    </div>
    <div>
      <div class="lbl">Security Score</div>
      <div style="color:#8892b0;font-size:13px;margin-top:8px">0 = Critical Risk<br>100 = Fully Compliant</div>
    </div>
  </div>
  <div class="card"><div class="lbl">Total Rules</div><div class="val" style="color:#00d4ff">$($AllRules.Count)</div></div>
  <div class="card"><div class="lbl">Findings</div><div class="val" style="color:#ff4444">$($allFindings.Count)</div></div>
  <div class="card"><div class="lbl">Critical</div><div class="val" style="color:#ff4444">$(($allFindings|Where-Object{$_.Severity -eq 'Critical'}).Count)</div></div>
  <div class="card"><div class="lbl">High</div><div class="val" style="color:#ff8800">$(($allFindings|Where-Object{$_.Severity -eq 'High'}).Count)</div></div>
  <div class="card"><div class="lbl">Medium</div><div class="val" style="color:#ffdd00">$(($allFindings|Where-Object{$_.Severity -eq 'Medium'}).Count)</div></div>
</div>

<div class="section">Score Deductions</div>
<div class="deductions">
  $(if ($Score.Deductions.Count -gt 0) { "<ul>$deducRows</ul>" } else { '<span style="color:#00ff88">No deductions — firewall configuration looks good!</span>' })
</div>

<div class="section">Firewall Profiles</div>
<table>
  <thead><tr><th>Profile</th><th>Enabled</th><th>Default Inbound</th><th>Default Outbound</th><th>Log Path</th></tr></thead>
  <tbody>$profRows</tbody>
</table>

<div class="section">Security Findings ($($allFindings.Count))</div>
$(if ($allFindings.Count -gt 0) {
    "<table><thead><tr><th>Severity</th><th>Issue</th><th>Detail</th><th>Rule Name</th><th>Port/Proto</th><th>Source IP</th></tr></thead><tbody>$findRows</tbody></table>"
} else {
    '<div class="empty">No security findings — firewall appears well-configured.</div>'
})

<footer>TrustIT — Firewall Auditor v1.0 | $ts | Rules analyzed: $($AllRules.Count)</footer>
</body>
</html>
"@

    $html | Out-File -FilePath $Path -Encoding utf8
    Write-Host "[+] HTML report: $Path" -ForegroundColor Cyan
}

# ─── MAIN ─────────────────────────────────────────────────────────────────────

Write-Host ("=" * 60) -ForegroundColor DarkCyan
Write-Host "  WINDOWS FIREWALL AUDITOR v1.0 — TrustIT" -ForegroundColor Cyan
Write-Host "  Host: $env:COMPUTERNAME" -ForegroundColor Gray
Write-Host "  Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor Gray
Write-Host ("=" * 60) -ForegroundColor DarkCyan

# Collect data
$profiles   = Get-FirewallProfiles
$allRules   = Get-AuditableRules -IncludeDisabled $IncludeDisabled.IsPresent

Write-Host "[*] Analyzing rules for security issues..." -ForegroundColor Yellow
$permFindings    = Find-PermissiveRules    -Rules $allRules
$critFindings    = Find-CriticalPortExposure -Rules $allRules
$shadowFindings  = Find-ShadowRules        -Rules $allRules

$score = Get-SecurityScore -Profiles $profiles -PermissiveFindings $permFindings `
                            -CriticalPortFindings $critFindings -AllRules $allRules

# Console summary
Write-Host ""
Write-Host "[RESULTS]" -ForegroundColor Cyan
Write-Host "  Security Score : $($score.Score)/100 — $($score.Grade)" -ForegroundColor $(
    if ($score.Score -ge 75) {"Green"} elseif ($score.Score -ge 50) {"Yellow"} else {"Red"}
)
Write-Host "  Total Rules    : $($allRules.Count)"
Write-Host "  Permissive     : $($permFindings.Count)" -ForegroundColor $(if($permFindings.Count -gt 0){"Yellow"}else{"Green"})
Write-Host "  Critical Ports : $($critFindings.Count)" -ForegroundColor $(if($critFindings.Count -gt 0){"Red"}else{"Green"})

foreach ($p in $profiles) {
    $color = if ($p.Enabled) { "Green" } else { "Red" }
    Write-Host "  Profile [$($p.Name)]: Enabled=$($p.Enabled), DefaultInbound=$($p.DefaultInbound)" -ForegroundColor $color
}

# Export reports
$ts      = (Get-Date).ToString("yyyyMMdd_HHmmss")
$htmlOut = Join-Path $OutputDir "firewall_audit_$ts.html"

Export-HtmlReport -Profiles $profiles -PermFindings $permFindings -CritFindings $critFindings `
    -ShadowFindings $shadowFindings -Score $score -AllRules $allRules -Path $htmlOut

# Also export findings as CSV
$csvOut = Join-Path $OutputDir "firewall_audit_$ts.csv"
$allFindings = @($permFindings) + @($critFindings) + @($shadowFindings)
if ($allFindings.Count -gt 0) {
    $allFindings | Select-Object Severity, Issue, Detail, RuleName, LocalPort, Protocol, RemoteIP |
        Export-Csv -Path $csvOut -NoTypeInformation -Encoding UTF8
    Write-Host "[+] CSV findings: $csvOut" -ForegroundColor Cyan
}

Write-Host ""
Write-Host "[+] Audit complete." -ForegroundColor Green
