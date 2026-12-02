#Requires -Version 5.1
<#
.SYNOPSIS
    Windows Firewall Auditor — Security Baseline & Rule Analysis
.DESCRIPTION
    Audits Windows Firewall rules: identifies overly permissive rules,
    checks critical exposed ports, calculates a security score 0-100,
    and exports an HTML report (dark theme) plus a CSV of findings.

    The script can be dot-sourced (. .\firewall_audit.ps1) to load the
    functions without running the audit (used by the Pester tests).
.PARAMETER OutputDir
    Directory where the HTML and CSV reports are written (default: script folder).
.PARAMETER IncludeDisabled
    Also collect disabled rules (enables the "Disabled Permissive Rule" check).
.EXAMPLE
    .\firewall_audit.ps1 -IncludeDisabled -OutputDir C:\Reports\Firewall
.NOTES
    Author: Lucas Santos | TrustIT
    Version: 1.1.0
#>

[CmdletBinding()]
param(
    [string]$OutputDir  = $PSScriptRoot,
    [switch]$IncludeDisabled
)

# ─── SECURITY BASELINE ────────────────────────────────────────────────────────

function Get-CriticalPortBaseline {
    # Ports that should NEVER be exposed inbound from Any source
    @(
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
}

function Get-ScorePenalty {
    # Score penalties (points deducted from 100)
    @{
        AnySourceInbound   = 5   # base unit for permissive rules (x3 Critical, x2 High, x1 Medium)
        CriticalPortAny    = 15  # per critical port exposed to Any
        HighPortAny        = 8   # per high severity port exposed to Any
        MediumPortAny      = 3   # per medium severity port exposed to Any
        NoFirewallProfile  = 20  # if firewall profile is disabled
        DefaultInboundAllow = 10 # if profile default inbound action is Allow
    }
}

# ─── DATA COLLECTION ──────────────────────────────────────────────────────────

function Get-FirewallProfileState {
    $profiles = @()
    try {
        $netProfiles = Get-NetFirewallProfile -ErrorAction Stop
        foreach ($p in $netProfiles) {
            $profiles += [PSCustomObject]@{
                Name            = $p.Name
                Enabled         = $p.Enabled
                DefaultInbound  = $p.DefaultInboundAction.ToString()
                DefaultOutbound = $p.DefaultOutboundAction.ToString()
                LogPath         = $p.LogFileName
                LogMaxSize      = $p.LogMaxSizeKilobytes
            }
        }
    } catch {
        Write-Warning "Could not retrieve firewall profiles: $_"
    }
    return $profiles
}

function Get-RuleFilterSet {
    # Port, address and application filters associated with a firewall rule
    param([Parameter(Mandatory)] $Rule)
    [PSCustomObject]@{
        Port    = $Rule | Get-NetFirewallPortFilter        -ErrorAction SilentlyContinue
        Address = $Rule | Get-NetFirewallAddressFilter     -ErrorAction SilentlyContinue
        App     = $Rule | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue
    }
}

function ConvertTo-AuditRule {
    # Flattens a firewall rule and its filters into a single audit object (pure)
    param(
        [Parameter(Mandatory)] $Rule,
        $PortFilter,
        $AddressFilter,
        $AppFilter
    )
    $localPorts  = if ($PortFilter -and $PortFilter.LocalPort)        { ($PortFilter.LocalPort  -join ",") } else { "Any" }
    $remotePorts = if ($PortFilter -and $PortFilter.RemotePort)       { ($PortFilter.RemotePort -join ",") } else { "Any" }
    $remoteAddr  = if ($AddressFilter -and $AddressFilter.RemoteAddress) { ($AddressFilter.RemoteAddress -join ",") } else { "Any" }
    $localAddr   = if ($AddressFilter -and $AddressFilter.LocalAddress)  { ($AddressFilter.LocalAddress  -join ",") } else { "Any" }
    $appPath     = if ($AppFilter -and $AppFilter.Program -and $AppFilter.Program -ne "Any") { $AppFilter.Program } else { "Any" }
    $protocol    = if ($PortFilter -and $PortFilter.Protocol) { $PortFilter.Protocol } else { "Any" }

    [PSCustomObject]@{
        Name        = $Rule.DisplayName
        Direction   = "$($Rule.Direction)"
        Action      = "$($Rule.Action)"
        Enabled     = "$($Rule.Enabled)"
        Profile     = "$($Rule.Profile)"
        Protocol    = $protocol
        LocalPorts  = $localPorts
        RemotePorts = $remotePorts
        RemoteAddr  = $remoteAddr
        LocalAddr   = $localAddr
        AppPath     = $appPath
        Group       = $Rule.DisplayGroup
        Description = $Rule.Description
    }
}

function Get-AuditableRule {
    param([switch]$IncludeDisabled)

    Write-Host "[*] Collecting firewall rules..." -ForegroundColor Yellow

    $enabledFilter = if ($IncludeDisabled) { @{} } else { @{ Enabled = "True" } }

    try {
        $rules = @(Get-NetFirewallRule @enabledFilter -ErrorAction Stop)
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
            Write-Progress -Activity "Analyzing rules" -Status "$i / $total" -PercentComplete (($i / $total) * 100)
        }

        $filters = Get-RuleFilterSet -Rule $rule
        $auditRules += ConvertTo-AuditRule -Rule $rule -PortFilter $filters.Port `
            -AddressFilter $filters.Address -AppFilter $filters.App
    }

    Write-Progress -Activity "Analyzing rules" -Completed
    Write-Host "    Found $($auditRules.Count) rules" -ForegroundColor Gray
    return $auditRules
}

# ─── ANALYSIS FUNCTIONS (pure) ────────────────────────────────────────────────

function Test-AnyValue {
    param([AllowNull()] [string]$Value)
    ($Value -eq "Any" -or $Value -eq "*")
}

function Find-PermissiveRule {
    param($Rules)
    $findings = @()

    foreach ($r in @($Rules)) {
        if ($null -eq $r) { continue }
        if ($r.Direction -ne "Inbound" -or $r.Action -ne "Allow") { continue }

        $isAnySource = Test-AnyValue $r.RemoteAddr
        $isAnyPort   = Test-AnyValue $r.LocalPorts
        $isAnyProto  = ($r.Protocol -eq "Any")

        $severity = $null
        if ($isAnySource -and $isAnyPort -and $isAnyProto) {
            $severity = "Critical"
            $issue    = "Allow Any-to-Any Inbound"
            $detail   = "Rule allows ALL inbound traffic from ANY source to ANY port — extremely permissive"
        } elseif ($isAnySource -and $isAnyPort) {
            $severity = "High"
            $issue    = "Allow Any-Source Any-Port Inbound"
            $detail   = "Rule allows inbound from ANY source to ANY port on protocol $($r.Protocol)"
        } elseif ($isAnySource) {
            $severity = "Medium"
            $issue    = "Allow Any-Source Inbound"
            $detail   = "Rule allows inbound from ANY source to port(s) $($r.LocalPorts) ($($r.Protocol))"
        }

        if ($severity) {
            $findings += [PSCustomObject]@{
                RuleName  = $r.Name
                Severity  = $severity
                Issue     = $issue
                Detail    = $detail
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
    param(
        $Rules,
        [hashtable[]]$Baseline = (Get-CriticalPortBaseline)
    )
    $findings = @()

    foreach ($critPort in $Baseline) {
        foreach ($r in @($Rules)) {
            if ($null -eq $r) { continue }
            if ($r.Direction -ne "Inbound" -or $r.Action -ne "Allow") { continue }

            $localPorts  = $r.LocalPorts
            $isAnySource = Test-AnyValue $r.RemoteAddr
            $portMatches = ($localPorts -eq "Any") -or
                           [bool]($localPorts -split "," | Where-Object { $_.Trim() -eq $critPort.Port.ToString() })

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

function Find-ShadowRule {
    # Disabled inbound allow-any rules (only present when -IncludeDisabled is used)
    param($Rules)
    $findings = @()
    $disabledAllow = @($Rules) | Where-Object {
        $null -ne $_ -and $_.Enabled -eq "False" -and $_.Action -eq "Allow" -and $_.Direction -eq "Inbound"
    }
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

# ─── SCORE CALCULATION (pure) ─────────────────────────────────────────────────

function Get-ScoreGrade {
    param([int]$Score)
    if     ($Score -ge 90) { "A — Excellent" }
    elseif ($Score -ge 75) { "B — Good" }
    elseif ($Score -ge 60) { "C — Acceptable" }
    elseif ($Score -ge 40) { "D — Poor" }
    else                   { "F — Critical Risk" }
}

function Get-SecurityScore {
    param(
        $Profiles,
        $PermissiveFindings,
        $CriticalPortFindings,
        [hashtable]$Penalty = (Get-ScorePenalty)
    )

    $score = 100
    $deductions = @()

    # Firewall profile checks
    foreach ($p in @($Profiles)) {
        if ($null -eq $p) { continue }
        if (-not $p.Enabled) {
            $score -= $Penalty.NoFirewallProfile
            $deductions += "Profile '$($p.Name)' disabled: -$($Penalty.NoFirewallProfile) pts"
        }
        if ($p.DefaultInbound -eq "Allow") {
            $score -= $Penalty.DefaultInboundAllow
            $deductions += "Profile '$($p.Name)' default inbound ALLOW: -$($Penalty.DefaultInboundAllow) pts"
        }
    }

    # Permissive rule penalties
    foreach ($f in @($PermissiveFindings)) {
        if ($null -eq $f) { continue }
        $points = switch ($f.Severity) {
            "Critical" { $Penalty.AnySourceInbound * 3 }
            "High"     { $Penalty.AnySourceInbound * 2 }
            "Medium"   { $Penalty.AnySourceInbound }
            default    { 1 }
        }
        $score -= $points
        $deductions += "Permissive rule '$($f.RuleName)' ($($f.Severity)): -$points pts"
    }

    # Critical port penalties
    foreach ($f in @($CriticalPortFindings)) {
        if ($null -eq $f) { continue }
        $points = switch ($f.Severity) {
            "Critical" { $Penalty.CriticalPortAny }
            "High"     { $Penalty.HighPortAny }
            "Medium"   { $Penalty.MediumPortAny }
            default    { 2 }
        }
        $score -= $points
        $deductions += "Critical port exposed ($($f.Detail.Split('.')[0])): -$points pts"
    }

    $score = [math]::Max(0, [math]::Min(100, $score))

    return [PSCustomObject]@{
        Score      = $score
        Grade      = Get-ScoreGrade -Score $score
        Deductions = $deductions
    }
}

# ─── HTML REPORT (pure) ───────────────────────────────────────────────────────

function Get-SevColor {
    param([string]$Severity)
    switch ($Severity) {
        "Critical" { "#ff4444" } "High" { "#ff8800" } "Medium" { "#ffdd00" }
        "Low" { "#00d4ff" } default { "#aaaaaa" }
    }
}

function Get-ScoreColor {
    param([int]$Score)
    if     ($Score -ge 90) { "#00ff88" }
    elseif ($Score -ge 75) { "#00d4ff" }
    elseif ($Score -ge 60) { "#ffdd00" }
    elseif ($Score -ge 40) { "#ff8800" }
    else                   { "#ff4444" }
}

function ConvertTo-HtmlText {
    param([AllowNull()] $Value)
    if ($null -eq $Value) { return "" }
    [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function Merge-Finding {
    # Combines all findings and sorts them by severity (Critical first)
    param($PermFindings, $CritFindings, $ShadowFindings)
    $sOrder = @{ Critical = 0; High = 1; Medium = 2; Low = 3 }
    $all = @(@($PermFindings) + @($CritFindings) + @($ShadowFindings) | Where-Object { $null -ne $_ })
    @($all | Sort-Object { if ($sOrder.ContainsKey([string]$_.Severity)) { $sOrder[[string]$_.Severity] } else { 9 } })
}

function ConvertTo-FirewallHtmlReport {
    param(
        $Profiles,
        $Findings,
        $Score,
        [int]$RuleCount,
        [string]$ReportHost = $env:COMPUTERNAME,
        [string]$Timestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    )

    $allFindings = @($Findings | Where-Object { $null -ne $_ })
    $hostname    = ConvertTo-HtmlText $ReportHost
    $ts          = $Timestamp
    $scoreColor  = Get-ScoreColor -Score $Score.Score
    $deductionList = @($Score.Deductions)

    # Profile rows
    $profRows = ""
    foreach ($p in @($Profiles)) {
        if ($null -eq $p) { continue }
        $enColor = if ($p.Enabled) { "#00ff88" } else { "#ff4444" }
        $inColor = if ($p.DefaultInbound -eq "Block") { "#00ff88" } else { "#ff4444" }
        $profRows += @"
        <tr>
          <td style='color:#00d4ff;font-weight:bold'>$(ConvertTo-HtmlText $p.Name)</td>
          <td style='color:$enColor;font-weight:bold'>$(ConvertTo-HtmlText $p.Enabled)</td>
          <td style='color:$inColor'>$(ConvertTo-HtmlText $p.DefaultInbound)</td>
          <td style='color:#00ff88'>$(ConvertTo-HtmlText $p.DefaultOutbound)</td>
          <td style='color:#8892b0;font-size:11px'>$(ConvertTo-HtmlText $p.LogPath)</td>
        </tr>
"@
    }

    # Findings rows
    $findRows = ""
    foreach ($f in $allFindings) {
        $sc = Get-SevColor -Severity $f.Severity
        $findRows += @"
        <tr>
          <td><span style='background:$sc;color:#000;padding:2px 8px;border-radius:4px;font-weight:bold;font-size:11px'>$(ConvertTo-HtmlText $f.Severity)</span></td>
          <td style='color:#00d4ff;font-size:13px'>$(ConvertTo-HtmlText $f.Issue)</td>
          <td style='color:#ccd6f6;font-size:12px'>$(ConvertTo-HtmlText $f.Detail)</td>
          <td style='color:#8892b0;font-size:11px;word-break:break-all'>$(ConvertTo-HtmlText $f.RuleName)</td>
          <td style='color:#aaa;font-size:11px'>$(ConvertTo-HtmlText $f.LocalPort) / $(ConvertTo-HtmlText $f.Protocol)</td>
          <td style='color:#4a5568;font-size:11px'>$(ConvertTo-HtmlText $f.RemoteIP)</td>
        </tr>
"@
    }

    $countCritical = @($allFindings | Where-Object { $_.Severity -eq 'Critical' }).Count
    $countHigh     = @($allFindings | Where-Object { $_.Severity -eq 'High' }).Count
    $countMedium   = @($allFindings | Where-Object { $_.Severity -eq 'Medium' }).Count

    # Deduction rows
    $deducRows = ($deductionList | ForEach-Object { "<li style='color:#ff8800;margin:4px 0;font-size:13px'>$(ConvertTo-HtmlText $_)</li>" }) -join ""
    $deducBlock = if ($deductionList.Count -gt 0) { "<ul>$deducRows</ul>" } else { '<span style="color:#00ff88">No deductions — firewall configuration looks good!</span>' }

    $findBlock = if ($allFindings.Count -gt 0) {
        "<table><thead><tr><th>Severity</th><th>Issue</th><th>Detail</th><th>Rule Name</th><th>Port/Proto</th><th>Source IP</th></tr></thead><tbody>$findRows</tbody></table>"
    } else {
        '<div class="empty">No security findings — firewall appears well-configured.</div>'
    }

    @"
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
  <div class="card"><div class="lbl">Total Rules</div><div class="val" style="color:#00d4ff">$RuleCount</div></div>
  <div class="card"><div class="lbl">Findings</div><div class="val" style="color:#ff4444">$($allFindings.Count)</div></div>
  <div class="card"><div class="lbl">Critical</div><div class="val" style="color:#ff4444">$countCritical</div></div>
  <div class="card"><div class="lbl">High</div><div class="val" style="color:#ff8800">$countHigh</div></div>
  <div class="card"><div class="lbl">Medium</div><div class="val" style="color:#ffdd00">$countMedium</div></div>
</div>

<div class="section">Score Deductions</div>
<div class="deductions">
  $deducBlock
</div>

<div class="section">Firewall Profiles</div>
<table>
  <thead><tr><th>Profile</th><th>Enabled</th><th>Default Inbound</th><th>Default Outbound</th><th>Log Path</th></tr></thead>
  <tbody>$profRows</tbody>
</table>

<div class="section">Security Findings ($($allFindings.Count))</div>
$findBlock

<footer>TrustIT — Firewall Auditor v1.1 | $ts | Rules analyzed: $RuleCount</footer>
</body>
</html>
"@
}

# ─── MAIN ─────────────────────────────────────────────────────────────────────

function Invoke-Main {
    param(
        [string]$OutputDir,
        [switch]$IncludeDisabled
    )
    Set-StrictMode -Version Latest
    $ErrorActionPreference = "SilentlyContinue"

    Write-Host ("=" * 60) -ForegroundColor DarkCyan
    Write-Host "  WINDOWS FIREWALL AUDITOR v1.1 — TrustIT" -ForegroundColor Cyan
    Write-Host "  Host: $env:COMPUTERNAME" -ForegroundColor Gray
    Write-Host "  Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor Gray
    Write-Host ("=" * 60) -ForegroundColor DarkCyan

    # Collect data
    $profiles = @(Get-FirewallProfileState)
    $allRules = @(Get-AuditableRule -IncludeDisabled:$IncludeDisabled)

    Write-Host "[*] Analyzing rules for security issues..." -ForegroundColor Yellow
    $permFindings   = @(Find-PermissiveRule       -Rules $allRules)
    $critFindings   = @(Find-CriticalPortExposure -Rules $allRules)
    $shadowFindings = @(Find-ShadowRule           -Rules $allRules)

    $score = Get-SecurityScore -Profiles $profiles -PermissiveFindings $permFindings `
                               -CriticalPortFindings $critFindings

    # Console summary
    $scoreConsoleColor = if ($score.Score -ge 75) { "Green" } elseif ($score.Score -ge 50) { "Yellow" } else { "Red" }
    Write-Host ""
    Write-Host "[RESULTS]" -ForegroundColor Cyan
    Write-Host "  Security Score : $($score.Score)/100 — $($score.Grade)" -ForegroundColor $scoreConsoleColor
    Write-Host "  Total Rules    : $($allRules.Count)"
    Write-Host "  Permissive     : $($permFindings.Count)" -ForegroundColor $(if ($permFindings.Count -gt 0) { "Yellow" } else { "Green" })
    Write-Host "  Critical Ports : $($critFindings.Count)" -ForegroundColor $(if ($critFindings.Count -gt 0) { "Red" } else { "Green" })

    foreach ($p in $profiles) {
        $color = if ($p.Enabled) { "Green" } else { "Red" }
        Write-Host "  Profile [$($p.Name)]: Enabled=$($p.Enabled), DefaultInbound=$($p.DefaultInbound)" -ForegroundColor $color
    }

    # Export reports
    $ts      = (Get-Date).ToString("yyyyMMdd_HHmmss")
    $htmlOut = Join-Path $OutputDir "firewall_audit_$ts.html"
    $allFindings = Merge-Finding -PermFindings $permFindings -CritFindings $critFindings -ShadowFindings $shadowFindings

    ConvertTo-FirewallHtmlReport -Profiles $profiles -Findings $allFindings -Score $score -RuleCount $allRules.Count |
        Out-File -FilePath $htmlOut -Encoding utf8
    Write-Host "[+] HTML report: $htmlOut" -ForegroundColor Cyan

    # Also export findings as CSV
    $csvOut = Join-Path $OutputDir "firewall_audit_$ts.csv"
    $csvFindings = @($permFindings) + @($critFindings) + @($shadowFindings)
    if ($csvFindings.Count -gt 0) {
        $csvFindings | Select-Object Severity, Issue, Detail, RuleName, LocalPort, Protocol, RemoteIP |
            Export-Csv -Path $csvOut -NoTypeInformation -Encoding UTF8
        Write-Host "[+] CSV findings: $csvOut" -ForegroundColor Cyan
    }

    Write-Host ""
    Write-Host "[+] Audit complete." -ForegroundColor Green
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-Main -OutputDir $OutputDir -IncludeDisabled:$IncludeDisabled
}
