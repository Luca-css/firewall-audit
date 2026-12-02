BeforeAll {
    # Stubs: tornam os testes independentes do módulo NetSecurity do runner.
    function Get-NetFirewallProfile {
        [CmdletBinding()]
        param()
    }
    function Get-NetFirewallRule {
        [CmdletBinding()]
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Stub substituído por Mock')]
        param($Enabled)
    }

    . "$PSScriptRoot/../firewall_audit.ps1"

    function New-TestRule {
        # Regra de auditoria fabricada (mesmo formato de ConvertTo-AuditRule)
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Helper de teste sem efeitos colaterais')]
        param(
            [string]$Name = 'Rule',
            [string]$Direction = 'Inbound',
            [string]$Action = 'Allow',
            [string]$Enabled = 'True',
            [string]$Protocol = 'TCP',
            [string]$LocalPorts = 'Any',
            [string]$RemoteAddr = 'Any'
        )
        [pscustomobject]@{
            Name = $Name; Direction = $Direction; Action = $Action; Enabled = $Enabled
            Protocol = $Protocol; LocalPorts = $LocalPorts; RemoteAddr = $RemoteAddr
        }
    }
}

Describe 'firewall_audit.ps1' {

    Context 'Carregamento' {
        It 'define as funções sem executar a auditoria' {
            Get-Command Invoke-Main -CommandType Function | Should -Not -BeNullOrEmpty
        }

        It 'possui 16 portas na baseline crítica' {
            @(Get-CriticalPortBaseline).Count | Should -Be 16
        }
    }

    Context 'ConvertTo-AuditRule' {
        It 'usa "Any" quando os filtros estão vazios' {
            $rule = [pscustomobject]@{ DisplayName = 'R1'; Direction = 'Inbound'; Action = 'Allow'; Enabled = 'True'; Profile = 'Any'; DisplayGroup = $null; Description = $null }
            $r = ConvertTo-AuditRule -Rule $rule
            $r.LocalPorts | Should -Be 'Any'
            $r.RemoteAddr | Should -Be 'Any'
            $r.Protocol   | Should -Be 'Any'
            $r.AppPath    | Should -Be 'Any'
        }

        It 'junta portas e endereços múltiplos com vírgula' {
            $rule = [pscustomobject]@{ DisplayName = 'R2'; Direction = 'Inbound'; Action = 'Allow'; Enabled = 'True'; Profile = 'Domain'; DisplayGroup = 'G'; Description = '' }
            $port = [pscustomobject]@{ LocalPort = @('80', '443'); RemotePort = $null; Protocol = 'TCP' }
            $addr = [pscustomobject]@{ RemoteAddress = @('10.0.0.0/8', '192.168.0.0/16'); LocalAddress = $null }
            $app  = [pscustomobject]@{ Program = 'C:\app.exe' }
            $r = ConvertTo-AuditRule -Rule $rule -PortFilter $port -AddressFilter $addr -AppFilter $app
            $r.LocalPorts | Should -Be '80,443'
            $r.RemoteAddr | Should -Be '10.0.0.0/8,192.168.0.0/16'
            $r.Protocol   | Should -Be 'TCP'
            $r.AppPath    | Should -Be 'C:\app.exe'
        }
    }

    Context 'Find-PermissiveRule' {
        It 'classifica Any-to-Any como Critical' {
            $f = @(Find-PermissiveRule -Rules (New-TestRule -Protocol 'Any'))
            $f.Count | Should -Be 1
            $f[0].Severity | Should -Be 'Critical'
        }

        It 'classifica Any-Source Any-Port com protocolo definido como High' {
            $f = @(Find-PermissiveRule -Rules (New-TestRule -Protocol 'UDP'))
            $f[0].Severity | Should -Be 'High'
        }

        It 'classifica Any-Source em porta específica como Medium' {
            $f = @(Find-PermissiveRule -Rules (New-TestRule -LocalPorts '443'))
            $f[0].Severity | Should -Be 'Medium'
            $f[0].Issue    | Should -Be 'Allow Any-Source Inbound'
        }

        It 'ignora regras de saída, de bloqueio e com origem restrita' {
            $rules = @(
                New-TestRule -Direction 'Outbound'
                New-TestRule -Action 'Block'
                New-TestRule -RemoteAddr '10.0.0.0/8'
            )
            @(Find-PermissiveRule -Rules $rules).Count | Should -Be 0
        }
    }

    Context 'Find-CriticalPortExposure' {
        It 'detecta RDP exposto para Any' {
            $f = @(Find-CriticalPortExposure -Rules (New-TestRule -Name 'RDP' -LocalPorts '3389'))
            $f.Count | Should -Be 1
            $f[0].Severity  | Should -Be 'Critical'
            $f[0].LocalPort | Should -Be '3389'
            $f[0].Detail    | Should -Match 'RDP'
        }

        It 'não sinaliza porta crítica quando a origem é restrita' {
            @(Find-CriticalPortExposure -Rules (New-TestRule -LocalPorts '3389' -RemoteAddr '10.0.0.5')).Count | Should -Be 0
        }

        It 'exige protocolo compatível (161/TCP não casa com SNMP/UDP)' {
            $baseline = @(@{ Port = 161; Protocol = 'UDP'; Name = 'SNMP'; Severity = 'Medium'; Note = '' })
            @(Find-CriticalPortExposure -Rules (New-TestRule -LocalPorts '161' -Protocol 'TCP') -Baseline $baseline).Count | Should -Be 0
            @(Find-CriticalPortExposure -Rules (New-TestRule -LocalPorts '161' -Protocol 'UDP') -Baseline $baseline).Count | Should -Be 1
        }

        It 'gera no máximo um achado por porta da baseline' {
            $baseline = @(@{ Port = 445; Protocol = 'TCP'; Name = 'SMB'; Severity = 'Critical'; Note = '' })
            $rules = @(
                New-TestRule -Name 'A' -LocalPorts '445'
                New-TestRule -Name 'B' -LocalPorts '139,445'
            )
            @(Find-CriticalPortExposure -Rules $rules -Baseline $baseline).Count | Should -Be 1
        }
    }

    Context 'Find-ShadowRule' {
        It 'sinaliza regra allow-any desabilitada como Low' {
            $f = @(Find-ShadowRule -Rules (New-TestRule -Enabled 'False'))
            $f.Count | Should -Be 1
            $f[0].Severity | Should -Be 'Low'
        }

        It 'ignora regras desabilitadas com porta específica' {
            @(Find-ShadowRule -Rules (New-TestRule -Enabled 'False' -LocalPorts '80')).Count | Should -Be 0
        }
    }

    Context 'Get-SecurityScore' {
        It 'retorna 100 / A sem achados' {
            $profiles = @([pscustomobject]@{ Name = 'Domain'; Enabled = $true; DefaultInbound = 'Block' })
            $s = Get-SecurityScore -Profiles $profiles
            $s.Score | Should -Be 100
            $s.Grade | Should -BeLike 'A*'
            @($s.Deductions).Count | Should -Be 0
        }

        It 'aplica penalidades de perfil, regras permissivas e portas críticas' {
            $profiles = @([pscustomobject]@{ Name = 'Public'; Enabled = $false; DefaultInbound = 'Allow' })   # -20 -10
            $perm = @([pscustomobject]@{ RuleName = 'x'; Severity = 'High' })                                    # -10
            $crit = @([pscustomobject]@{ Severity = 'Critical'; Detail = 'Port 3389/TCP (RDP) exposed. Note' }) # -15
            $s = Get-SecurityScore -Profiles $profiles -PermissiveFindings $perm -CriticalPortFindings $crit
            $s.Score | Should -Be 45
            $s.Grade | Should -BeLike 'D*'
            @($s.Deductions).Count | Should -Be 4
        }

        It 'não fica abaixo de zero' {
            $perm = 1..10 | ForEach-Object { [pscustomobject]@{ RuleName = "r$_"; Severity = 'Critical' } }
            (Get-SecurityScore -PermissiveFindings $perm).Score | Should -Be 0
        }

        It 'mapeia as faixas de nota' -TestCases @(
            @{ Score = 90; Expected = 'A*' }
            @{ Score = 75; Expected = 'B*' }
            @{ Score = 60; Expected = 'C*' }
            @{ Score = 40; Expected = 'D*' }
            @{ Score = 39; Expected = 'F*' }
        ) {
            param($Score, $Expected)
            Get-ScoreGrade -Score $Score | Should -BeLike $Expected
        }
    }

    Context 'Relatório' {
        It 'ordena achados por severidade (Critical primeiro)' {
            $all = Merge-Finding -PermFindings @([pscustomobject]@{ Severity = 'Medium' }) `
                -CritFindings @([pscustomobject]@{ Severity = 'Critical' }) `
                -ShadowFindings @([pscustomobject]@{ Severity = 'Low' })
            ($all | ForEach-Object Severity) | Should -Be @('Critical', 'Medium', 'Low')
        }

        It 'gera HTML com score, host e nome de regra escapado' {
            $score = [pscustomobject]@{ Score = 82; Grade = 'B — Good'; Deductions = @() }
            $finding = [pscustomobject]@{ Severity = 'High'; Issue = 'I'; Detail = 'D'; RuleName = '<b>evil</b>'; LocalPort = '22'; Protocol = 'TCP'; RemoteIP = 'Any' }
            $html = ConvertTo-FirewallHtmlReport -Profiles @() -Findings @($finding) -Score $score -RuleCount 5 -ReportHost 'HOST01' -Timestamp '2026-01-01 00:00:00'
            $html | Should -Match 'HOST01'
            $html | Should -Match '>82<'
            $html | Should -Match '&lt;b&gt;evil&lt;/b&gt;'
            $html | Should -Match 'No deductions'
        }
    }

    Context 'Coleta (mocks)' {
        It 'Get-FirewallProfileState converte perfis' {
            Mock Get-NetFirewallProfile {
                [pscustomobject]@{ Name = 'Domain'; Enabled = $true; DefaultInboundAction = 'Block'; DefaultOutboundAction = 'Allow'; LogFileName = 'pfirewall.log'; LogMaxSizeKilobytes = 4096 }
            }
            $p = @(Get-FirewallProfileState)
            $p.Count | Should -Be 1
            $p[0].DefaultInbound | Should -Be 'Block'
            $p[0].LogMaxSize | Should -Be 4096
        }

        It 'Get-AuditableRule filtra regras habilitadas por padrão' {
            Mock Get-NetFirewallRule { [pscustomobject]@{ DisplayName = 'R'; Direction = 'Inbound'; Action = 'Allow'; Enabled = 'True'; Profile = 'Any'; DisplayGroup = ''; Description = '' } }
            Mock Get-RuleFilterSet { [pscustomobject]@{ Port = $null; Address = $null; App = $null } }
            $r = @(Get-AuditableRule)
            $r.Count | Should -Be 1
            Should -Invoke Get-NetFirewallRule -Times 1 -Exactly -ParameterFilter { $Enabled -eq 'True' }
        }

        It 'Get-AuditableRule não filtra com -IncludeDisabled' {
            Mock Get-NetFirewallRule { }
            Get-AuditableRule -IncludeDisabled | Out-Null
            Should -Invoke Get-NetFirewallRule -Times 1 -Exactly -ParameterFilter { $null -eq $Enabled }
        }
    }
}
