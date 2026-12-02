# firewall-audit

Auditor do Windows Firewall em PowerShell: regras permissivas, portas críticas expostas e score de segurança de 0 a 100.

![CI](https://github.com/Luca-css/firewall-audit/actions/workflows/ci.yml/badge.svg)
![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207-5391FE?logo=powershell&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-00d4ff)

## Visão geral

`firewall_audit.ps1` lê a configuração local do Windows Firewall (perfis e regras), compara as regras de entrada com uma baseline de portas críticas, calcula um score ponderado e gera um relatório HTML (tema escuro) e um CSV com os achados. O script apenas lê a configuração — nenhuma regra é alterada.

## Funcionalidades

| Verificação | Fonte | O que identifica |
|-------------|-------|------------------|
| Perfis do firewall | `Get-NetFirewallProfile` | Domain/Private/Public: habilitado, ação padrão de entrada/saída, caminho do log |
| Regras permissivas | `Get-NetFirewallRule` + filtros de porta/endereço/aplicação | Regras *Inbound/Allow* com origem `Any`: Any-to-Any, Any-Source Any-Port e Any-Source em portas específicas |
| Portas críticas | Baseline interna (16 portas) | Porta da baseline liberada para origem `Any` com protocolo compatível |
| Regras desabilitadas permissivas | Regras com `Enabled = False` | Regras *allow-any* desabilitadas (somente com `-IncludeDisabled`) |
| Score e nota | Cálculo ponderado | Score 0–100 e nota A–F |
| Relatório | HTML + CSV | Cards de resumo, deduções do score, perfis e tabela de achados |

## Como funciona

1. **Coleta** — `Get-FirewallProfileState` e `Get-AuditableRule` (que usa `Get-RuleFilterSet`) leem perfis e regras; `ConvertTo-AuditRule` achata cada regra e seus filtros em um objeto simples.
2. **Análise (funções puras)** — `Find-PermissiveRule`, `Find-CriticalPortExposure` e `Find-ShadowRule` recebem a lista de regras e retornam achados com severidade.
3. **Score** — `Get-SecurityScore` parte de 100 e aplica as penalidades abaixo (limitado entre 0 e 100); `Get-ScoreGrade` converte em nota.
4. **Relatório** — `Merge-Finding` ordena os achados por severidade e `ConvertTo-FirewallHtmlReport` gera o HTML (valores escapados).

O fluxo principal fica em `Invoke-Main` e só roda quando o script é executado diretamente; com dot-source apenas as funções são carregadas.

### Penalidades

| Condição | Pontos |
|----------|--------|
| Perfil de firewall desabilitado | −20 |
| Perfil com ação padrão de entrada `Allow` | −10 |
| Regra Any-to-Any (Critical) | −15 |
| Regra Any-Source Any-Port (High) | −10 |
| Regra Any-Source em porta específica (Medium) | −5 |
| Porta crítica exposta — severidade Critical | −15 |
| Porta crítica exposta — severidade High | −8 |
| Porta crítica exposta — severidade Medium | −3 |

Regras desabilitadas permissivas aparecem no relatório (severidade Low), mas não afetam o score.

| Nota | Faixa |
|------|-------|
| A — Excellent | 90–100 |
| B — Good | 75–89 |
| C — Acceptable | 60–74 |
| D — Poor | 40–59 |
| F — Critical Risk | 0–39 |

### Baseline de portas críticas

| Porta | Protocolo | Serviço | Severidade |
|-------|-----------|---------|------------|
| 23 | TCP | Telnet | Critical |
| 3389 | TCP | RDP | Critical |
| 445 | TCP | SMB | Critical |
| 139 | TCP | NetBIOS/SMB | Critical |
| 1433 | TCP | SQL Server | Critical |
| 4444 | TCP | Metasploit C2 | Critical |
| 22 | TCP | SSH | High |
| 21 | TCP | FTP | High |
| 135 | TCP | RPC Endpoint | High |
| 5985 | TCP | WinRM HTTP | High |
| 2049 | TCP | NFS | High |
| 69 | UDP | TFTP | High |
| 1434 | UDP | SQL Browser | High |
| 5986 | TCP | WinRM HTTPS | Medium |
| 8080 | TCP | HTTP Alt | Medium |
| 161 | UDP | SNMP | Medium |

A comparação de portas considera valores exatos ou listas separadas por vírgula (`139,445`); intervalos (`1000-2000`) não são expandidos.

## Requisitos

- Windows 8.1 / Server 2012 R2 ou superior
- Windows PowerShell 5.1 ou PowerShell 7+
- Módulo `NetSecurity` (nativo do Windows)
- Execução **como Administrador** (recomendado, para leitura completa das regras e filtros)

## Uso

```powershell
# Auditoria padrão (somente regras habilitadas), relatórios na pasta do script
.\firewall_audit.ps1

# Incluir regras desabilitadas (habilita a verificação de regras desabilitadas permissivas)
.\firewall_audit.ps1 -IncludeDisabled

# Definir a pasta de saída
.\firewall_audit.ps1 -OutputDir "C:\Reports\Firewall"
```

| Parâmetro | Tipo | Padrão | Descrição |
|-----------|------|--------|-----------|
| `-OutputDir` | string | pasta do script | Destino do HTML e do CSV |
| `-IncludeDisabled` | switch | — | Também coleta regras desabilitadas |

## Exemplo de saída

```text
============================================================
  WINDOWS FIREWALL AUDITOR v1.1 — TrustIT
  Host: SRV-EXEMPLO01
  Date: 2026-04-24 10:30:00
============================================================
[*] Collecting firewall rules...
    Found 287 rules
[*] Analyzing rules for security issues...

[RESULTS]
  Security Score : 62/100 — C — Acceptable
  Total Rules    : 287
  Permissive     : 4
  Critical Ports : 2
  Profile [Domain]: Enabled=True, DefaultInbound=Block
  Profile [Private]: Enabled=True, DefaultInbound=Block
  Profile [Public]: Enabled=True, DefaultInbound=Block
[+] HTML report: C:\Reports\Firewall\firewall_audit_20260424_103000.html
[+] CSV findings: C:\Reports\Firewall\firewall_audit_20260424_103000.csv

[+] Audit complete.
```

CSV de achados (gerado somente quando há achados):

```text
"Severity","Issue","Detail","RuleName","LocalPort","Protocol","RemoteIP"
"Critical","Critical Port Exposed to Any","Port 3389/TCP (RDP) exposed from ANY source. RDP exposed to Any = top attack vector","Remote Desktop - User Mode (TCP-In)","3389","TCP","Any"
```

## Testes

Testes com [Pester 5+](https://pester.dev) cobrindo normalização de regras, as três análises, o cálculo do score, a geração do HTML e a coleta (com `Mock`). Não alteram o firewall da máquina.

```powershell
Install-Module Pester -MinimumVersion 5.5 -Scope CurrentUser
Invoke-Pester -Path ./tests -Output Detailed

# Lint
Install-Module PSScriptAnalyzer -Scope CurrentUser
Invoke-ScriptAnalyzer -Path . -Recurse -Settings ./PSScriptAnalyzerSettings.psd1
```

O workflow [`ci.yml`](.github/workflows/ci.yml) executa lint e testes a cada push e pull request.

## Estrutura

```text
firewall-audit/
├── firewall_audit.ps1              # auditor
├── tests/
│   └── FirewallAudit.Tests.ps1     # testes Pester
├── PSScriptAnalyzerSettings.psd1   # regras de lint
├── .github/workflows/ci.yml        # pipeline de CI
├── LICENSE
└── README.md
```

## Aviso legal

Execute apenas em sistemas que você administra ou que está formalmente autorizado a auditar. O relatório expõe detalhes da superfície de rede do host — trate-o como informação sensível.

## Licença

Distribuído sob a licença MIT. Veja [LICENSE](LICENSE).
