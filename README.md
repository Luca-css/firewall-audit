# Firewall Audit

Auditor PowerShell de Windows Firewall que analisa todas as regras habilitadas, identifica configuracoes permissivas, verifica exposicao de portas criticas, e calcula um security score de 0 a 100 com base em uma baseline de segurança. Exporta relatório HTML dark-theme com score visual e CSV de findings.

---

## Funcionalidades

| Analise | Cmdlets | O que verifica |
|---|---|---|
| **Firewall Profiles** | `Get-NetFirewallProfile` | Domain/Private/Public: habilitado, default inbound/outbound, log path |
| **Permissive Rules** | `Get-NetFirewallRule` + `Get-NetFirewallAddressFilter` | Any-to-Any inbound, Any-Source Any-Port, Any-Source inbound |
| **Critical Ports** | `Get-NetFirewallPortFilter` | 16 portas criticas (RDP, SMB, SQL, Telnet, RPC, WinRM, SSH, FTP, etc.) expostas para Any |
| **Shadow Rules** | Filtragem de regras desabilitadas | Regras de allow desabilitadas que podem ser backdoors |
| **Security Score** | Calculo ponderado 0-100 | Penalidades por profile desabilitado, regras permissivas, portas criticas |
| **Score Grade** | A/B/C/D/F | A(90+), B(75+), C(60+), D(40+), F(<40) |
| **HTML Report** | `Out-File` | Score circular visual, cards de resumo, tabela de findings com severidade |
| **CSV Export** | `Export-Csv` | Findings para import em SIEM/ticket system |

---

## Requisitos

- PowerShell 5.1+ (Windows 8.1 / Server 2012 R2+)
- Modulo `NetSecurity` (incluido no Windows por padrao)
- Execucao como Administrador

---

## Uso

```powershell
# Auditoria padrao (somente regras habilitadas)
.\firewall_audit.ps1

# Incluir regras desabilitadas na analise
.\firewall_audit.ps1 -IncludeDisabled

# Definir diretório de saida
.\firewall_audit.ps1 -OutputDir "C:\Reports\Firewall"
```

---

## Saida Esperada

```
============================================================
  WINDOWS FIREWALL AUDITOR v1.0 — TrustIT
  Host: SRV-DC01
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
  Profile [Domain]:  Enabled=True, DefaultInbound=Block
  Profile [Private]: Enabled=True, DefaultInbound=Block
  Profile [Public]:  Enabled=False, DefaultInbound=Allow

[+] HTML report: firewall_audit_20260424_103000.html
[+] CSV findings: firewall_audit_20260424_103000.csv
[+] Audit complete.
```

---

## Portas Criticas Verificadas

| Porta | Protocolo | Servico | Severidade |
|---|---|---|---|
| 23 | TCP | Telnet | Critical |
| 3389 | TCP | RDP | Critical |
| 445 | TCP | SMB | Critical |
| 139 | TCP | NetBIOS/SMB | Critical |
| 1433 | TCP | SQL Server | Critical |
| 4444 | TCP | Metasploit C2 | Critical |
| 22 | TCP | SSH | High |
| 5985 | TCP | WinRM HTTP | High |
| 135 | TCP | RPC Endpoint | High |
| 21 | TCP | FTP | High |
| 69 | UDP | TFTP | High |
| 1434 | UDP | SQL Browser | High |
| 5986 | TCP | WinRM HTTPS | Medium |
| 8080 | TCP | HTTP Alt | Medium |
| 161 | UDP | SNMP | Medium |
| 2049 | TCP | NFS | High |

---

## Sistema de Score

```
100 pontos base
- 20 pts  por profile de firewall desabilitado
- 10 pts  por default inbound Allow em qualquer profile
- 15 pts  por porta Critical exposta para Any (ex: RDP, SMB)
-  8 pts  por porta High exposta para Any (ex: SSH, WinRM)
-  3 pts  por porta Medium exposta para Any (ex: SNMP)
- 15 pts  por regra Any-to-Any inbound (Allow All)
- 10 pts  por regra Any-Source Any-Port
-  5 pts  por regra Any-Source inbound
```

**Grades:**
- A (90-100): Excelente — baseline de segurança atendida
- B (75-89): Boa postura, pequenos ajustes necessarios
- C (60-74): Aceitavel mas com riscos a corrigir
- D (40-59): Postura fraca — acao necessaria
- F (0-39): Risco critico — exposicao severa

---

## Estrutura do Finding CSV

```
Severity,Issue,Detail,RuleName,LocalPort,Protocol,RemoteIP
Critical,Critical Port Exposed to Any,"Port 3389/TCP (RDP) exposed from ANY source...",Remote Desktop - User Mode (TCP-In),3389,TCP,Any
High,Allow Any-Source Inbound,"Rule allows inbound from ANY source to port(s) 5985",Windows Remote Management (HTTP-In),5985,TCP,Any
```

---

*TrustIT — Lucas Santos | Analista TI N3 | Cibersegurança Windows/AD*
