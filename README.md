# Windows Client Security Audit Script

PowerShell script that automates 60 security checks on Windows client machines.
Generates reports in HTML, CSV, and JSON formats.

## Usage

```powershell
# Normal run (interactive confirmation prompt)
powershell -ExecutionPolicy Bypass -File SecurityCheck.ps1

# Run as Administrator (recommended for full results)
Start-Process powershell -Verb RunAs -ArgumentList '-ExecutionPolicy Bypass -File SecurityCheck.ps1'

# Quiet mode (no prompt, no console output)
powershell -ExecutionPolicy Bypass -File SecurityCheck.ps1 -Quiet

# Custom output directory
powershell -ExecutionPolicy Bypass -File SecurityCheck.ps1 -OutputPath "C:\Reports"
```

### CMD-only edition (legacy devices)

`SecurityCheck_CMD.bat` performs the same 60 checks using only built-in commands
(reg, wmic, sc, net, netsh, secedit, auditpol, wevtutil, manage-bde) for devices
where PowerShell is unavailable or broken (Windows 7 / Server 2008+).

```bat
:: Output: CSV report (6 columns, ; separated)
SecurityCheck_CMD.bat [OutputDir]
```

## Check List (60 Checks)

### Disk & Boot Security
| # | Check | Severity |
|---|-------|----------|
| 1 | Disk encryption / BitLocker | Critical |
| 2 | BitLocker recovery key central storage | High |
| 3 | TPM status | High |
| 4 | Secure Boot status | High |

### BIOS / UEFI
| # | Check | Severity |
|---|-------|----------|
| 5 | BIOS / UEFI password | High |
| 6 | USB boot status | High |
| 7 | USB port policy in BIOS | High |
| 8 | Virtualization on BIOS | High |

### Patch Management
| # | Check | Severity |
|---|-------|----------|
| 9 | Latest Windows updates | Critical |
| 10 | Third-party application currency | High |

### Endpoint Protection
| # | Check | Severity |
|---|-------|----------|
| 11 | Antivirus enabled | Critical |
| 12 | Antivirus signature currency | Critical |
| 13 | EDR agent installed and connected | Critical |
| 14 | EDR / Defender tamper protection | Critical |
| 15 | AV/EDR exclusion check | High |
| 56 | Attack Surface Reduction rules | High |
| 57 | Controlled Folder Access | High |

### User Access Control
| # | Check | Severity |
|---|-------|----------|
| 16 | Local admin users | Critical |
| 17 | Weak local passwords | Critical |
| 18 | Built-in Administrator account | Critical |
| 19 | LAPS / Windows LAPS usage | Critical |
| 20 | Guest account | High |
| 21 | Password policy | High |
| 22 | Account lockout policy | High |
| 23 | UAC level | High |
| 24 | Privilege escalation checks | Critical |
| 49 | Screen lock policy | High |
| 50 | Auto-login check | Critical |

### Execution Control
| # | Check | Severity |
|---|-------|----------|
| 25 | CMD access | Medium |
| 26 | PowerShell access | Medium |
| 27 | PowerShell logging | High |
| 28 | AppLocker / WDAC | High |
| 29 | Office macro policy | High |
| 51 | Autorun / AutoPlay | High |
| 60 | Can user install software? | High |

### Network Security
| # | Check | Severity |
|---|-------|----------|
| 30 | Windows Firewall profiles | Critical |
| 31 | RDP status | High |
| 32 | WinRM status | Medium |
| 33 | SMBv1 check | Critical |
| 34 | Local shares | High |
| 35 | Anonymous/null session access | High |
| 41 | Proxy / web filtering bypass | High |
| 42 | DNS settings and DoH policy | High |
| 52 | Bluetooth status | Medium |
| 59 | Remote Assistance / Quick Assist | High |

### Credential Protection
| # | Check | Severity |
|---|-------|----------|
| 36 | Credential Guard | Critical |
| 37 | LSASS protection | Critical |
| 38 | Cached domain logon count | High |
| 39 | Stored credentials | High |

### Data Protection
| # | Check | Severity |
|---|-------|----------|
| 40 | Browser password save policy | Medium |
| 58 | Local sensitive file search | High |

### DLP Controls
| # | Check | Severity |
|---|-------|----------|
| 43 | DLP application check | Critical |
| 44 | USB storage DLP test | High |
| 45 | Cloud upload DLP test | High |
| 46 | Email DLP test | High |
| 47 | Clipboard / copy-paste DLP | Medium |
| 48 | Printer / screenshot DLP | Medium |

### Logging & Monitoring
| # | Check | Severity |
|---|-------|----------|
| 53 | Advanced audit policy | High |
| 54 | Process creation logging | High |
| 55 | Time synchronization | Medium |

## Result Statuses

| Status | Meaning |
|--------|---------|
| **PASS** | Check passed |
| **FAIL** | Check failed, action required |
| **WARNING** | Risk detected, review needed |
| **MANUAL** | Manual check required |
| **INFO** | Informational |

Every FAIL, WARNING and MANUAL result includes a **Recommendation** column with a concrete remediation step in the CSV, JSON and HTML reports. EDR and DLP detection covers services, vendor-specific processes (e.g. `csfalconservice`, `msSense`, `edpa`, `dgagent`) and installed application names.

## Fallback Behavior

Checks use a layered detection strategy to minimize "could not be tested" results:

1. **PowerShell cmdlets** (primary)
2. **CMD fallbacks** for old devices / missing modules: `manage-bde`, `net accounts`, `net share`, `netsh advfirewall`, `auditpol`, `wevtutil`, `wmic`
3. **Static registry/file checks** when Administrator rights are unavailable: BitLocker `BootStatus`, Secure Boot `UEFISecureBootEnabled`, TPM driver, AppLocker `SrpV2`/policy XML, WDAC `SIPolicy.p7b`, SMB1 registry value, Sysmon service

Native command output is decoded with the OEM code page so localized systems (e.g. Turkish Windows) are parsed correctly. Results that still require elevation are reported as `WARNING` with an explicit reason instead of a false `FAIL`.

## Requirements

- Windows 10/11 or Windows Server 2016+
- PowerShell 5.1 or later
- **Administrator** privileges for full results (limited checks fall back to static detection otherwise)