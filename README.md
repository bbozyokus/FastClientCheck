# Windows Client Security Audit Script

PowerShell script that automates 60 security checks on Windows client machines.
Generates reports in HTML, CSV, and JSON formats.

## Usage

```powershell
# Normal run (interactive confirmation prompt)
powershell -ExecutionPolicy Bypass -File SecurityCheck.ps1

# Run as Administrator (recommended for full results)
powershell -ExecutionPolicy Bypass -File SecurityCheck.ps1 -Verb RunAs

# Quiet mode (no prompt, no console output)
powershell -ExecutionPolicy Bypass -File SecurityCheck.ps1 -Quiet

# Custom output directory
powershell -ExecutionPolicy Bypass -File SecurityCheck.ps1 -OutputPath "C:\Reports"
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

## Requirements

- Windows 10/11 or Windows Server 2016+
- PowerShell 5.1 or later
- **Administrator** privileges for full results