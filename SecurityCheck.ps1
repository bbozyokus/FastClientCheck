<#
.SYNOPSIS
    Windows Client Security Audit Script
    Automates the security checks from the "Client Test Checklist" Excel file.
.DESCRIPTION
    This script automatically performs Windows client security checks
    and generates reports in HTML, CSV, and JSON formats.
    Run as Administrator in PowerShell for full results:
    powershell -ExecutionPolicy Bypass -File SecurityCheck.ps1
.NOTES
    Author: Security Audit Script
    Version: 1.0
    Requires: Administrator privileges for full results
#>

param(
    [string]$OutputPath = ".\SecurityAudit_Report",
    [switch]$Quiet
)

# UTF-8 encoding
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$PSDefaultParameterValues['*:Encoding'] = 'utf8'

# PowerShell and Windows version compatibility check
$minPSVersion = [Version]"5.1"
$minWinBuild = 10240  # Windows 10 / Server 2016
$currentPSVersion = $PSVersionTable.PSVersion
$currentWinBuild = [Environment]::OSVersion.Version.Build
$winProductName = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -Name ProductName -ErrorAction SilentlyContinue).ProductName
if (-not $winProductName) { $winProductName = [Environment]::OSVersion.VersionString }

$compatible = $true
if ($currentPSVersion -lt $minPSVersion) {
    Write-Host "ERROR: PowerShell $minPSVersion or later is required. Current version: $currentPSVersion" -ForegroundColor Red
    $compatible = $false
}
if ($currentWinBuild -lt $minWinBuild) {
    Write-Host "ERROR: Windows 10 or Windows Server 2016+ is required. Detected: $winProductName (Build: $currentWinBuild)" -ForegroundColor Red
    $compatible = $false
}
if (-not $compatible) {
    Write-Host "Script cannot continue. Press any key to exit..." -ForegroundColor Yellow
    $null = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")
    exit 1
}

# Check admin rights
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Warning "Script is not running as Administrator. Some checks may return limited results."
}

# Interactive confirmation
if (-not $Quiet) {
    Write-Host ""
    Write-Host "================================================================" -ForegroundColor Cyan
    Write-Host "  Windows Client Security Audit Script v1.0" -ForegroundColor Cyan
    Write-Host "  Computer: $env:COMPUTERNAME" -ForegroundColor Cyan
    Write-Host "  Admin: $isAdmin" -ForegroundColor $(if($isAdmin){'Green'}else{'Yellow'})
    Write-Host "  Output Path: $OutputPath" -ForegroundColor Cyan
    Write-Host "================================================================" -ForegroundColor Cyan
    Write-Host ""
    $response = Read-Host "Press ENTER to continue, Ctrl+C to cancel"
}

# Create output directory
if (-not (Test-Path $OutputPath)) {
    New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
}

$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$computerName = $env:COMPUTERNAME
$htmlFile = Join-Path $OutputPath "SecurityAudit_${computerName}_${timestamp}.html"
$csvFile = Join-Path $OutputPath "SecurityAudit_${computerName}_${timestamp}.csv"
$jsonFile = Join-Path $OutputPath "SecurityAudit_${computerName}_${timestamp}.json"

# Audit results array
$results = [System.Collections.ArrayList]::new()

# Helper function to add result
function Add-Result {
    param(
        [string]$ID,
        [string]$Category,
        [string]$ControlName,
        [string]$Risk,
        [string]$Method,
        [string]$ExpectedStatus,
        [string]$Result,
        [string]$ActualValue,
        [string]$Severity,
        [string]$Notes
    )
    $null = $results.Add([PSCustomObject]@{
        ID = $ID
        Category = $Category
        ControlName = $ControlName
        Risk = $Risk
        Method = $Method
        ExpectedStatus = $ExpectedStatus
        Result = $Result
        ActualValue = $ActualValue
        Severity = $Severity
        Notes = $Notes
        Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    })
}

function Write-Status {
    param([string]$Message, [string]$Color = "White")
    if (-not $Quiet) {
        Write-Host $Message -ForegroundColor $Color
    }
}

Write-Status ("=" * 70) "Cyan"
Write-Status "  Windows Client Security Audit Script" "Cyan"
Write-Status "  Computer: $computerName" "Cyan"
Write-Status "  Started: $(Get-Date)" "Cyan"
Write-Status "  Admin: $isAdmin" "Cyan"
Write-Status ("=" * 70) "Cyan"
Write-Status ""

# ============================================================
# 1. Disk encryption / BitLocker
# ============================================================
Write-Status "[1/60] Disk encryption / BitLocker..." "Yellow"
try {
    $bitlocker = Get-BitLockerVolume -ErrorAction Stop | Where-Object { $_.MountPoint -eq $env:SystemDrive }
    if ($bitlocker) {
        $status = if ($bitlocker.ProtectionStatus -eq 'On' -and $bitlocker.VolumeStatus -eq 'FullyEncrypted') { "PASS" } else { "FAIL" }
        $actual = "ProtectionStatus: $($bitlocker.ProtectionStatus), VolumeStatus: $($bitlocker.VolumeStatus), Encryption: $($bitlocker.EncryptionPercentage)%"
    } else {
        $status = "FAIL"
        $actual = "BitLocker not found on the system drive"
    }
} catch {
    $status = "FAIL"
    $actual = "Could not check BitLocker: $($_.Exception.Message)"
}
Add-Result -ID "1" -Category "Disk & Boot Security" -ControlName "Disk encryption / BitLocker" `
    -Risk "Prevent data leakage in case of disk loss or theft" `
    -Method "manage-bde -status or Get-BitLockerVolume" `
    -ExpectedStatus "System drive must be encrypted with protection on" `
    -Result $status -ActualValue $actual -Severity "Critical" -Notes ""

# ============================================================
# 2. BitLocker recovery key central storage
# ============================================================
Write-Status "[2/60] BitLocker recovery key central storage..." "Yellow"
try {
    $bitlockerVol = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction SilentlyContinue
    if ($bitlockerVol -and $bitlockerVol.KeyProtector) {
        $hasRecoveryKey = $false
        $protectorTypes = @()
        foreach ($protector in $bitlockerVol.KeyProtector) {
            $protectorTypes += $protector.KeyProtectorType
            if ($protector.KeyProtectorType -in @('RecoveryPassword', 'ExternalKey', 'TpmPin', 'RecoveryKey')) {
                $hasRecoveryKey = $true
            }
        }
        $status = "MANUAL"
        $actual = "Key Protector Types: $($protectorTypes -join ', '). Central storage (AD/Entra/Intune) requires manual verification."
    } else {
        $status = "MANUAL"
        $actual = "BitLocker not active or no key protector found"
    }
} catch {
    $status = "MANUAL"
    $actual = "Could not check: $($_.Exception.Message)"
}
Add-Result -ID "2" -Category "Disk & Boot Security" -ControlName "BitLocker recovery key central storage" `
    -Risk "Reduce risk of recovery key loss or uncontrolled access" `
    -Method "AD / Entra ID / Intune recovery key verification" `
    -ExpectedStatus "Recovery key must be stored centrally in an authorized system" `
    -Result $status -ActualValue $actual -Severity "High" -Notes "AD/Entra/Intune check must be done manually"

# ============================================================
# 3. TPM status
# ============================================================
Write-Status "[3/60] TPM status..." "Yellow"
try {
    $tpm = Get-Tpm -ErrorAction Stop
    $status = if ($tpm.TpmPresent -and $tpm.TpmReady -and $tpm.TpmEnabled -and $tpm.TpmActivated) { "PASS" } else { "FAIL" }
    $actual = "Present: $($tpm.TpmPresent), Ready: $($tpm.TpmReady), Enabled: $($tpm.TpmEnabled), Activated: $($tpm.TpmActivated)"
} catch {
    $status = "FAIL"
    $actual = "Could not check TPM: $($_.Exception.Message)"
}
Add-Result -ID "3" -Category "Disk & Boot Security" -ControlName "TPM status" `
    -Risk "Provide hardware root of trust for BitLocker and device security" `
    -Method "tpm.msc or Get-Tpm" `
    -ExpectedStatus "TPM must be present, ready, enabled, and activated" `
    -Result $status -ActualValue $actual -Severity "High" -Notes ""

# ============================================================
# 4. Secure Boot status
# ============================================================
Write-Status "[4/60] Secure Boot status..." "Yellow"
try {
    $secureBoot = Confirm-SecureBootUEFI -ErrorAction Stop
    $status = if ($secureBoot) { "PASS" } else { "FAIL" }
    $actual = "Secure Boot: $secureBoot"
} catch {
    $status = "FAIL"
    $actual = "Could not check Secure Boot (BIOS/UEFI may not support it): $($_.Exception.Message)"
}
Add-Result -ID "4" -Category "Disk & Boot Security" -ControlName "Secure Boot status" `
    -Risk "Reduce bootkit/rootkit risk" `
    -Method "msinfo32 -> Secure Boot State or Confirm-SecureBootUEFI" `
    -ExpectedStatus "Secure Boot must be enabled" `
    -Result $status -ActualValue $actual -Severity "High" -Notes ""

# ============================================================
# 5. BIOS / UEFI password
# ============================================================
Write-Status "[5/60] BIOS / UEFI password..." "Yellow"
$status = "MANUAL"
$actual = "BIOS/UEFI password status cannot be checked programmatically. Must be verified manually via BIOS screen."
Add-Result -ID "5" -Category "BIOS / UEFI" -ControlName "BIOS / UEFI password" `
    -Risk "Prevent unauthorized boot order, virtualization, and USB changes" `
    -Method "BIOS screen or vendor management tool" `
    -ExpectedStatus "BIOS settings must be password-protected" `
    -Result $status -ActualValue $actual -Severity "High" -Notes "Requires manual check"

# ============================================================
# 6. USB boot status
# ============================================================
Write-Status "[6/60] USB boot status..." "Yellow"
$status = "MANUAL"
$actual = "USB boot status must be checked manually via BIOS/UEFI settings."
Add-Result -ID "6" -Category "BIOS / UEFI" -ControlName "USB boot status" `
    -Risk "Risk of bypassing security controls by booting from unauthorized media" `
    -Method "BIOS screen or vendor management tool" `
    -ExpectedStatus "USB boot must be disabled or HDD must be first in boot order" `
    -Result $status -ActualValue $actual -Severity "High" -Notes "Requires manual check"

# ============================================================
# 7. USB port policy in BIOS
# ============================================================
Write-Status "[7/60] USB port policy in BIOS..." "Yellow"
$status = "MANUAL"
$actual = "USB port policy in BIOS must be checked manually."
Add-Result -ID "7" -Category "BIOS / UEFI" -ControlName "USB port policy in BIOS" `
    -Risk "Prevent unauthorized USB device connections" `
    -Method "BIOS screen or vendor management tool" `
    -ExpectedStatus "USB ports must be disabled or restricted in BIOS" `
    -Result $status -ActualValue $actual -Severity "High" -Notes "Requires manual check"

# ============================================================
# 8. Virtualization on BIOS
# ============================================================
Write-Status "[8/60] Virtualization on BIOS..." "Yellow"
try {
    $vmSupport = Get-ComputerInfo -Property HyperVisorPresent, HyperVRequirementVirtualizationFirmwareEnabled -ErrorAction SilentlyContinue
    $status = "PASS"
    $actual = "HyperVisorPresent: $($vmSupport.HyperVisorPresent), FirmwareVirtualization: $($vmSupport.HyperVRequirementVirtualizationFirmwareEnabled)"
} catch {
    $status = "MANUAL"
    $actual = "Must be checked manually via BIOS"
}
Add-Result -ID "8" -Category "BIOS / UEFI" -ControlName "Virtualization on BIOS" `
    -Risk "Required for security virtualization features (VBS, HVCI)" `
    -Method "BIOS screen or systeminfo" `
    -ExpectedStatus "Intel VT-x / AMD-V must be enabled" `
    -Result $status -ActualValue $actual -Severity "High" -Notes ""

# ============================================================
# 9. Latest Windows updates
# ============================================================
Write-Status "[9/60] Latest Windows updates..." "Yellow"
try {
    $updates = Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 10
    $lastUpdate = $updates | Select-Object -First 1
    
    # COM object for pending updates with timeout to prevent hang
    $pendingUpdates = "Unknown"
    try {
        $job = Start-Job -ScriptBlock {
            (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher().Search("IsInstalled=0").Updates.Count
        }
        $job | Wait-Job -Timeout 15 | Out-Null
        if ($job.State -eq 'Completed') {
            $pendingUpdates = Receive-Job $job
        } else {
            $pendingUpdates = "Timeout"
        }
        Remove-Job $job -Force -ErrorAction SilentlyContinue
    } catch {
        $pendingUpdates = "N/A"
    }
    
    $daysSinceLastUpdate = if ($lastUpdate.InstalledOn) { ((Get-Date) - $lastUpdate.InstalledOn).Days } else { 999 }
    $status = if ($daysSinceLastUpdate -le 30) { "PASS" } elseif ($daysSinceLastUpdate -le 90) { "WARNING" } else { "FAIL" }
    $actual = "Last update: $($lastUpdate.InstalledOn) ($daysSinceLastUpdate days ago), Installed: $($updates.Count), Pending: $pendingUpdates"
} catch {
    $status = "WARNING"
    $quf = Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1
    $actual = "HotFix: $($quf.HotFixID) - $($quf.InstalledOn)"
}
Add-Result -ID "9" -Category "Patch Management" -ControlName "Latest Windows updates" `
    -Risk "Risk of being unprotected against known vulnerabilities" `
    -Method "Get-HotFix or Windows Update Check" `
    -ExpectedStatus "Latest updates installed, no pending updates" `
    -Result $status -ActualValue $actual -Severity "Critical" -Notes ""

# ============================================================
# 10. Third-party application currency
# ============================================================
Write-Status "[10/60] Third-party application currency..." "Yellow"
try {
    $apps = Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*, HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* | Where-Object { $_.DisplayName } | Select-Object DisplayName, DisplayVersion, Publisher | Sort-Object DisplayName
    $status = "MANUAL"
    $actual = "Installed applications: $($apps.Count) items. Versions must be checked manually."
} catch {
    $status = "MANUAL"
    $actual = "Could not retrieve application list: $($_.Exception.Message)"
}
Add-Result -ID "10" -Category "Patch Management" -ControlName "Third-party application currency" `
    -Risk "Exploit risk via outdated applications" `
    -Method "Extract app list and compare versions" `
    -ExpectedStatus "All applications must be up to date" `
    -Result $status -ActualValue $actual -Severity "High" -Notes "Manual version check required"

# ============================================================
# 11. Antivirus enabled
# ============================================================
Write-Status "[11/60] Antivirus enabled..." "Yellow"
try {
    $av = Get-MpComputerStatus -ErrorAction Stop
    $status = if ($av.AntivirusEnabled) { "PASS" } else { "FAIL" }
    $actual = "AntivirusEnabled: $($av.AntivirusEnabled), AMServiceEnabled: $($av.AMServiceEnabled), AntispywareEnabled: $($av.AntispywareEnabled)"
} catch {
    $status = "FAIL"
    $actual = "Could not check antivirus status: $($_.Exception.Message)"
}
Add-Result -ID "11" -Category "Endpoint Protection" -ControlName "Antivirus enabled" `
    -Risk "Malware cannot be detected" `
    -Method "Get-MpComputerStatus" `
    -ExpectedStatus "Antivirus must be enabled" `
    -Result $status -ActualValue $actual -Severity "Critical" -Notes ""

# ============================================================
# 12. Antivirus signature currency
# ============================================================
Write-Status "[12/60] Antivirus signature currency..." "Yellow"
try {
    $av = Get-MpComputerStatus -ErrorAction Stop
    $sigAge = if ($av.AntivirusSignatureLastUpdated) { ((Get-Date) - $av.AntivirusSignatureLastUpdated).Hours } else { 999 }
    $status = if ($sigAge -le 24) { "PASS" } elseif ($sigAge -le 72) { "WARNING" } else { "FAIL" }
    $actual = "Last signature update: $($av.AntivirusSignatureLastUpdated) ($sigAge hours ago), Version: $($av.AntivirusSignatureVersion)"
} catch {
    $status = "FAIL"
    $actual = "Could not check signature status"
}
Add-Result -ID "12" -Category "Endpoint Protection" -ControlName "Antivirus signature currency" `
    -Risk "Risk of being unprotected against new threats" `
    -Method "Get-MpComputerStatus -> SignatureLastUpdated" `
    -ExpectedStatus "Updated within the last 24 hours" `
    -Result $status -ActualValue $actual -Severity "Critical" -Notes ""

# ============================================================
# 13. EDR agent installed and connected
# ============================================================
Write-Status "[13/60] EDR agent installed and connected..." "Yellow"
try {
    $edrServices = @(
        @{Name="CrowdStrike Falcon"; Service="CSFalconService"},
        @{Name="SentinelOne"; Service="SentinelAgent"},
        @{Name="Carbon Black"; Service="CbDefense"},
        @{Name="Microsoft Defender for Endpoint"; Service="Sense"},
        @{Name="Trend Micro"; Service="ds_agent"},
        @{Name="Bitdefender"; Service="bdredline"},
        @{Name="McAfee"; Service="mfefire"}
    )
    
    $foundEdr = @()
    foreach ($edr in $edrServices) {
        $svc = Get-Service -Name $edr.Service -ErrorAction SilentlyContinue
        if ($svc) {
            $foundEdr += "$($edr.Name) ($($svc.Status))"
        }
    }
    
    $mdatpStatus = "Unknown"
    try {
        $mdatpReg = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status" -ErrorAction SilentlyContinue
        if ($mdatpReg -and $mdatpReg.OnboardingState) {
            $mdatpStatus = "OnboardingState: $($mdatpReg.OnboardingState)"
        }
    } catch {}
    
    if ($foundEdr.Count -gt 0) {
        $status = "PASS"
        $actual = "EDR found: $($foundEdr -join ', '). Defender ATP: $mdatpStatus"
    } else {
        try {
            $mapsReporting = Get-MpPreference -ErrorAction SilentlyContinue | Select-Object -ExpandProperty MAPSReporting -ErrorAction SilentlyContinue
            if ($mapsReporting -eq 2) {
                $status = "PASS"
                $actual = "Microsoft Defender ATP/Defender for Endpoint (MAPS Advanced Membership). $mdatpStatus"
            } else {
                $status = "WARNING"
                $actual = "Defender present but EDR/ATP onboarding not detected. $mdatpStatus"
            }
        } catch {
            $status = "FAIL"
            $actual = "No EDR agent found"
        }
    }
} catch {
    $status = "FAIL"
    $actual = "Could not perform EDR check: $($_.Exception.Message)"
}
Add-Result -ID "13" -Category "Endpoint Protection" -ControlName "EDR agent installed and connected" `
    -Risk "Advanced threats cannot be detected" `
    -Method "Service check (CbDefense, CSFalconService, Sense, etc.)" `
    -ExpectedStatus "At least one EDR agent must be installed and running" `
    -Result $status -ActualValue $actual -Severity "Critical" -Notes ""

# ============================================================
# 14. EDR / Defender tamper protection
# ============================================================
Write-Status "[14/60] EDR / Defender tamper protection..." "Yellow"
try {
    $tamperProtection = Get-MpComputerStatus -ErrorAction SilentlyContinue | Select-Object -ExpandProperty TamperProtectionSource -ErrorAction SilentlyContinue
    $realTimeProtection = Get-MpPreference -ErrorAction SilentlyContinue | Select-Object -ExpandProperty DisableRealtimeMonitoring -ErrorAction SilentlyContinue
    
    if ($tamperProtection -eq "Spp" -or $realTimeProtection -eq $false) {
        $status = "PASS"
        $actual = "TamperProtectionSource: $tamperProtection, DisableRealtimeMonitoring: $realTimeProtection"
    } else {
        $status = "WARNING"
        $actual = "TamperProtectionSource: $tamperProtection, DisableRealtimeMonitoring: $realTimeProtection"
    }
} catch {
    $status = "WARNING"
    $actual = "Could not check tamper protection: $($_.Exception.Message)"
}
Add-Result -ID "14" -Category "Endpoint Protection" -ControlName "EDR / Defender tamper protection" `
    -Risk "Risk of security protection being disabled by user or malware" `
    -Method "Get-MpComputerStatus -> TamperProtection" `
    -ExpectedStatus "Tamper protection must be enabled" `
    -Result $status -ActualValue $actual -Severity "Critical" -Notes ""

# ============================================================
# 15. AV/EDR exclusion check
# ============================================================
Write-Status "[15/60] AV/EDR exclusion check..." "Yellow"
try {
    $exclusions = Get-MpPreference -ErrorAction SilentlyContinue | Select-Object ExclusionPath, ExclusionProcess, ExclusionExtension -ErrorAction SilentlyContinue
    $exclusionCount = 0
    $exclusionDetails = @()
    if ($exclusions.ExclusionPath) { $exclusionCount += $exclusions.ExclusionPath.Count; $exclusionDetails += "Path: $($exclusions.ExclusionPath -join ', ')" }
    if ($exclusions.ExclusionProcess) { $exclusionCount += $exclusions.ExclusionProcess.Count; $exclusionDetails += "Process: $($exclusions.ExclusionProcess -join ', ')" }
    if ($exclusions.ExclusionExtension) { $exclusionCount += $exclusions.ExclusionExtension.Count; $exclusionDetails += "Extension: $($exclusions.ExclusionExtension -join ', ')" }
    
    $status = if ($exclusionCount -eq 0) { "PASS" } else { "WARNING" }
    $actual = "Total exclusions: $exclusionCount. $($exclusionDetails -join '; ')"
    if ($exclusionCount -eq 0) { $actual = "No exclusions defined" }
} catch {
    $status = "WARNING"
    $actual = "Could not check exclusions"
}
Add-Result -ID "15" -Category "Endpoint Protection" -ControlName "AV/EDR exclusion check" `
    -Risk "Unnecessary exclusions can create security gaps" `
    -Method "Get-MpPreference -> ExclusionPath, ExclusionProcess, ExclusionExtension" `
    -ExpectedStatus "Exclusions must be reviewed and unnecessary ones removed" `
    -Result $status -ActualValue $actual -Severity "High" -Notes "Each exclusion must be reviewed"

# ============================================================
# 16. Local admin users
# ============================================================
Write-Status "[16/60] Local admin users..." "Yellow"
try {
    $adminGroup = Get-LocalGroupMember -Group "Administrators" -ErrorAction Stop
    $adminUsers = $adminGroup | Where-Object { $_.PrincipalSource -eq "Local" -and $_.ObjectClass -eq "User" }
    $domainUsers = $adminGroup | Where-Object { $_.PrincipalSource -eq "ActiveDirectory" }
    
    $localAdminCount = $adminUsers.Count
    $status = if ($localAdminCount -le 2) { "PASS" } else { "FAIL" }
    $actual = "Total Administrators members: $($adminGroup.Count). Local admins: $localAdminCount ($($adminUsers.Name -join ', ')). Domain: $($domainUsers.Count) ($($domainUsers.Name -join ', '))"
} catch {
    $status = "FAIL"
    $actual = "Could not check local admins: $($_.Exception.Message)"
}
Add-Result -ID "16" -Category "User Access Control" -ControlName "Local admin users" `
    -Risk "Unnecessary local admin privileges create privilege escalation risk" `
    -Method "Get-LocalGroupMember -Group Administrators" `
    -ExpectedStatus "Local admin count must be minimal; standard users must not be admins" `
    -Result $status -ActualValue $actual -Severity "Critical" -Notes ""

# ============================================================
# 17. Weak local passwords
# ============================================================
Write-Status "[17/60] Weak local passwords..." "Yellow"
$status = "MANUAL"
$actual = "Weak password check requires manual testing or tools. Local user password complexity cannot be fully tested via PowerShell."
Add-Result -ID "17" -Category "User Access Control" -ControlName "Weak local passwords" `
    -Risk "Weak passwords create brute force / dictionary attack risk" `
    -Method "Manual test or L0phtcrack / Mimikatz" `
    -ExpectedStatus "All local accounts must have strong passwords" `
    -Result $status -ActualValue $actual -Severity "Critical" -Notes "Requires manual testing"

# ============================================================
# 18. Built-in Administrator account
# ============================================================
Write-Status "[18/60] Built-in Administrator account..." "Yellow"
try {
    $admin = Get-LocalUser -Name "Administrator" -ErrorAction Stop
    $status = if ($admin.Enabled -eq $false) { "PASS" } else { "FAIL" }
    $actual = "Administrator account: Enabled=$($admin.Enabled), LastLogon=$($admin.LastLogon)"
} catch {
    $status = "PASS"
    $actual = "Built-in Administrator account not found (may have been renamed)"
}
Add-Result -ID "18" -Category "User Access Control" -ControlName "Built-in Administrator account" `
    -Risk "Brute force risk due to well-known SID" `
    -Method "Get-LocalUser -Name Administrator" `
    -ExpectedStatus "Built-in Administrator account must be disabled" `
    -Result $status -ActualValue $actual -Severity "Critical" -Notes ""

# ============================================================
# 19. LAPS / Windows LAPS usage
# ============================================================
Write-Status "[19/60] LAPS / Windows LAPS usage..." "Yellow"
try {
    $lapsReg = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\State" -ErrorAction SilentlyContinue
    $lapsAdmPwd = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Policies\LAPS" -ErrorAction SilentlyContinue
    
    if ($lapsReg -or $lapsAdmPwd) {
        $status = "PASS"
        $actual = "Windows LAPS configuration detected"
    } else {
        $lapsDll = Test-Path "$env:SystemRoot\System32\AdmPwd.dll"
        if ($lapsDll) {
            $status = "WARNING"
            $actual = "Legacy LAPS DLL found but configuration not detected"
        } else {
            $status = "FAIL"
            $actual = "LAPS/Windows LAPS not installed"
        }
    }
} catch {
    $status = "WARNING"
    $actual = "Could not check LAPS: $($_.Exception.Message)"
}
Add-Result -ID "19" -Category "User Access Control" -ControlName "LAPS / Windows LAPS usage" `
    -Risk "Same local admin password used across all machines" `
    -Method "Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\LAPS" `
    -ExpectedStatus "LAPS or Windows LAPS must be configured" `
    -Result $status -ActualValue $actual -Severity "Critical" -Notes ""

# ============================================================
# 20. Guest account
# ============================================================
Write-Status "[20/60] Guest account..." "Yellow"
try {
    $guest = Get-LocalUser -Name "Guest" -ErrorAction Stop
    $status = if ($guest.Enabled -eq $false) { "PASS" } else { "FAIL" }
    $actual = "Guest account: Enabled=$($guest.Enabled)"
} catch {
    $status = "PASS"
    $actual = "Guest account not found (may have been renamed)"
}
Add-Result -ID "20" -Category "User Access Control" -ControlName "Guest account" `
    -Risk "Anonymous access risk" `
    -Method "Get-LocalUser -Name Guest" `
    -ExpectedStatus "Guest account must be disabled" `
    -Result $status -ActualValue $actual -Severity "High" -Notes ""

# ============================================================
# 21. Password policy
# ============================================================
Write-Status "[21/60] Password policy..." "Yellow"
try {
    $secPolicy = net accounts
    $passPolicy = @{}
    $secPolicy | ForEach-Object {
        if ($_ -match "Minimum password length\s+(\d+)") { $passPolicy.MinLength = [int]$matches[1] }
        if ($_ -match "Maximum password age\s+(\d+)") { $passPolicy.MaxAge = [int]$matches[1] }
        if ($_ -match "Minimum password age\s+(\d+)") { $passPolicy.MinAge = [int]$matches[1] }
        if ($_ -match "Password history\s+(\d+)") { $passPolicy.History = [int]$matches[1] }
        if ($_ -match "Lockout threshold\s+(\d+)") { $passPolicy.LockoutThreshold = [int]$matches[1] }
    }
    
    $status = "PASS"
    $warnings = @()
    if ($passPolicy.MinLength -lt 8) { $status = "FAIL"; $warnings += "Min length < 8" }
    if ($passPolicy.MaxAge -eq 0) { $status = "FAIL"; $warnings += "Max age unlimited" }
    if ($passPolicy.History -lt 5) { $status = "WARNING"; $warnings += "History < 5" }
    
    $actual = "MinLength: $($passPolicy.MinLength), MaxAge: $($passPolicy.MaxAge) days, MinAge: $($passPolicy.MinAge), History: $($passPolicy.History)"
    if ($warnings.Count -gt 0) { $actual += " | Warnings: $($warnings -join ', ')" }
} catch {
    $status = "WARNING"
    $actual = "Could not check password policy"
}
Add-Result -ID "21" -Category "User Access Control" -ControlName "Password policy" `
    -Risk "Weak password policy leads to easily guessable passwords" `
    -Method "net accounts or Get-LocalUser" `
    -ExpectedStatus "Minimum 8 characters, complexity, max age 90 days, history 5+" `
    -Result $status -ActualValue $actual -Severity "High" -Notes ""

# ============================================================
# 22. Account lockout policy
# ============================================================
Write-Status "[22/60] Account lockout policy..." "Yellow"
try {
    $secPolicy = net accounts
    $lockoutThreshold = 0
    $secPolicy | ForEach-Object {
        if ($_ -match "Lockout threshold\s+(\d+)") { $lockoutThreshold = [int]$matches[1] }
    }
    
    if ($lockoutThreshold -eq 0) {
        $status = "FAIL"
        $actual = "Lockout threshold: Never (0) - account lockout disabled"
    } elseif ($lockoutThreshold -le 5) {
        $status = "PASS"
        $actual = "Lockout threshold: $lockoutThreshold invalid attempts"
    } else {
        $status = "WARNING"
        $actual = "Lockout threshold: $lockoutThreshold (high)"
    }
} catch {
    $status = "WARNING"
    $actual = "Could not check account lockout policy"
}
Add-Result -ID "22" -Category "User Access Control" -ControlName "Account lockout policy" `
    -Risk "Lack of protection against brute force attacks" `
    -Method "net accounts -> Lockout threshold" `
    -ExpectedStatus "Account must lock after 5 or fewer failed attempts" `
    -Result $status -ActualValue $actual -Severity "High" -Notes ""

# ============================================================
# 23. UAC level
# ============================================================
Write-Status "[23/60] UAC level..." "Yellow"
try {
    $uac = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -ErrorAction Stop
    $enableLUA = $uac.EnableLUA
    $consentPromptBehaviorAdmin = $uac.ConsentPromptBehaviorAdmin
    $consentPromptBehaviorUser = $uac.ConsentPromptBehaviorUser
    
    if ($enableLUA -eq 1 -and $consentPromptBehaviorAdmin -in @(2, 5)) {
        $status = "PASS"
    } elseif ($enableLUA -eq 0) {
        $status = "FAIL"
    } else {
        $status = "WARNING"
    }
    
    $actual = "EnableLUA: $enableLUA, ConsentPromptBehaviorAdmin: $consentPromptBehaviorAdmin, ConsentPromptBehaviorUser: $consentPromptBehaviorUser"
} catch {
    $status = "WARNING"
    $actual = "Could not check UAC"
}
Add-Result -ID "23" -Category "User Access Control" -ControlName "UAC level" `
    -Risk "Unauthorized privilege elevation risk" `
    -Method "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System -> EnableLUA" `
    -ExpectedStatus "UAC must be at highest level (Always notify)" `
    -Result $status -ActualValue $actual -Severity "High" -Notes ""

# ============================================================
# 24. Privilege escalation checks
# ============================================================
Write-Status "[24/60] Privilege escalation checks..." "Yellow"
try {
    $checks = @()
    
    # Unquoted service paths
    $unquotedPaths = Get-WmiObject Win32_Service | Where-Object { $_.PathName -and $_.PathName -match '^[^"].*\.exe ' -and $_.PathName -notmatch '^".*"' } | Select-Object Name, PathName
    if ($unquotedPaths.Count -gt 0) {
        $checks += "Unquoted service paths: $($unquotedPaths.Count) found"
    }
    
    # AlwaysInstallElevated
    $alwaysInstallElevated = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer" -Name "AlwaysInstallElevated" -ErrorAction SilentlyContinue
    if ($alwaysInstallElevated -and $alwaysInstallElevated.AlwaysInstallElevated -eq 1) {
        $checks += "AlwaysInstallElevated: ENABLED (risky)"
    }
    
    $checks += "Detailed service permission check - manual review recommended"
    
    if ($unquotedPaths.Count -gt 0 -or ($alwaysInstallElevated -and $alwaysInstallElevated.AlwaysInstallElevated -eq 1)) {
        $status = "FAIL"
    } else {
        $status = "WARNING"
    }
    $actual = $checks -join " | "
} catch {
    $status = "WARNING"
    $actual = "Could not check privilege escalation vectors"
}
Add-Result -ID "24" -Category "User Access Control" -ControlName "Privilege escalation checks" `
    -Risk "Risk of low-privileged user gaining admin rights" `
    -Method "Win32_Service, AlwaysInstallElevated, Service Permissions" `
    -ExpectedStatus "Privilege escalation vectors must be blocked" `
    -Result $status -ActualValue $actual -Severity "Critical" -Notes "Use dedicated tools for detailed testing"

# ============================================================
# 25. CMD access
# ============================================================
Write-Status "[25/60] CMD access..." "Yellow"
try {
    $disableCMD = Get-ItemProperty "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "DisableCMD" -ErrorAction SilentlyContinue
    $disableCMD_HKLM = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "DisableCMD" -ErrorAction SilentlyContinue
    
    $cmdDisabled = $false
    if ($disableCMD -and $disableCMD.DisableCMD -eq 1) { $cmdDisabled = $true }
    if ($disableCMD_HKLM -and $disableCMD_HKLM.DisableCMD -eq 1) { $cmdDisabled = $true }
    
    $status = if (-not $cmdDisabled) { "PASS" } else { "INFO" }
    $actual = if ($cmdDisabled) { "CMD restricted" } else { "CMD access open" }
} catch {
    $status = "WARNING"
    $actual = "Could not check CMD access"
}
Add-Result -ID "25" -Category "Execution Control" -ControlName "CMD access" `
    -Risk "Malicious activity via command line" `
    -Method "Registry -> DisableCMD" `
    -ExpectedStatus "CMD should be restricted for non-IT users, open for IT staff" `
    -Result $status -ActualValue $actual -Severity "Medium" -Notes ""

# ============================================================
# 26. PowerShell access
# ============================================================
Write-Status "[26/60] PowerShell access..." "Yellow"
try {
    $psVersion = $PSVersionTable.PSVersion.ToString()
    $executionPolicy = Get-ExecutionPolicy -Scope LocalMachine -ErrorAction SilentlyContinue
    
    $status = "PASS"
    $actual = "PS Version: $psVersion, ExecutionPolicy: $executionPolicy"
} catch {
    $status = "WARNING"
    $actual = "Could not check PowerShell access"
}
Add-Result -ID "26" -Category "Execution Control" -ControlName "PowerShell access" `
    -Risk "PowerShell-based attacks" `
    -Method "Get-ExecutionPolicy" `
    -ExpectedStatus "Execution policy at least Restricted, ConstrainedLanguage if needed" `
    -Result $status -ActualValue $actual -Severity "Medium" -Notes ""

# ============================================================
# 27. PowerShell logging
# ============================================================
Write-Status "[27/60] PowerShell logging..." "Yellow"
try {
    $moduleLogging = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" -ErrorAction SilentlyContinue
    $scriptBlockLogging = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -ErrorAction SilentlyContinue
    $transcription = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription" -ErrorAction SilentlyContinue
    
    $loggingEnabled = $false
    $loggingDetails = @()
    
    if ($moduleLogging -and $moduleLogging.EnableModuleLogging -eq 1) {
        $loggingEnabled = $true
        $loggingDetails += "ModuleLogging: ON"
    } else { $loggingDetails += "ModuleLogging: OFF" }
    
    if ($scriptBlockLogging -and $scriptBlockLogging.EnableScriptBlockLogging -eq 1) {
        $loggingEnabled = $true
        $loggingDetails += "ScriptBlockLogging: ON"
    } else { $loggingDetails += "ScriptBlockLogging: OFF" }
    
    if ($transcription -and $transcription.EnableTranscripting -eq 1) {
        $loggingEnabled = $true
        $loggingDetails += "Transcription: ON"
    } else { $loggingDetails += "Transcription: OFF" }
    
    $status = if ($loggingEnabled) { "PASS" } else { "FAIL" }
    $actual = $loggingDetails -join ", "
} catch {
    $status = "WARNING"
    $actual = "Could not check PowerShell logging"
}
Add-Result -ID "27" -Category "Execution Control" -ControlName "PowerShell logging" `
    -Risk "PowerShell attacks cannot be detected" `
    -Method "Registry -> PowerShell ScriptBlockLogging, ModuleLogging" `
    -ExpectedStatus "ScriptBlock, Module, and Transcription logging must be enabled" `
    -Result $status -ActualValue $actual -Severity "High" -Notes ""

# ============================================================
# 28. AppLocker / WDAC
# ============================================================
Write-Status "[28/60] AppLocker / WDAC..." "Yellow"
try {
    $appIDSvc = Get-Service -Name "AppIDSvc" -ErrorAction SilentlyContinue
    $appLockerRules = $null
    
    if ($appIDSvc) {
        try {
            $appLockerRules = Get-AppLockerPolicy -Effective -ErrorAction SilentlyContinue
        } catch {}
    }
    
    $deviceGuard = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard" -ErrorAction SilentlyContinue
    $ciEnabled = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" -ErrorAction SilentlyContinue
    
    if ($appLockerRules -and $appLockerRules.RuleCollections.Count -gt 0) {
        $status = "PASS"
        $actual = "AppLocker active, RuleCollection count: $($appLockerRules.RuleCollections.Count)"
    } elseif ($deviceGuard -and $deviceGuard.EnableVirtualizationBasedSecurity -eq 1 -and $ciEnabled -and $ciEnabled.Enabled -eq 1) {
        $status = "PASS"
        $actual = "WDAC/Device Guard active (HVCI)"
    } elseif ($appIDSvc -and $appIDSvc.Status -eq 'Running') {
        $status = "WARNING"
        $actual = "AppIDSvc running but policy not detected"
    } else {
        $status = "FAIL"
        $actual = "AppLocker or WDAC not configured"
    }
} catch {
    $status = "WARNING"
    $actual = "Could not check AppLocker/WDAC"
}
Add-Result -ID "28" -Category "Execution Control" -ControlName "AppLocker / WDAC" `
    -Risk "Malware or unauthorized software execution" `
    -Method "Get-AppLockerPolicy or Device Guard registry" `
    -ExpectedStatus "AppLocker or WDAC must be configured" `
    -Result $status -ActualValue $actual -Severity "High" -Notes ""

# ============================================================
# 29. Office macro policy
# ============================================================
Write-Status "[29/60] Office macro policy..." "Yellow"
try {
    $macroSettings = @()
    $officePaths = @(
        "HKLM:\SOFTWARE\Policies\Microsoft\Office\16.0\Word\Security",
        "HKLM:\SOFTWARE\Policies\Microsoft\Office\16.0\Excel\Security",
        "HKLM:\SOFTWARE\Policies\Microsoft\Office\16.0\PowerPoint\Security"
    )
    
    $vbaWarnings = 0
    foreach ($path in $officePaths) {
        $setting = Get-ItemProperty $path -Name "VBAWarnings" -ErrorAction SilentlyContinue
        if ($setting) {
            $vbaWarnings = $setting.VBAWarnings
            $macroSettings += "$([System.IO.Path]::GetFileName((Get-Item $path).Parent.Parent.Name)): VBAWarnings=$vbaWarnings"
        }
    }
    
    if ($macroSettings.Count -gt 0) {
        if ($vbaWarnings -eq 4) {
            $status = "PASS"
            $actual = "Office macros disabled: $($macroSettings -join ', ')"
        } else {
            $status = "FAIL"
            $actual = "Office macro settings insufficient: $($macroSettings -join ', ')"
        }
    } else {
        $status = "WARNING"
        $actual = "Office macro policy not found (Office may not be installed or not configured via GPO)"
    }
} catch {
    $status = "WARNING"
    $actual = "Could not check Office macro policy"
}
Add-Result -ID "29" -Category "Execution Control" -ControlName "Office macro policy" `
    -Risk "Malicious macro execution" `
    -Method "Registry -> Office VBAWarnings" `
    -ExpectedStatus "All macros must be disabled or only signed macros allowed" `
    -Result $status -ActualValue $actual -Severity "High" -Notes ""

# ============================================================
# 30. Windows Firewall profiles
# ============================================================
Write-Status "[30/60] Windows Firewall profiles..." "Yellow"
try {
    $fwProfiles = Get-NetFirewallProfile -ErrorAction Stop
    $allEnabled = $true
    $profileDetails = @()
    foreach ($profile in $fwProfiles) {
        $profileDetails += "$($profile.Name): Enabled=$($profile.Enabled), Inbound=$($profile.DefaultInboundAction), Outbound=$($profile.DefaultOutboundAction)"
        if (-not $profile.Enabled) { $allEnabled = $false }
    }
    
    $status = if ($allEnabled) { "PASS" } else { "FAIL" }
    $actual = $profileDetails -join " | "
} catch {
    $status = "FAIL"
    $actual = "Could not check firewall profiles: $($_.Exception.Message)"
}
Add-Result -ID "30" -Category "Network Security" -ControlName "Windows Firewall profiles" `
    -Risk "Unauthorized network access" `
    -Method "Get-NetFirewallProfile" `
    -ExpectedStatus "Firewall must be enabled on all profiles" `
    -Result $status -ActualValue $actual -Severity "Critical" -Notes ""

# ============================================================
# 31. RDP status
# ============================================================
Write-Status "[31/60] RDP status..." "Yellow"
try {
    $rdpReg = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" -Name "fDenyTSConnections" -ErrorAction Stop
    $rdpEnabled = $rdpReg.fDenyTSConnections -eq 0
    
    $nlaEnabled = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -Name "UserAuthentication" -ErrorAction SilentlyContinue).UserAuthentication
    
    if (-not $rdpEnabled) {
        $status = "PASS"
        $actual = "RDP disabled (fDenyTSConnections=1)"
    } elseif ($rdpEnabled -and $nlaEnabled -eq 1) {
        $status = "WARNING"
        $actual = "RDP enabled, NLA active"
    } else {
        $status = "FAIL"
        $actual = "RDP enabled, NLA disabled or could not be checked"
    }
} catch {
    $status = "WARNING"
    $actual = "Could not check RDP status"
}
Add-Result -ID "31" -Category "Network Security" -ControlName "RDP status" `
    -Risk "Unauthorized remote desktop access" `
    -Method "Get-ItemProperty Terminal Server -> fDenyTSConnections" `
    -ExpectedStatus "RDP must be disabled if not needed, NLA mandatory if enabled" `
    -Result $status -ActualValue $actual -Severity "High" -Notes ""

# ============================================================
# 32. WinRM status
# ============================================================
Write-Status "[32/60] WinRM status..." "Yellow"
try {
    $winrmService = Get-Service -Name "WinRM" -ErrorAction Stop
    $status = if ($winrmService.Status -eq "Stopped" -and $winrmService.StartType -eq "Disabled") { "PASS" } else { "WARNING" }
    $actual = "WinRM: Status=$($winrmService.Status), StartType=$($winrmService.StartType)"
} catch {
    $status = "PASS"
    $actual = "WinRM service not found (not installed)"
}
Add-Result -ID "32" -Category "Network Security" -ControlName "WinRM status" `
    -Risk "Remote management exploitation" `
    -Method "Get-Service WinRM" `
    -ExpectedStatus "WinRM must be disabled if not needed" `
    -Result $status -ActualValue $actual -Severity "Medium" -Notes ""

# ============================================================
# 33. SMBv1 check
# ============================================================
Write-Status "[33/60] SMBv1 check..." "Yellow"
try {
    $smb1 = Get-WindowsOptionalFeature -Online -FeatureName "SMB1Protocol" -ErrorAction Stop
    $status = if ($smb1.State -eq "Disabled") { "PASS" } else { "FAIL" }
    $actual = "SMBv1 State: $($smb1.State)"
} catch {
    $smb1Feature = Get-SmbServerConfiguration -ErrorAction SilentlyContinue | Select-Object -ExpandProperty EnableSMB1Protocol
    if ($null -ne $smb1Feature) {
        $status = if (-not $smb1Feature) { "PASS" } else { "FAIL" }
        $actual = "EnableSMB1Protocol: $smb1Feature"
    } else {
        $status = "WARNING"
        $actual = "Could not check SMBv1"
    }
}
Add-Result -ID "33" -Category "Network Security" -ControlName "SMBv1 check" `
    -Risk "WannaCry-like attacks, EternalBlue" `
    -Method "Get-WindowsOptionalFeature -FeatureName SMB1Protocol" `
    -ExpectedStatus "SMBv1 must be disabled" `
    -Result $status -ActualValue $actual -Severity "Critical" -Notes ""

# ============================================================
# 34. Local shares
# ============================================================
Write-Status "[34/60] Local shares..." "Yellow"
try {
    $shares = Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin @('ADMIN$', 'C$', 'IPC$', 'default') }
    
    $nonDefaultShares = $shares.Count
    $status = if ($nonDefaultShares -eq 0) { "PASS" } else { "WARNING" }
    $actual = "Non-default share count: $nonDefaultShares. Shares: $($shares.Name -join ', ')"
} catch {
    $status = "WARNING"
    $actual = "Could not check local shares"
}
Add-Result -ID "34" -Category "Network Security" -ControlName "Local shares" `
    -Risk "Unnecessary shares can lead to data leakage" `
    -Method "Get-SmbShare" `
    -ExpectedStatus "Unnecessary shares must be removed, admin shares controlled" `
    -Result $status -ActualValue $actual -Severity "High" -Notes ""

# ============================================================
# 35. Anonymous/null session access
# ============================================================
Write-Status "[35/60] Anonymous/null session access..." "Yellow"
try {
    $restrictAnonymous = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RestrictAnonymous" -ErrorAction SilentlyContinue
    $restrictAnonymousSAM = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RestrictAnonymousSAM" -ErrorAction SilentlyContinue
    $limitBlankPasswordUse = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "LimitBlankPasswordUse" -ErrorAction SilentlyContinue
    
    $anonymousRestricted = ($restrictAnonymous.RestrictAnonymous -eq 1)
    $blankPwdRestricted = ($limitBlankPasswordUse.LimitBlankPasswordUse -eq 1)
    
    if ($anonymousRestricted -and $blankPwdRestricted) {
        $status = "PASS"
        $actual = "RestrictAnonymous=1, LimitBlankPasswordUse=1"
    } else {
        $status = "FAIL"
        $actual = "RestrictAnonymous=$($restrictAnonymous.RestrictAnonymous), RestrictAnonymousSAM=$($restrictAnonymousSAM.RestrictAnonymousSAM), LimitBlankPasswordUse=$($limitBlankPasswordUse.LimitBlankPasswordUse)"
    }
} catch {
    $status = "WARNING"
    $actual = "Could not check anonymous session settings"
}
Add-Result -ID "35" -Category "Network Security" -ControlName "Anonymous/null session access" `
    -Risk "Information gathering and lateral movement" `
    -Method "Registry -> RestrictAnonymous" `
    -ExpectedStatus "Anonymous access must be restricted" `
    -Result $status -ActualValue $actual -Severity "High" -Notes ""

# ============================================================
# 36. Credential Guard
# ============================================================
Write-Status "[36/60] Credential Guard..." "Yellow"
try {
    $deviceGuard = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard" -ErrorAction SilentlyContinue
    $lsaCfg = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -ErrorAction SilentlyContinue
    
    $credentialGuardEnabled = $false
    if ($deviceGuard -and $deviceGuard.EnableVirtualizationBasedSecurity -eq 1) {
        if ($deviceGuard.RequirePlatformSecurityFeatures -eq 1) {
            $credentialGuardEnabled = $true
        }
    }
    
    $lsaCfgFlags = $lsaCfg.LsaCfgFlags
    if ($lsaCfgFlags -eq 1 -or $lsaCfgFlags -eq 2) {
        $credentialGuardEnabled = $true
    }
    
    $status = if ($credentialGuardEnabled) { "PASS" } else { "FAIL" }
    $actual = "VBS Enabled: $($deviceGuard.EnableVirtualizationBasedSecurity), LsaCfgFlags: $lsaCfgFlags"
} catch {
    $status = "WARNING"
    $actual = "Could not check Credential Guard"
}
Add-Result -ID "36" -Category "Credential Protection" -ControlName "Credential Guard" `
    -Risk "Credential dumping attacks (Mimikatz)" `
    -Method "Registry -> DeviceGuard and Lsa -> LsaCfgFlags" `
    -ExpectedStatus "Credential Guard must be enabled" `
    -Result $status -ActualValue $actual -Severity "Critical" -Notes ""

# ============================================================
# 37. LSASS protection
# ============================================================
Write-Status "[37/60] LSASS protection..." "Yellow"
try {
    $lsa = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -ErrorAction Stop
    $runAsPPL = $lsa.RunAsPPL
    
    $status = if ($runAsPPL -eq 1) { "PASS" } else { "FAIL" }
    $actual = "RunAsPPL: $runAsPPL (1=LSASS protected process)"
} catch {
    $status = "FAIL"
    $actual = "Could not check LSASS protection"
}
Add-Result -ID "37" -Category "Credential Protection" -ControlName "LSASS protection" `
    -Risk "LSASS dump and credential theft" `
    -Method "Registry -> Lsa -> RunAsPPL" `
    -ExpectedStatus "LSASS must run as protected process (RunAsPPL=1)" `
    -Result $status -ActualValue $actual -Severity "Critical" -Notes ""

# ============================================================
# 38. Cached domain logon count
# ============================================================
Write-Status "[38/60] Cached domain logon count..." "Yellow"
try {
    $cachedLogons = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -Name "CachedLogonsCount" -ErrorAction SilentlyContinue
    
    if ($cachedLogons) {
        $cachedCount = $cachedLogons.CachedLogonsCount
        if ($cachedCount -eq 0 -or $cachedCount -eq 1) {
            $status = "PASS"
        } elseif ($cachedCount -le 2) {
            $status = "WARNING"
        } else {
            $status = "FAIL"
        }
        $actual = "CachedLogonsCount: $cachedCount"
    } else {
        $status = "FAIL"
        $actual = "CachedLogonsCount at default (10) or not found"
    }
} catch {
    $status = "WARNING"
    $actual = "Could not check cached domain logon count"
}
Add-Result -ID "38" -Category "Credential Protection" -ControlName "Cached domain logon count" `
    -Risk "Offline attack with stolen cached credentials" `
    -Method "Registry -> CachedLogonsCount" `
    -ExpectedStatus "0-2 (1 for mobile devices)" `
    -Result $status -ActualValue $actual -Severity "High" -Notes ""

# ============================================================
# 39. Stored credentials
# ============================================================
Write-Status "[39/60] Stored credentials..." "Yellow"
try {
    $storedCreds = cmdkey /list
    $credCount = ($storedCreds | Select-String "Target:" | Measure-Object).Count
    
    $status = if ($credCount -eq 0) { "PASS" } else { "WARNING" }
    $actual = "Stored credential count: $credCount"
    if ($credCount -gt 0) {
        $targets = ($storedCreds | Select-String "Target:" | ForEach-Object { $_.Line.Trim() }) -join " | "
        $actual += ". Targets: $targets"
    }
} catch {
    $status = "WARNING"
    $actual = "Could not check stored credentials"
}
Add-Result -ID "39" -Category "Credential Protection" -ControlName "Stored credentials" `
    -Risk "Theft of stored credentials" `
    -Method "cmdkey /list" `
    -ExpectedStatus "No unnecessary stored credentials" `
    -Result $status -ActualValue $actual -Severity "High" -Notes ""

# ============================================================
# 40. Browser password save policy
# ============================================================
Write-Status "[40/60] Browser password save policy..." "Yellow"
try {
    $browserPolicies = @()
    
    # Chrome
    $chromePolicy = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Google\Chrome" -Name "PasswordManagerEnabled" -ErrorAction SilentlyContinue
    if ($chromePolicy) {
        $browserPolicies += "Chrome PasswordManager: $($chromePolicy.PasswordManagerEnabled)"
    } else {
        $browserPolicies += "Chrome: Policy not found"
    }
    
    # Edge
    $edgePolicy = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "PasswordManagerEnabled" -ErrorAction SilentlyContinue
    if ($edgePolicy) {
        $browserPolicies += "Edge PasswordManager: $($edgePolicy.PasswordManagerEnabled)"
    } else {
        $browserPolicies += "Edge: Policy not found"
    }
    
    $status = "WARNING"
    $actual = $browserPolicies -join " | "
} catch {
    $status = "WARNING"
    $actual = "Could not check browser password policy"
}
Add-Result -ID "40" -Category "Data Protection" -ControlName "Browser password save policy" `
    -Risk "Theft of browser-saved passwords" `
    -Method "Registry -> Chrome/Edge Policy" `
    -ExpectedStatus "Browser password saving must be disabled or managed" `
    -Result $status -ActualValue $actual -Severity "Medium" -Notes ""

# ============================================================
# 41. Proxy / web filtering bypass
# ============================================================
Write-Status "[41/60] Proxy / web filtering bypass..." "Yellow"
try {
    $proxySettings = Get-ItemProperty "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue
    $proxyEnable = $proxySettings.ProxyEnable
    $proxyServer = $proxySettings.ProxyServer
    
    $status = "MANUAL"
    if ($proxyEnable -eq 1) {
        $actual = "Proxy active: $proxyServer. Bypass test must be done manually."
    } else {
        $actual = "Proxy not configured. Manual check required."
    }
} catch {
    $status = "MANUAL"
    $actual = "Proxy check must be done manually"
}
Add-Result -ID "41" -Category "Network Security" -ControlName "Proxy / web filtering bypass" `
    -Risk "Access to malicious sites, data leakage" `
    -Method "Manual test or proxy settings check" `
    -ExpectedStatus "Web filtering must not be bypassable" `
    -Result $status -ActualValue $actual -Severity "High" -Notes "Requires manual testing"

# ============================================================
# 42. DNS settings and DoH policy
# ============================================================
Write-Status "[42/60] DNS settings and DoH policy..." "Yellow"
try {
    $dnsServers = Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.ServerAddresses -and $_.ServerAddresses.Count -gt 0 }
    $dnsDetails = @()
    foreach ($dns in $dnsServers) {
        $dnsDetails += "$($dns.InterfaceAlias): $($dns.ServerAddresses -join ', ')"
    }
    
    $status = "MANUAL"
    $actual = "DNS servers: $($dnsDetails -join ' | '). DoH configuration must be checked manually."
} catch {
    $status = "MANUAL"
    $actual = "Could not check DNS settings"
}
Add-Result -ID "42" -Category "Network Security" -ControlName "DNS settings and DoH policy" `
    -Risk "DNS hijacking, tunneling" `
    -Method "Get-DnsClientServerAddress, manual DoH check" `
    -ExpectedStatus "Corporate DNS servers must be used, DoH configured" `
    -Result $status -ActualValue $actual -Severity "High" -Notes "Requires manual check"

# ============================================================
# 43. DLP application check
# ============================================================
Write-Status "[43/60] DLP application check..." "Yellow"
$status = "MANUAL"
$actual = "DLP application presence must be checked manually. Common DLP services: Forcepoint, Symantec DLP, Digital Guardian, Purview"
Add-Result -ID "43" -Category "DLP Controls" -ControlName "DLP application check" `
    -Risk "Data leakage cannot be detected" `
    -Method "Service check, manual review" `
    -ExpectedStatus "DLP agent must be installed and active" `
    -Result $status -ActualValue $actual -Severity "Critical" -Notes "Requires manual check"

# ============================================================
# 44. USB storage DLP test
# ============================================================
Write-Status "[44/60] USB storage DLP test..." "Yellow"
try {
    $usbStorReg = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR" -Name "Start" -ErrorAction SilentlyContinue
    $removableDisks = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices" -ErrorAction SilentlyContinue
    
    if ($usbStorReg -and $usbStorReg.Start -eq 4) {
        $status = "PASS"
        $actual = "USB storage service disabled (Start=4)"
    } elseif ($removableDisks) {
        $status = "PASS"
        $actual = "Removable storage policy configured"
    } else {
        $status = "WARNING"
        $actual = "USB storage restriction not detected. Physical USB DLP test should be performed."
    }
} catch {
    $status = "WARNING"
    $actual = "Could not check USB DLP status"
}
Add-Result -ID "44" -Category "DLP Controls" -ControlName "USB storage DLP test" `
    -Risk "Data exfiltration via USB" `
    -Method "Registry -> USBSTOR Start or RemovableStorageDevices policy" `
    -ExpectedStatus "USB storage must be blocked or controlled" `
    -Result $status -ActualValue $actual -Severity "High" -Notes "Physical test recommended"

# ============================================================
# 45. Cloud upload DLP test
# ============================================================
Write-Status "[45/60] Cloud upload DLP test..." "Yellow"
$status = "MANUAL"
$actual = "Cloud upload DLP test must be done manually (test OneDrive, Google Drive, Dropbox, etc.)"
Add-Result -ID "45" -Category "DLP Controls" -ControlName "Cloud upload DLP test" `
    -Risk "Data exfiltration to cloud storage" `
    -Method "Manual test - attempt upload to cloud storage via browser" `
    -ExpectedStatus "Cloud uploads must be blocked or logged" `
    -Result $status -ActualValue $actual -Severity "High" -Notes "Requires manual testing"

# ============================================================
# 46. Email DLP test
# ============================================================
Write-Status "[46/60] Email DLP test..." "Yellow"
$status = "MANUAL"
$actual = "Email DLP test must be done manually (test sending email with sensitive data)"
Add-Result -ID "46" -Category "DLP Controls" -ControlName "Email DLP test" `
    -Risk "Data exfiltration via email" `
    -Method "Manual test - attempt to send sensitive data to external address" `
    -ExpectedStatus "Emails containing sensitive data must be blocked" `
    -Result $status -ActualValue $actual -Severity "High" -Notes "Requires manual testing"

# ============================================================
# 47. Clipboard / copy-paste DLP
# ============================================================
Write-Status "[47/60] Clipboard / copy-paste DLP..." "Yellow"
try {
    $clipboardPolicy = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemoteApp" -ErrorAction SilentlyContinue
    $status = "MANUAL"
    $actual = "Clipboard DLP must be checked manually. RemoteApp clipboard policy: $(if($clipboardPolicy){'Configured'}else{'Not configured'})"
} catch {
    $status = "MANUAL"
    $actual = "Clipboard DLP test must be done manually"
}
Add-Result -ID "47" -Category "DLP Controls" -ControlName "Clipboard / copy-paste DLP" `
    -Risk "Data exfiltration via copy-paste" `
    -Method "Manual test or DLP agent check" `
    -ExpectedStatus "Copy-paste between sensitive applications must be blocked" `
    -Result $status -ActualValue $actual -Severity "Medium" -Notes "Requires manual testing"

# ============================================================
# 48. Printer / screenshot DLP
# ============================================================
Write-Status "[48/60] Printer / screenshot DLP..." "Yellow"
$status = "MANUAL"
$actual = "Printer and screenshot DLP test must be done manually"
Add-Result -ID "48" -Category "DLP Controls" -ControlName "Printer / screenshot DLP" `
    -Risk "Data exfiltration via printing or screenshots" `
    -Method "Manual test" `
    -ExpectedStatus "Restriction depends on DLP solution" `
    -Result $status -ActualValue $actual -Severity "Medium" -Notes "Requires manual testing"

# ============================================================
# 49. Screen lock policy
# ============================================================
Write-Status "[49/60] Screen lock policy..." "Yellow"
try {
    $screenSaverActive = Get-ItemProperty "HKCU:\Control Panel\Desktop" -Name "ScreenSaveActive" -ErrorAction SilentlyContinue
    $screenSaverSecure = Get-ItemProperty "HKCU:\Control Panel\Desktop" -Name "ScreenSaverIsSecure" -ErrorAction SilentlyContinue
    $screenSaverTimeout = Get-ItemProperty "HKCU:\Control Panel\Desktop" -Name "ScreenSaveTimeOut" -ErrorAction SilentlyContinue
    
    $active = $screenSaverActive.ScreenSaveActive
    $secure = $screenSaverSecure.ScreenSaverIsSecure
    $timeout = $screenSaverTimeout.ScreenSaveTimeOut
    
    if ($active -eq "1" -and $secure -eq "1" -and [int]$timeout -le 900) {
        $status = "PASS"
        $actual = "ScreenSaver: Active, Secure, Timeout: ${timeout}s ($([math]::Round($timeout/60))min)"
    } elseif ($active -eq "0") {
        $status = "FAIL"
        $actual = "ScreenSaver disabled"
    } elseif ($secure -ne "1") {
        $status = "FAIL"
        $actual = "ScreenSaver not secure (does not prompt for password)"
    } else {
        $status = "WARNING"
        $actual = "ScreenSaver: Active=$active, Secure=$secure, Timeout=${timeout}s"
    }
} catch {
    $status = "WARNING"
    $actual = "Could not check screen lock policy"
}
Add-Result -ID "49" -Category "User Access Control" -ControlName "Screen lock policy" `
    -Risk "Unauthorized access to unattended machine" `
    -Method "HKCU:\Control Panel\Desktop -> ScreenSaver settings" `
    -ExpectedStatus "Screen lock must activate after 15 minutes or less of inactivity" `
    -Result $status -ActualValue $actual -Severity "High" -Notes ""

# ============================================================
# 50. Auto-login check
# ============================================================
Write-Status "[50/60] Auto-login check..." "Yellow"
try {
    $autoAdminLogon = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -Name "AutoAdminLogon" -ErrorAction SilentlyContinue
    $defaultUserName = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -Name "DefaultUserName" -ErrorAction SilentlyContinue
    
    if ($autoAdminLogon.AutoAdminLogon -eq "1") {
        $status = "FAIL"
        $actual = "Auto-logon ENABLED! User: $($defaultUserName.DefaultUserName)"
    } else {
        $status = "PASS"
        $actual = "Auto-logon disabled"
    }
} catch {
    $status = "PASS"
    $actual = "Auto-logon not detected"
}
Add-Result -ID "50" -Category "User Access Control" -ControlName "Auto-login check" `
    -Risk "Direct desktop access with physical access" `
    -Method "Registry -> AutoAdminLogon" `
    -ExpectedStatus "Auto-logon must be disabled" `
    -Result $status -ActualValue $actual -Severity "Critical" -Notes ""

# ============================================================
# 51. Autorun / AutoPlay
# ============================================================
Write-Status "[51/60] Autorun / AutoPlay..." "Yellow"
try {
    $autorun = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" -Name "NoDriveTypeAutoRun" -ErrorAction SilentlyContinue
    
    if ($autorun -and $autorun.NoDriveTypeAutoRun -eq 0xFF) {
        $status = "PASS"
        $actual = "AutoRun disabled for all drives (NoDriveTypeAutoRun=0xFF)"
    } elseif ($autorun) {
        $status = "WARNING"
        $actual = "NoDriveTypeAutoRun: $($autorun.NoDriveTypeAutoRun)"
    } else {
        $status = "WARNING"
        $actual = "AutoRun policy not found (default settings)"
    }
} catch {
    $status = "WARNING"
    $actual = "Could not check Autorun"
}
Add-Result -ID "51" -Category "Execution Control" -ControlName "Autorun / AutoPlay" `
    -Risk "USB/CD-based malware infection" `
    -Method "Registry -> NoDriveTypeAutoRun" `
    -ExpectedStatus "AutoRun must be disabled on all drives (0xFF)" `
    -Result $status -ActualValue $actual -Severity "High" -Notes ""

# ============================================================
# 52. Bluetooth status
# ============================================================
Write-Status "[52/60] Bluetooth status..." "Yellow"
try {
    $btService = Get-Service -Name "bthserv" -ErrorAction SilentlyContinue
    $btDevices = Get-PnpDevice -Class Bluetooth -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "OK" }
    
    if (-not $btService) {
        $status = "PASS"
        $actual = "Bluetooth service not found"
    } elseif ($btService.Status -eq "Stopped" -and $btService.StartType -eq "Disabled") {
        $status = "PASS"
        $actual = "Bluetooth service disabled"
    } elseif ($btDevices.Count -eq 0) {
        $status = "WARNING"
        $actual = "Bluetooth service running but no active devices"
    } else {
        $status = "WARNING"
        $actual = "Bluetooth service active, $($btDevices.Count) device(s) connected"
    }
} catch {
    $status = "WARNING"
    $actual = "Could not check Bluetooth status"
}
Add-Result -ID "52" -Category "Network Security" -ControlName "Bluetooth status" `
    -Risk "Unauthorized access and data leakage via Bluetooth" `
    -Method "Get-PnpDevice -Class Bluetooth" `
    -ExpectedStatus "Bluetooth must be disabled if not needed" `
    -Result $status -ActualValue $actual -Severity "Medium" -Notes ""

# ============================================================
# 53. Advanced audit policy
# ============================================================
Write-Status "[53/60] Advanced audit policy..." "Yellow"
try {
    $auditPol = auditpol /get /category:*
    
    $hasSuccess = ($auditPol | Select-String "Success").Count
    if ($hasSuccess -gt 5) {
        $status = "PASS"
        $actual = "Advanced audit policy configured ($hasSuccess Success settings)"
    } else {
        $status = "WARNING"
        $actual = "Audit policy checked. Details require manual review."
    }
} catch {
    $status = "WARNING"
    $actual = "Could not check advanced audit policy"
}
Add-Result -ID "53" -Category "Logging & Monitoring" -ControlName "Advanced audit policy" `
    -Risk "Security events not being logged" `
    -Method "auditpol /get /category:*" `
    -ExpectedStatus "Success and Failure auditing must be enabled for critical categories" `
    -Result $status -ActualValue $actual -Severity "High" -Notes ""

# ============================================================
# 54. Process creation logging
# ============================================================
Write-Status "[54/60] Process creation logging..." "Yellow"
try {
    $processCreation = auditpol /get /subcategory:"Process Creation"
    $cmdLine = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" -Name "ProcessCreationIncludeCmdLine_Enabled" -ErrorAction SilentlyContinue
    
    $hasProcessCreation = $processCreation -match "Success"
    $hasCmdLine = $cmdLine.ProcessCreationIncludeCmdLine_Enabled -eq 1
    
    if ($hasProcessCreation -and $hasCmdLine) {
        $status = "PASS"
        $actual = "Process Creation auditing ENABLED (including command line)"
    } elseif ($hasProcessCreation) {
        $status = "WARNING"
        $actual = "Process Creation auditing ENABLED but command line logging disabled"
    } else {
        $status = "FAIL"
        $actual = "Process Creation auditing DISABLED"
    }
} catch {
    $status = "WARNING"
    $actual = "Could not check process creation logging"
}
Add-Result -ID "54" -Category "Logging & Monitoring" -ControlName "Process creation logging" `
    -Risk "Malicious processes cannot be detected" `
    -Method "auditpol and ProcessCreationIncludeCmdLine_Enabled" `
    -ExpectedStatus "Process creation (4688) and command line logging must be enabled" `
    -Result $status -ActualValue $actual -Severity "High" -Notes ""

# ============================================================
# 55. Time synchronization
# ============================================================
Write-Status "[55/60] Time synchronization..." "Yellow"
try {
    $timeService = Get-Service -Name "W32Time" -ErrorAction Stop
    $timeZone = Get-TimeZone
    $currentTime = Get-Date
    
    $ntpServer = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters" -Name "NtpServer" -ErrorAction SilentlyContinue).NtpServer
    
    $status = if ($timeService.Status -eq "Running") { "PASS" } else { "FAIL" }
    $actual = "W32Time: $($timeService.Status), Timezone: $($timeZone.Id), NTP: $ntpServer, Current: $($currentTime.ToString('yyyy-MM-dd HH:mm:ss'))"
} catch {
    $status = "WARNING"
    $actual = "Could not check time sync"
}
Add-Result -ID "55" -Category "Logging & Monitoring" -ControlName "Time synchronization" `
    -Risk "Incorrect log timestamps, Kerberos issues" `
    -Method "Get-Service W32Time, time check" `
    -ExpectedStatus "Time synchronization must be active, NTP server configured" `
    -Result $status -ActualValue $actual -Severity "Medium" -Notes ""

# ============================================================
# 56. Attack Surface Reduction rules
# ============================================================
Write-Status "[56/60] Attack Surface Reduction rules..." "Yellow"
try {
    $asrRules = Get-MpPreference -ErrorAction SilentlyContinue | Select-Object -ExpandProperty AttackSurfaceReductionRules_Ids -ErrorAction SilentlyContinue
    $asrActions = Get-MpPreference -ErrorAction SilentlyContinue | Select-Object -ExpandProperty AttackSurfaceReductionRules_Actions -ErrorAction SilentlyContinue
    
    if ($asrRules -and $asrRules.Count -gt 0) {
        $status = "PASS"
        $actual = "ASR rules configured: $($asrRules.Count) rules. Actions: $($asrActions -join ', ')"
    } else {
        $status = "FAIL"
        $actual = "ASR rules not configured"
    }
} catch {
    $status = "WARNING"
    $actual = "Could not check ASR rules: $($_.Exception.Message)"
}
Add-Result -ID "56" -Category "Endpoint Protection" -ControlName "Attack Surface Reduction rules" `
    -Risk "Lack of protection against ransomware and fileless attacks" `
    -Method "Get-MpPreference -> AttackSurfaceReductionRules_Ids" `
    -ExpectedStatus "Critical ASR rules (Block credential stealing, Block process creations from PS, etc.) must be active" `
    -Result $status -ActualValue $actual -Severity "High" -Notes ""

# ============================================================
# 57. Controlled Folder Access
# ============================================================
Write-Status "[57/60] Controlled Folder Access..." "Yellow"
try {
    $cfa = Get-MpPreference -ErrorAction SilentlyContinue | Select-Object EnableControlledFolderAccess -ErrorAction SilentlyContinue
    $protectedFolders = Get-MpPreference -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ControlledFolderAccessProtectedFolders -ErrorAction SilentlyContinue
    
    if ($cfa.EnableControlledFolderAccess -eq 1) {
        $status = "PASS"
        $actual = "Controlled Folder Access: Enabled. Protected folders: $($protectedFolders.Count)"
    } elseif ($cfa.EnableControlledFolderAccess -eq 0) {
        $status = "FAIL"
        $actual = "Controlled Folder Access: Disabled"
    } else {
        $status = "WARNING"
        $actual = "Controlled Folder Access: AuditMode or status unclear"
    }
} catch {
    $status = "WARNING"
    $actual = "Could not check Controlled Folder Access"
}
Add-Result -ID "57" -Category "Endpoint Protection" -ControlName "Controlled Folder Access" `
    -Risk "Ransomware encrypting files" `
    -Method "Get-MpPreference -> EnableControlledFolderAccess" `
    -ExpectedStatus "Controlled Folder Access must be enabled" `
    -Result $status -ActualValue $actual -Severity "High" -Notes ""

# ============================================================
# 58. Local sensitive file search
# ============================================================
Write-Status "[58/60] Local sensitive file search..." "Yellow"
try {
    $sensitiveExts = @('*.pst', '*.ost', '*.kdbx', '*.psafe3', '*.wallet', '*.rdp', '*.tgz', '*.7z', '*.zip', '*.bak', '*.config', '*password*', '*credential*', '*.pem', '*.ppk')
    $userProfiles = Get-ChildItem "C:\Users" -Directory -ErrorAction SilentlyContinue
    $sensitiveFiles = @()
    $totalFound = 0
    
    foreach ($profile in $userProfiles) {
        foreach ($ext in $sensitiveExts) {
            try {
                $files = Get-ChildItem -Path $profile.FullName -Filter $ext -Recurse -Depth 5 -ErrorAction SilentlyContinue -File | Select-Object -First 5
                if ($files) {
                    $totalFound += $files.Count
                    $sensitiveFiles += $files.FullName
                }
            } catch {}
        }
        if ($totalFound -gt 50) { break }
    }
    
    if ($totalFound -eq 0) {
        $status = "PASS"
        $actual = "No sensitive files found in user profiles"
    } else {
        $status = "WARNING"
        $actual = "$totalFound+ sensitive files found (PST, kdbx, zip, password files, etc.). First 5: $($sensitiveFiles[0..[Math]::Min(4, $sensitiveFiles.Count-1)] -join ', ')"
    }
} catch {
    $status = "WARNING"
    $actual = "Could not perform local sensitive file search: $($_.Exception.Message)"
}
Add-Result -ID "58" -Category "Data Protection" -ControlName "Local sensitive file search" `
    -Risk "Sensitive files exposed to unauthorized access" `
    -Method "Get-ChildItem search for PST, kdbx, password, etc. files" `
    -ExpectedStatus "No sensitive files in Desktop, Downloads, Documents locations" `
    -Result $status -ActualValue $actual -Severity "High" -Notes ""

# ============================================================
# 59. Remote Assistance / Quick Assist
# ============================================================
Write-Status "[59/60] Remote Assistance / Quick Assist..." "Yellow"
try {
    $remoteAssistReg = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance" -Name "fAllowToGetHelp" -ErrorAction SilentlyContinue
    $quickAssist = Get-Service -Name "RemoteAccess" -ErrorAction SilentlyContinue
    
    $raEnabled = $remoteAssistReg.fAllowToGetHelp -eq 1
    
    if (-not $raEnabled) {
        $status = "PASS"
        $actual = "Remote Assistance: Disabled"
    } else {
        $status = "FAIL"
        $actual = "Remote Assistance: ENABLED"
    }
    
    $actual += ". Quick Assist: $(if($quickAssist){$quickAssist.Status}else{'service not found'})"
} catch {
    $status = "WARNING"
    $actual = "Could not check Remote Assistance"
}
Add-Result -ID "59" -Category "Network Security" -ControlName "Remote Assistance / Quick Assist" `
    -Risk "Unauthorized remote connection" `
    -Method "Registry -> Remote Assistance -> fAllowToGetHelp" `
    -ExpectedStatus "Remote Assistance must be disabled, Quick Assist controlled" `
    -Result $status -ActualValue $actual -Severity "High" -Notes ""

# ============================================================
# 60. Can user install software?
# ============================================================
Write-Status "[60/60] Can user install software?..." "Yellow"
try {
    $programFiles = "$env:ProgramFiles"
    $canWriteToProgramFiles = $false
    try {
        $testFile = Join-Path $programFiles "test_write_$([Guid]::NewGuid()).tmp"
        [System.IO.File]::WriteAllText($testFile, "test")
        Remove-Item $testFile -Force -ErrorAction SilentlyContinue
        $canWriteToProgramFiles = $true
    } catch {
        $canWriteToProgramFiles = $false
    }
    
    $disableMSI = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer" -Name "DisableMSI" -ErrorAction SilentlyContinue
    
    if ($disableMSI -and $disableMSI.DisableMSI -eq 1) {
        $status = "PASS"
        $actual = "MSI installer restricted. Program Files writable: $canWriteToProgramFiles"
    } elseif ($canWriteToProgramFiles) {
        $status = "FAIL"
        $actual = "User can write to Program Files, no MSI installer restriction"
    } else {
        $status = "WARNING"
        $actual = "Program Files writable: $canWriteToProgramFiles. MSI policy: $(if($disableMSI){'DisableMSI=' + $disableMSI.DisableMSI}else{'not found'})"
    }
} catch {
    $status = "WARNING"
    $actual = "Could not check software installation capability"
}
Add-Result -ID "60" -Category "Execution Control" -ControlName "Can user install software?" `
    -Risk "Unauthorized/malicious software installation" `
    -Method "Program Files write test, MSI policy check" `
    -ExpectedStatus "Standard users must not be able to install software" `
    -Result $status -ActualValue $actual -Severity "High" -Notes ""

# ============================================================
# GENERATE REPORTS
# ============================================================
Write-Status ""
Write-Status ("=" * 70) "Cyan"
Write-Status "  Generating reports..." "Cyan"
Write-Status ("=" * 70) "Cyan"

# Summary statistics
$passCount = ($results | Where-Object { $_.Result -eq "PASS" }).Count
$failCount = ($results | Where-Object { $_.Result -eq "FAIL" }).Count
$warningCount = ($results | Where-Object { $_.Result -eq "WARNING" }).Count
$manualCount = ($results | Where-Object { $_.Result -eq "MANUAL" }).Count
$infoCount = ($results | Where-Object { $_.Result -eq "INFO" }).Count
$totalCount = $results.Count
$automatedScore = [math]::Round(($passCount + $failCount) / $totalCount * 100, 1)

# CSV Report
$results | Export-Csv -Path $csvFile -NoTypeInformation -Encoding UTF8
Write-Status "  CSV report: $csvFile" "Green"

# JSON Report
$results | ConvertTo-Json -Depth 3 | Out-File -FilePath $jsonFile -Encoding UTF8
Write-Status "  JSON report: $jsonFile" "Green"

# HTML Report
$htmlHead = @"
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Audit Report - $computerName</title>
    <style>
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; margin: 20px; background-color: #f0f2f5; color: #333; }
        .header { background: linear-gradient(135deg, #1a73e8, #0d47a1); color: white; padding: 25px; border-radius: 10px; margin-bottom: 20px; }
        .header h1 { margin: 0 0 10px 0; font-size: 24px; }
        .header p { margin: 5px 0; opacity: 0.9; }
        .summary { display: flex; gap: 15px; margin-bottom: 20px; flex-wrap: wrap; }
        .summary-card { flex: 1; min-width: 120px; padding: 20px; border-radius: 10px; text-align: center; color: white; font-weight: bold; }
        .summary-card .count { font-size: 36px; display: block; }
        .summary-card .label { font-size: 14px; opacity: 0.9; }
        .pass { background: #0d904f; }
        .fail { background: #d93025; }
        .warning { background: #e37400; }
        .manual { background: #1a73e8; }
        .info { background: #5f6368; }
        table { width: 100%; border-collapse: collapse; background: white; border-radius: 10px; overflow: hidden; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
        th { background: #1a73e8; color: white; padding: 12px; text-align: left; font-size: 13px; position: sticky; top: 0; }
        td { padding: 10px 12px; border-bottom: 1px solid #e0e0e0; font-size: 13px; }
        tr:hover { background-color: #f5f8ff; }
        .result-pass { background-color: #e6f4ea; color: #0d904f; font-weight: bold; }
        .result-fail { background-color: #fce8e6; color: #d93025; font-weight: bold; }
        .result-warning { background-color: #fef7e0; color: #e37400; font-weight: bold; }
        .result-manual { background-color: #e8f0fe; color: #1a73e8; font-weight: bold; }
        .result-info { background-color: #f1f3f4; color: #5f6368; font-weight: bold; }
        .severity-critical { color: #d93025; font-weight: bold; }
        .severity-high { color: #e37400; font-weight: bold; }
        .severity-medium { color: #1a73e8; }
        .footer { text-align: center; margin-top: 20px; color: #666; font-size: 12px; }
        .filter-box { margin-bottom: 15px; }
        .filter-box input { padding: 8px 15px; border: 1px solid #ccc; border-radius: 20px; width: 300px; font-size: 14px; }
        .filter-box select { padding: 8px 15px; border: 1px solid #ccc; border-radius: 20px; font-size: 14px; margin-left: 10px; }
    </style>
    <script>
        function filterTable() {
            var input = document.getElementById('searchInput');
            var filter = input.value.toUpperCase();
            var resultFilter = document.getElementById('resultFilter').value;
            var table = document.getElementById('auditTable');
            var tr = table.getElementsByTagName('tr');
            for (var i = 1; i < tr.length; i++) {
                var tdText = tr[i].textContent || tr[i].innerText;
                var resultTd = tr[i].getElementsByTagName('td')[6];
                var resultVal = resultTd ? resultTd.textContent.trim() : '';
                var textMatch = tdText.toUpperCase().indexOf(filter) > -1;
                var resultMatch = !resultFilter || resultVal === resultFilter;
                tr[i].style.display = textMatch && resultMatch ? '' : 'none';
            }
        }
    </script>
</head>
<body>
    <div class="header">
        <h1>Windows Client Security Audit Report</h1>
        <p><strong>Computer:</strong> $computerName | <strong>Generated:</strong> $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') | <strong>Admin:</strong> $isAdmin</p>
    </div>
    
    <div class="summary">
        <div class="summary-card pass"><span class="count">$passCount</span><span class="label">PASS</span></div>
        <div class="summary-card fail"><span class="count">$failCount</span><span class="label">FAIL</span></div>
        <div class="summary-card warning"><span class="count">$warningCount</span><span class="label">WARNING</span></div>
        <div class="summary-card manual"><span class="count">$manualCount</span><span class="label">MANUAL</span></div>
        <div class="summary-card info"><span class="count">$automatedScore%</span><span class="label">Automated</span></div>
    </div>
    
    <div class="filter-box">
        <input type="text" id="searchInput" onkeyup="filterTable()" placeholder="Search...">
        <select id="resultFilter" onchange="filterTable()">
            <option value="">All Results</option>
            <option value="PASS">PASS</option>
            <option value="FAIL">FAIL</option>
            <option value="WARNING">WARNING</option>
            <option value="MANUAL">MANUAL</option>
        </select>
    </div>
    
    <table id="auditTable">
        <thead>
            <tr>
                <th>ID</th>
                <th>Category</th>
                <th>Control</th>
                <th>Risk / Purpose</th>
                <th>Method / Command</th>
                <th>Expected Status</th>
                <th>Result</th>
                <th>Actual Value</th>
                <th>Severity</th>
            </tr>
        </thead>
        <tbody>
"@

$htmlBody = ""
foreach ($row in $results) {
    $resultClass = switch ($row.Result) {
        "PASS" { "result-pass" }
        "FAIL" { "result-fail" }
        "WARNING" { "result-warning" }
        "MANUAL" { "result-manual" }
        default { "result-info" }
    }
    $severityClass = switch ($row.Severity) {
        "Critical" { "severity-critical" }
        "High" { "severity-high" }
        default { "severity-medium" }
    }
    
    $htmlBody += @"
            <tr>
                <td>$($row.ID)</td>
                <td>$($row.Category)</td>
                <td><strong>$($row.ControlName)</strong></td>
                <td>$($row.Risk)</td>
                <td><code>$($row.Method)</code></td>
                <td>$($row.ExpectedStatus)</td>
                <td class="$resultClass">$($row.Result)</td>
                <td>$($row.ActualValue)</td>
                <td class="$severityClass">$($row.Severity)</td>
            </tr>
"@
}

$htmlFoot = @"
        </tbody>
    </table>
    <div class="footer">
        <p>Security Audit Script v1.0 | Generated on $computerName at $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')</p>
        <p>PASS: $passCount | FAIL: $failCount | WARNING: $warningCount | MANUAL: $manualCount | Automated: $automatedScore%</p>
    </div>
</body>
</html>
"@

$htmlReport = $htmlHead + $htmlBody + $htmlFoot
$htmlReport | Out-File -FilePath $htmlFile -Encoding UTF8
Write-Status "  HTML report: $htmlFile" "Green"

# Console summary
Write-Status ""
Write-Status ("=" * 70) "Cyan"
Write-Status "  REPORT SUMMARY" "Cyan"
Write-Status ("=" * 70) "Cyan"
Write-Status "  PASS    : $passCount" "Green"
Write-Status "  FAIL    : $failCount" "Red"
Write-Status "  WARNING : $warningCount" "Yellow"
Write-Status "  MANUAL  : $manualCount" "Blue"
Write-Status "  INFO    : $infoCount" "Gray"
Write-Status "  TOTAL   : $totalCount" "White"
Write-Status "  Automation Rate: $automatedScore%" "Cyan"
Write-Status ""
Write-Status "  Reports saved:" "Cyan"
Write-Status "    HTML: $htmlFile" "Green"
Write-Status "    CSV : $csvFile" "Green"
Write-Status "    JSON: $jsonFile" "Green"
Write-Status ("=" * 70) "Cyan"

# Open HTML report
try {
    Start-Process $htmlFile
} catch {}