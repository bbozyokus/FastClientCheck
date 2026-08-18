@echo off
setlocal EnableExtensions EnableDelayedExpansion
title Windows Client Security Audit - CMD Edition v1.0
REM ============================================================
REM  Windows Client Security Audit - CMD-only edition
REM  For legacy devices where PowerShell is unavailable or broken.
REM  Uses only built-in commands: reg, wmic, sc, net, netsh,
REM  secedit, auditpol, wevtutil, manage-bde, findstr, find.
REM  Output: CSV report (6 columns, ; separated).
REM  Usage:  SecurityCheck_CMD.bat [OutputDir]
REM ============================================================

set "OUTDIR=%~1"
if "%OUTDIR%"=="" set "OUTDIR=%~dp0SecurityAudit_Report"
if not exist "%OUTDIR%" mkdir "%OUTDIR%" >nul 2>nul

set "TMPF=%TEMP%\secaudit_tmp"
if not exist "%TMPF%" mkdir "%TMPF%" >nul 2>nul

set "DT="
wmic os get localdatetime /value 2>nul > "%TMPF%\dt.txt"
for /f "tokens=2 delims==" %%i in ('type "%TMPF%\dt.txt" 2^>nul ^| find "="') do if not defined DT set "DT=%%i"
if not defined DT set "DT=19700101000000.000000"
set "STAMP=!DT:~0,8!_!DT:~8,6!"

set "OSVER="
wmic os get Caption /value 2>nul > "%TMPF%\os.txt"
for /f "tokens=2 delims==" %%i in ('type "%TMPF%\os.txt" 2^>nul ^| find "="') do if not defined OSVER set "OSVER=%%i"

whoami /groups 2>nul | findstr /c:"S-1-5-32-544" | findstr /i /c:"Enabled" >nul && set "ISADMIN=yes" || set "ISADMIN=no"

set "OUTCSV=%OUTDIR%\SecurityAudit_%COMPUTERNAME%_%STAMP%.csv"
set /a PASS=0
set /a FAIL=0
set /a WARN=0
set /a MAN=0

echo ================================================================
echo  Windows Client Security Audit - CMD Edition v1.0
echo  Computer : %COMPUTERNAME%
echo  OS       : !OSVER!
echo  Elevated : !ISADMIN!
echo  Report   : %OUTCSV%
echo ================================================================
echo.

> "%OUTCSV%" echo("ID";"Category";"Control";"Result";"ActualValue";"Severity";"Recommendation"

goto :main

:add
set "REC=Review and remediate manually"
if "%~1"=="1" set "REC=Enable BitLocker on the system drive and escrow the recovery key centrally"
if "%~1"=="2" set "REC=Verify the recovery key is stored in AD / Entra ID / Intune and escrow missing keys"
if "%~1"=="3" set "REC=Enable and activate TPM in UEFI firmware or via tpm.msc"
if "%~1"=="4" set "REC=Enable Secure Boot in UEFI firmware settings"
if "%~1"=="5" set "REC=Set an administrator password in BIOS/UEFI setup"
if "%~1"=="6" set "REC=Disable USB boot or place the hard disk first in boot order"
if "%~1"=="7" set "REC=Disable or restrict USB ports in BIOS/UEFI settings"
if "%~1"=="8" set "REC=Enable Intel VT-x or AMD-V in UEFI firmware to support VBS and HVCI"
if "%~1"=="9" set "REC=Install pending Windows updates and enable automatic updates"
if "%~1"=="10" set "REC=Update third-party applications and enable auto-update or a patch management tool"
if "%~1"=="11" set "REC=Install or enable an antivirus product (Defender or third party)"
if "%~1"=="12" set "REC=Update antivirus signatures and verify scheduled signature updates"
if "%~1"=="13" set "REC=Deploy an EDR agent (Defender for Endpoint, CrowdStrike, SentinelOne) and verify onboarding"
if "%~1"=="14" set "REC=Enable tamper protection in Windows Security or via Intune policy"
if "%~1"=="15" set "REC=Review and remove unnecessary AV/EDR exclusions"
if "%~1"=="16" set "REC=Remove unnecessary local administrator accounts; grant admin rights via LAPS"
if "%~1"=="17" set "REC=Enforce strong passwords and reset weak or blank local passwords"
if "%~1"=="18" set "REC=Disable or rename the built-in Administrator account"
if "%~1"=="19" set "REC=Deploy Windows LAPS and configure the local admin password policy"
if "%~1"=="20" set "REC=Ensure the Guest account is disabled"
if "%~1"=="21" set "REC=Enforce minimum 8 characters, complexity, max age 90 and history 5 via GPO or secpol.msc"
if "%~1"=="22" set "REC=Set account lockout threshold to 5 or fewer attempts via GPO or secpol.msc"
if "%~1"=="23" set "REC=Set UAC to Always notify with secure desktop via secpol.msc"
if "%~1"=="24" set "REC=Quote unquoted service paths, disable AlwaysInstallElevated and review service ACLs"
if "%~1"=="25" set "REC=Restrict cmd.exe for standard users via AppLocker or SRP"
if "%~1"=="26" set "REC=Set execution policy and consider ConstrainedLanguage or WDAC for standard users"
if "%~1"=="27" set "REC=Enable PowerShell ScriptBlock, Module and Transcription logging via GPO"
if "%~1"=="28" set "REC=Deploy AppLocker or WDAC allowlist policy"
if "%~1"=="29" set "REC=Set Office VBAWarnings to 4 (disable all) or 3 (signed only) via GPO or Intune"
if "%~1"=="30" set "REC=Enable Windows Firewall on all profiles"
if "%~1"=="31" set "REC=Disable RDP if unused; if required enable NLA and restrict allowed users"
if "%~1"=="32" set "REC=Disable the WinRM service if remote management is not required"
if "%~1"=="33" set "REC=Disable SMBv1 via Windows Features or the SMB1 registry value"
if "%~1"=="34" set "REC=Remove unnecessary shares and restrict permissions on remaining shares"
if "%~1"=="35" set "REC=Set RestrictAnonymous=1 and LimitBlankPasswordUse=1"
if "%~1"=="36" set "REC=Enable Credential Guard via Virtualization Based Security"
if "%~1"=="37" set "REC=Enable LSASS protection (RunAsPPL=1) via registry or Windows Security"
if "%~1"=="38" set "REC=Reduce CachedLogonsCount to 1 or 2 for mobile devices"
if "%~1"=="39" set "REC=Remove unnecessary stored credentials with cmdkey /delete"
if "%~1"=="40" set "REC=Disable browser password saving via Chrome and Edge GPO policies"
if "%~1"=="41" set "REC=Verify web filtering is enforced and cannot be bypassed"
if "%~1"=="42" set "REC=Enforce corporate DNS servers and configure DoH via GPO"
if "%~1"=="43" set "REC=Deploy a DLP agent or enforce network-based DLP"
if "%~1"=="44" set "REC=Block or control USB storage via removable storage GPO policy"
if "%~1"=="45" set "REC=Block or log cloud uploads via DLP policy"
if "%~1"=="46" set "REC=Block sensitive emails to external domains via email DLP"
if "%~1"=="47" set "REC=Restrict clipboard usage between sensitive applications via DLP"
if "%~1"=="48" set "REC=Control printing and screenshots of sensitive data via DLP"
if "%~1"=="49" set "REC=Set screen lock timeout to 15 minutes or less via GPO"
if "%~1"=="50" set "REC=Disable auto-logon (AutoAdminLogon=0)"
if "%~1"=="51" set "REC=Disable AutoRun for all drives (NoDriveTypeAutoRun=0xff)"
if "%~1"=="52" set "REC=Disable Bluetooth when it is not required"
if "%~1"=="53" set "REC=Enable Success and Failure auditing for critical categories via auditpol or GPO"
if "%~1"=="54" set "REC=Enable Process Creation auditing (4688) with command line logging"
if "%~1"=="55" set "REC=Start W32Time and configure a corporate NTP server"
if "%~1"=="56" set "REC=Enable Attack Surface Reduction rules via Intune or GPO"
if "%~1"=="57" set "REC=Enable Controlled Folder Access to protect against ransomware"
if "%~1"=="58" set "REC=Move, encrypt or remove sensitive files found in user folders"
if "%~1"=="59" set "REC=Disable Remote Assistance and restrict Quick Assist usage"
if "%~1"=="60" set "REC=Restrict software installation for standard users via AppLocker or WDAC"
if "%~4"=="PASS" set "REC=No action required"
>>"%OUTCSV%" echo("%~1";"%~2";"%~3";"%~4";"%~5";"%~6";"!REC!"
set "R_=%~4"
if "!R_!"=="PASS" set /a PASS+=1
if "!R_!"=="FAIL" set /a FAIL+=1
if "!R_!"=="WARNING" set /a WARN+=1
if "!R_!"=="MANUAL" set /a MAN+=1
if "!R_!"=="INFO" set /a MAN+=1
echo    [!R_!] %~1. %~3
goto :eof

:main

REM ============================================================
echo [1/60] Disk encryption / BitLocker
set "RESULT=WARNING"
set "ACTUAL=BitLocker status could not be verified"
set "BS="
for /f "tokens=3" %%a in ('reg query "HKLM\SYSTEM\CurrentControlSet\Control\BitLockerStatus" /v BootStatus 2^>nul') do set "BS=%%a"
if "!BS!"=="0x1" ( set "RESULT=PASS" & set "ACTUAL=BitLocker boot protection active (static registry BootStatus=1)" )
if "!BS!"=="0x0" ( set "RESULT=FAIL" & set "ACTUAL=BitLocker not fully active (static registry BootStatus=0)" )
if not defined BS (
  manage-bde -status 2>nul | findstr /i /c:"Protection On" >nul && ( set "RESULT=PASS" & set "ACTUAL=BitLocker protection on (manage-bde)" )
  manage-bde -status 2>nul | findstr /i /c:"Protection Off" >nul && ( set "RESULT=FAIL" & set "ACTUAL=BitLocker protection off (manage-bde)" )
)
call :add "1" "Disk and Boot Security" "Disk encryption / BitLocker" "!RESULT!" "!ACTUAL!" "Critical"

REM ============================================================
echo [2/60] BitLocker recovery key central storage
call :add "2" "Disk and Boot Security" "BitLocker recovery key central storage" "MANUAL" "Verify recovery key storage in AD / Entra ID / Intune" "High"

REM ============================================================
echo [3/60] TPM status
set "RESULT=WARNING"
set "ACTUAL=TPM status could not be verified"
set "TPMA=" & set "TPME="
wmic /namespace:\\root\cimv2\security\microsofttpm path Win32_Tpm get IsActivated_InitialValue 2>nul | findstr /i /c:"TRUE" >nul && set "TPMA=1"
wmic /namespace:\\root\cimv2\security\microsofttpm path Win32_Tpm get IsActivated_InitialValue 2>nul | findstr /i /c:"FALSE" >nul && set "TPMA=0"
wmic /namespace:\\root\cimv2\security\microsofttpm path Win32_Tpm get IsEnabled_InitialValue 2>nul | findstr /i /c:"TRUE" >nul && set "TPME=1"
wmic /namespace:\\root\cimv2\security\microsofttpm path Win32_Tpm get IsEnabled_InitialValue 2>nul | findstr /i /c:"FALSE" >nul && set "TPME=0"
if defined TPMA if defined TPME (
  if "!TPMA!"=="1" if "!TPME!"=="1" ( set "RESULT=PASS" & set "ACTUAL=TPM activated and enabled (WMI)" ) else ( set "RESULT=FAIL" & set "ACTUAL=TPM WMI: Activated=!TPMA! Enabled=!TPME!" )
)
if "!RESULT!"=="WARNING" (
  reg query "HKLM\SYSTEM\CurrentControlSet\Services\TPM" >nul 2>nul && ( set "ACTUAL=TPM driver present (static registry). Full status requires admin" ) || ( set "RESULT=FAIL" & set "ACTUAL=No TPM driver found in registry" )
)
call :add "3" "Disk and Boot Security" "TPM status" "!RESULT!" "!ACTUAL!" "High"

REM ============================================================
echo [4/60] Secure Boot status
set "RESULT=WARNING"
set "ACTUAL=Secure Boot state not found in registry (BIOS may not support it)"
set "SB="
for /f "tokens=3" %%a in ('reg query "HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State" /v UEFISecureBootEnabled 2^>nul') do set "SB=%%a"
if "!SB!"=="0x1" ( set "RESULT=PASS" & set "ACTUAL=Secure Boot enabled (static registry UEFISecureBootEnabled=1)" )
if "!SB!"=="0x0" ( set "RESULT=FAIL" & set "ACTUAL=Secure Boot disabled (static registry UEFISecureBootEnabled=0)" )
call :add "4" "Disk and Boot Security" "Secure Boot status" "!RESULT!" "!ACTUAL!" "High"

REM ============================================================
echo [5/60] BIOS / UEFI password
call :add "5" "BIOS / UEFI" "BIOS / UEFI password" "MANUAL" "Must be verified manually via BIOS screen" "High"

REM ============================================================
echo [6/60] USB boot status
call :add "6" "BIOS / UEFI" "USB boot status" "MANUAL" "Must be checked manually via BIOS/UEFI settings" "High"

REM ============================================================
echo [7/60] USB port policy in BIOS
call :add "7" "BIOS / UEFI" "USB port policy in BIOS" "MANUAL" "Must be checked manually via BIOS/UEFI settings" "High"

REM ============================================================
echo [8/60] Virtualization on BIOS
set "RESULT=MANUAL"
set "ACTUAL=Virtualization firmware status could not be read"
wmic cpu get VirtualizationFirmwareEnabled 2>nul | findstr /i /c:"TRUE" >nul && ( set "RESULT=PASS" & set "ACTUAL=Virtualization firmware (VT-x/AMD-V) enabled" )
wmic cpu get VirtualizationFirmwareEnabled 2>nul | findstr /i /c:"FALSE" >nul && ( set "RESULT=FAIL" & set "ACTUAL=Virtualization firmware (VT-x/AMD-V) disabled" )
wmic computersystem get HypervisorPresent 2>nul | findstr /i /c:"TRUE" >nul && ( set "RESULT=PASS" & set "ACTUAL=Virtualization firmware not reported, but hypervisor is running (virtualization active)" )
call :add "8" "BIOS / UEFI" "Virtualization on BIOS" "!RESULT!" "!ACTUAL!" "High"

REM ============================================================
echo [9/60] Latest Windows updates
set "QFE=0"
for /f %%a in ('wmic qfe list brief 2^>nul ^| find /c "KB"') do set "QFE=%%a"
set "REBOOT="
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired" >nul 2>nul && set "REBOOT= | pending reboot detected"
call :add "9" "Patch Management" "Latest Windows updates" "MANUAL" "Installed hotfixes: !QFE!!REBOOT!. Currency requires manual date evaluation" "Critical"

REM ============================================================
echo [10/60] Third-party application currency
set /a APPC=0
for /f %%a in ('reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" /s /f DisplayName 2^>nul ^| find /c "DisplayName"') do set /a APPC+=%%a
for /f %%a in ('reg query "HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall" /s /f DisplayName 2^>nul ^| find /c "DisplayName"') do set /a APPC+=%%a
call :add "10" "Patch Management" "Third-party application currency" "MANUAL" "Installed applications: !APPC! items. Versions must be checked manually" "High"

REM ============================================================
echo [11/60] Antivirus enabled
set "RESULT=FAIL"
set "ACTUAL=No antivirus product detected"
set "AVNAME="
wmic /namespace:\\root\SecurityCenter2 path AntiVirusProduct get displayName /value 2>nul > "%TMPF%\av.txt"
for /f "tokens=2 delims==" %%a in ('type "%TMPF%\av.txt" 2^>nul ^| find "="') do if not defined AVNAME set "AVNAME=%%a"
if defined AVNAME ( set "RESULT=PASS" & set "ACTUAL=AV registered in Security Center: !AVNAME!" )
if "!RESULT!"=="FAIL" sc query WinDefend 2>nul | findstr /i /c:"RUNNING" >nul && ( set "RESULT=PASS" & set "ACTUAL=Windows Defender service running (WinDefend)" )
call :add "11" "Endpoint Protection" "Antivirus enabled" "!RESULT!" "!ACTUAL!" "Critical"

REM ============================================================
echo [12/60] Antivirus signature currency
set "RESULT=WARNING"
set "ACTUAL=Signature timestamp not available (Security Center)"
set "SIGTS="
wmic /namespace:\\root\SecurityCenter2 path AntiVirusProduct get timestamp /value 2>nul > "%TMPF%\sig.txt"
for /f "tokens=2 delims==" %%a in ('type "%TMPF%\sig.txt" 2^>nul ^| find "="') do if not defined SIGTS set "SIGTS=%%a"
if defined SIGTS (
  set "RESULT=MANUAL"
  set "ACTUAL=Signature timestamp: !SIGTS! (evaluate currency manually)"
)
call :add "12" "Endpoint Protection" "Antivirus signature currency" "!RESULT!" "!ACTUAL!" "Critical"

REM ============================================================
echo [13/60] EDR agent installed and connected
set "EDR="
for %%s in (CSFalconService SentinelAgent CbDefense Sense ds_agent bdredline) do (
  sc query %%s 2>nul | findstr /i /c:"RUNNING" >nul && set "EDR=!EDR! %%s"
)
for %%p in (csfalconservice.exe falcon-sensor.exe sentinelagent.exe repmgr.exe repmgr64.exe msSense.exe ds_agent.exe bdservicehost.exe ekrn.exe avp.exe mfewc.exe sesclu.exe tmbmsrv.exe ntrtscan.exe sophosfs.exe) do (
  tasklist /FI "IMAGENAME eq %%p" 2>nul | findstr /i "%%p" >nul && set "EDR=!EDR! %%p-process"
)
reg query "HKLM\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status" /v OnboardingState 2>nul | findstr /i "0x1" >nul && set "EDR=!EDR! MDE-Onboarded"
reg query "HKLM\SOFTWARE\Microsoft\Windows Defender\Spynet" /v SpynetReporting 2>nul | findstr /i "0x2" >nul && set "EDR=!EDR! Defender-MAPS-Advanced"
if defined EDR ( set "RESULT=PASS" & set "ACTUAL=EDR detected:!EDR!" ) else ( set "RESULT=WARNING" & set "ACTUAL=No known EDR service detected (Defender may be present without EDR onboarding)" )
call :add "13" "Endpoint Protection" "EDR agent installed and connected" "!RESULT!" "!ACTUAL!" "Critical"

REM ============================================================
echo [14/60] EDR / Defender tamper protection
set "RESULT=WARNING"
set "ACTUAL=TamperProtection value not found"
set "TP="
for /f "tokens=3" %%a in ('reg query "HKLM\SOFTWARE\Microsoft\Windows Defender\Features" /v TamperProtection 2^>nul') do set "TP=%%a"
if "!TP!"=="0x5" ( set "RESULT=PASS" & set "ACTUAL=TamperProtection=5 (enabled)" )
if defined TP if not "!TP!"=="0x5" ( set "RESULT=FAIL" & set "ACTUAL=TamperProtection=!TP! (disabled or not fully on)" )
call :add "14" "Endpoint Protection" "EDR / Defender tamper protection" "!RESULT!" "!ACTUAL!" "Critical"

REM ============================================================
echo [15/60] AV/EDR exclusion check
set "RESULT=WARNING"
set "ACTUAL=Exclusion list requires admin rights to view"
reg query "HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions" /s 2>&1 | findstr /i /c:"denied" /c:"eri" >nul
if errorlevel 1 (
  set "EXC=0"
  for /f %%a in ('reg query "HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions" /s 2^>nul ^| find /c "REG_"') do set "EXC=%%a"
  if !EXC! EQU 0 ( set "RESULT=PASS" & set "ACTUAL=No exclusions defined" ) else ( set "RESULT=WARNING" & set "ACTUAL=!EXC! exclusion entries defined (review each)" )
)
call :add "15" "Endpoint Protection" "AV/EDR exclusion check" "!RESULT!" "!ACTUAL!" "High"

REM ============================================================
echo [16/60] Local admin users
set "RESULT=WARNING"
set "ACTUAL=Could not enumerate Administrators group members"
set "GRPN="
wmic group where "SID='S-1-5-32-544'" get Name /value 2>nul > "%TMPF%\grp.txt"
for /f "tokens=2 delims==" %%a in ('type "%TMPF%\grp.txt" 2^>nul ^| find "="') do if not defined GRPN set "GRPN=%%a"
if defined GRPN (
  net localgroup "!GRPN!" > "%TMPF%\lg.txt" 2>nul
  for /f %%a in ('type "%TMPF%\lg.txt" 2^>nul ^| findstr /v /i /c:"Komut" /c:"command" /c:"----" ^| findstr "." ^| find /c /v ""') do set "MEMC=%%a"
  set /a MEMC-=3
  if !MEMC! LSS 0 set /a MEMC=0
  set "MEMLIST="
  for /f "tokens=*" %%m in ('type "%TMPF%\lg.txt" 2^>nul ^| findstr /v /i /c:"Komut" /c:"command" /c:"----" ^| findstr "."') do set "MEMLIST=!MEMLIST! / %%m"
  if !MEMC! LEQ 2 ( set "RESULT=PASS" ) else ( set "RESULT=FAIL" )
  set "ACTUAL=Administrators group: !MEMC! members. List:!MEMLIST!"
)
call :add "16" "User Access Control" "Local admin users" "!RESULT!" "!ACTUAL!" "Critical"

REM ============================================================
echo [17/60] Weak local passwords
call :add "17" "User Access Control" "Weak local passwords" "MANUAL" "Password strength requires manual testing or dedicated tools" "Critical"

REM ============================================================
echo [18/60] Built-in Administrator account
set "RESULT=WARNING"
set "ACTUAL=Built-in Administrator (SID -500) not found (may be renamed)"
wmic useraccount where "LocalAccount=True and SID like '%%-500'" get Disabled /value 2>nul | findstr /i "Disabled=FALSE" >nul && ( set "RESULT=FAIL" & set "ACTUAL=Built-in Administrator (SID -500) is ENABLED" )
wmic useraccount where "LocalAccount=True and SID like '%%-500'" get Disabled /value 2>nul | findstr /i "Disabled=TRUE" >nul && ( set "RESULT=PASS" & set "ACTUAL=Built-in Administrator (SID -500) is disabled" )
call :add "18" "User Access Control" "Built-in Administrator account" "!RESULT!" "!ACTUAL!" "Critical"

REM ============================================================
echo [19/60] LAPS / Windows LAPS usage
set "RESULT=FAIL"
set "ACTUAL=LAPS / Windows LAPS not installed or not configured"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config" /s 2>nul | findstr /i "REG_" >nul && ( set "RESULT=PASS" & set "ACTUAL=Windows LAPS configured (LAPS\Config values present)" )
if "!RESULT!"=="FAIL" reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config" >nul 2>nul && ( set "RESULT=WARNING" & set "ACTUAL=Windows LAPS installed but not configured (LAPS\Config key empty)" )
if "!RESULT!"=="FAIL" reg query "HKLM\SOFTWARE\Policies\Microsoft Services\AdmPwd" >nul 2>nul && ( set "RESULT=PASS" & set "ACTUAL=Legacy LAPS (AdmPwd) policy detected" )
if "!RESULT!"=="FAIL" if exist "%SystemRoot%\System32\AdmPwd.dll" ( set "RESULT=WARNING" & set "ACTUAL=Legacy LAPS DLL present but configuration not detected" )
call :add "19" "User Access Control" "LAPS / Windows LAPS usage" "!RESULT!" "!ACTUAL!" "Critical"

REM ============================================================
echo [20/60] Guest account
set "RESULT=WARNING"
set "ACTUAL=Guest account (SID -501) not found (may be renamed)"
wmic useraccount where "LocalAccount=True and SID like '%%-501'" get Disabled /value 2>nul | findstr /i "Disabled=FALSE" >nul && ( set "RESULT=FAIL" & set "ACTUAL=Guest account (SID -501) is ENABLED" )
wmic useraccount where "LocalAccount=True and SID like '%%-501'" get Disabled /value 2>nul | findstr /i "Disabled=TRUE" >nul && ( set "RESULT=PASS" & set "ACTUAL=Guest account (SID -501) is disabled" )
call :add "20" "User Access Control" "Guest account" "!RESULT!" "!ACTUAL!" "High"

REM ============================================================
echo [21/60] Password policy
set "RESULT=WARNING"
set "ACTUAL=Password policy requires admin (secedit /export)"
secedit /export /cfg "%TMPF%\secpol.cfg" /areas SECURITYPOLICY >nul 2>nul
if exist "%TMPF%\secpol.cfg" (
  set "MINLEN=" & set "MAXAGE=" & set "HIST=" & set "COMPL="
  for /f "tokens=3" %%a in ('findstr /i /c:"MinimumPasswordLength" "%TMPF%\secpol.cfg"') do set "MINLEN=%%a"
  for /f "tokens=3" %%a in ('findstr /i /c:"MaximumPasswordAge" "%TMPF%\secpol.cfg"') do set "MAXAGE=%%a"
  for /f "tokens=3" %%a in ('findstr /i /c:"PasswordHistorySize" "%TMPF%\secpol.cfg"') do set "HIST=%%a"
  for /f "tokens=3" %%a in ('findstr /i /c:"PasswordComplexity" "%TMPF%\secpol.cfg"') do set "COMPL=%%a"
  set "RESULT=PASS"
  set "ACTUAL=MinLength=!MINLEN! MaxAge=!MAXAGE! History=!HIST! Complexity=!COMPL!"
  if defined MINLEN if !MINLEN! LSS 8 ( set "RESULT=FAIL" & set "ACTUAL=!ACTUAL! [Min length under 8]" )
  if defined MAXAGE if "!MAXAGE!"=="0" ( set "RESULT=FAIL" & set "ACTUAL=!ACTUAL! [Max age unlimited]" )
  if defined COMPL if "!COMPL!"=="0" ( set "RESULT=FAIL" & set "ACTUAL=!ACTUAL! [Complexity disabled]" )
  if defined HIST if !HIST! LSS 5 ( if "!RESULT!"=="PASS" ( set "RESULT=WARNING" & set "ACTUAL=!ACTUAL! [History under 5]" ) )
  del "%TMPF%\secpol.cfg" >nul 2>nul
)
call :add "21" "User Access Control" "Password policy" "!RESULT!" "!ACTUAL!" "High"

REM ============================================================
echo [22/60] Account lockout policy
set "RESULT=WARNING"
set "ACTUAL=Lockout policy requires admin (secedit /export)"
set "LOCK="
secedit /export /cfg "%TMPF%\secpol.cfg" /areas SECURITYPOLICY >nul 2>nul
if exist "%TMPF%\secpol.cfg" (
  for /f "tokens=3" %%a in ('findstr /i /c:"LockoutBadCount" "%TMPF%\secpol.cfg"') do set "LOCK=%%a"
  del "%TMPF%\secpol.cfg" >nul 2>nul
)
if not defined LOCK (
  for /f "tokens=3" %%a in ('net accounts 2^>nul ^| findstr /i /c:"Lockout threshold"') do set "LOCK=%%a"
)
if defined LOCK (
  if "!LOCK!"=="0" ( set "RESULT=FAIL" & set "ACTUAL=Lockout threshold: 0 (disabled)" )
  if not "!RESULT!"=="FAIL" if !LOCK! LEQ 5 ( set "RESULT=PASS" & set "ACTUAL=Lockout threshold: !LOCK! invalid attempts" )
  if not "!RESULT!"=="FAIL" if not "!RESULT!"=="PASS" if !LOCK! GTR 5 ( set "RESULT=WARNING" & set "ACTUAL=Lockout threshold: !LOCK! (high)" )
)
call :add "22" "User Access Control" "Account lockout policy" "!RESULT!" "!ACTUAL!" "High"

REM ============================================================
echo [23/60] UAC level
set "RESULT=WARNING"
set "ACTUAL=UAC settings could not be read"
set "LUA=" & set "CPBA=" & set "SD="
for /f "tokens=3" %%a in ('reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v EnableLUA 2^>nul') do set "LUA=%%a"
for /f "tokens=3" %%a in ('reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v ConsentPromptBehaviorAdmin 2^>nul') do set "CPBA=%%a"
for /f "tokens=3" %%a in ('reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v PromptOnSecureDesktop 2^>nul') do set "SD=%%a"
set "ACTUAL=EnableLUA=!LUA! ConsentPromptBehaviorAdmin=!CPBA! PromptOnSecureDesktop=!SD!"
if "!LUA!"=="0x0" ( set "RESULT=FAIL" & set "ACTUAL=UAC disabled (EnableLUA=0)" )
if "!LUA!"=="0x1" if "!CPBA!"=="0x2" if "!SD!"=="0x1" ( set "RESULT=PASS" & set "ACTUAL=UAC highest level with secure desktop (!ACTUAL!)" )
if "!LUA!"=="0x1" if not "!RESULT!"=="PASS" ( set "RESULT=WARNING" & set "ACTUAL=UAC enabled but not highest level (!ACTUAL!)" )
call :add "23" "User Access Control" "UAC level" "!RESULT!" "!ACTUAL!" "High"

REM ============================================================
echo [24/60] Privilege escalation checks
set /a UP=0
for /f %%a in ('wmic service get PathName 2^>nul ^| findstr /r /c:"^[A-Za-z]:.* .*\.exe" ^| find /c /v ""') do set /a UP=%%a
set "AIE="
for /f "tokens=3" %%a in ('reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer" /v AlwaysInstallElevated 2^>nul') do set "AIE=%%a"
if !UP! GTR 0 ( set "RESULT=FAIL" & set "ACTUAL=Unquoted service paths: !UP! found" )
if "!AIE!"=="0x1" ( set "RESULT=FAIL" & set "ACTUAL=!ACTUAL! / AlwaysInstallElevated ENABLED (risky)" )
if !UP! EQU 0 if not "!AIE!"=="0x1" ( set "RESULT=PASS" & set "ACTUAL=No unquoted service paths or AlwaysInstallElevated found" )
call :add "24" "User Access Control" "Privilege escalation checks" "!RESULT!" "!ACTUAL!" "Critical"

REM ============================================================
echo [25/60] CMD access
set "RESULT=PASS"
set "ACTUAL=CMD access open"
for /f "tokens=3" %%a in ('reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v DisableCMD 2^>nul') do set "DCMD=%%a"
if not defined DCMD for /f "tokens=3" %%a in ('reg query "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v DisableCMD 2^>nul') do set "DCMD=%%a"
if "!DCMD!"=="0x1" ( set "RESULT=INFO" & set "ACTUAL=CMD restricted (DisableCMD=1)" )
call :add "25" "Execution Control" "CMD access" "!RESULT!" "!ACTUAL!" "Medium"

REM ============================================================
echo [26/60] PowerShell access
set "RESULT=WARNING"
set "ACTUAL=PowerShell execution policy not set"
set "EXECPOL="
for /f "tokens=3" %%a in ('reg query "HKLM\SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell" /v ExecutionPolicy 2^>nul') do set "EXECPOL=%%a"
if not defined EXECPOL for /f "tokens=3" %%a in ('reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell" /v ExecutionPolicy 2^>nul') do set "EXECPOL=%%a"
if defined EXECPOL (
  set "ACTUAL=PowerShell execution policy: !EXECPOL!"
  if "!EXECPOL!"=="Restricted" set "RESULT=PASS"
  if "!EXECPOL!"=="AllSigned" set "RESULT=PASS"
  if "!EXECPOL!"=="RemoteSigned" set "RESULT=PASS"
)
call :add "26" "Execution Control" "PowerShell access" "!RESULT!" "!ACTUAL!" "Medium"

REM ============================================================
echo [27/60] PowerShell logging
set "RESULT=FAIL"
set "ACTUAL=PowerShell logging not configured"
set "SBL=" & set "ML=" & set "TRC="
for /f "tokens=3" %%a in ('reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /v EnableScriptBlockLogging 2^>nul') do set "SBL=%%a"
for /f "tokens=3" %%a in ('reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" /v EnableModuleLogging 2^>nul') do set "ML=%%a"
for /f "tokens=3" %%a in ('reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription" /v EnableTranscripting 2^>nul') do set "TRC=%%a"
set "ACTUAL=ScriptBlock=!SBL! Module=!ML! Transcription=!TRC!"
if "!SBL!"=="0x1" set "RESULT=PASS"
if "!ML!"=="0x1" set "RESULT=PASS"
if "!TRC!"=="0x1" set "RESULT=PASS"
call :add "27" "Execution Control" "PowerShell logging" "!RESULT!" "!ACTUAL!" "High"

REM ============================================================
echo [28/60] AppLocker / WDAC
set "RESULT=WARNING"
set "ACTUAL=AppLocker or WDAC not detected (static check)"
reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\SrpV2" /s 2>nul | findstr /i "REG_" >nul && ( set "RESULT=PASS" & set "ACTUAL=AppLocker policy configured in registry (SrpV2)" )
if "!RESULT!"=="WARNING" reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\SrpV2" >nul 2>nul && ( set "ACTUAL=AppLocker policy key present but empty (SrpV2)" )
if "!RESULT!"=="WARNING" if exist "%SystemRoot%\System32\AppLocker\*.xml" ( set "RESULT=PASS" & set "ACTUAL=AppLocker policy files present (System32\AppLocker)" )
if "!RESULT!"=="WARNING" if exist "%SystemRoot%\System32\CodeIntegrity\SIPolicy.p7b" ( set "RESULT=PASS" & set "ACTUAL=WDAC policy file present (SIPolicy.p7b)" )
call :add "28" "Execution Control" "AppLocker / WDAC" "!RESULT!" "!ACTUAL!" "High"

REM ============================================================
echo [29/60] Office macro policy
set "RESULT=WARNING"
set "ACTUAL=Office macro policy not found"
set "MBAD="
set "MFOUND="
for %%a in ("Word" "Excel" "PowerPoint") do (
  for /f "tokens=3" %%b in ('reg query "HKLM\SOFTWARE\Policies\Microsoft\Office\16.0\%%~a\Security" /v VBAWarnings 2^>nul') do (
    set "MFOUND=1"
    if not "%%b"=="0x4" if not "%%b"=="0x3" set "MBAD=!MBAD! %%~a=%%b"
  )
  for /f "tokens=3" %%b in ('reg query "HKLM\SOFTWARE\Policies\Microsoft\Office\15.0\%%~a\Security" /v VBAWarnings 2^>nul') do (
    set "MFOUND=1"
    if not "%%b"=="0x4" if not "%%b"=="0x3" set "MBAD=!MBAD! %%~a15=%%b"
  )
)
if defined MFOUND (
  if defined MBAD ( set "RESULT=FAIL" & set "ACTUAL=Macro settings insufficient (4=disable all, 3=signed only):!MBAD!" ) else ( set "RESULT=PASS" & set "ACTUAL=Office macros blocked or signed-only (VBAWarnings=3/4)" )
)
call :add "29" "Execution Control" "Office macro policy" "!RESULT!" "!ACTUAL!" "High"

REM ============================================================
echo [30/60] Windows Firewall profiles
set "FWOFF=0"
for /f %%a in ('netsh advfirewall show allprofiles state 2^>nul ^| find /c "OFF"') do set "FWOFF=%%a"
if !FWOFF! EQU 0 ( set "RESULT=PASS" & set "ACTUAL=All firewall profiles ON (netsh)" ) else ( set "RESULT=FAIL" & set "ACTUAL=!FWOFF! firewall profile state(s) OFF (netsh)" )
call :add "30" "Network Security" "Windows Firewall profiles" "!RESULT!" "!ACTUAL!" "Critical"

REM ============================================================
echo [31/60] RDP status
set "RESULT=WARNING"
set "ACTUAL=RDP status could not be read"
set "FDTS=" & set "NLA="
for /f "tokens=3" %%a in ('reg query "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server" /v fDenyTSConnections 2^>nul') do set "FDTS=%%a"
for /f "tokens=3" %%a in ('reg query "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v UserAuthentication 2^>nul') do set "NLA=%%a"
if "!FDTS!"=="0x1" ( set "RESULT=PASS" & set "ACTUAL=RDP disabled (fDenyTSConnections=1)" )
if "!FDTS!"=="0x0" (
  if "!NLA!"=="0x1" ( set "RESULT=WARNING" & set "ACTUAL=RDP enabled with NLA (UserAuthentication=1)" ) else ( set "RESULT=FAIL" & set "ACTUAL=RDP enabled without NLA" )
)
call :add "31" "Network Security" "RDP status" "!RESULT!" "!ACTUAL!" "High"

REM ============================================================
echo [32/60] WinRM status
set "RESULT=PASS"
set "ACTUAL=WinRM service not found"
sc query WinRM 2>nul | findstr /i /c:"RUNNING" >nul && ( set "RESULT=WARNING" & set "ACTUAL=WinRM service running" )
sc qc WinRM 2>nul | findstr /i /c:"DISABLED" >nul && ( set "RESULT=PASS" & set "ACTUAL=WinRM service disabled" )
sc qc WinRM 2>nul | findstr /i /c:"DEMAND_START" >nul && ( set "RESULT=WARNING" & set "ACTUAL=WinRM service stopped but start type is manual" )
sc qc WinRM 2>nul | findstr /i /c:"AUTO_START" >nul && ( set "RESULT=WARNING" & set "ACTUAL=WinRM service stopped but start type is automatic" )
call :add "32" "Network Security" "WinRM status" "!RESULT!" "!ACTUAL!" "Medium"

REM ============================================================
echo [33/60] SMBv1 check
set "RESULT=WARNING"
set "ACTUAL=SMB1 registry value absent (verify OS default)"
set "SMB1="
for /f "tokens=3" %%a in ('reg query "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" /v SMB1 2^>nul') do set "SMB1=%%a"
if "!SMB1!"=="0x0" ( set "RESULT=PASS" & set "ACTUAL=SMB1 disabled (registry value 0)" )
if "!SMB1!"=="0x1" ( set "RESULT=FAIL" & set "ACTUAL=SMB1 enabled (registry value 1)" )
if not defined SMB1 (
  ver 2>nul | findstr /c:"10.0" >nul && ( set "RESULT=PASS" & set "ACTUAL=SMB1 registry value absent; modern OS (10.0) defaults to disabled" )
  ver 2>nul | findstr /c:"6.0" >nul && ( set "RESULT=FAIL" & set "ACTUAL=SMB1 registry value absent; legacy OS (6.x) defaults to enabled" )
  ver 2>nul | findstr /c:"6.1" >nul && ( set "RESULT=FAIL" & set "ACTUAL=SMB1 registry value absent; legacy OS (6.x) defaults to enabled" )
  ver 2>nul | findstr /c:"6.2" >nul && ( set "RESULT=FAIL" & set "ACTUAL=SMB1 registry value absent; legacy OS (6.x) defaults to enabled" )
  ver 2>nul | findstr /c:"6.3" >nul && ( set "RESULT=FAIL" & set "ACTUAL=SMB1 registry value absent; legacy OS (6.x) defaults to enabled" )
)
call :add "33" "Network Security" "SMBv1 check" "!RESULT!" "!ACTUAL!" "Critical"

REM ============================================================
echo [34/60] Local shares
set "SHLIST="
set /a SHC=0
for /f "tokens=1" %%a in ('net share 2^>nul ^| findstr /r /b /c:"[A-Za-z$]" ^| findstr /v /c:"Payla" /c:"Share name" /c:"Komut" /c:"completed" /c:"-----"') do (
  set "SN=%%a"
  if not "!SN!"=="ADMIN$" if not "!SN!"=="C$" if not "!SN!"=="IPC$" if not "!SN!"=="print$" (
    set "SHLIST=!SHLIST! !SN!"
    set /a SHC+=1
  )
)
if !SHC! EQU 0 ( set "RESULT=PASS" & set "ACTUAL=No non-default shares found" ) else ( set "RESULT=WARNING" & set "ACTUAL=Non-default shares:!SHLIST!" )
call :add "34" "Network Security" "Local shares" "!RESULT!" "!ACTUAL!" "High"

REM ============================================================
echo [35/60] Anonymous/null session access
set "RESULT=FAIL"
set "RA=" & set "LB="
for /f "tokens=3" %%a in ('reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v RestrictAnonymous 2^>nul') do set "RA=%%a"
for /f "tokens=3" %%a in ('reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v LimitBlankPasswordUse 2^>nul') do set "LB=%%a"
if not defined LB set "LB=0x1"
set "ACTUAL=RestrictAnonymous=!RA!, LimitBlankPasswordUse=!LB!"
if "!RA!"=="0x1" if "!LB!"=="0x1" ( set "RESULT=PASS" & set "ACTUAL=RestrictAnonymous=1, LimitBlankPasswordUse=1" )
call :add "35" "Network Security" "Anonymous/null session access" "!RESULT!" "!ACTUAL!" "High"

REM ============================================================
echo [36/60] Credential Guard
set "RESULT=FAIL"
set "ACTUAL=Credential Guard not enabled"
set "CG="
for /f "tokens=3" %%a in ('reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v LsaCfgFlags 2^>nul') do set "CG=%%a"
if "!CG!"=="0x1" ( set "RESULT=PASS" & set "ACTUAL=Credential Guard enabled (LsaCfgFlags=1, with UEFI lock)" )
if "!CG!"=="0x2" ( set "RESULT=PASS" & set "ACTUAL=Credential Guard enabled (LsaCfgFlags=2, without UEFI lock)" )
if not defined CG ( set "RESULT=FAIL" & set "ACTUAL=Credential Guard not enabled (LsaCfgFlags absent)" )
call :add "36" "Credential Protection" "Credential Guard" "!RESULT!" "!ACTUAL!" "Critical"

REM ============================================================
echo [37/60] LSASS protection
set "RESULT=FAIL"
set "ACTUAL=LSASS protection not enabled (RunAsPPL missing or 0)"
set "PPL="
for /f "tokens=3" %%a in ('reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v RunAsPPL 2^>nul') do set "PPL=%%a"
if "!PPL!"=="0x1" ( set "RESULT=PASS" & set "ACTUAL=LSASS runs as protected process (RunAsPPL=1)" )
if "!PPL!"=="0x2" ( set "RESULT=PASS" & set "ACTUAL=LSASS runs as protected process (RunAsPPL=2)" )
call :add "37" "Credential Protection" "LSASS protection" "!RESULT!" "!ACTUAL!" "Critical"

REM ============================================================
echo [38/60] Cached domain logon count
set "RESULT=FAIL"
set "ACTUAL=CachedLogonsCount not set (default 10)"
set "CLC="
for /f "tokens=3" %%a in ('reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v CachedLogonsCount 2^>nul') do set "CLC=%%a"
if defined CLC (
  set "ACTUAL=CachedLogonsCount=!CLC!"
  if "!CLC!"=="0" set "RESULT=PASS"
  if "!CLC!"=="1" set "RESULT=PASS"
  if !CLC! LEQ 2 if "!RESULT!"=="FAIL" set "RESULT=WARNING"
)
call :add "38" "Credential Protection" "Cached domain logon count" "!RESULT!" "!ACTUAL!" "High"

REM ============================================================
echo [39/60] Stored credentials
set "CREDS=0"
for /f %%a in ('cmdkey /list 2^>nul ^| findstr /c:"Target:" /c:"LegacyGeneric:" /c:"Domain:" /c:"WindowsLive:" /c:"MicrosoftAccount:" ^| find /c /v ""') do set "CREDS=%%a"
if !CREDS! EQU 0 ( set "RESULT=PASS" & set "ACTUAL=No stored credentials found" ) else ( set "RESULT=WARNING" & set "ACTUAL=!CREDS! stored credentials found (cmdkey /list)" )
call :add "39" "Credential Protection" "Stored credentials" "!RESULT!" "!ACTUAL!" "High"

REM ============================================================
echo [40/60] Browser password save policy
set "RESULT=WARNING"
set "ACTUAL=No browser password policy found (Chrome/Edge)"
set "CPW=" & set "EPW="
for /f "tokens=3" %%a in ('reg query "HKLM\SOFTWARE\Policies\Google\Chrome" /v PasswordManagerEnabled 2^>nul') do set "CPW=%%a"
for /f "tokens=3" %%a in ('reg query "HKLM\SOFTWARE\Policies\Microsoft\Edge" /v PasswordManagerEnabled 2^>nul') do set "EPW=%%a"
if defined CPW set "ACTUAL=Chrome PasswordManagerEnabled=!CPW!"
if defined EPW set "ACTUAL=!ACTUAL! Edge PasswordManagerEnabled=!EPW!"
if defined CPW if "!CPW!"=="0x0" set "RESULT=PASS"
if defined EPW if "!EPW!"=="0x0" set "RESULT=PASS"
if defined CPW if not "!CPW!"=="0x0" if "!RESULT!"=="PASS" set "RESULT=FAIL"
if defined EPW if not "!EPW!"=="0x0" if "!RESULT!"=="PASS" set "RESULT=FAIL"
call :add "40" "Data Protection" "Browser password save policy" "!RESULT!" "!ACTUAL!" "Medium"

REM ============================================================
echo [41/60] Proxy / web filtering bypass
set "PROXY="
for /f "tokens=3" %%a in ('reg query "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyEnable 2^>nul') do set "PROXY=%%a"
if "!PROXY!"=="0x1" ( call :add "41" "Network Security" "Proxy / web filtering bypass" "MANUAL" "Proxy enabled. Bypass testing requires manual verification" "High" ) else ( call :add "41" "Network Security" "Proxy / web filtering bypass" "MANUAL" "Proxy not configured. Manual check required" "High" )

REM ============================================================
echo [42/60] DNS settings and DoH policy
set "DNSV="
wmic nicconfig where "IPEnabled=True" get DNSServerSearchOrder /value 2>nul > "%TMPF%\dns.txt"
for /f "tokens=*" %%a in ('type "%TMPF%\dns.txt" 2^>nul ^| findstr /i /c:"DNSServerSearchOrder"') do set "DNSV=%%a"
if defined DNSV set DNSV=!DNSV:"=!
set "DOH="
for /f "tokens=3" %%a in ('reg query "HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters" /v EnableAutoDoh 2^>nul') do set "DOH=%%a"
if "!DOH!"=="0x2" ( set "DOHSTAT=DoH enabled" ) else ( set "DOHSTAT=DoH not configured" )
if defined DNSV ( call :add "42" "Network Security" "DNS settings and DoH policy" "MANUAL" "DNS: !DNSV! / !DOHSTAT!. Corporate DNS compliance requires manual verification" "High" ) else ( call :add "42" "Network Security" "DNS settings and DoH policy" "MANUAL" "DNS servers could not be read / !DOHSTAT!" "High" )

REM ============================================================
echo [43/60] DLP application check
set "DLP="
for %%s in (edpa dgagent kvoop wdcpf DlpService MFEDLP DLPAgent EPPClientService DeviceLockService Code42Service) do (
  sc query %%s 2>nul | findstr /i /c:"RUNNING" >nul && set "DLP=!DLP! %%s"
)
for %%p in (edpa.exe dgagent.exe dgmain.exe wdcpf.exe kvoop.exe fcag.exe fcagswipe.exe fcanalyzer.exe zsatunnel.exe zsaservice.exe code42.exe eppservice.exe devicelockservice.exe dlp.exe) do (
  tasklist /FI "IMAGENAME eq %%p" 2>nul | findstr /i "%%p" >nul && set "DLP=!DLP! %%p-process"
)
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" /s /f "Data Loss" 2>nul | findstr /i /c:"DisplayName" >nul && set "DLP=!DLP! DLP-App-Found"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" /s /f "Digital Guardian" 2>nul | findstr /i /c:"DisplayName" >nul && set "DLP=!DLP! DLP-App-Found"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" /s /f "Forcepoint" 2>nul | findstr /i /c:"DisplayName" >nul && set "DLP=!DLP! DLP-App-Found"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" /s /f "Code42" 2>nul | findstr /i /c:"DisplayName" >nul && set "DLP=!DLP! DLP-App-Found"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" /s /f "DeviceLock" 2>nul | findstr /i /c:"DisplayName" >nul && set "DLP=!DLP! DLP-App-Found"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" /s /f "Endpoint Protector" 2>nul | findstr /i /c:"DisplayName" >nul && set "DLP=!DLP! DLP-App-Found"
if defined DLP ( set "RESULT=PASS" & set "ACTUAL=DLP agent detected:!DLP!" ) else ( set "RESULT=WARNING" & set "ACTUAL=No local DLP agent detected. Network-based DLP requires manual verification" )
call :add "43" "DLP Controls" "DLP application check" "!RESULT!" "!ACTUAL!" "Critical"

REM ============================================================
echo [44/60] USB storage DLP test
set "RESULT=WARNING"
set "ACTUAL=USB storage restriction not detected"
set "USBS="
for /f "tokens=3" %%a in ('reg query "HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR" /v Start 2^>nul') do set "USBS=%%a"
if "!USBS!"=="0x4" ( set "RESULT=PASS" & set "ACTUAL=USB storage service disabled (Start=4)" )
if "!RESULT!"=="WARNING" (
  reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}" /v Deny_Read 2>nul | findstr "0x1" >nul && ( set "RESULT=PASS" & set "ACTUAL=Removable storage Deny_Read policy configured" )
  reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}" /v Deny_Write 2>nul | findstr "0x1" >nul && ( set "RESULT=PASS" & set "ACTUAL=Removable storage Deny_Write policy configured" )
)
call :add "44" "DLP Controls" "USB storage DLP test" "!RESULT!" "!ACTUAL!" "High"

REM ============================================================
echo [45/60] Cloud upload DLP test
call :add "45" "DLP Controls" "Cloud upload DLP test" "MANUAL" "Test OneDrive, Google Drive, Dropbox uploads manually" "High"

REM ============================================================
echo [46/60] Email DLP test
call :add "46" "DLP Controls" "Email DLP test" "MANUAL" "Test sending sensitive data to external address manually" "High"

REM ============================================================
echo [47/60] Clipboard / copy-paste DLP
call :add "47" "DLP Controls" "Clipboard / copy-paste DLP" "MANUAL" "Clipboard DLP requires manual test or DLP agent" "Medium"

REM ============================================================
echo [48/60] Printer / screenshot DLP
call :add "48" "DLP Controls" "Printer / screenshot DLP" "MANUAL" "Printer and screenshot DLP requires manual test" "Medium"

REM ============================================================
echo [49/60] Screen lock policy
set "RESULT=WARNING"
set "ACTUAL=Screen lock settings could not be read"
set "SSA=" & set "SSS=" & set "SST=" & set "MIT="
for /f "tokens=3" %%a in ('reg query "HKCU\Control Panel\Desktop" /v ScreenSaveActive 2^>nul') do set "SSA=%%a"
for /f "tokens=3" %%a in ('reg query "HKCU\Control Panel\Desktop" /v ScreenSaverIsSecure 2^>nul') do set "SSS=%%a"
for /f "tokens=3" %%a in ('reg query "HKCU\Control Panel\Desktop" /v ScreenSaveTimeOut 2^>nul') do set "SST=%%a"
for /f "tokens=3" %%a in ('reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v InactivityTimeoutSecs 2^>nul') do set "MIT=%%a"
set "ACTUAL=Screensaver Active=!SSA! Secure=!SSS! Timeout=!SST!s / MachineInactivity=!MIT!s"
set "LOCKOK="
if "!SSA!"=="1" if "!SSS!"=="1" if defined SST if !SST! LEQ 900 set "LOCKOK=1"
if defined MIT if !MIT! GEQ 1 if !MIT! LEQ 900 set "LOCKOK=1"
if defined LOCKOK set "RESULT=PASS"
if not defined LOCKOK if "!SSA!"=="0" if not defined MIT ( set "RESULT=FAIL" & set "ACTUAL=ScreenSaver disabled and no machine inactivity lock (!ACTUAL!)" )
if not defined LOCKOK if defined SSA if not "!SSS!"=="1" if not defined MIT ( set "RESULT=FAIL" & set "ACTUAL=ScreenSaver not secure and no machine inactivity lock (!ACTUAL!)" )
call :add "49" "User Access Control" "Screen lock policy" "!RESULT!" "!ACTUAL!" "High"

REM ============================================================
echo [50/60] Auto-login check
set "RESULT=PASS"
set "ACTUAL=Auto-logon disabled"
set "AAL="
for /f "tokens=3" %%a in ('reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AutoAdminLogon 2^>nul') do set "AAL=%%a"
if "!AAL!"=="1" ( set "RESULT=FAIL" & set "ACTUAL=Auto-logon ENABLED (AutoAdminLogon=1)" )
call :add "50" "User Access Control" "Auto-login check" "!RESULT!" "!ACTUAL!" "Critical"

REM ============================================================
echo [51/60] Autorun / AutoPlay
set "RESULT=WARNING"
set "ACTUAL=AutoRun policy not found (default settings)"
set "NDTAR="
for /f "tokens=3" %%a in ('reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v NoDriveTypeAutoRun 2^>nul') do set "NDTAR=%%a"
if "!NDTAR!"=="0xff" ( set "RESULT=PASS" & set "ACTUAL=AutoRun disabled for all drives (NoDriveTypeAutoRun=0xff)" )
if defined NDTAR if not "!NDTAR!"=="0xff" ( set "RESULT=WARNING" & set "ACTUAL=NoDriveTypeAutoRun=!NDTAR!" )
call :add "51" "Execution Control" "Autorun / AutoPlay" "!RESULT!" "!ACTUAL!" "High"

REM ============================================================
echo [52/60] Bluetooth status
set "RESULT=PASS"
set "ACTUAL=Bluetooth service not found"
sc query bthserv 2>nul | findstr /i /c:"RUNNING" >nul && ( set "RESULT=WARNING" & set "ACTUAL=Bluetooth service running" )
call :add "52" "Network Security" "Bluetooth status" "!RESULT!" "!ACTUAL!" "Medium"

REM ============================================================
echo [53/60] Advanced audit policy
set "RESULT=WARNING"
set "ACTUAL=Advanced audit policy could not be read"
if exist "%SystemRoot%\System32\GroupPolicy\Machine\Microsoft Windows NT\Audit\audit.csv" (
  for /f %%a in ('findstr /b /c:"Machine," "%SystemRoot%\System32\GroupPolicy\Machine\Microsoft Windows NT\Audit\audit.csv" 2^>nul ^| findstr /v /r /c:",0 *$" ^| find /c /v ""') do set "AUC=%%a"
  if !AUC! GTR 5 ( set "RESULT=PASS" & set "ACTUAL=!AUC! audit categories enabled (audit.csv)" ) else ( set "RESULT=WARNING" & set "ACTUAL=Only !AUC! audit categories enabled (audit.csv)" )
) else (
  auditpol /get /category:* 2>&1 | findstr /i /c:"Error" >nul && (
    wevtutil gl Security 2>nul | findstr /i /c:"enabled: true" >nul && ( set "ACTUAL=Audit policy requires admin, but Security event log channel is enabled (wevtutil)" ) || ( set "ACTUAL=Audit policy requires admin to read" )
  ) || (
    for /f %%a in ('auditpol /get /category:* 2^>nul ^| find /c "Success"') do set "AUC2=%%a"
    if !AUC2! GTR 5 ( set "RESULT=PASS" & set "ACTUAL=!AUC2! categories with Success auditing (auditpol)" ) else ( set "RESULT=WARNING" & set "ACTUAL=!AUC2! categories with Success auditing (auditpol, localized output may hide matches)" )
  )
)
call :add "53" "Logging and Monitoring" "Advanced audit policy" "!RESULT!" "!ACTUAL!" "High"

REM ============================================================
echo [54/60] Process creation logging
set "RESULT=FAIL"
set "ACTUAL=Process Creation auditing not detected"
set "CLOG="
for /f "tokens=3" %%a in ('reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled 2^>nul') do set "CLOG=%%a"
if exist "%SystemRoot%\System32\GroupPolicy\Machine\Microsoft Windows NT\Audit\audit.csv" (
  findstr /c:"0CCE922B-69AE-11D9-BED3-505054503030" "%SystemRoot%\System32\GroupPolicy\Machine\Microsoft Windows NT\Audit\audit.csv" 2>nul | findstr /v /r /c:",0 *$" >nul && (
    if "!CLOG!"=="0x1" ( set "RESULT=PASS" & set "ACTUAL=Process Creation auditing enabled with command line (audit.csv + registry)" ) else ( set "RESULT=WARNING" & set "ACTUAL=Process Creation auditing enabled but command line logging off (audit.csv)" )
  ) || ( set "ACTUAL=Process Creation auditing disabled in audit.csv" )
) else (
  auditpol /get /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" 2>&1 | findstr /i /c:"Error" >nul && (
    sc query Sysmon 2>nul | findstr /i /c:"RUNNING" >nul && ( set "RESULT=WARNING" & set "ACTUAL=Audit policy requires admin, but Sysmon service is running (verify EventID 1 logging)" ) || ( set "RESULT=WARNING" & set "ACTUAL=Process Creation audit policy requires admin to read" )
  ) || (
    auditpol /get /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" 2>nul | findstr /i /c:"Success" >nul && (
      if "!CLOG!"=="0x1" ( set "RESULT=PASS" & set "ACTUAL=Process Creation auditing enabled with command line (auditpol + registry)" ) else ( set "RESULT=WARNING" & set "ACTUAL=Process Creation auditing enabled but command line logging off" )
    ) || ( set "ACTUAL=Process Creation auditing disabled (auditpol)" )
  )
)
call :add "54" "Logging and Monitoring" "Process creation logging" "!RESULT!" "!ACTUAL!" "High"

REM ============================================================
echo [55/60] Time synchronization
set "RESULT=FAIL"
set "ACTUAL=W32Time service not running"
sc query w32time 2>nul | findstr /i /c:"RUNNING" >nul && ( set "RESULT=PASS" & set "ACTUAL=W32Time service running" )
call :add "55" "Logging and Monitoring" "Time synchronization" "!RESULT!" "!ACTUAL!" "Medium"

REM ============================================================
echo [56/60] Attack Surface Reduction rules
set "ASR=0"
for /f %%a in ('reg query "HKLM\SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules" /s 2^>nul ^| find /c "REG_"') do set "ASR=%%a"
if !ASR! GTR 0 ( set "RESULT=PASS" & set "ACTUAL=!ASR! ASR rule entries configured" ) else ( set "RESULT=FAIL" & set "ACTUAL=ASR rules not configured" )
call :add "56" "Endpoint Protection" "Attack Surface Reduction rules" "!RESULT!" "!ACTUAL!" "High"

REM ============================================================
echo [57/60] Controlled Folder Access
set "RESULT=FAIL"
set "ACTUAL=Controlled Folder Access disabled (no registry value, default)"
set "CFA="
for /f "tokens=3" %%a in ('reg query "HKLM\SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access" /v EnableControlledFolderAccess 2^>nul') do set "CFA=%%a"
if "!CFA!"=="0x1" ( set "RESULT=PASS" & set "ACTUAL=Controlled Folder Access enabled" )
if "!CFA!"=="0x0" ( set "RESULT=FAIL" & set "ACTUAL=Controlled Folder Access disabled" )
if "!CFA!"=="0x2" ( set "RESULT=WARNING" & set "ACTUAL=Controlled Folder Access in audit mode" )
call :add "57" "Endpoint Protection" "Controlled Folder Access" "!RESULT!" "!ACTUAL!" "High"

REM ============================================================
echo [58/60] Local sensitive file search
set /a SENSC=0
for %%e in (kdbx kdb pst ost pem key ppk pfx p12 ovpn wallet rdp rdg env) do (
  for /f %%a in ('dir /b "%USERPROFILE%\*.%%e" 2^>nul ^| find /c /v ""') do set /a SENSC+=%%a
)
for %%d in (Desktop Downloads Documents) do (
  if exist "%USERPROFILE%\%%d" (
    for /f %%a in ('dir /s /b "%USERPROFILE%\%%d" 2^>nul ^| findstr /i /r /c:"\.kdbx$" /c:"\.kdb$" /c:"\.pst$" /c:"\.ost$" /c:"\.pem$" /c:"\.key$" /c:"\.ppk$" /c:"\.pfx$" /c:"\.p12$" /c:"\.ovpn$" /c:"\.rdg$" /c:"\.wallet$" /c:"\.rdp$" /c:"\.env$" /c:"\.sql$" /c:"\.dmp$" /c:"id_rsa" /c:"id_dsa" /c:"id_ed25519" /c:"password" /c:"credential" /c:"secret" /c:"htpasswd" ^| find /c /v ""') do set /a SENSC+=%%a
  )
)
if !SENSC! EQU 0 ( set "RESULT=PASS" & set "ACTUAL=No sensitive files found in profile root or Desktop/Downloads/Documents" ) else ( set "RESULT=WARNING" & set "ACTUAL=!SENSC! sensitive files found in profile root or Desktop/Downloads/Documents (kdbx, pst, pem, key, pfx, ovpn, env, sql, id_rsa, password, credential, etc.)" )
call :add "58" "Data Protection" "Local sensitive file search" "!RESULT!" "!ACTUAL!" "High"

REM ============================================================
echo [59/60] Remote Assistance / Quick Assist
set "RESULT=PASS"
set "ACTUAL=Remote Assistance disabled"
set "RAE="
for /f "tokens=3" %%a in ('reg query "HKLM\SYSTEM\CurrentControlSet\Control\Remote Assistance" /v fAllowToGetHelp 2^>nul') do set "RAE=%%a"
if "!RAE!"=="0x1" ( set "RESULT=FAIL" & set "ACTUAL=Remote Assistance ENABLED (fAllowToGetHelp=1)" )
dir /b "%SystemRoot%\SystemApps" 2>nul | findstr /i "QuickAssist" >nul && set "ACTUAL=!ACTUAL! / Quick Assist installed" || set "ACTUAL=!ACTUAL! / Quick Assist not installed"
call :add "59" "Network Security" "Remote Assistance / Quick Assist" "!RESULT!" "!ACTUAL!" "High"

REM ============================================================
echo [60/60] Can user install software?
set "RESULT=WARNING"
set "ACTUAL=Software installation capability could not be determined"
set "DMSI="
for /f "tokens=3" %%a in ('reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer" /v DisableMSI 2^>nul') do set "DMSI=%%a"
if "!DMSI!"=="0x1" ( set "RESULT=PASS" & set "ACTUAL=MSI installer restricted (DisableMSI=1)" )
if "!DMSI!"=="0x2" ( set "RESULT=PASS" & set "ACTUAL=MSI installer restricted (DisableMSI=2)" )
if "!RESULT!"=="WARNING" (
  if "!ISADMIN!"=="yes" ( set "RESULT=MANUAL" & set "ACTUAL=Elevated session: write test not meaningful. Verify standard user rights manually" ) else (
    (echo test)> "%ProgramFiles%\__secaudit.tmp" 2>nul && ( del "%ProgramFiles%\__secaudit.tmp" >nul 2>nul & set "RESULT=FAIL" & set "ACTUAL=User can write to Program Files (no MSI restriction)" ) || ( set "RESULT=PASS" & set "ACTUAL=User cannot write to Program Files" )
  )
)
call :add "60" "Execution Control" "Can user install software?" "!RESULT!" "!ACTUAL!" "High"

REM ============================================================
echo.
echo ================================================================
echo  REPORT SUMMARY
echo ================================================================
echo  PASS    : !PASS!
echo  FAIL    : !FAIL!
echo  WARNING : !WARN!
echo  MANUAL  : !MAN!
echo  Report  : %OUTCSV%
echo ================================================================

del "%TMPF%\*.txt" >nul 2>nul
del "%TMPF%\*.cfg" >nul 2>nul
endlocal
exit /b 0
