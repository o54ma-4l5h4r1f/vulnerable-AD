#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Fix NT_STATUS_ACCESS_DENIED by enabling anonymous LDAP/RPC access,
    disabling SMB signing, and enabling SMBv1 on Windows Server 2016.

.DESCRIPTION
    Covers every layer that causes NT_STATUS_ACCESS_DENIED or blocks
    unauthenticated enumeration:
      - Anonymous LDAP queries (no signing, no channel binding)
      - Anonymous RPC / null-session pipes and shares
      - NTLMv1 + LM hash downgrade (removes signing negotiation)
      - SMB signing disabled on both server and client
      - SMBv1 enabled (required by many legacy pentest tools)
      - Firewall rules opened for SMB (445), LDAP (389/636), RPC (135)

.EXAMPLE
    .\enable-anon-smb.ps1

    Run directly on the target DC/server as Administrator.
    No reboot required for most settings; SMBv1 may need a reboot.
#>

Set-StrictMode -Off
$ErrorActionPreference = "SilentlyContinue"

function Write-Good { param($s) Write-Host "[+] $s" -ForegroundColor Green  }
function Write-Bad  { param($s) Write-Host "[-] $s" -ForegroundColor Red    }
function Write-Info { param($s) Write-Host "[*] $s" -ForegroundColor Cyan   }
function Write-Head { param($s) Write-Host "`n=== $s ===" -ForegroundColor Yellow }

Write-Host @"

  _____   _   _  _____   ___  _   _      _    _   _  ___  _   _
 |  _  | | \ | ||_   _| / __|| | | |    / \  | \ | |/ _ \| \ | |
 | |_| | |  \| |  | |  | (__ | |_| |   / _ \ |  \| | | | |  \| |
 |_____| |_|\__|  |_|   \___| \___/   /_/ \_\|_|\__|\_|_/|_|\__|

  Anonymous LDAP + RPC + SMBv1 Enabler  |  Lab Use Only
"@ -ForegroundColor Magenta

# -----------------------------------------------------------------------
# 1. ANONYMOUS / NULL-SESSION RPC ACCESS
#    Root cause of NT_STATUS_ACCESS_DENIED on SMB/RPC enumeration
# -----------------------------------------------------------------------
Write-Head "Anonymous RPC / Null-Session Access"

$lsaKey = "HKLM:\SYSTEM\CurrentControlSet\Control\LSA"

# Allow anonymous enumeration of SAM accounts and shares
Set-ItemProperty -Path $lsaKey -Name "RestrictAnonymous"         -Value 0 -Type DWord -Force
Write-Good "RestrictAnonymous = 0  (anonymous SAM enumeration allowed)"

Set-ItemProperty -Path $lsaKey -Name "RestrictAnonymousSAM"      -Value 0 -Type DWord -Force
Write-Good "RestrictAnonymousSAM = 0  (anonymous SAM access allowed)"

Set-ItemProperty -Path $lsaKey -Name "EveryoneIncludesAnonymous" -Value 1 -Type DWord -Force
Write-Good "EveryoneIncludesAnonymous = 1  (ANONYMOUS LOGON in Everyone group)"

# Disable LM hash restriction (required for NTLMv1 and LM auth to work)
Set-ItemProperty -Path $lsaKey -Name "NoLMHash" -Value 0 -Type DWord -Force
Write-Good "NoLMHash = 0  (LM hashes stored and transmitted)"

# LmCompatibilityLevel 0 = Send LM+NTLM, never NTLMv2
# This stops the server from requiring NTLMv2 which blocks null sessions
Set-ItemProperty -Path $lsaKey -Name "LmCompatibilityLevel" -Value 0 -Type DWord -Force
Write-Good "LmCompatibilityLevel = 0  (LM + NTLMv1, no NTLMv2 requirement)"

# RestrictRemoteSam  -  Windows Server 2016+ blocks SAMR calls (querydispinfo,
# enumdomusers, RID cycling) via this SDDL even when RestrictAnonymousSAM=0.
# Step 1: remove from live registry immediately.
Remove-ItemProperty -Path $lsaKey -Name "RestrictRemoteSam" -Force -ErrorAction SilentlyContinue
Write-Good "RestrictRemoteSam removed from registry"

# Step 2: remove it from the Default Domain Controllers Policy GptTmpl.inf.
# On a DC, domain GPO settings (processed by scecli every ~90 min) overwrite
# direct registry edits  -  so the registry fix above is wiped on the next
# gpupdate unless we also purge the setting from the GPO's security template.
Write-Info "Patching Default Domain Controllers Policy GptTmpl.inf..."
try {
    $dcGpo        = Get-GPO -Name "Default Domain Controllers Policy" -ErrorAction Stop
    $gpoGuidFmt   = "{$($dcGpo.Id.ToString().ToUpper())}"
    $domainDns    = (Get-ADDomain -ErrorAction Stop).DNSRoot
    $gptTmplPath  = "\\$domainDns\SYSVOL\$domainDns\Policies\$gpoGuidFmt\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
    $gptIniPath   = "\\$domainDns\SYSVOL\$domainDns\Policies\$gpoGuidFmt\GPT.ini"

    if (Test-Path $gptTmplPath) {
        $raw     = [System.IO.File]::ReadAllText($gptTmplPath, [System.Text.Encoding]::Unicode)
        # Remove the RestrictRemoteSam=... line from the [Registry Values] block
        $cleaned = $raw -replace "(?im)^MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\RestrictRemoteSam=.*\r?\n", ""
        if ($cleaned -ne $raw) {
            [System.IO.File]::WriteAllText($gptTmplPath, $cleaned, [System.Text.Encoding]::Unicode)
            Write-Good "RestrictRemoteSam removed from GptTmpl.inf (GPO will no longer re-apply it)"
        } else {
            Write-Info "RestrictRemoteSam not present in GptTmpl.inf (already clean)"
        }

        # Bump GPT.ini version so domain members (including this DC) pick up the change
        if (Test-Path $gptIniPath) {
            $ini = Get-Content $gptIniPath -Raw
            if ($ini -match "Version=(\d+)") {
                $newVer = [int]$Matches[1] + 1
                $ini    = $ini -replace "Version=\d+", "Version=$newVer"
                [System.IO.File]::WriteAllText($gptIniPath, $ini, [System.Text.Encoding]::ASCII)
                Write-Good "GPT.ini version bumped to $newVer"
            }
        }

        # Apply the corrected GPO immediately  -  after this, gpupdate will no
        # longer restore RestrictRemoteSam on refresh cycles.
        gpupdate /force /quiet 2>$null
        # Re-delete from registry in case gpupdate re-applied a stale cached version
        Remove-ItemProperty -Path $lsaKey -Name "RestrictRemoteSam" -Force -ErrorAction SilentlyContinue
        Write-Good "gpupdate applied  -  RestrictRemoteSam fix is now GPO-persistent"
    } else {
        Write-Bad "GptTmpl.inf not found at: $gptTmplPath"
    }
} catch {
    Write-Bad "GPO patch failed: $_  -  registry-only fix applied (may reset on gpupdate)"
}

# Disable LSASS protection (RunAsPPL) so tools can interact with it
Set-ItemProperty -Path $lsaKey -Name "RunAsPPL"    -Value 0 -Type DWord -Force
Set-ItemProperty -Path $lsaKey -Name "LsaCfgFlags" -Value 0 -Type DWord -Force
Write-Good "LSA protection (RunAsPPL / Credential Guard) disabled"

# Disable NTLM minimum session security (removes signing/sealing requirement)
$msvKey = "HKLM:\SYSTEM\CurrentControlSet\Control\LSA\MSV1_0"
If (-not (Test-Path $msvKey)) { New-Item -Path $msvKey -Force | Out-Null }
Set-ItemProperty -Path $msvKey -Name "NTLMMinClientSec" -Value 0 -Type DWord -Force
Set-ItemProperty -Path $msvKey -Name "NTLMMinServerSec" -Value 0 -Type DWord -Force
Write-Good "NTLM minimum session security = 0  (no signing/sealing required)"

# -----------------------------------------------------------------------
# 2. NULL SESSION PIPES AND SHARES
#    These are the named pipes accessible without authentication.
#    Missing pipes here is another common cause of ACCESS_DENIED.
# -----------------------------------------------------------------------
Write-Head "Null Session Pipes and Shares"

$srvKey = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"

$nullPipes = @(
    "netlogon",   # domain logon
    "samr",       # SAM remote (user enumeration)
    "lsarpc",     # LSA RPC (policy enumeration)
    "browser",    # browser service
    "srvsvc",     # server service (share enumeration)
    "wkssvc",     # workstation service
    "msacls",     # MS ACL
    "winreg",     # remote registry
    "ntsvcs",     # NT services
    "svcctl",     # service control
    "spoolss",    # print spooler (PrintNightmare-adjacent)
    "atsvc"       # task scheduler
)

Set-ItemProperty -Path $srvKey -Name "NullSessionPipes"        -Value $nullPipes -Type MultiString -Force
Write-Good "Null session pipes set: $($nullPipes -join ', ')"

$nullShares = @("IPC$","NETLOGON","SYSVOL","C$","ADMIN$")
Set-ItemProperty -Path $srvKey -Name "NullSessionShares"       -Value $nullShares -Type MultiString -Force
Write-Good "Null session shares set: $($nullShares -join ', ')"

Set-ItemProperty -Path $srvKey -Name "RestrictNullSessAccess"  -Value 0 -Type DWord -Force
Write-Good "RestrictNullSessAccess = 0  (null session access unrestricted)"

# -----------------------------------------------------------------------
# 3. ANONYMOUS LDAP ACCESS
#    Fixes ACCESS_DENIED on LDAP bind attempts from tools like
#    ldapsearch, windapsearch, BloodHound, enum4linux, etc.
# -----------------------------------------------------------------------
Write-Head "Anonymous LDAP Access"

$ntdsKey = "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters"
If (-not (Test-Path $ntdsKey)) { New-Item -Path $ntdsKey -Force | Out-Null }

# 0 = no signing required  (default on 2016 is 1=negotiate, which blocks anon)
Set-ItemProperty -Path $ntdsKey -Name "LDAPServerIntegrity"      -Value 0 -Type DWord -Force
Write-Good "LDAPServerIntegrity = 0  (LDAP signing NOT required)"

# 0 = channel binding not required
Set-ItemProperty -Path $ntdsKey -Name "LdapEnforceChannelBinding" -Value 0 -Type DWord -Force
Write-Good "LdapEnforceChannelBinding = 0  (LDAP channel binding NOT required)"

# DSA Heuristics "0000002" sets the 7th char to 2, enabling anonymous LDAP reads
# This is the primary switch that allows tools to query AD without credentials
Set-ItemProperty -Path $ntdsKey -Name "DSA Heuristics" -Value "0000002" -Type String -Force
Write-Good "DSA Heuristics = '0000002'  (anonymous LDAP enumeration enabled)"

# Allow LDAP on port 389 to answer unauthenticated queries
# (controls whether an anonymous bind can read rootDSE and base objects)
$anonymousSafeKey = "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters"
Set-ItemProperty -Path $anonymousSafeKey -Name "Allow Anonymous Access" -Value 1 -Type DWord -Force
Write-Good "Allow Anonymous Access = 1  (LDAP anonymous bind permitted)"

# Also configure via AD DS policy in registry if present
$ntdsPolicyKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\LDAP"
If (-not (Test-Path $ntdsPolicyKey)) { New-Item -Path $ntdsPolicyKey -Force | Out-Null }
Set-ItemProperty -Path $ntdsPolicyKey -Name "LDAPClientIntegrity" -Value 0 -Type DWord -Force
Write-Good "LDAP client policy integrity = 0  (clients don't need to sign either)"

# Restart the AD DS service to pick up LDAP changes immediately (no reboot needed)
Write-Info "Restarting NTDS service to apply LDAP changes..."
Restart-Service -Name "NTDS" -Force
Write-Good "NTDS service restarted"

# -----------------------------------------------------------------------
# 4. SMB SIGNING  -  DISABLE ON BOTH SERVER AND CLIENT
#    Required for NTLM relay attacks (Responder, ntlmrelayx, etc.)
# -----------------------------------------------------------------------
Write-Head "SMB Signing"

# Server-side: stop requiring signing from connecting clients
Set-SmbServerConfiguration -RequireSecuritySignature $false -EnableSecuritySignature $false -Confirm:$false -Force
Write-Good "SMB server signing: RequireSecuritySignature=False, EnableSecuritySignature=False"

# Client-side: stop offering/requiring signing when connecting out
Set-SmbClientConfiguration -RequireSecuritySignature $false -EnableSecuritySignature $false -Confirm:$false -Force
Write-Good "SMB client signing: RequireSecuritySignature=False, EnableSecuritySignature=False"

# Belt-and-suspenders via registry (survives policy refresh)
$smbServerKey = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
Set-ItemProperty -Path $smbServerKey -Name "RequireSecuritySignature" -Value 0 -Type DWord -Force
Set-ItemProperty -Path $smbServerKey -Name "EnableSecuritySignature"  -Value 0 -Type DWord -Force
Write-Good "SMB server signing disabled via registry"

$smbClientKey = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters"
Set-ItemProperty -Path $smbClientKey -Name "RequireSecuritySignature" -Value 0 -Type DWord -Force
Set-ItemProperty -Path $smbClientKey -Name "EnableSecuritySignature"  -Value 0 -Type DWord -Force
Write-Good "SMB client signing disabled via registry"

# -----------------------------------------------------------------------
# 5. SMBv1  -  ENABLE
#    Many older pentest tools (Metasploit EternalBlue, smbclient legacy,
#    enum4linux, etc.) require SMBv1 to function.
# -----------------------------------------------------------------------
Write-Head "SMBv1"

# Enable via PowerShell cmdlet (Windows Server 2016+)
$smbv1Result = Enable-WindowsOptionalFeature -Online -FeatureName "SMB1Protocol" -NoRestart -WarningAction SilentlyContinue
if ($smbv1Result) {
    Write-Good "SMBv1 Windows feature enabled (SMB1Protocol)"
} else {
    Write-Info "SMB1Protocol feature cmdlet returned null - applying registry method"
}

# Enable via registry (works regardless of feature state)
Set-ItemProperty -Path $smbServerKey -Name "SMB1" -Value 1 -Type DWord -Force
Write-Good "SMBv1 = 1 via registry (LanmanServer)"

# Also set via SMBServer config
Set-SmbServerConfiguration -EnableSMB1Protocol $true -Confirm:$false -Force
Write-Good "EnableSMB1Protocol = True via Set-SmbServerConfiguration"

# Ensure the MRxSmb10 driver is enabled (SMBv1 client-side driver)
$mrxKey = "HKLM:\SYSTEM\CurrentControlSet\services\mrxsmb10"
If (Test-Path $mrxKey) {
    Set-ItemProperty -Path $mrxKey -Name "Start" -Value 2 -Type DWord -Force
    Write-Good "MRxSmb10 driver Start = 2 (auto-start, SMBv1 client driver)"
} else {
    Write-Info "MRxSmb10 registry key not found (may not be installed as a driver)"
}

# -----------------------------------------------------------------------
# 6. FIREWALL  -  OPEN ALL RELEVANT PORTS
#    Uses ONLY netsh and registry  -  avoids Set-NetFirewallProfile and
#    New-NetFirewallRule which require MpsSvc (error 1753 when stopped).
# -----------------------------------------------------------------------
Write-Head "Firewall Rules"

# --- Registry: disable all profiles directly (works without MpsSvc) ---
$fwProfiles = @(
    "HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile",
    "HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile",
    "HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile"
)
foreach ($p in $fwProfiles) {
    If (Test-Path $p) {
        Set-ItemProperty -Path $p -Name "EnableFirewall"               -Value 0 -Type DWord -Force
        Set-ItemProperty -Path $p -Name "DisableNotifications"         -Value 1 -Type DWord -Force
        Set-ItemProperty -Path $p -Name "DoNotAllowExceptions"         -Value 0 -Type DWord -Force
        Set-ItemProperty -Path $p -Name "DisableUnicastResponsesToMulticastBroadcast" -Value 0 -Type DWord -Force
    }
}
Write-Good "Firewall disabled via registry (all three profiles)"

# --- netsh: also turn off all profiles and clear existing rules ---
netsh advfirewall set allprofiles state off           2>$null
netsh advfirewall set domainprofile state off         2>$null
netsh advfirewall set privateprofile state off        2>$null
netsh advfirewall set publicprofile state off         2>$null
Write-Good "Firewall disabled via netsh advfirewall (all profiles)"

# --- netsh: add explicit inbound allow rules (survives if fw gets re-enabled) ---
# netsh works even when MpsSvc is stopped  -  writes directly to policy store
$netshRules = @(
    @{ Name="Lab-SMB-445";     Proto="TCP"; Port="445"  },
    @{ Name="Lab-NetBIOS-137"; Proto="UDP"; Port="137"  },
    @{ Name="Lab-NetBIOS-138"; Proto="UDP"; Port="138"  },
    @{ Name="Lab-NetBIOS-139"; Proto="TCP"; Port="139"  },
    @{ Name="Lab-LDAP-389";    Proto="TCP"; Port="389"  },
    @{ Name="Lab-LDAPS-636";   Proto="TCP"; Port="636"  },
    @{ Name="Lab-RPC-135";     Proto="TCP"; Port="135"  },
    @{ Name="Lab-GC-3268";     Proto="TCP"; Port="3268" },
    @{ Name="Lab-GC-3269";     Proto="TCP"; Port="3269" },
    @{ Name="Lab-WinRM-5985";  Proto="TCP"; Port="5985" },
    @{ Name="Lab-WinRM-5986";  Proto="TCP"; Port="5986" },
    @{ Name="Lab-Kerberos-88"; Proto="TCP"; Port="88"   }
)

foreach ($r in $netshRules) {
    # Delete first (ignore error if not present), then re-add
    netsh advfirewall firewall delete rule name="$($r.Name)" 2>$null
    netsh advfirewall firewall add rule `
        name="$($r.Name)" `
        dir=in `
        action=allow `
        protocol=$($r.Proto) `
        localport=$($r.Port) `
        profile=any 2>$null
    Write-Good "Firewall allow rule (netsh): $($r.Name)  ($($r.Proto)/$($r.Port))"
}

# --- Stop and permanently disable MpsSvc (Windows Firewall service) ---
# Done LAST so netsh calls above still succeed
sc.exe config MpsSvc start= disabled 2>$null
sc.exe stop   MpsSvc                 2>$null
Write-Good "MpsSvc (Windows Firewall service) stopped and disabled"

# -----------------------------------------------------------------------
# 7. ADDITIONAL: ENABLE REMOTE REGISTRY (needed by some RPC tools)
# -----------------------------------------------------------------------
Write-Head "Remote Registry"

Set-Service -Name RemoteRegistry -StartupType Automatic
Start-Service -Name RemoteRegistry
Write-Good "RemoteRegistry service started and set to Automatic"

# -----------------------------------------------------------------------
# 8. RESTART SERVICES to pick up all changes without a full reboot
# -----------------------------------------------------------------------
Write-Head "Restarting Services"

$services = @("LanmanServer","LanmanWorkstation","Browser")
foreach ($svc in $services) {
    Restart-Service -Name $svc -Force -ErrorAction SilentlyContinue
    Write-Good "Restarted service: $svc"
}

# Enable NetBIOS over TCP/IP on all adapters so nbtstat/nmblookup can reach the DC
# (fixes "No reply from <IP>" in enum4linux nbtstat section)
$netAdapters = Get-WmiObject -Class Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True"
foreach ($adapter in $netAdapters) {
    # 0 = Enable NetBT via DHCP, 1 = Enable, 2 = Disable
    $adapter.SetTcpipNetbios(1) | Out-Null
}
Write-Good "NetBIOS over TCP/IP enabled on all adapters (nbtstat port 137/UDP active)"

# Also ensure lmhosts lookup is enabled
$netbiosKey = "HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters"
If (Test-Path $netbiosKey) {
    Set-ItemProperty -Path $netbiosKey -Name "EnableLMHOSTS" -Value 1 -Type DWord -Force
}
Write-Good "LMHosts lookup enabled"

# -----------------------------------------------------------------------
# SUMMARY
# -----------------------------------------------------------------------
Write-Host ""
Write-Host "================================================================" -ForegroundColor Magenta
Write-Host "  Configuration applied  -  test with:" -ForegroundColor White
Write-Host ""
Write-Host "  # Null session / RPC enumeration:" -ForegroundColor Gray
Write-Host "  rpcclient -U '' -N <TARGET>" -ForegroundColor Yellow
Write-Host "  enum4linux -a <TARGET>" -ForegroundColor Yellow
Write-Host ""
Write-Host "  # Anonymous LDAP:" -ForegroundColor Gray
Write-Host "  ldapsearch -x -H ldap://<TARGET> -b 'DC=lab,DC=local'" -ForegroundColor Yellow
Write-Host "  windapsearch -d <TARGET> --dc-ip <TARGET> -m users" -ForegroundColor Yellow
Write-Host ""
Write-Host "  # SMB (check signing = False):" -ForegroundColor Gray
Write-Host "  nmap --script smb2-security-mode -p 445 <TARGET>" -ForegroundColor Yellow
Write-Host "  smbclient -L //<TARGET>/ -U '' -N" -ForegroundColor Yellow
Write-Host "  smbmap -H <TARGET>" -ForegroundColor Yellow
Write-Host ""
Write-Host "  NOTE: SMBv1 changes may require a reboot to fully activate." -ForegroundColor Red
Write-Host "================================================================" -ForegroundColor Magenta
