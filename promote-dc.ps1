#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Promote a Windows Server 2016 machine to a Domain Controller
    with intentionally vulnerable configuration for lab/pentest training.

.DESCRIPTION
    1. Installs AD DS, DNS, and DHCP Windows features.
    2. Promotes the server to a DC (new forest or existing domain).
    3. Applies deliberately insecure settings:
       - Firewall disabled
       - Windows Defender disabled
       - Anonymous/null-session access enabled
       - Weak LDAP/SMB/Kerberos settings
       - WDigest cleartext credential caching
       - UAC disabled

.PARAMETER DomainName
    FQDN of the Active Directory domain to create (e.g. "lab.local")

.PARAMETER NetbiosName
    NetBIOS name for the domain (e.g. "LAB"). Defaults to first label of DomainName.

.PARAMETER SafeModePassword
    DSRM (Directory Services Restore Mode) password.
    Defaults to "P@ssw0rd123" for lab convenience.

.PARAMETER DomainMode
    AD functional level. Default is "WinThreshold" (Windows Server 2016).

.PARAMETER ForestMode
    Forest functional level. Default is "WinThreshold".

.PARAMETER InstallDHCP
    Switch to also install and configure DHCP (optional, default $false).

.EXAMPLE
    # Promote to new forest interactively:
    .\promote-dc.ps1 -DomainName "lab.local" -SafeModePassword "P@ssw0rd123"

.EXAMPLE
    # Non-interactive (lab automation):
    .\promote-dc.ps1 -DomainName "vuln.corp" -SafeModePassword "Lab123!" -InstallDHCP
#>

[CmdletBinding()]
Param(
    [Parameter(Mandatory=$True)]
    [ValidateNotNullOrEmpty()]
    [String]$DomainName,

    [String]$NetbiosName = "",

    [String]$SafeModePassword = "P@ssw0rd123",

    [ValidateSet("Win2008","Win2008R2","Win2012","Win2012R2","WinThreshold")]
    [String]$DomainMode = "WinThreshold",

    [ValidateSet("Win2008","Win2008R2","Win2012","Win2012R2","WinThreshold")]
    [String]$ForestMode = "WinThreshold",

    [Switch]$InstallDHCP
)

# -----------------------------------------------------------------------
# Helper output functions
# -----------------------------------------------------------------------
function Write-Good { param($String) Write-Host "[+] $String" -ForegroundColor Green  }
function Write-Bad  { param($String) Write-Host "[-] $String" -ForegroundColor Red    }
function Write-Info { param($String) Write-Host "[*] $String" -ForegroundColor Cyan   }

function Show-Banner {
    Write-Host @"

  ____                            _         ____   ____
 |  _ \  ___  _ __ ___   __ _(_)_ __   |  _ \ / ___|
 | | | |/ _ \| '_ ` _ \ / _` | | '_ \  | | | | |
 | |_| | (_) | | | | | | (_| | | | | | | |_| | |___
 |____/ \___/|_| |_| |_|\__,_|_|_| |_| |____/ \____|

  Vulnerable AD Lab - DC Promotion Script
  Target: Windows Server 2016
  WARNING: FOR ISOLATED LAB USE ONLY
"@ -ForegroundColor Yellow
}

# -----------------------------------------------------------------------
# Pre-flight checks
# -----------------------------------------------------------------------
function Test-Prerequisites {
    Write-Info "Checking prerequisites..."

    # Must be running as Administrator
    $currentUser = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal   = New-Object Security.Principal.WindowsPrincipal($currentUser)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Bad "Script must be run as Administrator. Exiting."
        exit 1
    }

    # Verify OS is Windows Server 2016
    $osCaption = (Get-WmiObject Win32_OperatingSystem).Caption
    Write-Info "Detected OS: $osCaption"
    if ($osCaption -notlike "*2016*" -and $osCaption -notlike "*2019*" -and $osCaption -notlike "*2022*") {
        Write-Bad "This script is designed for Windows Server 2016/2019/2022."
        Write-Bad "Detected: $osCaption"
        $continue = Read-Host "Continue anyway? (y/n)"
        if ($continue -ne "y") { exit 1 }
    }

    Write-Good "Prerequisites satisfied"
}

# -----------------------------------------------------------------------
# Step 1: Disable all security features BEFORE promotion
# -----------------------------------------------------------------------
function Disable-SecurityFeaturesPrePromotion {
    Write-Info "Disabling security features before DC promotion..."

    # --- Windows Firewall ---
    Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled False -ErrorAction SilentlyContinue
    netsh advfirewall set allprofiles state off 2>$null
    Stop-Service -Name MpsSvc -Force -ErrorAction SilentlyContinue
    Set-Service  -Name MpsSvc -StartupType Disabled -ErrorAction SilentlyContinue
    Write-Good "Firewall disabled"

    # --- Windows Defender ---
    Set-MpPreference -DisableRealtimeMonitoring $true        -ErrorAction SilentlyContinue
    Set-MpPreference -DisableBehaviorMonitoring $true        -ErrorAction SilentlyContinue
    Set-MpPreference -DisableBlockAtFirstSeen $true          -ErrorAction SilentlyContinue
    Set-MpPreference -DisableIOAVProtection $true            -ErrorAction SilentlyContinue
    Set-MpPreference -DisableScriptScanning $true            -ErrorAction SilentlyContinue
    Set-MpPreference -SubmitSamplesConsent NeverSend         -ErrorAction SilentlyContinue

    $defKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender"
    If (-not (Test-Path $defKey)) { New-Item -Path $defKey -Force | Out-Null }
    Set-ItemProperty -Path $defKey -Name "DisableAntiSpyware" -Value 1 -Type DWord -Force
    Set-ItemProperty -Path $defKey -Name "DisableAntiVirus"   -Value 1 -Type DWord -Force
    $rtKey = "$defKey\Real-Time Protection"
    If (-not (Test-Path $rtKey)) { New-Item -Path $rtKey -Force | Out-Null }
    Set-ItemProperty -Path $rtKey -Name "DisableRealtimeMonitoring"   -Value 1 -Type DWord -Force
    Set-ItemProperty -Path $rtKey -Name "DisableBehaviorMonitoring"   -Value 1 -Type DWord -Force
    Set-ItemProperty -Path $rtKey -Name "DisableOnAccessProtection"   -Value 1 -Type DWord -Force
    Write-Good "Windows Defender disabled"

    # --- UAC ---
    $uacKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    Set-ItemProperty -Path $uacKey -Name "EnableLUA"                  -Value 0 -Type DWord -Force
    Set-ItemProperty -Path $uacKey -Name "ConsentPromptBehaviorAdmin" -Value 0 -Type DWord -Force
    Set-ItemProperty -Path $uacKey -Name "ConsentPromptBehaviorUser"  -Value 0 -Type DWord -Force
    Write-Good "UAC disabled"

    # --- AMSI ---
    $amsiKey = "HKLM:\SOFTWARE\Microsoft\Windows Script\Settings"
    If (-not (Test-Path $amsiKey)) { New-Item -Path $amsiKey -Force | Out-Null }
    Set-ItemProperty -Path $amsiKey -Name "AmsiEnable" -Value 0 -Type DWord -Force
    Write-Good "AMSI disabled"

    # --- PowerShell logging ---
    $psLogKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
    If (-not (Test-Path $psLogKey)) { New-Item -Path $psLogKey -Force | Out-Null }
    Set-ItemProperty -Path $psLogKey -Name "EnableScriptBlockLogging" -Value 0 -Type DWord -Force
    Write-Good "PowerShell script block logging disabled"
}

# -----------------------------------------------------------------------
# Step 2: Install required Windows features
# -----------------------------------------------------------------------
function Install-RequiredFeatures {
    Write-Info "Installing AD DS, DNS, and management tools..."

    $features = @(
        "AD-Domain-Services",
        "DNS",
        "RSAT-AD-PowerShell",
        "RSAT-AD-AdminCenter",
        "RSAT-ADDS",
        "RSAT-DNS-Server",
        "GPMC"
    )
    if ($InstallDHCP) { $features += "DHCP"; $features += "RSAT-DHCP" }

    foreach ($feature in $features) {
        $result = Install-WindowsFeature -Name $feature -IncludeManagementTools -ErrorAction SilentlyContinue
        if ($result.Success) {
            Write-Good "Installed feature: $feature"
        } else {
            Write-Info "Feature already installed or skipped: $feature"
        }
    }
}

# -----------------------------------------------------------------------
# Step 3: Promote the server to Domain Controller
# -----------------------------------------------------------------------
function Invoke-DCPromotion {
    Write-Info "Starting DC promotion for domain: $DomainName"

    # Derive NetBIOS name if not provided
    if ([string]::IsNullOrEmpty($NetbiosName)) {
        $Script:NetbiosName = ($DomainName -split '\.')[0].ToUpper()
    }
    Write-Info "NetBIOS name: $Script:NetbiosName"

    $dsrmPassword = ConvertTo-SecureString $SafeModePassword -AsPlainText -Force

    # Check if domain already exists
    $domainExists = $false
    try {
        $null = Get-ADDomain -Identity $DomainName -ErrorAction Stop
        $domainExists = $true
    } catch { }

    if ($domainExists) {
        Write-Info "Domain '$DomainName' already exists - promoting as additional DC"
        $cred = Get-Credential -Message "Enter Domain Admin credentials for $DomainName"
        Install-ADDSDomainController `
            -DomainName $DomainName `
            -Credential $cred `
            -SafeModeAdministratorPassword $dsrmPassword `
            -InstallDns:$true `
            -NoRebootOnCompletion:$false `
            -Force:$true `
            -Confirm:$false
    } else {
        Write-Info "Creating new forest and domain: $DomainName"
        Install-ADDSForest `
            -DomainName $DomainName `
            -DomainNetbiosName $Script:NetbiosName `
            -DomainMode $DomainMode `
            -ForestMode $ForestMode `
            -SafeModeAdministratorPassword $dsrmPassword `
            -InstallDns:$true `
            -NoRebootOnCompletion:$false `
            -Force:$true `
            -Confirm:$false
    }
}

# -----------------------------------------------------------------------
# Step 4: Post-promotion vulnerable configuration
#         (runs after reboot via a scheduled task, or manually)
# -----------------------------------------------------------------------
function Set-PostPromotionVulnerableConfig {
    Write-Info "Applying post-promotion vulnerable configuration..."
    Import-Module ActiveDirectory -ErrorAction Stop

    # --- Weak domain password policy ---
    $domain = Get-ADDomain
    Set-ADDefaultDomainPasswordPolicy -Identity $domain.DNSRoot `
        -LockoutDuration          00:01:00 `
        -LockoutObservationWindow 00:01:00 `
        -ComplexityEnabled        $false   `
        -ReversibleEncryptionEnabled $true `
        -MinPasswordLength        1        `
        -MaxPasswordAge           "0"
    Write-Good "Weak domain password policy set (min length 1, no complexity, reversible encryption ON)"

    # --- Disable LDAP signing and channel binding ---
    $ldapKey = "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters"
    If (-not (Test-Path $ldapKey)) { New-Item -Path $ldapKey -Force | Out-Null }
    Set-ItemProperty -Path $ldapKey -Name "LDAPServerIntegrity"      -Value 0 -Type DWord -Force
    Set-ItemProperty -Path $ldapKey -Name "LdapEnforceChannelBinding" -Value 0 -Type DWord -Force
    Set-ItemProperty -Path $ldapKey -Name "DSA Heuristics"            -Value "0000002" -Type String -Force
    Write-Good "LDAP signing and channel binding requirements removed"

    # --- Allow anonymous/null-session access ---
    $lsaKey = "HKLM:\SYSTEM\CurrentControlSet\Control\LSA"
    Set-ItemProperty -Path $lsaKey -Name "RestrictAnonymous"         -Value 0 -Type DWord -Force
    Set-ItemProperty -Path $lsaKey -Name "RestrictAnonymousSAM"      -Value 0 -Type DWord -Force
    Set-ItemProperty -Path $lsaKey -Name "EveryoneIncludesAnonymous" -Value 1 -Type DWord -Force
    Set-ItemProperty -Path $lsaKey -Name "NoLMHash"                  -Value 0 -Type DWord -Force
    Set-ItemProperty -Path $lsaKey -Name "LmCompatibilityLevel"      -Value 0 -Type DWord -Force
    Set-ItemProperty -Path $lsaKey -Name "RunAsPPL"                  -Value 0 -Type DWord -Force
    Set-ItemProperty -Path $lsaKey -Name "LsaCfgFlags"               -Value 0 -Type DWord -Force
    Write-Good "Anonymous access, LM auth, and LSASS protection disabled"

    # --- Null session pipes and shares ---
    $srvKey = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
    Set-ItemProperty -Path $srvKey -Name "NullSessionPipes" `
        -Value @("netlogon","samr","lsarpc","browser","srvsvc","wkssvc","msacls","winreg") `
        -Type MultiString -Force
    Set-ItemProperty -Path $srvKey -Name "NullSessionShares" `
        -Value @("IPC$","NETLOGON","SYSVOL","C$","ADMIN$") `
        -Type MultiString -Force
    Set-ItemProperty -Path $srvKey -Name "RestrictNullSessAccess" -Value 0 -Type DWord -Force
    Write-Good "Null session pipes and shares enabled"

    # --- Disable SMB signing ---
    Set-SmbServerConfiguration -RequireSecuritySignature 0 -EnableSecuritySignature 0 -Confirm -Force
    Set-SmbClientConfiguration -RequireSecuritySignature 0 -EnableSecuritySignature 0 -Confirm -Force
    Write-Good "SMB signing disabled"

    # --- Enable WDigest (cleartext credentials in LSASS) ---
    $wdKey = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"
    If (-not (Test-Path $wdKey)) { New-Item -Path $wdKey -Force | Out-Null }
    Set-ItemProperty -Path $wdKey -Name "UseLogonCredential" -Value 1 -Type DWord -Force
    Set-ItemProperty -Path $wdKey -Name "Negotiate"          -Value 1 -Type DWord -Force
    Write-Good "WDigest enabled (cleartext credentials cached in LSASS)"

    # --- Weak Kerberos encryption (allow DES / RC4) ---
    $krbKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Parameters"
    If (-not (Test-Path $krbKey)) { New-Item -Path $krbKey -Force | Out-Null }
    Set-ItemProperty -Path $krbKey -Name "SupportedEncryptionTypes" -Value 0x7FFFFFFF -Type DWord -Force
    Set-ItemProperty -Path $krbKey -Name "AllowTgtSessionKey"       -Value 1          -Type DWord -Force
    Write-Good "Weak Kerberos encryption enabled (DES, RC4, AES all permitted)"

    # --- Disable NTLM minimum session security ---
    $msvKey = "HKLM:\SYSTEM\CurrentControlSet\Control\LSA\MSV1_0"
    If (-not (Test-Path $msvKey)) { New-Item -Path $msvKey -Force | Out-Null }
    Set-ItemProperty -Path $msvKey -Name "NTLMMinClientSec" -Value 0 -Type DWord -Force
    Set-ItemProperty -Path $msvKey -Name "NTLMMinServerSec" -Value 0 -Type DWord -Force
    Write-Good "NTLM minimum session security disabled (relay-friendly)"

    # --- Allow remote WinRM without encryption ---
    Enable-PSRemoting -Force -SkipNetworkProfileCheck
    Set-Item WSMan:\localhost\Client\TrustedHosts -Value "*" -Force
    Set-Item WSMan:\localhost\Service\Auth\Basic -Value $true
    Set-Item WSMan:\localhost\Service\AllowUnencrypted -Value $true
    Write-Good "WinRM enabled with basic auth and no encryption requirement"

    # --- Disable audit policies ---
    auditpol /set /category:* /success:disable /failure:disable 2>$null
    Write-Good "Audit policies cleared"

    # --- Grant Anonymous Logon read access to default shares ---
    $defaultShares = @("C$","ADMIN$","SYSVOL","NETLOGON")
    foreach ($s in $defaultShares) {
        Grant-SmbShareAccess -Name $s -AccountName "ANONYMOUS LOGON" -AccessRight Read -Force `
            -ErrorAction SilentlyContinue
    }
    Write-Good "Anonymous Logon granted read on default shares"

    # --- Disable Firewall again (may be re-enabled by AD installation) ---
    Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled False -ErrorAction SilentlyContinue
    netsh advfirewall set allprofiles state off 2>$null
    Write-Good "Firewall verified disabled"

    # --- Create a local admin backdoor account ---
    $backdoorPass = ConvertTo-SecureString "Admin123!" -AsPlainText -Force
    $existingUser = Get-LocalUser -Name "labadmin" -ErrorAction SilentlyContinue
    if (-not $existingUser) {
        New-LocalUser -Name "labadmin" -Password $backdoorPass `
            -FullName "Lab Admin Backdoor" -Description "Intentionally weak lab account" `
            -PasswordNeverExpires -ErrorAction SilentlyContinue
        Add-LocalGroupMember -Group "Administrators" -Member "labadmin" -ErrorAction SilentlyContinue
        Write-Good "Backdoor local admin 'labadmin' created (password: Admin123!)"
    }

    # --- Add Administrator to Domain Admins with weak password ---
    try {
        Set-ADAccountPassword -Identity "Administrator" `
            -Reset -NewPassword (ConvertTo-SecureString "P@ssw0rd" -AsPlainText -Force) `
            -ErrorAction SilentlyContinue
        Set-ADUser -Identity "Administrator" -PasswordNeverExpires $true `
            -CannotChangePassword $false -ErrorAction SilentlyContinue
        Write-Good "Domain Administrator password set to 'P@ssw0rd' (never expires)"
    } catch { Write-Bad "Could not set Administrator password (AD may not be ready yet)" }

    Write-Good "=== Post-promotion vulnerable configuration complete ==="
}

# -----------------------------------------------------------------------
# Step 5: Register a post-reboot scheduled task to apply config after
#         the server restarts following DC promotion
# -----------------------------------------------------------------------
function Register-PostRebootTask {
    Write-Info "Registering post-reboot configuration task..."

    $scriptPath = $MyInvocation.ScriptName
    if ([string]::IsNullOrEmpty($scriptPath)) {
        $scriptPath = "$PSScriptRoot\promote-dc.ps1"
    }

    $taskAction  = New-ScheduledTaskAction -Execute "PowerShell.exe" `
        -Argument "-NonInteractive -ExecutionPolicy Bypass -File `"$scriptPath`" -DomainName `"$DomainName`" -PostRebootConfig"
    $taskTrigger = New-ScheduledTaskTrigger -AtStartup
    $taskPrincipal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $taskSettings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 30)

    Register-ScheduledTask -TaskName "VulnAD-PostReboot" `
        -Action $taskAction `
        -Trigger $taskTrigger `
        -Principal $taskPrincipal `
        -Settings $taskSettings `
        -Force | Out-Null

    Write-Good "Scheduled task 'VulnAD-PostReboot' registered (runs at next startup as SYSTEM)"
}

# -----------------------------------------------------------------------
# DHCP Configuration (optional)
# -----------------------------------------------------------------------
function Configure-DHCP {
    Write-Info "Configuring DHCP server..."
    try {
        # Authorize DHCP in AD
        $serverFQDN = [System.Net.Dns]::GetHostEntry("").HostName
        Add-DhcpServerInDC -DnsName $serverFQDN -ErrorAction SilentlyContinue

        # Create a scope
        $scopeId   = "192.168.100.0"
        $startIP   = "192.168.100.100"
        $endIP     = "192.168.100.200"
        $subnetMask= "255.255.255.0"
        $gateway   = "192.168.100.1"

        Add-DhcpServerv4Scope -Name "Lab Network" -StartRange $startIP -EndRange $endIP `
            -SubnetMask $subnetMask -State Active -ErrorAction SilentlyContinue

        Set-DhcpServerv4OptionValue -ScopeId $scopeId -Router $gateway `
            -DnsServer "127.0.0.1" -DomainName $DomainName -ErrorAction SilentlyContinue

        # No authentication required for DHCP
        Set-DhcpServerSetting -NapEnabled $false -ErrorAction SilentlyContinue

        Write-Good "DHCP scope configured: $startIP - $endIP"
    } catch {
        Write-Bad "DHCP configuration failed: $_"
    }
}

# -----------------------------------------------------------------------
# Main entrypoint
# -----------------------------------------------------------------------
Show-Banner

# If called with -PostRebootConfig flag (from scheduled task after promotion)
if ($PSBoundParameters.ContainsKey('PostRebootConfig') -or
    $args -contains '-PostRebootConfig') {
    Write-Info "Running post-reboot configuration..."
    # Wait for AD services to be fully ready
    Start-Sleep -Seconds 30
    Set-PostPromotionVulnerableConfig
    # Unregister the one-time scheduled task
    Unregister-ScheduledTask -TaskName "VulnAD-PostReboot" -Confirm:$false -ErrorAction SilentlyContinue
    exit 0
}

# --- Normal run: full promotion flow ---
Test-Prerequisites
Disable-SecurityFeaturesPrePromotion
Install-RequiredFeatures

if ($InstallDHCP) {
    Configure-DHCP
}

# Register the post-reboot task BEFORE promotion (promotion causes reboot)
Register-PostRebootTask

Write-Info "Starting DC promotion - server will reboot automatically..."
Write-Info "After reboot, the scheduled task 'VulnAD-PostReboot' will apply"
Write-Info "all vulnerable post-promotion settings automatically."
Write-Good "============================================================"
Write-Good " Domain      : $DomainName"
Write-Good " DSRM Pass   : $SafeModePassword"
Write-Good " Domain Mode : $DomainMode"
Write-Good " Forest Mode : $ForestMode"
Write-Good "============================================================"

Invoke-DCPromotion

# Note: If -NoRebootOnCompletion was used, run post-config manually:
# Set-PostPromotionVulnerableConfig
