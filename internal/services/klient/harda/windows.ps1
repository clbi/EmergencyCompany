# Hardening of Windows clients (ADR 0016), according to CCCP's profile baseline.
# Runs as SYSTEM from ec-klient when the script changes and once a day.
# Uses SIDs and GUIDs, so that it works in all languages.
# Writes one error per line on stderr and exits with 1 if any step failed.
$ErrorActionPreference = 'Stop'
$fel = New-Object System.Collections.Generic.List[string]

function Steg([string]$namn, [scriptblock]$b) {
    try { & $b } catch { $fel.Add("${namn}: $($_.Exception.Message)") }
}

function Reg([string]$sokvag, [string]$namn, $varde, [string]$typ = 'DWord') {
    $p = "HKLM:\$sokvag"
    if (-not (Test-Path $p)) { New-Item -Path $p -Force | Out-Null }
    New-ItemProperty -Path $p -Name $namn -Value $varde -PropertyType $typ -Force | Out-Null
}

# Registry values ----------------------------------------------------------
Steg 'register' {
    $lsa = 'SYSTEM\CurrentControlSet\Control\Lsa'
    Reg $lsa LimitBlankPasswordUse 1
    Reg $lsa RestrictAnonymousSAM 1
    Reg $lsa RestrictAnonymous 1
    Reg $lsa EveryoneIncludesAnonymous 0
    Reg $lsa NoLMHash 1
    Reg $lsa LmCompatibilityLevel 5
    Reg $lsa RunAsPPL 1
    Reg $lsa DisableDomainCreds 1
    Reg $lsa SCENoApplyLegacyAuditPolicy 1
    Reg $lsa LsaCfgFlags 1
    Reg "$lsa\MSV1_0" NTLMMinClientSec 537395200
    Reg "$lsa\MSV1_0" NTLMMinServerSec 537395200
    Reg 'SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' UseLogonCredential 0

    $srv = 'SYSTEM\CurrentControlSet\Services\LanManServer\Parameters'
    Reg $srv RestrictNullSessAccess 1
    Reg $srv NullSessionShares ([string[]]@()) 'MultiString'
    Reg $srv RequireSecuritySignature 1
    Reg $srv EnableSecuritySignature 1
    Reg $srv SMB1 0
    $ws = 'SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
    Reg $ws RequireSecuritySignature 1
    Reg $ws EnableSecuritySignature 1
    Reg $ws EnablePlainTextPassword 0
    Reg 'SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation' AllowInsecureGuestAuth 0

    $nl = 'SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
    Reg $nl RequireSignOrSeal 1
    Reg $nl SealSecureChannel 1
    Reg $nl SignSecureChannel 1
    Reg $nl RequireStrongKey 1
    Reg 'SYSTEM\CurrentControlSet\Services\LDAP' LDAPClientIntegrity 1

    $sys = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    Reg $sys InactivityTimeoutSecs 900
    Reg $sys EnableLUA 1
    Reg $sys ConsentPromptBehaviorAdmin 2
    Reg $sys ConsentPromptBehaviorUser 0
    Reg $sys PromptOnSecureDesktop 1
    Reg $sys FilterAdministratorToken 1
    Reg $sys EnableInstallerDetection 1
    Reg $sys LocalAccountTokenFilterPolicy 0
    Reg "$sys\Audit" ProcessCreationIncludeCmdLine_Enabled 1

    $sc = 'SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'
    foreach ($proto in 'SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1') {
        foreach ($sida in 'Server', 'Client') {
            Reg "$sc\Protocols\$proto\$sida" Enabled 0
            Reg "$sc\Protocols\$proto\$sida" DisabledByDefault 1
        }
    }
    # The key names contain '/', which PowerShell's registry provider does not
    # handle, so they are created with .NET.
    $bas = [Microsoft.Win32.Registry]::LocalMachine
    foreach ($c in 'RC4 128/128', 'RC4 64/128', 'RC4 56/128', 'RC4 40/128') {
        $k = $bas.CreateSubKey("$sc\Ciphers\$c")
        $k.SetValue('Enabled', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
        $k.Close()
    }

    $ps = 'SOFTWARE\Policies\Microsoft\Windows\PowerShell'
    Reg "$ps\ScriptBlockLogging" EnableScriptBlockLogging 1
    Reg "$ps\ModuleLogging" EnableModuleLogging 1
    Reg "$ps\ModuleLogging\ModuleNames" '*' '*' 'String'

    Reg 'SOFTWARE\Policies\Microsoft\Windows\System' EnableSmartScreen 1
    Reg 'SOFTWARE\Policies\Microsoft\Windows\System' ShellSmartScreenLevel 'Warn' 'String'
    $exp = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
    Reg $exp NoDriveTypeAutoRun 255
    Reg $exp NoAutorun 1
    Reg 'SOFTWARE\Policies\Microsoft\Windows\Explorer' NoAutoplayfornonVolume 1
    Reg 'SOFTWARE\Policies\Microsoft\Windows\Explorer' NoDataExecutionPrevention 0
    Reg 'SYSTEM\CurrentControlSet\Control\CI\Config' VulnerableDriverBlocklistEnable 1
    Reg 'SYSTEM\CurrentControlSet\Control\Session Manager\kernel' DisableExceptionChainValidation 0
    Reg 'SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' EnableMulticast 0
    Reg 'SOFTWARE\Policies\Microsoft\Windows\Installer' AlwaysInstallElevated 0
    Reg 'SOFTWARE\Policies\Microsoft\Windows\DataCollection' AllowTelemetry 1

    $rdp = 'SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
    Reg $rdp UserAuthentication 1
    Reg $rdp SecurityLayer 2
    Reg $rdp MinEncryptionLevel 3
    Reg 'SYSTEM\CurrentControlSet\Control\Remote Assistance' fAllowToGetHelp 0
    foreach ($sida in 'Client', 'Service') {
        Reg "SOFTWARE\Policies\Microsoft\Windows\WinRM\$sida" AllowBasic 0
        Reg "SOFTWARE\Policies\Microsoft\Windows\WinRM\$sida" AllowUnencryptedTraffic 0
    }

    $pp = 'SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint'
    Reg $pp RestrictDriverInstallationToAdministrators 1
    Reg $pp NoWarningNoElevationOnInstall 0
    Reg $pp UpdatePromptSettings 0

    # Virtualisation-based security: Credential Guard and HVCI (requires UEFI,
    # Secure Boot and virtualisation; on VMs without nested virtualisation
    # it does not start, see ADR 0016).
    $dg = 'SOFTWARE\Policies\Microsoft\Windows\DeviceGuard'
    Reg $dg EnableVirtualizationBasedSecurity 1
    Reg $dg RequirePlatformSecurityFeatures 1
    Reg $dg HypervisorEnforcedCodeIntegrity 1
    Reg $dg LsaCfgFlags 1

    Reg 'SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\NtpClient' Enabled 1
}

# Account policy and user rights ------------------------------------------
Steg 'kontopolicy' {
    $inf = Join-Path $env:TEMP 'ec-harda.inf'
    $db = Join-Path $env:TEMP 'ec-harda.sdb'
    @'
[Unicode]
Unicode=yes
[System Access]
MinimumPasswordAge = 1
MaximumPasswordAge = 365
MinimumPasswordLength = 14
PasswordComplexity = 1
PasswordHistorySize = 24
LockoutBadCount = 5
ResetLockoutCount = 15
LockoutDuration = 15
ClearTextPassword = 0
LSAAnonymousNameLookup = 0
EnableGuestAccount = 0
[Privilege Rights]
SeDebugPrivilege = *S-1-5-32-544
SeTcbPrivilege =
SeCreateTokenPrivilege =
SeLoadDriverPrivilege = *S-1-5-32-544
SeTakeOwnershipPrivilege = *S-1-5-32-544
SeBackupPrivilege = *S-1-5-32-544,*S-1-5-32-551
SeDenyNetworkLogonRight = *S-1-5-32-546
SeRemoteInteractiveLogonRight = *S-1-5-32-544,*S-1-5-32-555
[Version]
signature="$CHICAGO$"
Revision=1
'@ | Set-Content -Path $inf -Encoding Unicode
    $ut = & secedit.exe /configure /db $db /cfg $inf /areas SECURITYPOLICY USER_RIGHTS /quiet 2>&1
    if ($LASTEXITCODE -ne 0) { throw "secedit exited with $LASTEXITCODE`: $ut" }
    Remove-Item $inf, $db -Force -ErrorAction SilentlyContinue
}

# Granskning --------------------------------------------------------------
Steg 'granskning' {
    $poster = @(
        @('{0CCE923F-69AE-11D9-BED3-505054503030}', 'sf'), # Credential Validation
        @('{0CCE9237-69AE-11D9-BED3-505054503030}', 's'),  # Security Group Management
        @('{0CCE9235-69AE-11D9-BED3-505054503030}', 'sf'), # User Account Management
        @('{0CCE922B-69AE-11D9-BED3-505054503030}', 's'),  # Process Creation
        @('{0CCE9217-69AE-11D9-BED3-505054503030}', 'f'),  # Account Lockout
        @('{0CCE9215-69AE-11D9-BED3-505054503030}', 'sf'), # Logon
        @('{0CCE9216-69AE-11D9-BED3-505054503030}', 's'),  # Logoff
        @('{0CCE921B-69AE-11D9-BED3-505054503030}', 's'),  # Special Logon
        @('{0CCE9245-69AE-11D9-BED3-505054503030}', 'sf'), # Removable Storage
        @('{0CCE922F-69AE-11D9-BED3-505054503030}', 's'),  # Audit Policy Change
        @('{0CCE9230-69AE-11D9-BED3-505054503030}', 's'),  # Authentication Policy Change
        @('{0CCE9228-69AE-11D9-BED3-505054503030}', 'sf'), # Sensitive Privilege Use
        @('{0CCE9210-69AE-11D9-BED3-505054503030}', 's'),  # Security State Change
        @('{0CCE9211-69AE-11D9-BED3-505054503030}', 's'),  # Security System Extension
        @('{0CCE9212-69AE-11D9-BED3-505054503030}', 'sf')  # System Integrity
    )
    foreach ($p in $poster) {
        $s = if ($p[1].Contains('s')) { '/success:enable' } else { '/success:disable' }
        $f = if ($p[1].Contains('f')) { '/failure:enable' } else { '/failure:disable' }
        $ut = & auditpol.exe /set "/subcategory:$($p[0])" $s $f 2>&1
        if ($LASTEXITCODE -ne 0) { throw "auditpol $($p[0]): $ut" }
    }
    & wevtutil.exe sl Security /ms:201326592
    & wevtutil.exe sl Application /ms:33554432
    & wevtutil.exe sl System /ms:33554432
    & wevtutil.exe sl 'Microsoft-Windows-PowerShell/Operational' /ms:67108864
}

# Firewall and Defender -----------------------------------------------------
Steg 'brandvägg' {
    Set-Service -Name mpssvc -StartupType Automatic
    Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow -LogBlocked True
}

Steg 'defender' {
    $mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
    if ($mp -and $mp.AMServiceEnabled) {
        Set-MpPreference -MAPSReporting Advanced -SubmitSamplesConsent SendSafeSamples -PUAProtection Enabled `
            -EnableNetworkProtection Enabled -DisableRemovableDriveScanning $false -DisableScriptScanning $false `
            -DisableIOAVProtection $false -DisableRealtimeMonitoring $false -DisableBehaviorMonitoring $false
        if ($mp.AntivirusSignatureAge -gt 1) { Update-MpSignature -ErrorAction SilentlyContinue }
    }
}

# Funktioner och tjänster -------------------------------------------------
Steg 'funktioner' {
    foreach ($f in 'SMB1Protocol', 'SMB1Protocol-Client', 'SMB1Protocol-Server', 'MicrosoftWindowsPowerShellV2Root', 'MicrosoftWindowsPowerShellV2', 'TelnetClient', 'TFTP') {
        $x = Get-WindowsOptionalFeature -Online -FeatureName $f -ErrorAction SilentlyContinue
        if ($x -and $x.State -eq 'Enabled') { Disable-WindowsOptionalFeature -Online -FeatureName $f -NoRestart | Out-Null }
    }
}

Steg 'tjänster' {
    foreach ($s in 'RemoteRegistry', 'SNMP') {
        if (Get-Service -Name $s -ErrorAction SilentlyContinue) {
            Stop-Service -Name $s -Force -ErrorAction SilentlyContinue
            Set-Service -Name $s -StartupType Disabled
        }
    }
    foreach ($s in 'W32Time', 'EventLog', 'wuauserv') {
        $x = Get-Service -Name $s -ErrorAction SilentlyContinue
        if ($x -and $x.StartType -eq 'Disabled') { Set-Service -Name $s -StartupType Manual }
    }
    Set-Service -Name W32Time -StartupType Automatic
    Start-Service -Name W32Time -ErrorAction SilentlyContinue
}

foreach ($f in $fel) { [Console]::Error.WriteLine($f) }
if ($fel.Count) { exit 1 }
exit 0
