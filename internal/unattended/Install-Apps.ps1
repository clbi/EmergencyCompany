<#
.SYNOPSIS
    Runs on the new PC at first logon and installs the apps listed in apps.json
    with winget. Written to C:\OnOffBoarder by Windows Setup.
.DESCRIPTION
    Waits for winget and the network to become available (App Installer is
    registered in the background after first logon), then installs each app.
    One failing app does not stop the others. A log is written next to this
    script.

    With -MachineWide it runs as SYSTEM instead, without anyone signed in, and
    installs the apps for all users. That is how client management services use
    it. Apps that only exist per user (scope user in catalog/windows-apps.json)
    then fail with a message that says so.
#>
[CmdletBinding()]
param(
    [string]$AppsPath,
    [string]$LogPath,
    # Per-app results, read by Write-InstallReceipt.ps1.
    [string]$ResultPath,
    [int]$WaitForWingetSeconds = 900,
    # Install for all users. Needed when running as SYSTEM.
    [switch]$MachineWide,
    # Leave apps that are already installed alone. Without it they are upgraded.
    [switch]$NoUpgrade
)

# The defaults are set below: started with -File, Windows PowerShell 5.1 leaves
# $PSScriptRoot empty in param() of a script with CmdletBinding.
if (-not $AppsPath) { $AppsPath = Join-Path $PSScriptRoot 'apps.json' }
if (-not $LogPath) { $LogPath = Join-Path $PSScriptRoot 'install-apps.log' }
if (-not $ResultPath) { $ResultPath = Join-Path $PSScriptRoot 'apps-result.json' }

# winget exit codes that mean the app is there, and what the common failures mean:
# https://github.com/microsoft/winget-cli/blob/master/doc/windows/package-manager/winget/returnCodes.md
$script:OkCodes = @(
    0,
    -1978335189, # 0x8A15002B no applicable upgrade
    -1978335135, # 0x8A150061 already installed (with --no-upgrade)
    -1978334967  # 0x8A150109 installed, needs a restart to finish
)
$script:CodeText = @{
    -1978335216 = 'winget has no installer of this app for this PC (or none for all users)'
    -1978335215 = 'the installer does not match its checksum in winget'
    -1978335212 = 'winget has no app with this id'
    -1978335146 = 'the installer refuses to run as administrator'
    -1978334975 = 'the app is running; it is tried again later'
    -1978334974 = 'another installation is in progress; it is tried again later'
    -1978334966 = 'the PC has to be restarted first'
}

function Get-WingetInstallArguments {
    param(
        [Parameter(Mandatory)][string]$Id,
        [string]$Source = 'winget',
        [switch]$MachineWide,
        [switch]$NoUpgrade
    )
    if ($Id -notmatch '^[A-Za-z0-9][A-Za-z0-9._+\-]*$') {
        throw "Invalid winget id '$Id'."
    }
    if ($Source -notin @('winget', 'msstore')) {
        throw "Invalid winget source '$Source'."
    }
    $list = @(
        'install', '--id', $Id, '--exact', '--source', $Source,
        '--silent', '--accept-package-agreements', '--accept-source-agreements',
        '--disable-interactivity'
    )
    if ($MachineWide) { $list += @('--scope', 'machine') }
    if ($NoUpgrade) { $list += '--no-upgrade' }
    return $list
}

function Get-ExitCodeText {
    param([Parameter(Mandatory)][int]$Code)
    if ($script:CodeText.ContainsKey($Code)) { return $script:CodeText[$Code] }
    return ('winget exit code 0x{0:X8}' -f $Code)
}

function Get-NewestPackageFolder {
    <# Newest folder of an app package under WindowsApps, for example Name_1.27.350.0_x64__8wekyb3d8bbwe. #>
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Architecture)
    $newest = $null; $newestVersion = $null
    foreach ($d in @(Get-ChildItem -Path (Join-Path $Root "${Name}_*_${Architecture}__8wekyb3d8bbwe") -Directory -ErrorAction SilentlyContinue)) {
        $v = [version]($d.Name -split '_')[1]
        if ($null -eq $newest -or $v -gt $newestVersion) { $newest = $d.FullName; $newestVersion = $v }
    }
    return $newest
}

function Get-MachineWinget {
    <#
    winget.exe for SYSTEM. App Installer cannot be registered for that account, so
    there is no winget on the PATH and Windows does not load the framework packages
    winget needs. Both are found in WindowsApps, which SYSTEM may read.
    #>
    $arch = 'x64'
    if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { $arch = 'arm64' }
    $root = Join-Path $env:ProgramFiles 'WindowsApps'
    $folder = Get-NewestPackageFolder -Root $root -Name 'Microsoft.DesktopAppInstaller' -Architecture $arch
    if (-not $folder) { return $null }
    $exe = Join-Path $folder 'winget.exe'
    if (-not (Test-Path -LiteralPath $exe)) { return $null }
    foreach ($name in 'Microsoft.VCLibs.140.00.UWPDesktop', 'Microsoft.VCLibs.140.00') {
        $dep = Get-NewestPackageFolder -Root $root -Name $name -Architecture $arch
        if ($dep -and ($env:PATH -split ';') -notcontains $dep) { $env:PATH = "$env:PATH;$dep" }
    }
    return $exe
}

function Read-AppsManifest {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return @() }
    $items = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    $result = foreach ($item in @($items)) {
        if ($null -eq $item) { continue }
        if ($item -is [string]) { @{ id = $item; source = 'winget' } }
        else {
            $src = 'winget'
            if ($item.PSObject.Properties['source'] -and $item.source) { $src = [string]$item.source }
            @{ id = [string]$item.id; source = $src }
        }
    }
    return @($result)
}

function Write-AppsResult {
    param([Parameter(Mandatory)][string]$Path, [AllowEmptyCollection()][array]$Results)
    $list = @($Results | ForEach-Object { [ordered]@{ Id = $_.Id; ExitCode = $_.ExitCode; Ok = [bool]$_.Ok; Message = [string]$_.Message } })
    Set-Content -LiteralPath $Path -Value (ConvertTo-Json -InputObject $list -Depth 3) -Encoding UTF8
}

function Wait-Winget {
    param([int]$TimeoutSeconds, [switch]$MachineWide)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $registered = $false
    while ((Get-Date) -lt $deadline) {
        if ($MachineWide) { $winget = Get-MachineWinget }
        else { $winget = (Get-Command winget.exe -ErrorAction SilentlyContinue).Source }
        if (-not $winget -and -not $registered -and -not $MachineWide) {
            Write-Host 'winget not found yet, asking Windows to register App Installer...'
            try {
                Add-AppxPackage -RegisterByFamilyName -MainPackage Microsoft.DesktopAppInstaller_8wekyb3d8bbwe -ErrorAction Stop
            }
            catch { Write-Host "Register failed (will keep waiting): $($_.Exception.Message)" }
            $registered = $true
        }
        if ($winget) {
            & $winget source update --disable-interactivity *> $null
            if ($LASTEXITCODE -eq 0) { return $winget }
            Write-Host "winget found but sources could not update (no network yet?), retrying... ($(Get-ExitCodeText $LASTEXITCODE))"
        }
        Start-Sleep -Seconds 15
    }
    return $null
}

function Invoke-AppInstall {
    param([Parameter(Mandatory)][string]$Winget, [Parameter(Mandatory)][array]$Apps, [switch]$MachineWide, [switch]$NoUpgrade)
    $results = foreach ($app in $Apps) {
        Write-Host "Installing $($app.id) from $($app.source)..."
        $wingetArgs = Get-WingetInstallArguments -Id $app.id -Source $app.source -MachineWide:$MachineWide -NoUpgrade:$NoUpgrade
        & $Winget @wingetArgs | Out-Host
        $code = $LASTEXITCODE
        $ok = $script:OkCodes -contains $code
        $message = ''
        if (-not $ok) { $message = Get-ExitCodeText $code }
        [pscustomobject]@{ Id = $app.id; ExitCode = $code; Ok = $ok; Message = $message }
    }
    return @($results)
}

if ($MyInvocation.InvocationName -ne '.') {
    Start-Transcript -Path $LogPath -Append | Out-Null
    try {
        $apps = Read-AppsManifest -Path $AppsPath
        if ($apps.Count -eq 0) {
            Write-Host "No apps listed in $AppsPath, nothing to do."
            return
        }
        $winget = Wait-Winget -TimeoutSeconds $WaitForWingetSeconds -MachineWide:$MachineWide
        if (-not $winget) {
            Write-Warning "winget did not become available within $WaitForWingetSeconds seconds. Run this script again later: $PSCommandPath"
            Write-AppsResult -Path $ResultPath -Results @($apps | ForEach-Object { [pscustomobject]@{ Id = $_.id; ExitCode = 'winget missing'; Ok = $false; Message = 'winget is missing or has no network' } })
            exit 1
        }
        $results = Invoke-AppInstall -Winget $winget -Apps $apps -MachineWide:$MachineWide -NoUpgrade:$NoUpgrade
        Write-AppsResult -Path $ResultPath -Results $results
        $results | Format-Table -AutoSize | Out-String | Write-Host
        $failed = @($results | Where-Object { -not $_.Ok })
        if ($failed.Count -gt 0) {
            Write-Warning "$($failed.Count) app(s) failed: $(($failed.Id) -join ', ')"
            exit 2
        }
        Write-Host 'All apps installed.'
    }
    finally {
        Stop-Transcript | Out-Null
    }
}
