# Skapar EmergencyCompanys USB-minne på Windows. Kör i PowerShell:
#
#   irm https://raw.githubusercontent.com/clbi/EmergencyCompany/main/scripts/usb.ps1 | iex
#
# Hämtar ec-usb från den senaste releasen och kör det som administratör (ett
# nytt fönster öppnas efter frågan från Windows). ec-usb visar USB-minnena,
# hämtar den signerade imagen, kontrollerar den och skriver den.
& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    # Skriptet kan läsas med fel teckenkodning av irm i Windows PowerShell 5.1,
    # så strängarna är ASCII och å, ä, ö skrivs med teckenkod.
    $aa = [char]0xE5; $oo = [char]0xF6
    $repo = if ($env:EC_REPO) { $env:EC_REPO } else { 'clbi/EmergencyCompany' }
    $arch = switch ($env:PROCESSOR_ARCHITECTURE) {
        'AMD64' { 'amd64' }
        'ARM64' { 'arm64' }
        default { throw "Processorn $($env:PROCESSOR_ARCHITECTURE) st${oo}ds inte." }
    }
    $exe = Join-Path $env:TEMP 'ec-usb.exe'
    Write-Host "Laddar ned ec-usb (windows/$arch) ..."
    Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/$repo/releases/latest/download/ec-usb-windows-$arch.exe" -OutFile $exe

    $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($admin) {
        & $exe
    } else {
        Write-Host "Svara Ja i rutan fr${aa}n Windows, s${aa} startar ec-usb som administrat${oo}r i ett nytt f${oo}nster."
        Start-Process -FilePath $exe -Verb RunAs -Wait
    }
    Remove-Item $exe -ErrorAction SilentlyContinue
}
