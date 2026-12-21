# Creates the EmergencyCompany USB stick on Windows. Run in PowerShell:
#
#   irm https://raw.githubusercontent.com/clbi/EmergencyCompany/main/scripts/usb.ps1 | iex
#
# Downloads ec-usb from the latest release and runs it as administrator (a
# new window opens after the question from Windows). ec-usb shows the USB sticks,
# downloads the signed image, checks it and writes it.
& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    # The script can be read with the wrong encoding by irm in Windows PowerShell 5.1,
    # so the strings are ASCII.
    $repo = if ($env:EC_REPO) { $env:EC_REPO } else { 'clbi/EmergencyCompany' }
    $arch = switch ($env:PROCESSOR_ARCHITECTURE) {
        'AMD64' { 'amd64' }
        'ARM64' { 'arm64' }
        default { throw "The processor $($env:PROCESSOR_ARCHITECTURE) is not supported." }
    }
    Write-Host "Downloading ec-usb (windows/$arch) ..."
    Write-Host "Laddar ned ec-usb (windows/$arch) ..."
    Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/$repo/releases/latest/download/ec-usb-windows-$arch.exe" -OutFile $exe

    $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($admin) {
        & $exe
    } else {
        Write-Host "Answer Yes in the box from Windows, and ec-usb starts as administrator in a new window."
        Start-Process -FilePath $exe -Verb RunAs -Wait
    }
    Remove-Item $exe -ErrorAction SilentlyContinue
}
