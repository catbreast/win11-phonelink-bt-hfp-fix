<#
.SYNOPSIS
    Captures Windows Bluetooth Classic, HFP, PhoneSvc, and Phone Link ETW traces and decodes to XML.
.PARAMETER DurationSeconds
    How long to capture traces before stopping and decoding. Default is 25 seconds.
.PARAMETER OutDir
    Directory where bt_diag.etl and bt_diag_tracerpt.xml will be saved.
.EXAMPLE
    .\Capture-PhoneLinkBtDiag.ps1 -DurationSeconds 25 -OutDir .\bt-diag-output
#>
[CmdletBinding()]
param(
    [ValidateRange(5, 300)]
    [int]$DurationSeconds = 25,

    [string]$OutDir = (Join-Path (Get-Location).Path 'bt-diag-output')
)

$ErrorActionPreference = 'Stop'

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Administrator privileges are required for logman ETW capture. Re-run PowerShell as Administrator.'
}

New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$etlPath = Join-Path $OutDir 'bt_diag.etl'
$xmlPath = Join-Path $OutDir 'bt_diag_tracerpt.xml'
$sessionName = 'phonelink_bt_diag'

$providers = @(
    '{8A1F9517-3A8C-4A9E-A018-4F17A200F277}' # BTHPORT (HCI/L2CAP/SDP/RFCOMM)
    '{DB25B328-A6F6-444F-9D97-A50E20217D16}' # BthMini
    '{0602ECEF-6381-4BC0-AEDA-EB9BB919B276}' # Bluetooth / BthLEEnum
    '{9680893f-0696-4ec0-9af5-65974897c9d4}' # Microsoft.Windows.Bluetooth.HfEnum
    '{1d571ab7-c34d-41c5-b141-42d76317c7c5}' # Microsoft.Windows.Bluetooth.Hfp (BTAGService)
    '{9dfaf467-f9b0-353e-0c06-a96356bfd951}' # Microsoft-Windows-OneCore-Bluetooth-AG (WPP)
    '{257d541d-16d8-433c-b421-9ae2255df475}' # Bluetooth HFP / PhoneProviders
    '{cbbbc22d-2efe-4eae-9af5-f9c6cf113670}' # Microsoft-Windows-Telephony-PhoneService
    '{6892b716-cfea-4c82-9557-9c782e3f8c6c}' # Apps-PhoneService
    '{fd2871a3-10e3-41e4-8083-7df361be6127}' # Microsoft.Windows.MobilityExperience.YourPhone
    '{b890aaa3-4228-5767-2a99-3d9293a5c3f0}' # Microsoft.Windows.MobilityExperience.Health.YourPhone
)

try {
    & logman.exe stop $sessionName -ets 2>$null | Out-Null
    & logman.exe delete $sessionName -ets 2>$null | Out-Null
    Remove-Item -LiteralPath $etlPath, $xmlPath -Force -ErrorAction SilentlyContinue

    Write-Output "Starting ETW session '$sessionName' -> $etlPath"
    & logman.exe create trace $sessionName -o "$etlPath" -bs 256 -nb 16 64 -max 128 -ets
    if ($LASTEXITCODE -ne 0) {
        throw "logman create trace failed with exit code $LASTEXITCODE"
    }

    foreach ($provider in $providers) {
        & logman.exe update trace $sessionName -p "$provider" 0xffffffffffffffff 0x5 -ets | Out-Null
        Write-Output "  Enabled provider $provider (exit=$LASTEXITCODE)"
    }

    Write-Output "Capturing for $DurationSeconds seconds. Trigger Phone Link Calling -> Retry or toggle Bluetooth now..."
    Start-Sleep -Seconds $DurationSeconds
}
finally {
    Write-Output "Stopping ETW session '$sessionName'..."
    & logman.exe stop $sessionName -ets 2>$null | Out-Null
    & logman.exe delete $sessionName -ets 2>$null | Out-Null
}

if (Test-Path -LiteralPath $etlPath) {
    Write-Output "Decoding ETL with tracerpt.exe -> $xmlPath"
    & tracerpt.exe "$etlPath" -o "$xmlPath" -of XML -y
    Write-Output "tracerpt exit code: $LASTEXITCODE"
}
