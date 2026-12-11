<#
.SYNOPSIS
    Diagnoses and fixes Windows 11 Phone Link Bluetooth HFP Calling & SMS connectivity issues.
.DESCRIPTION
    1. Checks Intel USB Bluetooth adapters (USB\VID_8087&*) and disables hardware SCO bypass offload
       (Sco Support Type = 0, HfpOffloadDisable = 1, A2dpOffloadDisable = 1) when misconfigured.
    2. Removes stale _HCIBYPASS HFP/HSP devnodes and restarts the Intel Bluetooth USB adapter if modified.
    3. Enables HKLM\SYSTEM\CurrentControlSet\Control\Bluetooth\Audio\Hfp\HandsFree\BypassRegistration = 1
       so BTAGService.dll permits ConnectAsync() even when OS ConnectedDevices consent handover fails.
    4. Safely recovers BTAGService or PhoneSvc if stuck in StopPending (only kills isolated svchost PIDs).
.PARAMETER CheckOnly
    Inspect current configuration and PnP/audio state without making any changes.
.EXAMPLE
    .\Fix-PhoneLinkBluetoothHfp.ps1 -CheckOnly
.EXAMPLE
    .\Fix-PhoneLinkBluetoothHfp.ps1
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$CheckOnly
)

$ErrorActionPreference = 'Stop'

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Recover-ServiceIfWedged {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ServiceName
    )

    $svc = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
    if ($null -eq $svc) {
        Write-Warning "Service '$ServiceName' not found."
        return
    }

    Write-Output ("Service {0}: State={1}, PID={2}" -f $ServiceName, $svc.State, $svc.ProcessId)
    if ($svc.State -eq 'Running') {
        return
    }

    if ($CheckOnly) {
        Write-Output "  [CheckOnly] Would recover service '$ServiceName'."
        return
    }

    if ($svc.State -match 'Pending' -and $svc.ProcessId -gt 0) {
        $shared = @(Get-CimInstance Win32_Service -Filter "ProcessId=$($svc.ProcessId)")
        if ($shared.Count -eq 1) {
            if ($PSCmdlet.ShouldProcess("$ServiceName (PID $($svc.ProcessId))", 'Terminate wedged isolated svchost')) {
                & taskkill.exe /F /PID $svc.ProcessId | Out-Null
                Start-Sleep -Seconds 2
            }
        } else {
            Write-Warning "PID $($svc.ProcessId) hosts $($shared.Count) services; skipping taskkill."
        }
    }

    if ($PSCmdlet.ShouldProcess($ServiceName, 'Start service')) {
        & sc.exe start $ServiceName | Out-Null
        Start-Sleep -Seconds 2
        $after = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'"
        Write-Output ("  After start -> State={0}, PID={1}" -f $after.State, $after.ProcessId)
    }
}

if (-not $CheckOnly -and -not (Test-IsAdministrator)) {
    throw 'Administrator privileges are required to modify HKLM registry and PnP devices. Re-run PowerShell as Administrator or use -CheckOnly.'
}

Write-Output '=== 1. Checking Intel USB Bluetooth Adapter SCO Offload Settings ==='
$intelAdapters = @(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -like 'USB\VID_8087&*' })
$adapterRestartNeeded = $false

foreach ($adapter in $intelAdapters) {
    $devParams = "HKLM:\SYSTEM\CurrentControlSet\Enum\$($adapter.InstanceId)\Device Parameters"
    if (-not (Test-Path -LiteralPath $devParams)) {
        continue
    }

    $props = Get-ItemProperty -LiteralPath $devParams -ErrorAction SilentlyContinue
    $scoType = $props.'Sco Support Type'
    $hfpDis  = $props.HfpOffloadDisable
    $a2dpDis = $props.A2dpOffloadDisable

    Write-Output ("Adapter: {0} ({1})" -f $adapter.FriendlyName, $adapter.InstanceId)
    Write-Output ("  Sco Support Type={0} | HfpOffloadDisable={1} | A2dpOffloadDisable={2}" -f $scoType, $hfpDis, $a2dpDis)

    $needsScoFix = ($scoType -ne 0) -or ($hfpDis -ne 1) -or ($a2dpDis -ne 1)
    if ($needsScoFix) {
        if ($CheckOnly) {
            Write-Output '  [CheckOnly] Needs Sco Support Type=0, HfpOffloadDisable=1, A2dpOffloadDisable=1.'
        } elseif ($PSCmdlet.ShouldProcess($devParams, 'Disable hardware SCO/A2DP bypass offload')) {
            New-ItemProperty -LiteralPath $devParams -Name 'HfpOffloadDisable'  -PropertyType DWord -Value 1 -Force | Out-Null
            New-ItemProperty -LiteralPath $devParams -Name 'A2dpOffloadDisable' -PropertyType DWord -Value 1 -Force | Out-Null
            New-ItemProperty -LiteralPath $devParams -Name 'Sco Support Type'   -PropertyType DWord -Value 0 -Force | Out-Null
            $adapterRestartNeeded = $true
            Write-Output '  Updated Device Parameters to disable SCO/A2DP offload.'
        }
    }
}

Write-Output "`n=== 2. Checking Stale _HCIBYPASS Bluetooth Audio Devnodes ==="
$bypassNodes = @(Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object {
    $_.InstanceId -like 'BTHENUM\{0000111F-*}_HCIBYPASS*' -or
    $_.InstanceId -like 'BTHENUM\{00001112-*}_HCIBYPASS*'
})

if ($bypassNodes.Count -eq 0) {
    Write-Output 'No _HCIBYPASS HFP/HSP devnodes found.'
} else {
    foreach ($node in $bypassNodes) {
        Write-Output ("Found _HCIBYPASS node: {0} ({1})" -f $node.FriendlyName, $node.InstanceId)
        if (-not $CheckOnly -and $PSCmdlet.ShouldProcess($node.InstanceId, 'pnputil /remove-device')) {
            & pnputil.exe /remove-device "$($node.InstanceId)"
            $adapterRestartNeeded = $true
        }
    }
}

if ($adapterRestartNeeded -and -not $CheckOnly) {
    Write-Output "`n=== Restarting Intel USB Bluetooth Adapter(s) ==="
    foreach ($adapter in $intelAdapters) {
        if ($PSCmdlet.ShouldProcess($adapter.InstanceId, 'pnputil /restart-device')) {
            & pnputil.exe /restart-device "$($adapter.InstanceId)"
            Start-Sleep -Seconds 4
        }
    }
}

Write-Output "`n=== 3. Checking BTAGService HandsFree BypassRegistration ==="
$hfpRegPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Bluetooth\Audio\Hfp\HandsFree'
$hfpProps = Get-ItemProperty -LiteralPath $hfpRegPath -ErrorAction SilentlyContinue
$bypassVal = if ($hfpProps) { $hfpProps.BypassRegistration } else { $null }
Write-Output ("BypassRegistration = {0}" -f $bypassVal)

if ($bypassVal -ne 1) {
    if ($CheckOnly) {
        Write-Output "  [CheckOnly] Needs BypassRegistration=1 under $hfpRegPath."
    } elseif ($PSCmdlet.ShouldProcess($hfpRegPath, 'Set BypassRegistration = 1 (DWORD)')) {
        if (-not (Test-Path -LiteralPath $hfpRegPath)) {
            New-Item -Path $hfpRegPath -Force | Out-Null
        }
        New-ItemProperty -LiteralPath $hfpRegPath -Name 'BypassRegistration' -PropertyType DWord -Value 1 -Force | Out-Null
        Write-Output '  Set BypassRegistration = 1.'
    }
}

Write-Output "`n=== 4. Checking BTAGService & PhoneSvc State ==="
Recover-ServiceIfWedged -ServiceName 'BTAGService'
Recover-ServiceIfWedged -ServiceName 'PhoneSvc'

Write-Output "`n=== 5. Current HFP Devnodes & Audio Endpoints ==="
Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object {
    $_.InstanceId -like 'BTHENUM\{0000111F-*' -or
    $_.InstanceId -like 'BTHHFENUM\BTHHFPAUDIO*'
} | ForEach-Object {
    $conn = (Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName '{83DA6326-97A6-4088-9453-A1923F573B29} 15' -ErrorAction SilentlyContinue).Data
    $prob = (Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName 'DEVPKEY_Device_ProblemCode' -ErrorAction SilentlyContinue).Data
    Write-Output ("{0} | Status={1} | Problem={2} | IsConnected={3} | {4}" -f $_.FriendlyName, $_.Status, $prob, $conn, $_.InstanceId)
}

Get-PnpDevice -Class AudioEndpoint -ErrorAction SilentlyContinue | Where-Object {
    $_.FriendlyName -match 'Hands-Free'
} | ForEach-Object {
    $conn = (Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName '{83DA6326-97A6-4088-9453-A1923F573B29} 15' -ErrorAction SilentlyContinue).Data
    Write-Output ("Endpoint: {0} | Status={1} | IsConnected={2}" -f $_.FriendlyName, $_.Status, $conn)
}
