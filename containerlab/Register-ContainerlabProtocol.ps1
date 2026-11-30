param(
    [switch]$Unregister
)

$ErrorActionPreference = 'Stop'
$protocolKey = 'HKCU:\Software\Classes\clabnode'

if ($Unregister) {
    if (Test-Path $protocolKey) {
        Remove-Item -Path $protocolKey -Recurse -Force
    }

    Write-Host 'Containerlab node protocol removed for this Windows user.'
    exit 0
}

$handlerScript = Join-Path $PSScriptRoot 'Open-NodeProtocol.ps1'
if (-not (Test-Path $handlerScript)) {
    throw "Protocol handler script not found: $handlerScript"
}

$powerShell = Join-Path $PSHOME 'powershell.exe'
$openCommand = '"{0}" -NoLogo -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "{1}" "%1"' -f $powerShell, $handlerScript
$commandKey = Join-Path $protocolKey 'shell\open\command'

New-Item -Path $commandKey -Force | Out-Null
Set-Item -Path $protocolKey -Value 'URL: Containerlab node shell'
New-ItemProperty -Path $protocolKey -Name 'URL Protocol' -PropertyType String -Value '' -Force | Out-Null
Set-Item -Path $commandKey -Value $openCommand

Write-Host 'Containerlab node links are registered for this Windows user.'
Write-Host 'Click a gray node in gui-launcher.html and approve the browser prompt to open its PowerShell shell.'
