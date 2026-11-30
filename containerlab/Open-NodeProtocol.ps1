param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Uri
)

$validNodes = @(
    'client1',
    'attacker1',
    'sw-users',
    'sw-wan',
    'fw1',
    'sw-dmz',
    'ids1',
    'web1',
    'ai-api1',
    'nt101-web',
    'attack-target'
)

if ($Uri -notmatch '\Aclabnode://open/([a-z0-9-]+)\z') {
    exit 2
}

$node = $Matches[1]
if ($node -notin $validNodes) {
    exit 2
}

$command = "wsl.exe -d Ubuntu-24.04 -u root -- docker exec -it clab-ids-lab-$node bash"
$encodedCommand = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
$powerShell = Join-Path $PSHOME 'powershell.exe'
Start-Process -FilePath $powerShell -ArgumentList "-NoLogo -NoExit -EncodedCommand $encodedCommand"
