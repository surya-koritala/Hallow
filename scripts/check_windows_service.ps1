# Installs Hallow as a Windows service, sends logs through it, and stops it. For a test machine only.
param([Parameter(Mandatory = $true)][string]$BinaryPath)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$home_dir = Join-Path $env:ProgramData 'Hallow'
$logs = Join-Path $home_dir 'in'
$out = Join-Path $home_dir 'out'
$config = Join-Path $home_dir 'hallow.toml'
$service = Join-Path $PSScriptRoot '..\deploy\windows\install-service.ps1'
New-Item -ItemType Directory -Force -Path $logs, $out | Out-Null
$url = { param($path) 'file:///' + $path.Replace('\', '/') }

@"
[ingress]
grpc_addr = "127.0.0.1:4317"
http_addr = "127.0.0.1:4318"
admin_addr = "127.0.0.1:9090"
[hot_export]
enabled = false
[sources.files]
enabled = true
paths = ["$($logs.Replace('\', '/'))/*.log"]
checkpoint_path = "positions.json"
[destinations]
enabled = true
[[destinations.destinations]]
name = "folder"
kind = "object_storage"
endpoint = "$(& $url $out)"
format = "text"
compression = "none"
"@ | Set-Content -Path $config -Encoding utf8

function Get-Sent {
    $files = Get-ChildItem -Path $out -Recurse -File
    if (-not $files) { return @() }
    return @($files | Get-Content | Where-Object { $_ -match 'line \d+' } | Sort-Object)
}

function Wait-Sent([string[]]$Lines) {
    $want = ($Lines | Sort-Object) -join '|'
    for ($i = 0; $i -lt 100; $i++) {
        if (((Get-Sent) -join '|') -eq $want) { return }
        Start-Sleep -Milliseconds 200
    }
    throw "Sent: $((Get-Sent) -join '|'), and not: $want"
}

function Show-Log { Get-Content (Join-Path $home_dir 'logs\hallow.log') -ErrorAction SilentlyContinue }

try {
    Add-Content "$logs\app.log" 'line 1'
    & $service -Action Install -BinaryPath $BinaryPath -ConfigPath $config -Profile edge
    if ((Invoke-WebRequest -UseBasicParsing 'http://127.0.0.1:9090/healthz').StatusCode -ne 200) {
        throw 'It does not answer.'
    }
    Wait-Sent 'line 1'

    # A file that was moved away is not read again, and the new one with its name is.
    Add-Content "$logs\app.log" 'line 2'
    Rename-Item "$logs\app.log" 'app.1.log'
    Add-Content "$logs\app.log" 'line 3, longer than all before it in the other file'
    Wait-Sent 'line 1', 'line 2', 'line 3, longer than all before it in the other file'

    Stop-Service Hallow
    if (-not ((Show-Log) -match 'server_stopped')) { throw 'It did not stop in order.' }
    Add-Content "$logs\app.log" 'line 4'
    Start-Service Hallow
    Wait-Sent 'line 1', 'line 2', 'line 3, longer than all before it in the other file', 'line 4'
    if (-not (Test-Path (Join-Path $home_dir 'positions.json'))) { throw 'The position is elsewhere.' }
    & $service -Action Uninstall
    if (Get-Service Hallow -ErrorAction SilentlyContinue) { throw 'It is still installed.' }
    Write-Host 'The service works.'
}
catch {
    Show-Log
    throw
}
