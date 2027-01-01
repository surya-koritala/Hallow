<#
.SYNOPSIS
    Installs, uninstalls, or queries the native Windows Service for Hallow.

.DESCRIPTION
    Production-ready Windows Service Manager wrapper using native `sc.exe` to
    register Hallow with automatic crash recovery (`sc.exe failure`), Event Log
    source registration, and standard ProgramData directories.

.PARAMETER Action
    Operation to perform: Install, Uninstall, or Status (default: Install).

.PARAMETER BinaryPath
    Full path to `hallow.exe` (default: `$env:ProgramFiles\Hallow\hallow.exe`).

.PARAMETER ConfigPath
    Full path to `hallow.toml` (default: `$env:ProgramData\Hallow\hallow.toml`).

.PARAMETER Profile
    Runtime resource profile passed to `hallow run --profile`: `edge` or `default`
    (default: `edge`).

.PARAMETER ServiceName
    Windows service name (default: `Hallow`).

.PARAMETER DisplayName
    Windows service display name (default: `Hallow Telemetry Router`).

.PARAMETER NoStart
    When specified with `-Action Install`, creates and configures the service
    without starting it immediately.

.EXAMPLE
    .\install-service.ps1 -Action Install -BinaryPath "C:\Program Files\Hallow\hallow.exe" -ConfigPath "C:\ProgramData\Hallow\hallow.toml" -Profile edge

.EXAMPLE
    .\install-service.ps1 -Action Status

.EXAMPLE
    .\install-service.ps1 -Action Uninstall
#>

[CmdletBinding()]
param(
    [ValidateSet('Install', 'Uninstall', 'Status')]
    [string]$Action = 'Install',

    [string]$BinaryPath = (Join-Path $env:ProgramFiles 'Hallow\hallow.exe'),

    [string]$ConfigPath = (Join-Path $env:ProgramData 'Hallow\hallow.toml'),

    [ValidateSet('edge', 'default')]
    [string]$Profile = 'edge',

    [string]$ServiceName = 'Hallow',

    [string]$DisplayName = 'Hallow Telemetry Router',

    [switch]$NoStart
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Action '$Action' requires an elevated Administrator PowerShell session."
    }
}

function Invoke-Sc {
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Arguments,
        [int[]]$AllowedExitCodes = @(0)
    )
    $output = & sc.exe @Arguments 2>&1
    $code = $LASTEXITCODE
    if ($AllowedExitCodes -notcontains $code) {
        $joined = ($output | Out-String).Trim()
        throw "sc.exe $($Arguments -join ' ') failed with exit code $code`: $joined"
    }
    return [PSCustomObject]@{
        ExitCode = $code
        Output   = ($output | Out-String).Trim()
    }
}

function Test-ServiceExists {
    param([string]$Name)
    $res = Invoke-Sc -Arguments @('query', $Name) -AllowedExitCodes @(0, 1060)
    return ($res.ExitCode -eq 0)
}

function Wait-ServiceState {
    param(
        [string]$Name,
        [string]$DesiredState,
        [int]$TimeoutSeconds = 20
    )
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $res = Invoke-Sc -Arguments @('query', $Name) -AllowedExitCodes @(0, 1060)
        if ($res.ExitCode -eq 1060) {
            return ($DesiredState -eq 'ABSENT')
        }
        if ($res.Output -match "STATE\s*:\s*\d+\s+$DesiredState") {
            return $true
        }
        Start-Sleep -Milliseconds 300
    }
    return $false
}

function Ensure-EventLogSource {
    param([string]$SourceName)
    try {
        if (-not [System.Diagnostics.EventLog]::SourceExists($SourceName)) {
            New-EventLog -LogName Application -Source $SourceName
            Write-Host "Registered Windows Application Event Log source '$SourceName'."
        }
    }
    catch {
        Write-Warning "Could not register Event Log source '$SourceName': $($_.Exception.Message)"
    }
}

function Write-DefaultConfigIfMissing {
    param([string]$Path)
    if (Test-Path -LiteralPath $Path) {
        return
    }
    $starter = @'
# Hallow Windows Edge Service starter configuration.
[ingress]
grpc_addr = "127.0.0.1:4317"
http_addr = "127.0.0.1:4318"
admin_addr = "127.0.0.1:9090"

[hot_export]
enabled = false

[cold_tap]
enabled = false

[pii]
enabled = true
default_action = "mask"
mask_keep_last = 4

[sources.evtx]
enabled = true
paths = ["C:/Windows/System32/winevt/Logs/Security.evtx"]
poll_interval_ms = 1000
default_service = "windows-evtx"
read_from_beginning = false
checkpoint_path = "C:/ProgramData/Hallow/data/evtx.json"
'@
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $starter, $utf8NoBom)
    Write-Host "Created starter configuration at '$Path'."
}

switch ($Action) {
    'Status' {
        if (-not (Test-ServiceExists -Name $ServiceName)) {
            Write-Host "Service '$ServiceName' is not installed."
            exit 3
        }
        $query = Invoke-Sc -Arguments @('query', $ServiceName)
        $qc = Invoke-Sc -Arguments @('qc', $ServiceName)
        Write-Host "=== Service Status ($ServiceName) ==="
        Write-Host $query.Output
        Write-Host ""
        Write-Host "=== Service Configuration ($ServiceName) ==="
        Write-Host $qc.Output
        if (Test-Path -LiteralPath $BinaryPath) {
            $ver = (& $BinaryPath version 2>&1 | Out-String).Trim()
            Write-Host ""
            Write-Host "Binary Version: $ver"
        }
    }

    'Install' {
        Assert-Administrator

        if (-not (Test-Path -LiteralPath $BinaryPath)) {
            throw "Hallow binary not found at '$BinaryPath'. Copy hallow.exe into place or pass -BinaryPath."
        }
        $resolvedBin = (Resolve-Path -LiteralPath $BinaryPath).Path

        $configDir = Split-Path -Parent $ConfigPath
        if (-not [string]::IsNullOrWhiteSpace($configDir)) {
            New-Item -ItemType Directory -Force -Path $configDir | Out-Null
        }
        $dataDir = Join-Path (Join-Path $env:ProgramData 'Hallow') 'data'
        $logDir  = Join-Path (Join-Path $env:ProgramData 'Hallow') 'logs'
        New-Item -ItemType Directory -Force -Path $dataDir | Out-Null
        New-Item -ItemType Directory -Force -Path $logDir  | Out-Null

        Write-DefaultConfigIfMissing -Path $ConfigPath
        $resolvedConfig = (Resolve-Path -LiteralPath $ConfigPath).Path

        Write-Host "Validating configuration '$resolvedConfig' with '$resolvedBin'..."
        & $resolvedBin validate -c $resolvedConfig
        if ($LASTEXITCODE -ne 0) {
            throw "Configuration validation failed for '$resolvedConfig' (exit code $LASTEXITCODE)."
        }

        Ensure-EventLogSource -SourceName $ServiceName

        $scBinPath = "`"$resolvedBin`" run --profile $Profile -c `"$resolvedConfig`""
        # Windows PowerShell 5.1 strips embedded quotes unless backslash-escaped for sc.exe;
        # PowerShell 7.3+ (Standard native arg passing) escapes them automatically.
        if ($PSVersionTable.PSVersion.Major -lt 7) {
            $scBinPath = $scBinPath -replace '"', '\"'
        }

        if (Test-ServiceExists -Name $ServiceName) {
            Write-Host "Existing service '$ServiceName' detected; stopping before updating configuration..."
            Invoke-Sc -Arguments @('stop', $ServiceName) -AllowedExitCodes @(0, 1062) | Out-Null
            [void](Wait-ServiceState -Name $ServiceName -DesiredState 'STOPPED' -TimeoutSeconds 20)
            Invoke-Sc -Arguments @(
                'config', $ServiceName,
                'binPath=', $scBinPath,
                'start=', 'auto',
                'DisplayName=', $DisplayName
            ) | Out-Null
            Write-Host "Updated existing Windows service '$ServiceName'."
        }
        else {
            Invoke-Sc -Arguments @(
                'create', $ServiceName,
                'binPath=', $scBinPath,
                'start=', 'auto',
                'DisplayName=', $DisplayName
            ) | Out-Null
            Write-Host "Created Windows service '$ServiceName'."
        }

        Invoke-Sc -Arguments @(
            'description', $ServiceName,
            'Hallow ultra-fast telemetry router, PII firewall, and Windows Event Log forwarder.'
        ) | Out-Null

        # Configure automatic crash recovery: restart after 5s, 15s, 30s (reset failure counter after 24h)
        Invoke-Sc -Arguments @(
            'failure', $ServiceName,
            'reset=', '86400',
            'actions=', 'restart/5000/restart/15000/restart/30000'
        ) | Out-Null
        Invoke-Sc -Arguments @('failureflag', $ServiceName, '1') | Out-Null
        Write-Host "Configured automatic restart recovery on failure for '$ServiceName'."

        if (-not $NoStart) {
            Invoke-Sc -Arguments @('start', $ServiceName) -AllowedExitCodes @(0, 1056) | Out-Null
            if (-not (Wait-ServiceState -Name $ServiceName -DesiredState 'RUNNING' -TimeoutSeconds 20)) {
                throw "Service '$ServiceName' did not reach RUNNING state within 20 seconds."
            }
            Write-Host "Service '$ServiceName' is RUNNING (profile=$Profile, config=$resolvedConfig)."
        }
        else {
            Write-Host "Service '$ServiceName' installed (not started due to -NoStart)."
        }
    }

    'Uninstall' {
        Assert-Administrator

        if (-not (Test-ServiceExists -Name $ServiceName)) {
            Write-Host "Service '$ServiceName' is not installed; nothing to remove."
            exit 0
        }

        Write-Host "Stopping service '$ServiceName'..."
        Invoke-Sc -Arguments @('stop', $ServiceName) -AllowedExitCodes @(0, 1062) | Out-Null
        [void](Wait-ServiceState -Name $ServiceName -DesiredState 'STOPPED' -TimeoutSeconds 20)

        Write-Host "Deleting service '$ServiceName'..."
        Invoke-Sc -Arguments @('delete', $ServiceName) | Out-Null
        [void](Wait-ServiceState -Name $ServiceName -DesiredState 'ABSENT' -TimeoutSeconds 15)

        Write-Host "Removed Windows service '$ServiceName'."
        Write-Host "Preserved config and data directories under '$(Join-Path $env:ProgramData 'Hallow')'."
    }
}

# (the last question to sc.exe was whether the service is gone, which has a code of its own)
exit 0
