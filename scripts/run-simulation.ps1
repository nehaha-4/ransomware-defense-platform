param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("wannacry", "notpetya", "darkside", "alphv", "all")]
    [string]$Scenario,

    [switch]$KeepArtifacts
)

$ErrorActionPreference = "Stop"
$Repo = Split-Path -Parent $PSScriptRoot
$Python = Join-Path $Repo ".venv311\Scripts\python.exe"

if (-not (Test-Path $Python)) {
    Write-Error "Missing $Python. Create the project virtualenv before running a simulation."
    exit 1
}

if (-not $env:RDP_ENVELOPE_HMAC_SECRET) {
    Write-Error "RDP_ENVELOPE_HMAC_SECRET is not set. The collectors sign events with that secret."
    exit 1
}

$env:RDP_CONFIG_DIR = Join-Path $Repo "config"
$redis = Test-NetConnection -ComputerName 127.0.0.1 -Port 6379 -WarningAction SilentlyContinue
if (-not $redis.TcpTestSucceeded) {
    Write-Error "Redis is not accepting connections on 127.0.0.1:6379. Start Memurai or Redis, then retry. This launcher does not start it."
    exit 1
}

$arguments = @("-m", "simulations", "--run", $Scenario)
if ($KeepArtifacts) {
    $arguments += "--keep-artifacts"
}

Write-Host "Running the simulation consumer in this process. The API and dashboard are not started."
& $Python @arguments
exit $LASTEXITCODE
