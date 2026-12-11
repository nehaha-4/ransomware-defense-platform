param(
    [switch]$Stop
)

$ErrorActionPreference = "Stop"
$Repo = Split-Path -Parent $PSScriptRoot
$Python = Join-Path $Repo ".venv311\Scripts\python.exe"

if (-not (Test-Path $Python)) {
    Write-Error "Missing $Python. Create the project virtualenv and install the project into it before starting."
    exit 1
}

if (-not $env:RDP_ENVELOPE_HMAC_SECRET) {
    Write-Error "RDP_ENVELOPE_HMAC_SECRET is not set."
    exit 1
}

$env:RDP_CONFIG_DIR = Join-Path $Repo "config"
$arguments = @("-m", "engine.supervisor")
if ($Stop) {
    $arguments += "stop"
    Write-Host "Stopping only processes recorded in data\run\rdp-owned-pids.json."
} else {
    $arguments += "start"
    Write-Host "Starting the API, detection worker, and monitors enabled in config. Redis is not started."
}

& $Python @arguments
exit $LASTEXITCODE
