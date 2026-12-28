# P4 isolated docker runner for Windows host (ASCII only, owner: D / P4)
# Usage examples (run in PowerShell):
#   .\deploy\p4-net\run_docker.ps1 -Target "https://example.com/a"
#   .\deploy\p4-net\run_docker.ps1 -Target "/samples/qr.png" -SampleDir "C:\qr-samples"
#   .\deploy\p4-net\run_docker.ps1 -Target "/samples/qr.png" -SampleDir "C:\qr-samples" -Proxy "http://host.docker.internal:7890"
#
# Notes:
# - Never pass "127.0.0.1" as proxy address inside a container; use host.docker.internal (Windows Docker Desktop)
#   or pass a remote proxy host IP.
# - Container is locked down: non-root (set in Dockerfile), read-only rootfs, all Linux caps dropped,
#   no-new-privileges, small tmpfs on /tmp, PID and memory limits, disposable (--rm).

param(
    [Parameter(Mandatory = $true)][string]$Target,
    [string]$SampleDir = "",
    [string]$Proxy = "",
    [double]$Budget = 20.0,
    [string]$ImageName = "qrguard-p4"
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$Dockerfile = Join-Path $PSScriptRoot "Dockerfile"

Write-Host "[1/2] Building isolated image $ImageName ..."
& docker build -f "$Dockerfile" -t "$ImageName" "$RepoRoot"
if ($LASTEXITCODE -ne 0) { throw "docker build failed with exit code $LASTEXITCODE" }

Write-Host "[2/2] Running target inside isolated container (host machine stays offline from target) ..."
$runArgs = @(
    "run", "--rm",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
    "--read-only",
    "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
    "--pids-limit", "64",
    "--memory", "256m",
    "--cpus", "1.0",
    "--add-host", "host.docker.internal:host-gateway"
)

if ($SampleDir -ne "") {
    $resolvedSample = (Resolve-Path $SampleDir).Path
    $runArgs += @("-v", "${resolvedSample}:/samples:ro")
}
if ($Proxy -ne "") {
    $runArgs += @("-e", "QRGUARD_PROXY=$Proxy")
}

$runArgs += @("$ImageName", "$Target", "--budget", "$Budget")
& docker @runArgs
exit $LASTEXITCODE
