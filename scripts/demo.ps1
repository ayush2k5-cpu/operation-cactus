# One-command demo: starts the stack with the honeypot file, replays the demo capture,
# waits for the Alert to be engaged and opens the Console.
# The honeypot file mounts the host Docker socket into the backend. Demo use only.
# Usage: powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 [-Down]
param([switch]$Down)
# docker writes progress to stderr; Windows PowerShell 5.1 would treat that as an error under 'Stop'
$ErrorActionPreference = 'Continue'
Set-Location (Split-Path -Parent $PSScriptRoot)
$compose = @('compose', '-f', 'compose.yaml', '-f', 'compose.honeypot.yaml')

if ($Down) { docker @compose down; return }

docker info 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Docker is not running. Start Docker Desktop and run this again.' }

function Get-Setting($name, $default) {
    $v = [Environment]::GetEnvironmentVariable($name)
    if (-not $v -and (Test-Path .env)) {
        $line = Select-String -Path .env -Pattern "^$name=(.+)$" | Select-Object -First 1
        if ($line) { $v = $line.Matches[0].Groups[1].Value.Trim() }
    }
    if ($v) { $v } else { $default }
}
$api = "http://127.0.0.1:$(Get-Setting 'API_PORT' 8000)"
$console = "http://127.0.0.1:$(Get-Setting 'CONSOLE_PORT' 5173)"

Write-Host '[1/4] Starting the stack (first build takes several minutes)'
docker @compose up --build --wait -d
if ($LASTEXITCODE -ne 0) { throw 'docker compose up failed' }

Write-Host '[2/4] Replaying demo/dns_tunnel_plus_benign.pcap'
$body = @{ pcap = 'demo/dns_tunnel_plus_benign.pcap' } | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri "$api/api/replay" -ContentType 'application/json' -Body $body | Out-Null

Write-Host '[3/4] Waiting for the honeypot session (up to 2 minutes)'
$alert = $null
for ($i = 0; $i -lt 60 -and -not $alert; $i++) {
    Start-Sleep -Seconds 2
    $alert = Invoke-RestMethod "$api/api/alerts" | Where-Object { $_.status -eq 'engaged' } | Select-Object -First 1
}
if (-not $alert) { throw 'No Alert became engaged. Run: docker compose logs backend' }
$rules = Invoke-RestMethod "$api/api/rules"
Write-Host "      Alert $($alert.alert_id) engaged, session $($alert.session_id), $(($rules | Measure-Object).Count) proposed Rule(s)"

Write-Host "[4/4] Opening the Console at $console"
Start-Process $console
Write-Host 'Stop with: powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 -Down'
