<#
.SYNOPSIS
    Read-only check of a hub/agent pair: health, signed agent enrollment, DNS-rebinding and
    CSRF header protection, and recent delta history. Addresses default to
    deploy\fleet.local.psd1 / PORTWATCH_* environment variables.
#>
param(
    [string]$HubUrl = "",
    [string]$AgentUrl = ""
)

$ErrorActionPreference = 'Stop'
if (-not $HubUrl -or -not $AgentUrl) {
    . (Join-Path $PSScriptRoot 'fleet-settings.ps1')
    $fleet = Get-FleetSettings
    if (-not $HubUrl) { $HubUrl = "http://$($fleet.HubIp):$($fleet.HubPort)" }
    if (-not $AgentUrl) { $AgentUrl = "http://$($fleet.AgentIp):$($fleet.AgentPort)" }
}
$hdr = @{ "X-PortWatch-UI" = "1" }

Write-Host "`n=== 1. Hub & Agent Health ===" -ForegroundColor Cyan
$hubHealth = Invoke-RestMethod -Uri "$HubUrl/api/health" -Headers $hdr
$agentHealth = Invoke-RestMethod -Uri "$AgentUrl/api/health" -Headers $hdr
[PSCustomObject]@{
    Node          = $hubHealth.hostId
    Mode          = $hubHealth.mode
    PID           = $hubHealth.pid
    EnrolledHosts = $hubHealth.enrolledHosts
    UnackedAlerts = $hubHealth.unackedAlerts
    Endpoints     = ($hubHealth.boundEndpoints -join ", ")
} | Format-List

Write-Host "Agent $($agentHealth.hostId) hubConnected = $($agentHealth.hubConnected) (RAM: $($agentHealth.memMb) MB, Collector: $($agentHealth.collectorSource))" -ForegroundColor Green

Write-Host "`n=== 2. Enrolled Hosts on the Hub ===" -ForegroundColor Cyan
$hosts = Invoke-RestMethod -Uri "$HubUrl/api/hosts" -Headers $hdr
$hosts.hosts | Select-Object hostId, tailscaleIp, online, collectorMode, agentMemMb, listeningApps, activeConnections, activeAgents | Format-Table -AutoSize

Write-Host "=== 3. DNS-Rebinding & CSRF Header Guard Checks (Expected: 403) ===" -ForegroundColor Cyan
$c1 = & curl.exe -s -o NUL -w "%{http_code}" -H "Host: evil.example" -H "X-PortWatch-UI: 1" "$HubUrl/api/health"
$c2 = & curl.exe -s -o NUL -w "%{http_code}" "$HubUrl/api/health"
$c3 = & curl.exe -s -o NUL -w "%{http_code}" -H "Host: evil.example" -H "X-PortWatch-UI: 1" "$AgentUrl/api/health"
$c4 = & curl.exe -s -o NUL -w "%{http_code}" "$AgentUrl/api/health"
Write-Host "Hub spoofed Host: $c1 | Hub missing X-PortWatch-UI: $c2 | Agent spoofed Host: $c3 | Agent missing X-PortWatch-UI: $c4"

Write-Host "`n=== 4. Recent Delta Events on the Hub ===" -ForegroundColor Cyan
$ev = Invoke-RestMethod -Uri "$HubUrl/api/events" -Headers $hdr
$ev.events | Select-Object -First 10 hostId, eventType, severity, port, summary | Format-Table -AutoSize
