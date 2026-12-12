<#
.SYNOPSIS
    Installs PortWatch as the 'PortWatchAgent' Windows service on this machine (the monitored
    machine) at C:\ProgramData\PortWatch\, and stages a matching hub bundle in deploy\hub-stage\
    that shares the same HMAC secret.
.DESCRIPTION
    Hub address, ports and dashboard colours come from deploy\fleet.local.psd1 or PORTWATCH_*
    environment variables (see fleet.example.psd1). Run elevated.
#>
param(
    [string]$BinSource = ""
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'fleet-settings.ps1')
$fleet = Get-FleetSettings
$AgentPort = $fleet.AgentPort
$HubPort = $fleet.HubPort
$repoRoot = Split-Path -Parent $PSScriptRoot

if (-not $BinSource) {
    $BinSource = Join-Path $repoRoot "target\release\portwatch.exe"
}
if (-not (Test-Path $BinSource)) {
    throw "Compiled binary not found at $BinSource. Run 'cargo build --release' first."
}

$installDir = "C:\ProgramData\PortWatch"
New-Item -ItemType Directory -Force -Path $installDir | Out-Null
# The service runs as SYSTEM from this folder: only SYSTEM and Administrators may write here,
# so a standard user can't plant a DLL beside portwatch.exe or swap the binary. Users keep
# read access so Event Viewer can load the message table from portwatch.exe.
& icacls.exe $installDir /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" "BUILTIN\Users:(OI)(CI)RX" | Out-Null

# Reuse the existing secret so an already-paired hub keeps working.
$agentCfgPath = Join-Path $installDir "agent.toml"
$secret = ""
if (Test-Path $agentCfgPath) {
    $existing = Get-Content $agentCfgPath -Raw
    if ($existing -match 'shared_secret\s*=\s*"([0-9a-fA-F]{32,})"') {
        $secret = $Matches[1]
    }
}
if (-not $secret) {
    $bytes = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $secret = ($bytes | ForEach-Object { $_.ToString("x2") }) -join ""
}

$svcName = "PortWatchAgent"
$existingSvc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
if ($existingSvc -and $existingSvc.Status -ne 'Stopped') {
    Write-Host "Stopping existing $svcName service..."
    Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
}

$destExe = Join-Path $installDir "portwatch.exe"
Copy-Item -Force -Path $BinSource -Destination $destExe

$hostName = $env:COMPUTERNAME
$hubUrl = "http://$($fleet.HubIp):${HubPort}"
$colorsToml = ConvertTo-HostColorsToml $fleet.HostColors

$agentToml = @"
host_id = "$hostName"
bind_port = $AgentPort
tailscale_only = false
allow_lan = false
poll_ms = 3000
hub_url = "$hubUrl"
shared_secret = "$secret"
watched_processes = ["llama.exe", "llama-server.exe"]
enable_etw = true
enable_event_log = true
$colorsToml
"@
Set-Content -Path $agentCfgPath -Value $agentToml -Encoding UTF8

# The config holds the shared secret: SYSTEM and Administrators only.
& icacls.exe $agentCfgPath /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(F)" "BUILTIN\Administrators:(F)" | Out-Null

# Event Viewer message table lives in portwatch.exe.
& $destExe register-event-source

# Allow Tailscale peers (100.64.0.0/10) in on the agent port.
$fwName = "PortWatch v2 Agent (Tailscale)"
Remove-NetFirewallRule -DisplayName $fwName -ErrorAction SilentlyContinue
New-NetFirewallRule `
    -DisplayName $fwName `
    -Direction Inbound `
    -Action Allow `
    -Protocol TCP `
    -LocalPort $AgentPort `
    -RemoteAddress "100.64.0.0/10" `
    -Description "Allows the PortWatch hub and Tailscale peers to reach the PortWatch agent on TCP $AgentPort." | Out-Null

# Windows service with automatic crash recovery.
$binCmd = "`"$destExe`" agent --config `"$agentCfgPath`" --service"
if (-not $existingSvc) {
    & sc.exe create $svcName binPath= $binCmd start= auto DisplayName= "PortWatch v2 Native Telemetry Agent" | Out-Null
} else {
    & sc.exe config $svcName binPath= $binCmd start= auto | Out-Null
}
& sc.exe description $svcName "Native Rust server port, Tailscale peer, and SSH agent monitor." | Out-Null
& sc.exe failure $svcName reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null

Start-Service -Name $svcName

# Hub bundle paired with this agent (gitignored: it contains the secret).
$stageDir = Join-Path $PSScriptRoot "hub-stage"
New-Item -ItemType Directory -Force -Path $stageDir | Out-Null
Copy-Item -Force -Path $destExe -Destination (Join-Path $stageDir "portwatch.exe")
Copy-Item -Force -Path (Join-Path $PSScriptRoot "install-hub.ps1") -Destination $stageDir

$hubToml = @"
host_id = "HUB"
bind_port = $HubPort
tailscale_only = false
allow_lan = false
poll_ms = 3000
db_path = "C:\\ProgramData\\PortWatch\\portwatch.db"
retention_days = 30
shared_secret = "$secret"
heartbeat_timeout_sec = 35
auto_trust_initial_ports = true
watched_processes = ["llama.exe", "llama-server.exe"]
enable_etw = true
enable_event_log = true
$colorsToml
"@
Set-Content -Path (Join-Path $stageDir "hub.toml") -Value $hubToml -Encoding UTF8

$svcStatus = (Get-Service -Name $svcName).Status
Write-Host ""
Write-Host "==============================================================" -ForegroundColor Green
Write-Host "  PortWatch Agent installed on $hostName" -ForegroundColor Green
Write-Host "==============================================================" -ForegroundColor Green
Write-Host "  Service:       $svcName ($svcStatus)"
Write-Host "  Binary:        $destExe"
Write-Host "  Drop-In URL:   http://$($fleet.AgentIp):$AgentPort"
Write-Host "  Local URL:     http://127.0.0.1:$AgentPort"
Write-Host "  Target Hub:    $hubUrl"
Write-Host "  Hub bundle:    $stageDir  (copy to the hub machine, run install-hub.ps1)"
Write-Host "==============================================================" -ForegroundColor Green
