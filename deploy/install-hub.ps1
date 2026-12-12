<#
.SYNOPSIS
    Installs PortWatch as the 'PortWatchHub' Windows service. Run elevated on the hub machine,
    from the hub-stage folder that install-agent.ps1 produced (portwatch.exe + hub.toml).
#>
param(
    [int]$HubPort = 9430
)

$ErrorActionPreference = 'Stop'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    throw "Please run install-hub.ps1 in an elevated (Administrator) PowerShell window."
}

$stageDir = $PSScriptRoot
$stagedExe = Join-Path $stageDir "portwatch.exe"
$stagedToml = Join-Path $stageDir "hub.toml"
if (-not (Test-Path $stagedExe) -or -not (Test-Path $stagedToml)) {
    throw "Expected portwatch.exe and hub.toml in $stageDir. Run install-agent.ps1 on the agent machine first and copy deploy\hub-stage\ here."
}

$installDir = "C:\ProgramData\PortWatch"
New-Item -ItemType Directory -Force -Path $installDir | Out-Null
# The service runs as SYSTEM from this folder: only SYSTEM and Administrators may write here,
# so a standard user can't plant a DLL beside portwatch.exe or swap the binary. Users keep
# read access so Event Viewer can load the message table from portwatch.exe.
& icacls.exe $installDir /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" "BUILTIN\Users:(OI)(CI)RX" | Out-Null

$svcName = "PortWatchHub"
$existingSvc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
if ($existingSvc -and $existingSvc.Status -ne 'Stopped') {
    Write-Host "Stopping existing $svcName service..."
    Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
}

$destExe = Join-Path $installDir "portwatch.exe"
$destToml = Join-Path $installDir "hub.toml"
Copy-Item -Force -Path $stagedExe -Destination $destExe
Copy-Item -Force -Path $stagedToml -Destination $destToml

# host_id is this machine's name.
$rawCfg = Get-Content $destToml -Raw
$rawCfg = $rawCfg -replace 'host_id\s*=\s*"[^"]*"', "host_id = `"$($env:COMPUTERNAME)`""
Set-Content -Path $destToml -Value $rawCfg -Encoding UTF8

# The config holds the shared secret: SYSTEM and Administrators only.
& icacls.exe $destToml /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(F)" "BUILTIN\Administrators:(F)" | Out-Null

& $destExe register-event-source

$fwName = "PortWatch v2 Hub (Tailscale)"
Remove-NetFirewallRule -DisplayName $fwName -ErrorAction SilentlyContinue
New-NetFirewallRule `
    -DisplayName $fwName `
    -Direction Inbound `
    -Action Allow `
    -Protocol TCP `
    -LocalPort $HubPort `
    -RemoteAddress "100.64.0.0/10" `
    -Description "Allows PortWatch agents and Tailscale browsers to reach the PortWatch hub on TCP $HubPort." | Out-Null

$binCmd = "`"$destExe`" hub --config `"$destToml`" --service"
if (-not $existingSvc) {
    & sc.exe create $svcName binPath= $binCmd start= auto DisplayName= "PortWatch v2 Multi-Host Hub" | Out-Null
} else {
    & sc.exe config $svcName binPath= $binCmd start= auto | Out-Null
}
& sc.exe description $svcName "PortWatch v2 SQLite Flight Recorder, Alert Engine & Multi-Host Web UI." | Out-Null
& sc.exe failure $svcName reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null

Start-Service -Name $svcName
Start-Sleep -Seconds 2

$svc = Get-Service -Name $svcName
$health = Invoke-RestMethod -Uri "http://127.0.0.1:${HubPort}/api/health" -Headers @{ "X-PortWatch-UI" = "1" }

Write-Host ""
Write-Host "==============================================================" -ForegroundColor Green
Write-Host "  PortWatchHub Service: $($svc.Status)" -ForegroundColor Green
Write-Host "==============================================================" -ForegroundColor Green
Write-Host "  PID:        $($health.pid)"
Write-Host "  SQLite DB:  C:\ProgramData\PortWatch\portwatch.db"
Write-Host "  Endpoints:  $($health.boundEndpoints -join ', ')"
Write-Host "==============================================================" -ForegroundColor Green
