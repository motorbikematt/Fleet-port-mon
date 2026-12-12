# Dot-source this from the deploy scripts: `. "$PSScriptRoot\fleet-settings.ps1"`.
# Reads deploy\fleet.local.psd1 (gitignored), then lets PORTWATCH_* environment variables
# override any value, so no machine names or addresses have to live in the repository.

function Get-FleetSettings {
    $s = @{ HubPort = 9430; AgentPort = 9422; HostColors = @{} }
    $local = Join-Path $PSScriptRoot 'fleet.local.psd1'
    if (Test-Path $local) {
        $file = Import-PowerShellDataFile $local
        foreach ($k in $file.Keys) { $s[$k] = $file[$k] }
    }
    if ($env:PORTWATCH_HUB_IP)     { $s.HubIp = $env:PORTWATCH_HUB_IP }
    if ($env:PORTWATCH_HUB_PORT)   { $s.HubPort = [int]$env:PORTWATCH_HUB_PORT }
    if ($env:PORTWATCH_AGENT_IP)   { $s.AgentIp = $env:PORTWATCH_AGENT_IP }
    if ($env:PORTWATCH_AGENT_PORT) { $s.AgentPort = [int]$env:PORTWATCH_AGENT_PORT }
    if ($env:PORTWATCH_HOST_COLORS) {
        foreach ($pair in $env:PORTWATCH_HOST_COLORS -split ',') {
            $k, $v = $pair -split '=', 2
            if ($k -and $v) { $s.HostColors[$k.Trim()] = $v.Trim() }
        }
    }
    foreach ($required in 'HubIp', 'AgentIp') {
        if (-not $s[$required]) {
            throw "$required is not set. Copy deploy\fleet.example.psd1 to deploy\fleet.local.psd1 and fill it in, or set PORTWATCH_$($required.Replace('Ip','_IP').ToUpper())."
        }
    }
    $s
}

# TOML `[host_colors]` table for agent.toml / hub.toml.
function ConvertTo-HostColorsToml([hashtable]$Colors) {
    if (-not $Colors -or $Colors.Count -eq 0) { return '' }
    $lines = $Colors.GetEnumerator() | Sort-Object Name | ForEach-Object { '"{0}" = "{1}"' -f $_.Name.ToUpper(), $_.Value.ToLower() }
    "`n[host_colors]`n" + ($lines -join "`n") + "`n"
}
