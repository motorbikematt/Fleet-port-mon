# Copy to fleet.local.psd1 (gitignored) and fill in your own machines.
# Any value can also come from an environment variable instead, e.g. PORTWATCH_HUB_IP,
# PORTWATCH_AGENT_IP, PORTWATCH_HUB_PORT, PORTWATCH_AGENT_PORT, and
# PORTWATCH_HOST_COLORS="DESKTOP-A=cyan,LAPTOP-B=green".
@{
    # Machine that runs `portwatch hub` (history, alerts, multi-host UI).
    HubIp     = '100.64.0.1'
    HubPort   = 9430

    # Machine that runs `portwatch agent` and reports to the hub.
    AgentIp   = '100.64.0.2'
    AgentPort = 9422

    # Dashboard colour per machine name (Windows COMPUTERNAME).
    # Presets: cyan, green, yellow, blue, red, magenta. Unlisted machines use magenta.
    HostColors = @{
        'DESKTOP-A' = 'cyan'
        'LAPTOP-B'  = 'green'
    }
}
