# Windows PowerShell 5.1. Read only. No names, addresses or rules in output.
param([switch]$CoreSample, [uint32]$SelectedIndex)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
function Get-NFPolicySample($g, $clients, $primary, $ruleCount, $includeDigest) {
    $suffixes = @($g.SuffixSearchList | Where-Object { $_ })
    $links = @(foreach ($client in $clients) {
        if (!$client.InterfaceIndex) { throw 'Incomplete' }
        [ordered]@{ selected = ($client.InterfaceIndex -eq $SelectedIndex); suffix = [string]$client.ConnectionSpecificSuffix }
    })
    $settings = [ordered]@{
        primary = $primary
        search = $suffixes
        useSearch = $g.UseSuffixSearchList
        devolution = $g.UseDevolution
        level = $g.DevolutionLevel
        links = $links
    }
    $result = [ordered]@{
        version = 1
        effectiveRules = $ruleCount
        interfaces = $links.Count
        searchEntries = $suffixes.Count
        connectionSuffixes = @($links | Where-Object { $_.suffix }).Count
    }
    if ($includeDigest) {
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            $bytes = [Text.Encoding]::UTF8.GetBytes(($settings | ConvertTo-Json -Compress -Depth 5))
            $result['digest'] = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','').ToLowerInvariant()
        } finally { $sha.Dispose() }
    }
    return $result
}
try {
    if (!$CoreSample) { Import-Module "$PSHOME\Modules\DnsClient\DnsClient.psd1" -ErrorAction Stop }
    if ($CoreSample) { [Console]::WriteLine('@module') }
    $rules = @(DnsClient\Get-DnsClientNrptPolicy -Effective -ErrorAction Stop)
    if ($CoreSample) { [Console]::WriteLine('@rules') }
    $globalSettings = @(DnsClient\Get-DnsClientGlobalSetting -ErrorAction Stop)
    if ($CoreSample) { [Console]::WriteLine('@global') }
    $adapters = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()
    if ($CoreSample) { [Console]::WriteLine('@adapters') }
    $clients = @(foreach ($adapter in $adapters) {
        if ($adapter.OperationalStatus -ne 'Up') { continue }
        $props = $adapter.GetIPProperties()
        if ($adapter.Supports([System.Net.NetworkInformation.NetworkInterfaceComponent]::IPv4)) {
            $index = $props.GetIPv4Properties().Index
        } else {
            $index = $props.GetIPv6Properties().Index
        }
        [pscustomobject]@{ InterfaceIndex = $index; ConnectionSpecificSuffix = $props.DnsSuffix }
    })
    if ($CoreSample) { [Console]::WriteLine('@props') }
    $clients = @($clients | Sort-Object InterfaceIndex)
    if ($CoreSample) { [Console]::WriteLine('@links') }
    if ($globalSettings.Count -ne 1 -or !$clients.Count) { throw 'Incomplete' }
    if ($CoreSample -and (!$SelectedIndex -or @($clients | Where-Object { $_.InterfaceIndex -eq $SelectedIndex }).Count -ne 1)) {
        throw 'Ambiguous interface'
    }
    $primary = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().DomainName
    if ($CoreSample) { [Console]::WriteLine('@primary') }
    $result = Get-NFPolicySample $globalSettings[0] $clients $primary $rules.Count $CoreSample
    if ($CoreSample) { [Console]::WriteLine('@digest') }
    $result | ConvertTo-Json -Compress
} catch {
    [Console]::Error.WriteLine('DNS policy unknown. Verify DnsClient availability and permissions.')
    exit 1
}
