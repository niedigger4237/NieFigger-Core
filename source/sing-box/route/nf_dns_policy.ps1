# Windows PowerShell 5.1. Read only. No names, addresses or rules in output.
param([switch]$CoreSample)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
try {
    Import-Module "$PSHOME\Modules\DnsClient\DnsClient.psd1" -ErrorAction Stop
    $rules = @(DnsClient\Get-DnsClientNrptPolicy -Effective -ErrorAction Stop)
    $globalSettings = @(DnsClient\Get-DnsClientGlobalSetting -ErrorAction Stop)
    $clients = @(DnsClient\Get-DnsClient -ErrorAction Stop | Sort-Object InterfaceIndex)
    if ($globalSettings.Count -ne 1 -or !$clients.Count) { throw 'Incomplete' }
    $g = $globalSettings[0]
    $suffixes = @($g.SuffixSearchList | Where-Object { $_ })
    $links = @(foreach ($client in $clients) {
        if (!$client.InterfaceIndex) { throw 'Incomplete' }
        [ordered]@{ id = $client.InterfaceIndex; suffix = [string]$client.ConnectionSpecificSuffix }
    })
    $primary = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().DomainName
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
        effectiveRules = $rules.Count
        interfaces = $links.Count
        searchEntries = $suffixes.Count
        connectionSuffixes = @($links | Where-Object { $_.suffix }).Count
    }
    if ($CoreSample) {
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            $bytes = [Text.Encoding]::UTF8.GetBytes(($settings | ConvertTo-Json -Compress -Depth 5))
            $result['digest'] = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','').ToLowerInvariant()
        } finally { $sha.Dispose() }
    }
    $result | ConvertTo-Json -Compress
} catch {
    [Console]::Error.WriteLine('DNS policy unknown. Verify DnsClient availability and permissions.')
    exit 1
}
